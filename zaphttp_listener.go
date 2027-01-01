//go:build legacy
// +build legacy

// Native Binary ZAP listener — serves the same fully-wrapped handler chain as
// the HTTP listener over Pure Native Binary ZAP (0x82 OpRequest / 0x83
// OpResponse / 0x84 StreamFrame, lux.network/zap).
//
// This is purely additive: the existing HTTP path on the lura RunServer
// stays unchanged. The native ZAP listener boots in a goroutine alongside
// it. Boot failures are warned, never fatal — gateway must keep serving
// HTTP even if ZAP boot fails.
//
// Knobs (env):
//
//	GATEWAY_ZAP_LISTEN — loopback bind addr for the native ZAP listener.
//	                     Default "127.0.0.1:9998". Set to "off" or "" to disable.
//
// Wire-up: see DefaultRunServerFactory.NewRunServer in executor.go,
// which calls startZapHTTPListenerOnce with the final composed handler
// before delegating to the lura RunServer.

package gateway

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	zaplib "lux.network/zap"

	"github.com/hanzoai/gateway/v2/internal/lura/logging"
)

const (
	// envZapHTTPListen is the env var that sets the loopback native ZAP bind address.
	// Empty string or "off" disables the listener entirely. An explicit address
	// must be LOOPBACK — see zapHTTPListenAddr.
	envZapHTTPListen = "GATEWAY_ZAP_LISTEN"

	// defaultZapHTTPAddr is the bind address used when the env var is unset.
	// It is zapInternalAddr, not a second opinion about it: this server is the
	// inward half of the pair described in zaplisten.go (behind the PQ TLS
	// terminator on zapPublicPort).
	defaultZapHTTPAddr = zapInternalAddr

	nativeZAPMsgOpRequest  uint16 = 0x82
	nativeZAPMsgOpResponse uint16 = 0x83
	nativeZAPMaxFrameSize  uint32 = 64 << 20

	nativeOpReqOpID     = 16
	nativeOpReqHeaders  = 48
	nativeOpReqPayload  = 56
	nativeOpReqSlotSize = 64

	nativeOpRespStatus    = 0
	nativeOpRespEdgeFlags = 4
	nativeOpRespHeaders   = 8
	nativeOpRespPayload   = 16
	nativeOpRespSlotSize  = 24
)

type nativeZAPHeaderPair struct {
	Key   string
	Value string
}

type nativeZAPServer struct {
	addr    string
	handler http.Handler

	mu     sync.Mutex
	ln     net.Listener
	conns  map[net.Conn]struct{}
	closed bool
}

func (s *nativeZAPServer) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ln.Close()
		return net.ErrClosed
	}
	s.ln = ln
	if s.conns == nil {
		s.conns = make(map[net.Conn]struct{})
	}
	s.mu.Unlock()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return nil
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go s.serveConn(conn)
	}
}

func (s *nativeZAPServer) Close() error {
	s.mu.Lock()
	s.closed = true
	ln := s.ln
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.conns = nil
	s.mu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	return err
}

func (s *nativeZAPServer) serveConn(conn net.Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()
	br := bufio.NewReaderSize(conn, 16<<10)
	for {
		raw, err := readNativeZAPFrame(br)
		if err != nil {
			return
		}
		req, err := decodeNativeZAPHTTPRequest(raw, conn.RemoteAddr().String())
		if err != nil {
			return
		}
		rec := newNativeZAPResponseRecorder()
		s.handler.ServeHTTP(rec, req)
		respFrame := encodeNativeZAPOpResponse(rec.status, rec.header, rec.body.Bytes())
		if err := writeNativeZAPFrame(conn, respFrame); err != nil {
			return
		}
	}
}

func readNativeZAPFrame(r *bufio.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > nativeZAPMaxFrameSize {
		return nil, fmt.Errorf("zap: invalid frame size %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeNativeZAPFrame(w io.Writer, frame []byte) error {
	if len(frame) == 0 || uint32(len(frame)) > nativeZAPMaxFrameSize {
		return fmt.Errorf("zap: invalid frame size %d", len(frame))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(frame)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(frame)
	return err
}

func encodeNativeZAPHeaders(h http.Header) []byte {
	var pairs []nativeZAPHeaderPair
	for k, vals := range h {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		for _, v := range vals {
			pairs = append(pairs, nativeZAPHeaderPair{Key: ck, Value: v})
		}
	}
	if len(pairs) == 0 {
		return nil
	}
	count := len(pairs)
	if count > 0xFFFF {
		count = 0xFFFF
	}
	dst := make([]byte, 0, 2+count*32)
	dst = binary.LittleEndian.AppendUint16(dst, uint16(count))
	for i := 0; i < count; i++ {
		k, v := pairs[i].Key, pairs[i].Value
		if len(k) > 0xFFFF {
			k = k[:0xFFFF]
		}
		if len(v) > 0xFFFF {
			v = v[:0xFFFF]
		}
		dst = binary.LittleEndian.AppendUint16(dst, uint16(len(k)))
		dst = append(dst, k...)
		dst = binary.LittleEndian.AppendUint16(dst, uint16(len(v)))
		dst = append(dst, v...)
	}
	return dst
}

func decodeNativeZAPHeaders(src []byte) ([]nativeZAPHeaderPair, error) {
	if len(src) == 0 {
		return nil, nil
	}
	if len(src) < 2 {
		return nil, errors.New("zap: truncated binary headers")
	}
	count := int(binary.LittleEndian.Uint16(src[:2]))
	off := 2
	out := make([]nativeZAPHeaderPair, 0, count)
	for i := 0; i < count; i++ {
		if off+2 > len(src) {
			return nil, errors.New("zap: truncated header key length")
		}
		kl := int(binary.LittleEndian.Uint16(src[off : off+2]))
		off += 2
		if off+kl+2 > len(src) {
			return nil, errors.New("zap: truncated header key")
		}
		k := string(src[off : off+kl])
		off += kl
		vl := int(binary.LittleEndian.Uint16(src[off : off+2]))
		off += 2
		if off+vl > len(src) {
			return nil, errors.New("zap: truncated header value")
		}
		v := string(src[off : off+vl])
		off += vl
		out = append(out, nativeZAPHeaderPair{Key: k, Value: v})
	}
	return out, nil
}

func encodeNativeZAPOpRequest(method, target string, header http.Header, payload []byte) []byte {
	hdrBytes := encodeNativeZAPHeaders(header)
	opID := method + " " + target
	b := zaplib.NewBuilder(nativeOpReqSlotSize + len(opID) + len(hdrBytes) + len(payload) + 64)
	ob := b.StartObject(nativeOpReqSlotSize)
	ob.SetText(nativeOpReqOpID, opID)
	if len(hdrBytes) > 0 {
		ob.SetBytes(nativeOpReqHeaders, hdrBytes)
	}
	if len(payload) > 0 {
		ob.SetBytes(nativeOpReqPayload, payload)
	}
	ob.FinishAsRoot()
	return b.FinishWithFlags(nativeZAPMsgOpRequest << 8)
}

func decodeNativeZAPHTTPRequest(raw []byte, remoteAddr string) (*http.Request, error) {
	msg, err := zaplib.Parse(raw)
	if err != nil {
		return nil, err
	}
	if mt := msg.Flags() >> 8; mt != nativeZAPMsgOpRequest {
		return nil, fmt.Errorf("zap: unexpected message type 0x%02x, want 0x%02x", mt, nativeZAPMsgOpRequest)
	}
	root := msg.Root()
	method, target, ok := strings.Cut(strings.TrimSpace(root.Text(nativeOpReqOpID)), " ")
	if !ok || method == "" || target == "" {
		return nil, errors.New("zap: invalid OpRequest opId")
	}
	u, err := url.ParseRequestURI(target)
	if err != nil {
		return nil, err
	}
	hdrs, err := decodeNativeZAPHeaders(root.Bytes(nativeOpReqHeaders))
	if err != nil {
		return nil, err
	}
	payload := append([]byte(nil), root.Bytes(nativeOpReqPayload)...)
	req := &http.Request{
		Method:        method,
		URL:           u,
		RequestURI:    target,
		Proto:         "ZAP/1.0",
		ProtoMajor:    1,
		ProtoMinor:    0,
		Header:        make(http.Header, len(hdrs)),
		Body:          io.NopCloser(bytes.NewReader(payload)),
		ContentLength: int64(len(payload)),
		RemoteAddr:    remoteAddr,
	}
	for _, kv := range hdrs {
		ck := textproto.CanonicalMIMEHeaderKey(kv.Key)
		if ck == "Host" && req.Host == "" {
			req.Host = kv.Value
			continue
		}
		req.Header.Add(ck, kv.Value)
	}
	return req, nil
}

func encodeNativeZAPOpResponse(status int, header http.Header, payload []byte) []byte {
	if status == 0 {
		status = http.StatusOK
	}
	hdrBytes := encodeNativeZAPHeaders(header)
	b := zaplib.NewBuilder(nativeOpRespSlotSize + len(hdrBytes) + len(payload) + 64)
	ob := b.StartObject(nativeOpRespSlotSize)
	ob.SetUint32(nativeOpRespStatus, uint32(status))
	ob.SetUint32(nativeOpRespEdgeFlags, 0)
	if len(hdrBytes) > 0 {
		ob.SetBytes(nativeOpRespHeaders, hdrBytes)
	}
	if len(payload) > 0 {
		ob.SetBytes(nativeOpRespPayload, payload)
	}
	ob.FinishAsRoot()
	return b.FinishWithFlags(nativeZAPMsgOpResponse << 8)
}

func decodeNativeZAPOpResponse(raw []byte) (status int, header http.Header, payload []byte, err error) {
	msg, err := zaplib.Parse(raw)
	if err != nil {
		return 0, nil, nil, err
	}
	if mt := msg.Flags() >> 8; mt != nativeZAPMsgOpResponse {
		return 0, nil, nil, fmt.Errorf("zap: unexpected message type 0x%02x, want 0x%02x", mt, nativeZAPMsgOpResponse)
	}
	root := msg.Root()
	pairs, err := decodeNativeZAPHeaders(root.Bytes(nativeOpRespHeaders))
	if err != nil {
		return 0, nil, nil, err
	}
	h := make(http.Header, len(pairs))
	for _, kv := range pairs {
		h.Add(textproto.CanonicalMIMEHeaderKey(kv.Key), kv.Value)
	}
	return int(root.Uint32(nativeOpRespStatus)), h, append([]byte(nil), root.Bytes(nativeOpRespPayload)...), nil
}

type nativeZAPResponseRecorder struct {
	header http.Header
	body   bytes.Buffer
	status int
	wrote  bool
}

func newNativeZAPResponseRecorder() *nativeZAPResponseRecorder {
	return &nativeZAPResponseRecorder{
		header: make(http.Header),
		status: http.StatusOK,
	}
}

func (r *nativeZAPResponseRecorder) Header() http.Header { return r.header }

func (r *nativeZAPResponseRecorder) WriteHeader(code int) {
	if !r.wrote {
		r.status = code
		r.wrote = true
	}
}

func (r *nativeZAPResponseRecorder) Write(b []byte) (int, error) {
	if !r.wrote {
		r.status = http.StatusOK
		r.wrote = true
	}
	return r.body.Write(b)
}

// zapHTTPState tracks the once-only listener boot.
type zapHTTPState struct {
	once    sync.Once
	booted  atomic.Bool
	server  atomic.Pointer[nativeZAPServer]
	bootErr atomic.Pointer[error]
}

// defaultZapHTTPState is the package-level state for the listener. It's
// gated by sync.Once so multiple RunServer invocations (e.g. async-agent
// restarts) only ever spawn one native ZAP listener.
var defaultZapHTTPState zapHTTPState

// startZapHTTPListenerOnce spawns a Pure Native Binary ZAP (0x82/0x83) listener
// serving the given handler in a goroutine. Subsequent calls are no-ops — the
// first handler wins. Boot errors are logged at Warning and never returned;
// the HTTP path must keep serving.
func startZapHTTPListenerOnce(logger logging.Logger, handler http.Handler) {
	defaultZapHTTPState.once.Do(func() {
		addr := zapHTTPListenAddr()
		if addr == "" {
			logger.Info("[SERVICE: ZAP] Listener disabled (GATEWAY_ZAP_LISTEN=off)")
			return
		}
		wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := &zapStatusRecorder{ResponseWriter: w, status: http.StatusOK}
			handler.ServeHTTP(rec, r)
			logger.Info("[ZAP-WIRE]", r.Method, r.URL.Path, rec.status)
		})
		srv := &nativeZAPServer{addr: addr, handler: wrapped}
		defaultZapHTTPState.server.Store(srv)
		go func() {
			logger.Info("[SERVICE: ZAP] Listening on", addr)
			defaultZapHTTPState.booted.Store(true)
			if err := srv.ListenAndServe(); err != nil {
				logger.Warning("[SERVICE: ZAP] Listener exited:", err.Error())
				defaultZapHTTPState.bootErr.Store(&err)
			}
		}()
	})
}

// zapHTTPListenAddr returns the configured loopback bind address, or the empty
// string if the listener should be disabled. "off" (case-insensitive)
// is the documented kill switch. A non-loopback override is REFUSED fail-closed.
func zapHTTPListenAddr() string {
	v, ok := os.LookupEnv(envZapHTTPListen)
	if !ok {
		return defaultZapHTTPAddr
	}
	switch v {
	case "", "off", "OFF", "Off", "false", "0":
		return ""
	}
	host, _, err := net.SplitHostPort(v)
	if err != nil || !isLoopbackHost(host) {
		return ""
	}
	return v
}

// stopZapHTTPListener closes the native ZAP listener if it was started.
// Called from tests and from the executor on shutdown.
func stopZapHTTPListener() {
	if srv := defaultZapHTTPState.server.Load(); srv != nil {
		_ = srv.Close()
	}
}

// resetZapHTTPListenerForTest clears the once-guard so tests can spawn
// a fresh listener. Test-only.
func resetZapHTTPListenerForTest() {
	stopZapHTTPListener()
	defaultZapHTTPState = zapHTTPState{}
}

// zapStatusRecorder captures the HTTP status the handler wrote so the
// `[ZAP-WIRE]` log line can include it.
type zapStatusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (z *zapStatusRecorder) WriteHeader(code int) {
	if !z.wrote {
		z.status = code
		z.wrote = true
	}
	z.ResponseWriter.WriteHeader(code)
}

func (z *zapStatusRecorder) Write(b []byte) (int, error) {
	if !z.wrote {
		z.status = http.StatusOK
		z.wrote = true
	}
	return z.ResponseWriter.Write(b)
}

// Unwrap exposes the underlying ResponseWriter to http.NewResponseController.
func (z *zapStatusRecorder) Unwrap() http.ResponseWriter {
	return z.ResponseWriter
}
