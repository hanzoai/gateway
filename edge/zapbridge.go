// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package edge

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	zaplib "lux.network/zap"
	"lux.network/zap/handshake"
)

// ContentTypeZAP is the canonical MIME type for typed zero-JSON ZAP binary
// payloads (matching zap-proto.io/zip.CallContentType).
const ContentTypeZAP = "application/zap"

// DefaultMaxBodyBytes bounds request bodies encoded into a single typed ZAP
// operation frame (64 MiB).
const DefaultMaxBodyBytes int64 = 64 << 20

// ErrBodyTooLarge is returned when a payload exceeds MaxBodyBytes.
var ErrBodyTooLarge = errors.New("edge: payload exceeds max body bytes")

// Typed ZAP wire message types (upper byte of ZAP Message Flags, matching
// lux.network/zap/forward's 0x80+ reservation). Zero JSON crosses this wire.
const (
	MsgTypeOpRequest   uint16 = 0x82
	MsgTypeOpResponse  uint16 = 0x83
	MsgTypeStreamFrame uint16 = 0x84
)

// Edge decision flags carried natively in OpRequest.EdgeFlags / OpResponse.EdgeFlags
// so Cloud and downstream services observe single-charge rate-limit and billing
// decisions without header string parsing or JSON serialization.
const (
	EdgeFlagRateLimitCharged uint32 = 1 << 0
	EdgeFlagBillingDecided   uint32 = 1 << 1
	EdgeFlagStreaming        uint32 = 1 << 2
)

// StreamFrame flags for incremental SSE / WebSocket / chunked ZAP streaming.
const (
	StreamFlagData   uint32 = 1 << 0
	StreamFlagEnd    uint32 = 1 << 1
	StreamFlagCancel uint32 = 1 << 2
	StreamFlagSSE    uint32 = 1 << 3
	StreamFlagWSText uint32 = 1 << 4
	StreamFlagWSBin  uint32 = 1 << 5
)

// Fixed aligned offsets for OpRequest in a lux.network/zap Object.
// Text/bytes slots are 8 bytes (relOffset uint32 + length uint32).
const (
	opReqIsAdmin     = 0  // bool   (1)
	opReqEdgeFlags   = 4  // uint32 (4)
	opReqPermissions = 8  // int64  (8)
	opReqOpID        = 16 // text   (8)
	opReqTenantID    = 24 // text   (8)
	opReqUserID      = 32 // text   (8)
	opReqStreamID    = 40 // text   (8)
	opReqHeaders     = 48 // bytes  (8) -- binary KV list (zero JSON)
	opReqPayload     = 56 // bytes  (8) -- typed ZAP binary op payload (zero JSON)
	opReqSlotSize    = 64
)

// Fixed aligned offsets for OpResponse in a lux.network/zap Object.
const (
	opRespStatus    = 0  // uint32 (4)
	opRespEdgeFlags = 4  // uint32 (4)
	opRespHeaders   = 8  // bytes  (8) -- binary KV list (zero JSON)
	opRespPayload   = 16 // bytes  (8) -- typed ZAP binary op payload (zero JSON)
	opRespSlotSize  = 24
)

// Fixed aligned offsets for StreamFrame in a lux.network/zap Object.
const (
	sfSeq      = 0  // uint64 (8)
	sfFlags    = 8  // uint32 (4)
	sfStreamID = 16 // text   (8)
	sfData     = 24 // bytes  (8)
	sfSlotSize = 32
)

// HeaderPair is a single binary-framed header key/value pair.
type HeaderPair struct {
	Key   string
	Value string
}

// OpRequest is the canonical zero-JSON typed binary ZAP operation request
// crossing ingress/gateway -> cloud.
type OpRequest struct {
	OpID        string
	TenantID    string
	UserID      string
	IsAdmin     bool
	Permissions int64
	EdgeFlags   uint32
	StreamID    string
	Headers     []HeaderPair // encoded as compact binary KV, never JSON
	Payload     []byte       // typed ZAP binary payload, never JSON
}

// OpResponse is the canonical zero-JSON typed binary ZAP operation response
// crossing cloud -> ingress/gateway.
type OpResponse struct {
	Status    uint32
	EdgeFlags uint32
	Headers   []HeaderPair // encoded as compact binary KV, never JSON
	Payload   []byte       // typed ZAP binary payload, never JSON
}

// StreamFrame is one incremental streaming chunk on a typed ZAP stream
// (SSE token, WebSocket message, or chunked binary response).
type StreamFrame struct {
	StreamID string
	Seq      uint64
	Flags    uint32
	Data     []byte
}

// EncodeHeadersBinary packs headers into a compact binary length-prefixed buffer
// ([uint16 count][uint16 klen][key][uint16 vlen][val]...), appending to dst with
// zero JSON serialization.
func EncodeHeadersBinary(dst []byte, pairs []HeaderPair) []byte {
	n := len(pairs)
	if n > 0xffff {
		n = 0xffff
	}
	dst = binary.LittleEndian.AppendUint16(dst, uint16(n))
	for i := 0; i < n; i++ {
		k, v := pairs[i].Key, pairs[i].Value
		if len(k) > 0xffff {
			k = k[:0xffff]
		}
		if len(v) > 0xffff {
			v = v[:0xffff]
		}
		dst = binary.LittleEndian.AppendUint16(dst, uint16(len(k)))
		dst = append(dst, k...)
		dst = binary.LittleEndian.AppendUint16(dst, uint16(len(v)))
		dst = append(dst, v...)
	}
	return dst
}

// DecodeHeadersBinary unpacks a binary header buffer produced by
// EncodeHeadersBinary.
func DecodeHeadersBinary(src []byte) ([]HeaderPair, error) {
	if len(src) == 0 {
		return nil, nil
	}
	if len(src) < 2 {
		return nil, errors.New("edge: truncated binary headers count")
	}
	count := int(binary.LittleEndian.Uint16(src[:2]))
	off := 2
	out := make([]HeaderPair, 0, count)
	for i := 0; i < count; i++ {
		if off+2 > len(src) {
			return nil, errors.New("edge: truncated header key length")
		}
		kl := int(binary.LittleEndian.Uint16(src[off : off+2]))
		off += 2
		if off+kl+2 > len(src) {
			return nil, errors.New("edge: truncated header key")
		}
		k := string(src[off : off+kl])
		off += kl
		vl := int(binary.LittleEndian.Uint16(src[off : off+2]))
		off += 2
		if off+vl > len(src) {
			return nil, errors.New("edge: truncated header value")
		}
		v := string(src[off : off+vl])
		off += vl
		out = append(out, HeaderPair{Key: k, Value: v})
	}
	return out, nil
}

// AppendOpRequest encodes req as a zero-JSON lux.network/zap binary message.
func BuildOpRequest(req OpRequest) (*zaplib.Message, error) {
	hdrBytes := EncodeHeadersBinary(make([]byte, 0, len(req.Headers)*32+2), req.Headers)
	b := zaplib.NewBuilder(opReqSlotSize + len(req.OpID) + len(req.TenantID) + len(req.UserID) + len(req.StreamID) + len(hdrBytes) + len(req.Payload) + 64)
	ob := b.StartObject(opReqSlotSize)
	ob.SetBool(opReqIsAdmin, req.IsAdmin)
	ob.SetUint32(opReqEdgeFlags, req.EdgeFlags)
	ob.SetInt64(opReqPermissions, req.Permissions)
	ob.SetText(opReqOpID, req.OpID)
	ob.SetText(opReqTenantID, req.TenantID)
	ob.SetText(opReqUserID, req.UserID)
	ob.SetText(opReqStreamID, req.StreamID)
	if len(hdrBytes) > 0 {
		ob.SetBytes(opReqHeaders, hdrBytes)
	}
	if len(req.Payload) > 0 {
		ob.SetBytes(opReqPayload, req.Payload)
	}
	ob.FinishAsRoot()
	raw := b.FinishWithFlags(MsgTypeOpRequest << 8)
	return zaplib.Parse(raw)
}

// ReadOpRequest decodes a zero-JSON OpRequest from a lux.network/zap Message.
func ReadOpRequest(msg *zaplib.Message) (OpRequest, error) {
	root := msg.Root()
	hdrs, err := DecodeHeadersBinary(root.Bytes(opReqHeaders))
	if err != nil {
		return OpRequest{}, err
	}
	return OpRequest{
		IsAdmin:     root.Bool(opReqIsAdmin),
		EdgeFlags:   root.Uint32(opReqEdgeFlags),
		Permissions: root.Int64(opReqPermissions),
		OpID:        root.Text(opReqOpID),
		TenantID:    root.Text(opReqTenantID),
		UserID:      root.Text(opReqUserID),
		StreamID:    root.Text(opReqStreamID),
		Headers:     hdrs,
		Payload:     root.Bytes(opReqPayload),
	}, nil
}

// BuildOpResponse encodes resp as a zero-JSON lux.network/zap binary message.
func BuildOpResponse(resp OpResponse) (*zaplib.Message, error) {
	status := resp.Status
	if status == 0 {
		status = http.StatusOK
	}
	hdrBytes := EncodeHeadersBinary(make([]byte, 0, len(resp.Headers)*32+2), resp.Headers)
	b := zaplib.NewBuilder(opRespSlotSize + len(hdrBytes) + len(resp.Payload) + 64)
	ob := b.StartObject(opRespSlotSize)
	ob.SetUint32(opRespStatus, status)
	ob.SetUint32(opRespEdgeFlags, resp.EdgeFlags)
	if len(hdrBytes) > 0 {
		ob.SetBytes(opRespHeaders, hdrBytes)
	}
	if len(resp.Payload) > 0 {
		ob.SetBytes(opRespPayload, resp.Payload)
	}
	ob.FinishAsRoot()
	raw := b.FinishWithFlags(MsgTypeOpResponse << 8)
	return zaplib.Parse(raw)
}

// ReadOpResponse decodes a zero-JSON OpResponse from a lux.network/zap Message.
func ReadOpResponse(msg *zaplib.Message) (OpResponse, error) {
	root := msg.Root()
	hdrs, err := DecodeHeadersBinary(root.Bytes(opRespHeaders))
	if err != nil {
		return OpResponse{}, err
	}
	return OpResponse{
		Status:    root.Uint32(opRespStatus),
		EdgeFlags: root.Uint32(opRespEdgeFlags),
		Headers:   hdrs,
		Payload:   root.Bytes(opRespPayload),
	}, nil
}

// BuildStreamFrame encodes f as a zero-JSON lux.network/zap binary message.
func BuildStreamFrame(f StreamFrame) (*zaplib.Message, error) {
	b := zaplib.NewBuilder(sfSlotSize + len(f.StreamID) + len(f.Data) + 32)
	ob := b.StartObject(sfSlotSize)
	ob.SetUint64(sfSeq, f.Seq)
	ob.SetUint32(sfFlags, f.Flags)
	ob.SetText(sfStreamID, f.StreamID)
	if len(f.Data) > 0 {
		ob.SetBytes(sfData, f.Data)
	}
	ob.FinishAsRoot()
	raw := b.FinishWithFlags(MsgTypeStreamFrame << 8)
	return zaplib.Parse(raw)
}

// ReadStreamFrame decodes a zero-JSON StreamFrame from a lux.network/zap Message.
func ReadStreamFrame(msg *zaplib.Message) StreamFrame {
	root := msg.Root()
	return StreamFrame{
		Seq:      root.Uint64(sfSeq),
		Flags:    root.Uint32(sfFlags),
		StreamID: root.Text(sfStreamID),
		Data:     root.Bytes(sfData),
	}
}

// OpAdapter translates an external HTTP request at the edge into a zero-JSON
// typed binary ZAP operation payload (and vice versa on the reply), eliminating
// JSON payload tunneling between ingress/gateway and Cloud.
//
// Generated adapters (cmd/zap-adapter-gen) implement OpAdapter directly from
// .zap schemas.
type OpAdapter interface {
	// OpID returns the canonical ZAP schema operation identifier (e.g. "gateway.v1.Health.Check").
	OpID() string
	// EncodeRequest encodes an inbound HTTP request body/params into typed ZAP
	// binary bytes (Content-Type: application/zap). When the caller already
	// sends application/zap, the adapter validates and forwards it zero-copy.
	EncodeRequest(r *http.Request, maxBody int64) ([]byte, error)
	// DecodeResponse writes a typed ZAP binary payload to w in the format
	// negotiated by the client (application/zap zero-copy, or JSON at the
	// outer browser boundary only).
	DecodeResponse(w http.ResponseWriter, accept string, status int, payload []byte) error
}

// OpRegistry maps HTTP (method, path) routes to generated typed ZAP OpAdapters.
type OpRegistry struct {
	mu     sync.RWMutex
	routes map[string]OpAdapter // "METHOD /path" -> adapter
	byOpID map[string]OpAdapter // opID -> adapter
}

// NewOpRegistry creates an empty OpRegistry.
func NewOpRegistry() *OpRegistry {
	return &OpRegistry{
		routes: make(map[string]OpAdapter),
		byOpID: make(map[string]OpAdapter),
	}
}

// Register binds (method, path) and adapter.OpID() to adapter.
func (r *OpRegistry) Register(method, path string, adapter OpAdapter) {
	if r == nil || adapter == nil {
		return
	}
	key := strings.ToUpper(strings.TrimSpace(method)) + " " + path
	r.mu.Lock()
	r.routes[key] = adapter
	r.byOpID[adapter.OpID()] = adapter
	r.mu.Unlock()
}

// LookupRoute finds the registered typed OpAdapter for (method, path).
func (r *OpRegistry) LookupRoute(method, path string) (OpAdapter, bool) {
	if r == nil {
		return nil, false
	}
	key := strings.ToUpper(strings.TrimSpace(method)) + " " + path
	r.mu.RLock()
	a, ok := r.routes[key]
	r.mu.RUnlock()
	return a, ok
}

// LookupOp finds the registered typed OpAdapter by canonical opID.
func (r *OpRegistry) LookupOp(opID string) (OpAdapter, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	a, ok := r.byOpID[opID]
	r.mu.RUnlock()
	return a, ok
}

// StreamRegistry correlates backend->edge StreamFrame messages by StreamID
// with real bounded backpressure (blocking on full channel until ctx cancels)
// and zero full-response buffering.
type StreamRegistry struct {
	mu      sync.RWMutex
	streams map[string]chan StreamFrame
}

// NewStreamRegistry constructs a StreamRegistry.
func NewStreamRegistry() *StreamRegistry {
	return &StreamRegistry{
		streams: make(map[string]chan StreamFrame),
	}
}

// Register allocates a bounded channel for streamID. Call Unregister on exit.
func (r *StreamRegistry) Register(streamID string, bufSize int) <-chan StreamFrame {
	if bufSize <= 0 {
		bufSize = 16
	}
	ch := make(chan StreamFrame, bufSize)
	r.mu.Lock()
	r.streams[streamID] = ch
	r.mu.Unlock()
	return ch
}

// Unregister removes streamID and closes its channel.
func (r *StreamRegistry) Unregister(streamID string) {
	r.mu.Lock()
	if ch, ok := r.streams[streamID]; ok {
		delete(r.streams, streamID)
		close(ch)
	}
	r.mu.Unlock()
}

// Deliver blocks until frame is enqueued on the stream channel (propagating
// downstream backpressure to the upstream sender) or ctx is canceled.
func (r *StreamRegistry) Deliver(ctx context.Context, frame StreamFrame) error {
	r.mu.RLock()
	ch, ok := r.streams[frame.StreamID]
	r.mu.RUnlock()
	if !ok {
		return fmt.Errorf("edge: stream %q not registered", frame.StreamID)
	}
	select {
	case ch <- frame:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// RegisterOnNode installs a ZAP MsgTypeStreamFrame handler on node that
// delivers frames into r with ctx-aware backpressure.
func (r *StreamRegistry) RegisterOnNode(node *zaplib.Node) {
	node.Handle(MsgTypeStreamFrame, func(ctx context.Context, _ string, msg *zaplib.Message) (*zaplib.Message, error) {
		frame := ReadStreamFrame(msg)
		if err := r.Deliver(ctx, frame); err != nil {
			return nil, err
		}
		return nil, nil
	})
}

// StreamSSE writes incremental StreamFrame chunks from ch to w, flushing on
// every frame (immediate TTFT, zero buffering until EOF), honoring ctx
// cancellation and calling onCancel if the client disconnects mid-stream.
func StreamSSE(ctx context.Context, w http.ResponseWriter, ch <-chan StreamFrame, onCancel func()) error {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	flusher, _ := w.(http.Flusher)
	w.WriteHeader(http.StatusOK)
	if flusher != nil {
		flusher.Flush()
	}
	for {
		select {
		case <-ctx.Done():
			if onCancel != nil {
				onCancel()
			}
			return ctx.Err()
		case f, ok := <-ch:
			if !ok {
				return nil
			}
			if len(f.Data) > 0 {
				if _, err := w.Write(f.Data); err != nil {
					if onCancel != nil {
						onCancel()
					}
					return err
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
			if f.Flags&StreamFlagEnd != 0 || f.Flags&StreamFlagCancel != 0 {
				return nil
			}
		}
	}
}

// StreamPipe adapts a pull-based or push-based StreamFrame channel to an
// io.ReadCloser with synchronous backpressure and immediate cancellation.
func StreamPipe(ctx context.Context, ch <-chan StreamFrame, onCancel func()) io.ReadCloser {
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		for {
			select {
			case <-ctx.Done():
				if onCancel != nil {
					onCancel()
				}
				_ = pw.CloseWithError(ctx.Err())
				return
			case f, ok := <-ch:
				if !ok {
					return
				}
				if len(f.Data) > 0 {
					if _, err := pw.Write(f.Data); err != nil {
						if onCancel != nil {
							onCancel()
						}
						return
					}
				}
				if f.Flags&StreamFlagEnd != 0 {
					return
				}
				if f.Flags&StreamFlagCancel != 0 {
					_ = pw.CloseWithError(context.Canceled)
					return
				}
			}
		}
	}()
	return pr
}

// WrapPQConn wraps conn with lux.network/zap v1.2.14's pooled ZAP-PQ-v1 AEAD
// framing after a completed handshake.
func WrapPQConn(conn net.Conn, sess *handshake.Session) net.Conn {
	return zaplib.WrapPQ(conn, sess)
}
