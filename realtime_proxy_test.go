// Copyright © 2026 Hanzo AI. MIT License.

// realtime_proxy_test.go is UNTAGGED on purpose so BOTH builds (default/zip
// and -tags legacy) execute the shared route-table, unbuffered audio streaming,
// and real full-duplex WebSocket 101 Switching Protocols E2E tests. Under
// `-tags legacy`, router_engine_routing_test.go also registers the legacy gin
// edge (including ProductionHeadersMiddleware from rebrand.go) into
// extraRealtimeEdges so TestHostProxy_RealtimeWebSocket_FullDuplex proves BOTH
// edges with the same 50-frame bidirectional benchmark harness.
package gateway

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	luxlog "github.com/luxfi/log"
	"github.com/zap-proto/zip"
)

// realtimeEdgeBuilder starts a live gateway edge pointing at backendURL and
// returns its host:port listen address. Cleanup is registered on t.
type realtimeEdgeBuilder struct {
	name  string
	start func(t *testing.T, backendURL string) string
}

// extraRealtimeEdges allows legacy-tagged tests to plug the gin edge into the
// shared full-duplex WebSocket E2E suite without adding a gin import here.
var extraRealtimeEdges []realtimeEdgeBuilder

// newZipAPIEdge starts a real TCP zip server carrying zipCORS + zipHostProxy
// (the native fasthttp transport of routes.go) pointed at backendURL via
// GATEWAY_CLOUD_API_URL. Unmatched hosts fall through to a 404 sentinel.
func newZipAPIEdge(t *testing.T, backendURL string) string {
	t.Helper()
	t.Setenv("GATEWAY_CLOUD_API_URL", backendURL)

	app := zip.New(zip.Config{
		Logger:                luxlog.NewNoOpLogger(),
		ServerHeader:          NeutralServerBrand,
		DisableStartupMessage: true,
		AppName:               "gateway-zip-test",
	})
	app.Use(
		zipCORS(newCORSPolicy()),
		zipHostProxy(),
	)
	app.Raw(http.MethodGet, "/_sentinel", func(c *zip.Ctx) error {
		return c.String(http.StatusOK, "sentinel")
	})

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()

	host, err := zip.Serve(app, "http://"+addr)
	if err != nil {
		t.Fatalf("zip.Serve: %v", err)
	}
	t.Cleanup(func() { _ = host.Close() })

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c, dialErr := net.DialTimeout("tcp", addr, 100*time.Millisecond); dialErr == nil {
			_ = c.Close()
			return addr
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("zip edge did not start listening on %s", addr)
	return ""
}

// TestHostProxy_APIEndpointsTable_Coverage pins the canonical apiHanzoAIEndpoints
// table and host normalizer shared across both the zip and legacy edges.
func TestHostProxy_APIEndpointsTable_Coverage(t *testing.T) {
	required := []string{
		"/v1/realtime",
		"/v1/voice",
		"/v1/audio/",
		"/v1/chat/prefill",
		"/v1/vision/sessions",
	}
	for _, want := range required {
		if !slices.Contains(apiHanzoAIEndpoints, want) {
			t.Errorf("apiHanzoAIEndpoints missing %q (have: %v)", want, apiHanzoAIEndpoints)
		}
	}

	for host, want := range map[string]bool{
		"api.hanzo.ai":        true,
		"API.HANZO.AI:443":    true,
		"api.hanzo.ai.":       true,
		"api.cloud.hanzo.ai":  true,
		"example.com":         false,
		"evil-api.hanzo.ai":   false,
		"hanzo.ai":            false,
	} {
		if got := isAPICloudHost(host); got != want {
			t.Errorf("isAPICloudHost(%q) = %v, want %v", host, got, want)
		}
	}
}

// TestHostProxy_Zip_RealtimeAudioPrefillVision_RoutesUnchanged verifies every
// realtime, voice, audio, chat prefill, and vision session path routes
// unchanged on api.hanzo.ai over the native zip edge, preserving method, path,
// query string, and OpenAI-Beta header, while non-api.hanzo.ai hosts are never
// hijacked.
func TestHostProxy_Zip_RealtimeAudioPrefillVision_RoutesUnchanged(t *testing.T) {
	type captured struct {
		method     string
		path       string
		rawQuery   string
		openaiBeta string
	}
	var (
		mu   sync.Mutex
		seen []captured
	)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, captured{
			method:     r.Method,
			path:       r.URL.Path,
			rawQuery:   r.URL.RawQuery,
			openaiBeta: r.Header.Get("OpenAI-Beta"),
		})
		mu.Unlock()
		// Emit a backend CORS header to prove zipHostProxy strips it.
		w.Header().Set("Access-Control-Allow-Origin", "https://backend-should-not-leak.example")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer backend.Close()

	addr := newZipAPIEdge(t, backend.URL)
	client := &http.Client{Timeout: 5 * time.Second}

	cases := []struct {
		method string
		path   string
		query  string
		beta   string
	}{
		{http.MethodGet, "/v1/realtime", "model=zen7&voice=lux_default", "realtime=v1"},
		{http.MethodGet, "/v1/voice", "model=zen7&voice=lux_default", "realtime=v1"},
		{http.MethodPost, "/v1/audio/speech", "", ""},
		{http.MethodPost, "/v1/audio/transcriptions", "language=en", ""},
		{http.MethodGet, "/v1/audio/catalog", "limit=20", ""},
		{http.MethodGet, "/v1/audio/voices", "", ""},
		{http.MethodPost, "/v1/audio/voices/clone", "", ""},
		{http.MethodDelete, "/v1/audio/voices/voice_abc123", "", ""},
		{http.MethodPost, "/v1/chat/prefill", "model=zen7", ""},
		{http.MethodGet, "/v1/chat/prefill/prefill_42", "", ""},
		{http.MethodPost, "/v1/vision/sessions", "fps=2", ""},
		{http.MethodDelete, "/v1/vision/sessions/vis_99", "", ""},
	}

	for i, tc := range cases {
		t.Run(tc.method+"_"+tc.path, func(t *testing.T) {
			u := "http://" + addr + tc.path
			if tc.query != "" {
				u += "?" + tc.query
			}
			var body io.Reader
			if tc.method == http.MethodPost {
				body = strings.NewReader(`{"probe":true}`)
			}
			req, err := http.NewRequest(tc.method, u, body)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Host = "api.hanzo.ai"
			if tc.beta != "" {
				req.Header.Set("OpenAI-Beta", tc.beta)
			}

			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("do request: %v", err)
			}
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d want 200 (body=%q)", resp.StatusCode, raw)
			}
			if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
				t.Fatalf("backend CORS header leaked: %q", got)
			}
			if !strings.Contains(string(raw), `"ok":true`) {
				t.Fatalf("unexpected body %q", raw)
			}

			mu.Lock()
			got := seen[i]
			mu.Unlock()
			if got.method != tc.method || got.path != tc.path || got.rawQuery != tc.query || got.openaiBeta != tc.beta {
				t.Fatalf("backend saw %+v, want method=%s path=%s query=%s beta=%s",
					got, tc.method, tc.path, tc.query, tc.beta)
			}
		})
	}

	// Non-api.hanzo.ai host must NEVER hijack to cloud.
	t.Run("non_api_host_not_hijacked", func(t *testing.T) {
		before := len(seen)
		req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/v1/realtime?model=zen7", nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Host = "example.com"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("do request: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("non-api host status = %d want 404", resp.StatusCode)
		}
		if len(seen) != before {
			t.Fatalf("cloud backend was hit for non-api.hanzo.ai host")
		}
	})
}

// TestHostProxy_Zip_AudioSpeechStreaming_ImmediateFlush proves POST /v1/audio/speech
// (both raw audio/pcm and audio/wav, even when Content-Length is known) flushes
// chunks immediately to the client without buffering until EOF or corrupting
// binary audio bytes.
func TestHostProxy_Zip_AudioSpeechStreaming_ImmediateFlush(t *testing.T) {
	runAudioSpeechImmediateFlushTest(t, "zip_edge", newZipAPIEdge, false)
}

// runAudioSpeechImmediateFlushTest drives a synchronized two-chunk binary audio
// stream through any edge: the backend writes chunk 1, flushes, and BLOCKS
// until the client confirms receipt of chunk 1 before emitting chunk 2. Any
// proxy buffering deadlocks the gate and fails the test deterministically.
func runAudioSpeechImmediateFlushTest(t *testing.T, edgeName string, startEdge func(t *testing.T, backendURL string) string, expectProdHeaders bool) {
	t.Helper()

	for _, tc := range []struct {
		name        string
		contentType string
		setLength   bool
	}{
		{"audio_pcm_chunked", "audio/pcm", false},
		{"audio_wav_fixed_length", "audio/wav", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Non-UTF8 / binary PCM16 + RIFF bytes to prove zero text/JSON rewriting.
			chunk1 := bytes.Repeat([]byte{0x52, 0x49, 0x46, 0x46, 0x00, 0xff, 0x80, 0x7f}, 120) // 960 bytes (20ms @ 24kHz PCM16)
			chunk2 := bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0xfe, 0xfd}, 120) // 960 bytes

			chunk1Received := make(chan struct{})
			backendErr := make(chan error, 1)

			backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/v1/audio/speech" {
					backendErr <- fmt.Errorf("unexpected backend request: %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", tc.contentType)
				if tc.setLength {
					w.Header().Set("Content-Length", fmt.Sprintf("%d", len(chunk1)+len(chunk2)))
				}
				w.WriteHeader(http.StatusOK)

				if _, err := w.Write(chunk1); err != nil {
					backendErr <- fmt.Errorf("write chunk1: %w", err)
					return
				}
				if err := http.NewResponseController(w).Flush(); err != nil {
					backendErr <- fmt.Errorf("flush chunk1: %w", err)
					return
				}

				select {
				case <-chunk1Received:
				case <-time.After(3 * time.Second):
					backendErr <- fmt.Errorf("%s buffered chunk1 instead of flushing immediately", edgeName)
					return
				}

				if _, err := w.Write(chunk2); err != nil {
					backendErr <- fmt.Errorf("write chunk2: %w", err)
					return
				}
				_ = http.NewResponseController(w).Flush()
				backendErr <- nil
			}))
			defer backend.Close()

			addr := startEdge(t, backend.URL)
			req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/audio/speech", strings.NewReader(`{"model":"zen-tts","voice":"lux_default","input":"hello"}`))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Host = "api.hanzo.ai"
			req.Header.Set("Content-Type", "application/json")

			client := &http.Client{Timeout: 5 * time.Second}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("POST /v1/audio/speech: %v", err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d want 200", resp.StatusCode)
			}
			if gotCT := resp.Header.Get("Content-Type"); gotCT != tc.contentType {
				t.Fatalf("Content-Type = %q want %q", gotCT, tc.contentType)
			}
			if expectProdHeaders {
				if got := resp.Header.Get("Server"); got != "hanzo" {
					t.Errorf("Server = %q want hanzo", got)
				}
				if got := resp.Header.Get("X-KRAKEND"); got != "" {
					t.Errorf("X-KRAKEND leaked: %q", got)
				}
				if got := resp.Header.Get("X-Powered-By"); got != "" {
					t.Errorf("X-Powered-By leaked: %q", got)
				}
			}

			// Read chunk 1 BEFORE backend sends chunk 2 — proves immediate flush!
			got1 := make([]byte, len(chunk1))
			if _, err := io.ReadFull(resp.Body, got1); err != nil {
				t.Fatalf("read chunk1 before chunk2: %v", err)
			}
			if !bytes.Equal(got1, chunk1) {
				t.Fatalf("chunk1 binary audio corrupted (len=%d)", len(got1))
			}
			close(chunk1Received)

			got2, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read chunk2: %v", err)
			}
			if !bytes.Equal(got2, chunk2) {
				t.Fatalf("chunk2 binary audio corrupted: got len=%d want len=%d", len(got2), len(chunk2))
			}
			if err := <-backendErr; err != nil {
				t.Fatalf("backend error: %v", err)
			}
		})
	}
}

// TestHostProxy_RealtimeWebSocket_FullDuplex is the real full-duplex WebSocket
// E2E proof. It dials raw HTTP/1.1 Upgrade: websocket handshakes through the
// gateway edge(s) to a mock cloud backend on /v1/realtime?model=zen7&voice=lux_default
// (and /v1/voice?model=zen7&voice=lux_default), proves 101 Switching Protocols
// succeeds, verifies query string & OpenAI-Beta + Sec-WebSocket-* headers pass
// through untouched, exchanges 50 bidirectional frames (mixing JSON events and
// binary PCM16 frames), and prints p50 / p95 proxy hop latency in µs.
func TestHostProxy_RealtimeWebSocket_FullDuplex(t *testing.T) {
	edges := append([]realtimeEdgeBuilder{{name: "zip_edge", start: newZipAPIEdge}}, extraRealtimeEdges...)

	for _, edge := range edges {
		t.Run(edge.name, func(t *testing.T) {
			for _, endpoint := range []string{"/v1/realtime", "/v1/voice"} {
				t.Run(strings.TrimPrefix(endpoint, "/v1/"), func(t *testing.T) {
					runFullDuplexWSE2E(t, edge.name, edge.start, endpoint+"?model=zen7&voice=lux_default")
				})
			}
		})
	}
}

// TestHostProxy_ZAPRelay_PickPeer_RealtimeAudioPrefillVision verifies the ZAP
// relay picker routes all realtime, voice, audio, prefill, and vision paths to
// the cloud peer rather than base.
func TestHostProxy_ZAPRelay_PickPeer_RealtimeAudioPrefillVision(t *testing.T) {
	pick := pickPeer("base-node", "cloud-node")
	for _, path := range []string{
		"/v1/realtime",
		"/v1/realtime?model=zen7&voice=lux_default",
		"/v1/voice",
		"/v1/audio/speech",
		"/v1/audio/transcriptions",
		"/v1/audio/catalog",
		"/v1/audio/voices",
		"/v1/audio/voices/clone",
		"/v1/audio/voices/voice_1",
		"/v1/chat/prefill",
		"/v1/chat/prefill/pf_1",
		"/v1/vision/sessions",
		"/v1/vision/sessions/vs_1",
	} {
		if got := pick(path); got != "cloud-node" {
			t.Errorf("pick(%q) = %q, want cloud-node", path, got)
		}
	}
}

// --- Pure-stdlib RFC 6455 WebSocket E2E test harness ---

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func wsAcceptKey(clientKey string) string {
	h := sha1.Sum([]byte(clientKey + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

type wsHandshakeCapture struct {
	mu           sync.Mutex
	path         string
	rawQuery     string
	upgrade      string
	connection   string
	wsKey        string
	wsVersion    string
	wsProtocol   string
	openaiBeta   string
	framesEchoed int
}

func newMockRealtimeWSBackend(t *testing.T) (*httptest.Server, *wsHandshakeCapture) {
	t.Helper()
	cap := &wsHandshakeCapture{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cap.mu.Lock()
		cap.path = r.URL.Path
		cap.rawQuery = r.URL.RawQuery
		cap.upgrade = r.Header.Get("Upgrade")
		cap.connection = r.Header.Get("Connection")
		cap.wsKey = r.Header.Get("Sec-WebSocket-Key")
		cap.wsVersion = r.Header.Get("Sec-WebSocket-Version")
		cap.wsProtocol = r.Header.Get("Sec-WebSocket-Protocol")
		cap.openaiBeta = r.Header.Get("OpenAI-Beta")
		cap.mu.Unlock()

		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || cap.wsKey == "" {
			w.WriteHeader(http.StatusUpgradeRequired)
			return
		}

		rc := http.NewResponseController(w)
		conn, brw, err := rc.Hijack()
		if err != nil {
			http.Error(w, "hijack failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		defer conn.Close()

		accept := wsAcceptKey(r.Header.Get("Sec-WebSocket-Key"))
		resp := "HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: websocket\r\n" +
			"Connection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: " + accept + "\r\n" +
			"Sec-WebSocket-Protocol: realtime\r\n" +
			"Access-Control-Allow-Origin: https://backend-cors-must-strip.example\r\n" +
			"\r\n"
		if _, err := brw.WriteString(resp); err != nil {
			return
		}
		if err := brw.Flush(); err != nil {
			return
		}

		for {
			opcode, payload, err := readWSFrame(brw.Reader)
			if err != nil {
				return
			}
			if opcode == 0x8 { // close frame
				_ = writeWSFrame(brw.Writer, 0x8, false, payload)
				_ = brw.Flush()
				return
			}
			if err := writeWSFrame(brw.Writer, opcode, false, payload); err != nil {
				return
			}
			if err := brw.Flush(); err != nil {
				return
			}
			cap.mu.Lock()
			cap.framesEchoed++
			cap.mu.Unlock()
		}
	}))
	t.Cleanup(srv.Close)
	return srv, cap
}

func dialRawWS(t *testing.T, addr, host, reqTarget string, extraHeaders map[string]string) (net.Conn, *bufio.Reader, http.Header) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		_ = conn.Close()
		t.Fatalf("set deadline: %v", err)
	}

	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		_ = conn.Close()
		t.Fatalf("rand key: %v", err)
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", reqTarget)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", host)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	reqBuf.WriteString("Sec-WebSocket-Protocol: realtime\r\n")
	for k, v := range extraHeaders {
		fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		_ = conn.Close()
		t.Fatalf("write handshake: %v", err)
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read handshake status: %v", err)
	}
	if !strings.HasPrefix(statusLine, "HTTP/1.1 101 ") {
		_ = conn.Close()
		t.Fatalf("expected HTTP/1.1 101 Switching Protocols, got %q", strings.TrimSpace(statusLine))
	}

	respHeaders := make(http.Header)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			t.Fatalf("read handshake header: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, ":")
		if ok {
			respHeaders.Add(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}

	wantAccept := wsAcceptKey(wsKey)
	if got := respHeaders.Get("Sec-WebSocket-Accept"); got != wantAccept {
		_ = conn.Close()
		t.Fatalf("Sec-WebSocket-Accept = %q, want %q", got, wantAccept)
	}
	if !strings.EqualFold(respHeaders.Get("Upgrade"), "websocket") {
		_ = conn.Close()
		t.Fatalf("Upgrade header = %q, want websocket", respHeaders.Get("Upgrade"))
	}
	if got := respHeaders.Get("Access-Control-Allow-Origin"); got != "" {
		_ = conn.Close()
		t.Fatalf("backend CORS header leaked on 101: %q", got)
	}
	if got := respHeaders.Get("X-KRAKEND"); got != "" {
		_ = conn.Close()
		t.Fatalf("X-KRAKEND leaked on 101: %q", got)
	}
	if got := respHeaders.Get("X-Content-Type-Options"); got != "" {
		_ = conn.Close()
		t.Fatalf("HTTP posture header X-Content-Type-Options stamped on 101 upgrade: %q", got)
	}

	return conn, br, respHeaders
}

func writeWSFrame(w io.Writer, opcode byte, masked bool, payload []byte) error {
	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0f) // FIN=1
	n := 2
	maskBit := byte(0)
	if masked {
		maskBit = 0x80
	}
	switch {
	case len(payload) <= 125:
		hdr[1] = maskBit | byte(len(payload))
	case len(payload) <= 65535:
		hdr[1] = maskBit | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(payload)))
		n = 4
	default:
		hdr[1] = maskBit | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(len(payload)))
		n = 10
	}
	var maskKey [4]byte
	if masked {
		if _, err := rand.Read(maskKey[:]); err != nil {
			return err
		}
		copy(hdr[n:n+4], maskKey[:])
		n += 4
	}
	if _, err := w.Write(hdr[:n]); err != nil {
		return err
	}
	if !masked {
		_, err := w.Write(payload)
		return err
	}
	out := make([]byte, len(payload))
	for i, b := range payload {
		out[i] = b ^ maskKey[i&3]
	}
	_, err := w.Write(out)
	return err
}

func readWSFrame(r io.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	opcode := hdr[0] & 0x0f
	masked := hdr[1]&0x80 != 0
	length := uint64(hdr[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i&3]
		}
	}
	return opcode, payload, nil
}

func runFullDuplexWSE2E(t *testing.T, edgeName string, startEdge func(t *testing.T, backendURL string) string, reqTarget string) {
	t.Helper()

	backend, cap := newMockRealtimeWSBackend(t)
	addr := startEdge(t, backend.URL)

	conn, br, respHeaders := dialRawWS(t, addr, "api.hanzo.ai", reqTarget, map[string]string{
		"OpenAI-Beta":   "realtime=v1",
		"Authorization": "Bearer sk-realtime-test-key",
	})
	defer conn.Close()

	if got := respHeaders.Get("Sec-WebSocket-Protocol"); got != "realtime" {
		t.Fatalf("Sec-WebSocket-Protocol = %q, want realtime", got)
	}

	wantPath, wantQuery, _ := strings.Cut(reqTarget, "?")
	cap.mu.Lock()
	gotPath, gotQuery, gotBeta, gotVer, gotProto := cap.path, cap.rawQuery, cap.openaiBeta, cap.wsVersion, cap.wsProtocol
	cap.mu.Unlock()

	if gotPath != wantPath {
		t.Fatalf("backend path = %q, want %q", gotPath, wantPath)
	}
	if gotQuery != wantQuery {
		t.Fatalf("backend query = %q, want %q", gotQuery, wantQuery)
	}
	if gotBeta != "realtime=v1" {
		t.Fatalf("backend OpenAI-Beta = %q, want realtime=v1", gotBeta)
	}
	if gotVer != "13" || gotProto != "realtime" {
		t.Fatalf("backend ws headers version=%q proto=%q, want 13 / realtime", gotVer, gotProto)
	}

	// Exchange 50 bidirectional frames alternating JSON control events (text)
	// and raw binary PCM16 audio packets (binary, 960 bytes each), recording
	// round-trip proxy hop latency per frame in microseconds.
	const numFrames = 50
	latenciesUS := make([]int64, 0, numFrames)
	for i := range numFrames {
		var opcode byte
		var payload []byte
		if i%2 == 0 {
			opcode = 0x1 // text
			payload = fmt.Appendf(nil, `{"type":"input_audio_buffer.append","seq":%d,"model":"zen7","voice":"lux_default"}`, i)
		} else {
			opcode = 0x2 // binary PCM16
			payload = make([]byte, 960)
			for j := range payload {
				payload[j] = byte((i*31 + j) & 0xff)
			}
		}

		start := time.Now()
		if err := writeWSFrame(conn, opcode, true, payload); err != nil {
			t.Fatalf("frame %d write: %v", i, err)
		}
		gotOp, gotPayload, err := readWSFrame(br)
		elapsedUS := time.Since(start).Microseconds()
		if err != nil {
			t.Fatalf("frame %d read: %v", i, err)
		}
		if gotOp != opcode || !bytes.Equal(gotPayload, payload) {
			t.Fatalf("frame %d echo mismatch: opcode=%d/%d len=%d/%d", i, gotOp, opcode, len(gotPayload), len(payload))
		}
		latenciesUS = append(latenciesUS, elapsedUS)
	}

	// Send clean RFC 6455 close frame.
	_ = writeWSFrame(conn, 0x8, true, []byte{0x03, 0xe8})
	_, _, _ = readWSFrame(br)

	cap.mu.Lock()
	echoed := cap.framesEchoed
	cap.mu.Unlock()
	if echoed != numFrames {
		t.Fatalf("backend echoed %d frames, want %d", echoed, numFrames)
	}

	slices.Sort(latenciesUS)
	p50 := latenciesUS[(len(latenciesUS)-1)*50/100]
	p95 := latenciesUS[(len(latenciesUS)-1)*95/100]
	t.Logf("[%s] %s 50-frame full-duplex WebSocket proxy hop latency: p50=%dµs p95=%dµs (min=%dµs max=%dµs)",
		edgeName, reqTarget, p50, p95, latenciesUS[0], latenciesUS[len(latenciesUS)-1])
}
