// Copyright © 2026 Hanzo AI. MIT License.

//go:build legacy
// +build legacy

// gin-driven: this suite drives the LEGACY Lura edge's transports
// (legacy_transports.go), which exist only under this tag. The policies it
// exercises are framework-free values shared with the zip edge, and
// transport_parity_test.go asserts the two edges answer alike.

// Package gateway — AI-endpoint routing regression tests.
//
// These pin the contract that broke prod in the v2.14.x ZAP-relay
// rearchitecture: when the gateway runs as the HTTP edge (the legacy
// legacy `run` path the prod container's CMD drives), api.hanzo.ai's
// /v1/chat/completions and the rest of apiHanzoAIEndpoints MUST be
// proxied straight to cloud over HTTP — NOT 404'd because the only
// live surface was a ZAP relay to backends that don't exist
// (cloud:9090 is cloud's health listener; the base service is absent).
//
// The relay (build_app.go RegisterRelay) is optional: HTTP serving here
// needs no ZAP peer at all.

package gateway

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func init() {
	// Register the legacy gin edge (with ProductionHeadersMiddleware from
	// rebrand.go) so TestHostProxy_RealtimeWebSocket_FullDuplex exercises BOTH
	// the native zip edge and the shipping legacy edge under `-tags legacy`.
	extraRealtimeEdges = append(extraRealtimeEdges, realtimeEdgeBuilder{
		name: "legacy_gin_edge",
		start: func(t *testing.T, backendURL string) string {
			srv := newAPIEdge(t, backendURL)
			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatalf("parse edge URL: %v", err)
			}
			return u.Host
		},
	})
}

// newAPIEdge builds a minimal gin engine wired like the production HTTP edge
// for the cloud passthrough concern: ProductionHeadersMiddleware (rebrand.go),
// corsPreflightMiddleware, then hostProxyMiddleware. Auth is intentionally
// left out so the test isolates the ROUTING + WebSocket/streaming proxy
// behavior (the auth gate is covered by auth_middleware_test.go).
func newAPIEdge(t *testing.T, backend string) *httptest.Server {
	t.Helper()
	gin.SetMode(gin.TestMode)
	t.Setenv("GATEWAY_CLOUD_API_URL", backend)

	e := gin.New()
	e.Use(ProductionHeadersMiddleware())
	e.Use(corsPreflightMiddleware())
	e.Use(hostProxyMiddleware())
	// Sentinel: if hostProxyMiddleware does NOT abort (i.e. the request
	// fell through unrouted), gin lands here. In prod this is the
	// legacy-engine NoRoute → 404 the v2.14.x relay-only binary returned for
	// every model call.
	e.NoRoute(func(c *gin.Context) {
		c.String(http.StatusNotFound, "unrouted")
	})
	srv := httptest.NewServer(e)
	t.Cleanup(srv.Close)
	return srv
}

// TestHostProxy_APIEndpoints_RouteToCloudAPI is the core regression guard.
// Every apiHanzoAIEndpoints prefix on api.hanzo.ai (including /v1/realtime,
// /v1/voice, /v1/audio/*, /v1/chat/prefill, and /v1/vision/sessions) must reach
// cloud unchanged with query strings and OpenAI-Beta preserved, never the
// NoRoute 404 sentinel.
func TestHostProxy_APIEndpoints_RouteToCloudAPI(t *testing.T) {
	type seenReq struct {
		path       string
		rawQuery   string
		openaiBeta string
	}
	var gotReqs []seenReq
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotReqs = append(gotReqs, seenReq{
			path:       r.URL.Path,
			rawQuery:   r.URL.RawQuery,
			openaiBeta: r.Header.Get("OpenAI-Beta"),
		})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer backend.Close()

	edge := newAPIEdge(t, backend.URL)

	cases := []struct {
		method string
		path   string
		query  string
		beta   string
	}{
		{http.MethodPost, "/v1/chat/completions", "", ""},
		{http.MethodPost, "/v1/chat/prefill", "model=zen7", ""},
		{http.MethodGet, "/v1/chat/prefill/prefill_42", "", ""},
		{http.MethodPost, "/v1/completions", "", ""},
		{http.MethodPost, "/v1/messages", "", ""},
		{http.MethodGet, "/v1/models", "", ""},
		{http.MethodPost, "/v1/embeddings", "", ""},
		{http.MethodPost, "/v1/images/generations", "", ""},
		{http.MethodGet, "/v1/realtime", "model=zen7&voice=lux_default", "realtime=v1"},
		{http.MethodGet, "/v1/voice", "model=zen7&voice=lux_default", "realtime=v1"},
		{http.MethodPost, "/v1/audio/speech", "", ""},
		{http.MethodPost, "/v1/audio/transcriptions", "language=en", ""},
		{http.MethodGet, "/v1/audio/catalog", "", ""},
		{http.MethodGet, "/v1/audio/voices", "", ""},
		{http.MethodPost, "/v1/audio/voices/clone", "", ""},
		{http.MethodDelete, "/v1/audio/voices/voice_123", "", ""},
		{http.MethodPost, "/v1/vision/sessions", "fps=2", ""},
		{http.MethodDelete, "/v1/vision/sessions/vis_99", "", ""},
		{http.MethodPost, "/v1/zap", "", ""},
		{http.MethodPost, "/zap", "", ""},
	}

	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			target := edge.URL + tc.path
			if tc.query != "" {
				target += "?" + tc.query
			}
			var body io.Reader
			if tc.method == http.MethodPost {
				body = strings.NewReader(`{}`)
			}
			req, err := http.NewRequest(tc.method, target, body)
			if err != nil {
				t.Fatalf("build request: %v", err)
			}
			req.Host = "api.hanzo.ai"
			if tc.beta != "" {
				req.Header.Set("OpenAI-Beta", tc.beta)
			}
			resp, err := edge.Client().Do(req)
			if err != nil {
				t.Fatalf("%s: request failed: %v", tc.path, err)
			}
			respBody := readAll(t, resp)

			if resp.StatusCode == http.StatusNotFound {
				t.Fatalf("%s returned 404 (unrouted) — must proxy to cloud; body=%q", tc.path, respBody)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: got status %d, want 200 from cloud stub; body=%q", tc.path, resp.StatusCode, respBody)
			}
			if !strings.Contains(respBody, `"ok":true`) {
				t.Fatalf("%s: response %q did not come from cloud stub", tc.path, respBody)
			}
		})
	}

	// The passthrough proxy must forward path, query string, and OpenAI-Beta unchanged.
	for i, want := range cases {
		if i >= len(gotReqs) {
			t.Fatalf("backend received only %d requests, want %d", len(gotReqs), len(cases))
		}
		if gotReqs[i].path != want.path || gotReqs[i].rawQuery != want.query || gotReqs[i].openaiBeta != want.beta {
			t.Fatalf("backend[%d] saw %+v, want path=%q query=%q beta=%q",
				i, gotReqs[i], want.path, want.query, want.beta)
		}
	}
}

// TestHostProxy_Legacy_AudioSpeechStreaming_ImmediateFlush proves POST
// /v1/audio/speech (audio/pcm and fixed-length audio/wav) flushes chunks
// immediately through ProductionHeadersMiddleware + hostProxyMiddleware
// without buffering or corrupting raw binary audio streams.
func TestHostProxy_Legacy_AudioSpeechStreaming_ImmediateFlush(t *testing.T) {
	runAudioSpeechImmediateFlushTest(t, "legacy_gin_edge", func(t *testing.T, backendURL string) string {
		srv := newAPIEdge(t, backendURL)
		u, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatalf("parse edge URL: %v", err)
		}
		return u.Host
	}, true)
}

// TestRebrand_ProdWriter_HijackerFlusherAnd101 verifies prodWriter in
// rebrand.go cleanly implements http.Hijacker, http.Flusher, and Unwrap() for
// http.ResponseController, leaves 101 Switching Protocols and hijacked
// connections unstamped, and passes raw binary audio bytes through unbuffered.
func TestRebrand_ProdWriter_HijackerFlusherAnd101(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("101_switching_protocols_unstamped", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "http://api.hanzo.ai/v1/realtime", nil)
		c.Request.Host = "api.hanzo.ai"

		pw := &prodWriter{ResponseWriter: c.Writer, host: c.Request.Host}
		pw.WriteHeader(http.StatusSwitchingProtocols)

		if got := w.Header().Get("X-Content-Type-Options"); got != "" {
			t.Fatalf("101 response was stamped with X-Content-Type-Options=%q", got)
		}
		if got := w.Header().Get("Strict-Transport-Security"); got != "" {
			t.Fatalf("101 response was stamped with HSTS=%q", got)
		}
		if got := w.Header().Get("Server"); got != "" {
			t.Fatalf("101 response was stamped with Server=%q", got)
		}
	})

	t.Run("hijack_and_unwrap_via_response_controller", func(t *testing.T) {
		srvConn, cliConn := net.Pipe()
		defer srvConn.Close()
		defer cliConn.Close()

		stub := &hijackableGinWriter{
			ResponseRecorder: httptest.NewRecorder(),
			conn:             srvConn,
			brw:              bufio.NewReadWriter(bufio.NewReader(srvConn), bufio.NewWriter(srvConn)),
		}
		pw := &prodWriter{ResponseWriter: stub, host: "api.hanzo.ai"}

		if pw.Unwrap() != stub {
			t.Fatal("prodWriter.Unwrap did not return wrapped writer")
		}
		rc := http.NewResponseController(pw)
		conn, brw, err := rc.Hijack()
		if err != nil {
			t.Fatalf("ResponseController.Hijack failed: %v", err)
		}
		if conn != srvConn || brw == nil {
			t.Fatal("Hijack returned unexpected conn/brw")
		}
		if !pw.hijacked {
			t.Fatal("prodWriter did not mark hijacked=true")
		}
		// Any subsequent Flush/WriteHeader after hijack must not stamp posture.
		pw.Flush()
		if got := stub.Header().Get("Server"); got != "" {
			t.Fatalf("hijacked prodWriter stamped Server=%q on Flush", got)
		}
	})

	t.Run("binary_audio_write_unmodified", func(t *testing.T) {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "http://api.hanzo.ai/v1/audio/speech", nil)
		c.Request.Host = "api.hanzo.ai"

		pw := &prodWriter{ResponseWriter: c.Writer, host: c.Request.Host}
		pw.Header().Set("Content-Type", "audio/pcm")
		pcm := []byte{0x00, 0xff, 0x80, 0x7f, 0x01, 0x02, 0xde, 0xad}
		if _, err := pw.Write(pcm); err != nil {
			t.Fatalf("Write: %v", err)
		}
		pw.Flush()

		if !bytes.Equal(rec.Body.Bytes(), pcm) {
			t.Fatalf("binary PCM body altered: got %x want %x", rec.Body.Bytes(), pcm)
		}
		if !rec.Flushed {
			t.Fatal("prodWriter.Flush did not flush underlying writer")
		}
		if got := rec.Header().Get("Server"); got != "hanzo" {
			t.Fatalf("Server = %q want hanzo", got)
		}
	})
}

type hijackableGinWriter struct {
	*httptest.ResponseRecorder
	conn net.Conn
	brw  *bufio.ReadWriter
}

func (h *hijackableGinWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return h.conn, h.brw, nil
}
func (h *hijackableGinWriter) CloseNotify() <-chan bool { return make(chan bool) }
func (h *hijackableGinWriter) Status() int              { return h.Code }
func (h *hijackableGinWriter) Size() int                { return h.Body.Len() }
func (h *hijackableGinWriter) WriteString(s string) (int, error) {
	return h.ResponseRecorder.WriteString(s)
}
func (h *hijackableGinWriter) Written() bool        { return h.Flushed || h.Body.Len() > 0 }
func (h *hijackableGinWriter) WriteHeaderNow()      {}
func (h *hijackableGinWriter) Pusher() http.Pusher  { return nil }

// TestHostProxy_NonAPIHost_NotProxiedToCloudAPI ensures the cloud
// passthrough is scoped to api.hanzo.ai only — a /v1/* path on some
// other host must not be hijacked to cloud.
func TestHostProxy_NonAPIHost_NotProxiedToCloudAPI(t *testing.T) {
	hit := false
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	edge := newAPIEdge(t, backend.URL)

	req, err := http.NewRequest(http.MethodPost, edge.URL+"/v1/chat/completions", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Host = "example.com"
	resp, err := edge.Client().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	_ = readAll(t, resp)

	if hit {
		t.Fatal("cloud backend was hit for a non-api.hanzo.ai host")
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("non-api host /v1/chat/completions: got %d, want 404 (unrouted sentinel)", resp.StatusCode)
	}
}

// readAll drains and closes a response body, returning it as a string.
func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

// TestCloudAPIURL_Override pins the env-override + safe-fallback contract
// for the cloud target resolver.
func TestCloudAPIURL_Override(t *testing.T) {
	t.Run("default when unset", func(t *testing.T) {
		t.Setenv("GATEWAY_CLOUD_API_URL", "")
		if got := cloudAPIURL().String(); got != defaultCloudAPIURL {
			t.Fatalf("got %q, want default %q", got, defaultCloudAPIURL)
		}
	})
	t.Run("honors valid override", func(t *testing.T) {
		t.Setenv("GATEWAY_CLOUD_API_URL", "http://cloud-api.example.svc:9000")
		if got := cloudAPIURL().String(); got != "http://cloud-api.example.svc:9000" {
			t.Fatalf("got %q, want override", got)
		}
	})
	t.Run("falls back on malformed override", func(t *testing.T) {
		t.Setenv("GATEWAY_CLOUD_API_URL", "::not a url::")
		if got := cloudAPIURL().String(); got != defaultCloudAPIURL {
			t.Fatalf("got %q, want safe fallback %q", got, defaultCloudAPIURL)
		}
	})
}

// TestHostProxy_VaryMergePreservesCommerceCDN verifies that corsPreflightMiddleware
// merges Origin into the backend's Vary header (single deduplicated header) rather
// than overwriting or duplicating Vary, preserving Commerce CDN tenant isolation.
func TestHostProxy_VaryMergePreservesCommerceCDN(t *testing.T) {
	const commerceVary = "Host, x-publishable-api-key, Authorization, Accept-Encoding, Accept-Language, Accept"
	const wantVary = commerceVary + ", Origin"

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/commerce/store/search-index":
			w.Header().Set("Vary", commerceVary)
			w.Header().Set("CDN-Cache-Control", "no-store")
			w.Header().Set("ETag", `"abc123"`)
			w.Header().Set("Access-Control-Allow-Origin", "https://carbon.hanzo.app")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"count":1}`))
		case "/v1/commerce/store/dedup":
			w.Header().Set("Vary", "Origin, Accept")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		}
	}))
	defer backend.Close()

	edge := newAPIEdge(t, backend.URL)

	t.Run("commerce_vary_merged_single_header", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, edge.URL+"/v1/commerce/store/search-index", nil)
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		req.Host = "api.hanzo.ai"
		req.Header.Set("Origin", "https://carbon.hanzo.app")

		resp, err := edge.Client().Do(req)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		_ = readAll(t, resp)

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		varyVals := resp.Header.Values("Vary")
		if len(varyVals) != 1 || varyVals[0] != wantVary {
			t.Fatalf("Vary = %q (lines=%d), want single header %q", varyVals, len(varyVals), wantVary)
		}
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://carbon.hanzo.app" {
			t.Errorf("ACAO = %q, want https://carbon.hanzo.app", got)
		}
		if got := resp.Header.Get("Access-Control-Allow-Credentials"); got != "true" {
			t.Errorf("ACAC = %q, want true", got)
		}
		if got := resp.Header.Get("CDN-Cache-Control"); got != "no-store" {
			t.Errorf("CDN-Cache-Control = %q, want no-store", got)
		}
		if got := resp.Header.Get("ETag"); got != `"abc123"` {
			t.Errorf("ETag = %q, want \"abc123\"", got)
		}
	})

	t.Run("backend_vary_with_origin_deduplicated", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, edge.URL+"/v1/commerce/store/dedup", nil)
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		req.Host = "api.hanzo.ai"
		req.Header.Set("Origin", "https://carbon.hanzo.app")

		resp, err := edge.Client().Do(req)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		_ = readAll(t, resp)

		varyVals := resp.Header.Values("Vary")
		if len(varyVals) != 1 || varyVals[0] != "Origin, Accept" {
			t.Fatalf("Vary = %q (lines=%d), want single deduplicated header %q", varyVals, len(varyVals), "Origin, Accept")
		}
	})
}

// TestHostProxy_PreservesInboundHostAndForwardedHost verifies that
// newPassthroughProxy preserves inbound req.Host (never clobbering it to the
// backend's service host) and sets X-Forwarded-Host cleanly across all
// platform API/storefront hosts.
func TestHostProxy_PreservesInboundHostAndForwardedHost(t *testing.T) {
	var seenHost, seenXFH string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHost = r.Host
		seenXFH = r.Header.Get("X-Forwarded-Host")
		w.Header().Set("ETag", `"`+r.Host+`"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"host":"` + r.Host + `"}`))
	}))
	defer backend.Close()

	edge := newAPIEdge(t, backend.URL)

	hosts := []string{
		"api.hanzo.ai",
		"api.cloud.hanzo.ai",
		"hanzo.ai",
		"hanzo.app",
		"carbon.hanzo.app",
		"solar.hanzo.app",
	}
	for _, h := range hosts {
		t.Run(h, func(t *testing.T) {
			seenHost, seenXFH = "", ""
			req, err := http.NewRequest(http.MethodGet, edge.URL+"/v1/commerce/store/search-index", nil)
			if err != nil {
				t.Fatalf("build request: %v", err)
			}
			req.Host = h
			resp, err := edge.Client().Do(req)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			_ = readAll(t, resp)

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("host %q: status = %d, want 200", h, resp.StatusCode)
			}
			if seenHost != h {
				t.Errorf("backend r.Host = %q, want %q", seenHost, h)
			}
			if seenXFH != h {
				t.Errorf("backend X-Forwarded-Host = %q, want %q", seenXFH, h)
			}
			if got := resp.Header.Get("ETag"); got != `"`+h+`"` {
				t.Errorf("ETag = %q, want %q", got, `"`+h+`"`)
			}
		})
	}
}

// TestHostProxy_PublicWildcardACAOPreserved verifies that backend
// Access-Control-Allow-Origin: * on public anonymous endpoints (/v1/models,
// /v1/pricing, /v1/iam/stats) is preserved when no credentialed allowlist match
// applies, while allowlisted origins still receive credentialed reflection and
// non-wildcard reflected origins from backends remain stripped.
func TestHostProxy_PublicWildcardACAOPreserved(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models", "/v1/pricing", "/v1/iam/stats":
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Vary", "Accept")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/v1/billing/plans":
			if o := r.Header.Get("Origin"); o != "" {
				w.Header().Set("Access-Control-Allow-Origin", o)
			}
			w.Header().Set("Vary", "Origin, Accept")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"plans":[]}`))
		}
	}))
	defer backend.Close()

	edge := newAPIEdge(t, backend.URL)

	for _, p := range []string{"/v1/models", "/v1/pricing", "/v1/iam/stats"} {
		t.Run("non_allowlisted_gets_wildcard_"+p, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, edge.URL+p, nil)
			if err != nil {
				t.Fatalf("build request: %v", err)
			}
			req.Host = "api.hanzo.ai"
			req.Header.Set("Origin", "https://example.com")
			resp, err := edge.Client().Do(req)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			_ = readAll(t, resp)

			if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
				t.Errorf("%s: ACAO = %q, want *", p, got)
			}
			if got := resp.Header.Get("Access-Control-Allow-Credentials"); got != "" {
				t.Errorf("%s: ACAC = %q, want empty", p, got)
			}
		})

		t.Run("allowlisted_gets_credentialed_"+p, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, edge.URL+p, nil)
			if err != nil {
				t.Fatalf("build request: %v", err)
			}
			req.Host = "api.hanzo.ai"
			req.Header.Set("Origin", "https://carbon.hanzo.app")
			resp, err := edge.Client().Do(req)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			_ = readAll(t, resp)

			if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://carbon.hanzo.app" {
				t.Errorf("%s: ACAO = %q, want https://carbon.hanzo.app", p, got)
			}
			if got := resp.Header.Get("Access-Control-Allow-Credentials"); got != "true" {
				t.Errorf("%s: ACAC = %q, want true", p, got)
			}
			if got := resp.Header.Get("Vary"); got != "Accept, Origin" {
				t.Errorf("%s: Vary = %q, want %q", p, got, "Accept, Origin")
			}
		})
	}

	t.Run("non_wildcard_backend_reflection_still_stripped", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, edge.URL+"/v1/billing/plans", nil)
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		req.Host = "api.hanzo.ai"
		req.Header.Set("Origin", "https://example.com")
		resp, err := edge.Client().Do(req)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		_ = readAll(t, resp)

		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("ACAO = %q, want empty for non-allowlisted reflected origin", got)
		}
	})
}
