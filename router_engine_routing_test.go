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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// newAPIEdge builds a minimal gin engine wired exactly like the
// production HTTP edge for the cloud passthrough concern: the CORS
// preflight middleware, then hostProxyMiddleware. Auth is intentionally
// left out so the test isolates the ROUTING decision (the auth gate is
// covered by auth_middleware_test.go). The cloud target is pointed
// at a local httptest backend via GATEWAY_CLOUD_API_URL. The engine is
// served from a real httptest.Server (not httptest.NewRecorder) because
// httputil.ReverseProxy requires a CloseNotifier-capable ResponseWriter.
func newAPIEdge(t *testing.T, backend string) *httptest.Server {
	t.Helper()
	gin.SetMode(gin.TestMode)
	t.Setenv("GATEWAY_CLOUD_API_URL", backend)

	e := gin.New()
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
// Every apiHanzoAIEndpoints prefix on api.hanzo.ai must reach cloud
// (HTTP 200 from the stub), never the NoRoute 404 sentinel.
func TestHostProxy_APIEndpoints_RouteToCloudAPI(t *testing.T) {
	var gotPaths []string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPaths = append(gotPaths, r.URL.Path)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer backend.Close()

	edge := newAPIEdge(t, backend.URL)

	// One representative path per declared prefix, plus the canonical
	// completions route that cowork.hanzo.ai actually calls.
	paths := []string{
		"/v1/chat/completions",
		"/v1/completions",
		"/v1/messages",
		"/v1/models",
		"/v1/embeddings",
		"/v1/images/generations",
		"/v1/audio/speech",
		"/v1/zap",
		"/zap",
	}

	for _, p := range paths {
		t.Run(p, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, edge.URL+p, strings.NewReader(`{}`))
			if err != nil {
				t.Fatalf("build request: %v", err)
			}
			req.Host = "api.hanzo.ai"
			resp, err := edge.Client().Do(req)
			if err != nil {
				t.Fatalf("%s: request failed: %v", p, err)
			}
			body := readAll(t, resp)

			if resp.StatusCode == http.StatusNotFound {
				t.Fatalf("%s returned 404 (unrouted) — must proxy to cloud; body=%q", p, body)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: got status %d, want 200 from cloud stub; body=%q", p, resp.StatusCode, body)
			}
			if !strings.Contains(body, `"ok":true`) {
				t.Fatalf("%s: response %q did not come from cloud stub", p, body)
			}
		})
	}

	// The passthrough proxy must forward the path unchanged (cloud
	// speaks /v1/* natively — no /api/ prefix, no rewrite).
	for i, want := range paths {
		if i >= len(gotPaths) {
			t.Fatalf("backend received only %d requests, want %d", len(gotPaths), len(paths))
		}
		if gotPaths[i] != want {
			t.Fatalf("backend saw path %q, want %q (passthrough must not rewrite)", gotPaths[i], want)
		}
	}
}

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
