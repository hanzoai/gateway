// Copyright © 2026 Hanzo AI. MIT License.

package gateway

// An ML-DSA-65 token is about 5.5 KB. These tests carry one through every door
// the gateway stands up on the untagged build: the ZAP relay gate, the zip trust
// boundary, and the public HTTP listener's read buffer.

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	luxlog "lux.network/log"
	zaplib "lux.network/zap"
	"zap-proto.io/zip"

	"hanzo.ai/authz"
)

func TestGateAcceptsPQToken(t *testing.T) {
	tj := newTestJWKS(t)
	cfg, closeJWKS := gateConfig(t, tj, true)
	defer closeJWKS()

	raw := tj.signToken(t, validClaims(cfg.Issuer, cfg.Audiences[0]))
	f := forwardWithHeaders(t, "/v1/chat/completions", map[string][]string{"Authorization": {"Bearer " + raw}})
	deny, err := newGate(cfg)(context.Background(), &f)
	if err != nil || deny != nil {
		t.Fatalf("ML-DSA-65 token refused: deny=%v err=%v", deny, err)
	}
	if f.UserID != "alice" || f.TenantID != "acme" {
		t.Errorf("identity: user=%q tenant=%q", f.UserID, f.TenantID)
	}

	other := newTestJWKS(t)
	forged := other.signToken(t, validClaims(cfg.Issuer, cfg.Audiences[0]))
	f = forwardWithHeaders(t, "/v1/chat/completions", map[string][]string{"Authorization": {"Bearer " + forged}})
	if deny, _ := newGate(cfg)(context.Background(), &f); deny == nil {
		t.Fatal("a token signed by another ML-DSA-65 key under the same kid was admitted")
	}
}

func TestZipAuthAcceptsPQBearer(t *testing.T) {
	tj := newTestJWKS(t)
	jwks := tj.serveJWKS(t)
	defer jwks.Close()

	app := zip.New(zip.Config{Logger: luxlog.New("test"), AppName: "gateway", ReadBufferSize: tokenReadBuffer})
	app.Use(zipAuth(edgeAuthConfig(jwks.URL)))
	var user string
	app.Raw(http.MethodGet, "/x", func(c *zip.Ctx) error {
		user = c.Header(authz.HeaderUser)
		return c.String(200, "ok")
	})

	raw := tj.signToken(t, memberToken())
	if len(raw) <= 4096 {
		t.Fatalf("token is %d bytes; it must exceed fasthttp's 4096-byte default read buffer", len(raw))
	}
	req := httptest.NewRequest("GET", "/x", nil)
	req.Host = "api.hanzo.ai"
	req.Header.Set("Authorization", "Bearer "+raw)
	resp, err := app.Fiber().Test(req)
	if err != nil {
		t.Fatalf("Fiber Test: %v", err)
	}
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if user == "" {
		t.Error("no identity written for a verified ML-DSA-65 token")
	}
}

// The public listener reads a bearer-sized header: fasthttp's 4 KiB default
// answers it 431 before any handler runs.
func TestBuildAppReadsATokenSizedHeader(t *testing.T) {
	node := zaplib.NewNode(zaplib.NodeConfig{NodeID: "pq-buffer-test", Port: 0, NoDiscovery: true})
	if err := node.Start(); err != nil {
		t.Fatalf("zap node start: %v", err)
	}
	t.Cleanup(node.Stop)
	app, err := BuildApp(RouterDeps{Logger: luxlog.New("test"), ZAPNode: node})
	if err != nil {
		t.Fatalf("BuildApp: %v", err)
	}
	req := httptest.NewRequest("GET", "/healthz", nil)
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 5600))
	resp, err := app.Fiber().Test(req)
	if err != nil {
		t.Fatalf("Fiber Test: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("a 5.6 KB bearer header got %d, want 200", resp.StatusCode)
	}
}
