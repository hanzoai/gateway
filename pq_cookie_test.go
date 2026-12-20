// Copyright © 2026 Hanzo AI. MIT License.

package gateway

// A session whose token is too long for one cookie is stored as pieces under
// __Host-hanzo_iam_token, name.1, ... (authz/edge.Cookies). Every reader of a token
// cookie in the gateway joins them through authz/edge: the relay gate (gate.go), the
// zip and gin boundary (authpolicy.go). These tests deliver a token of the size IAM
// issues, over 5.3 KB, as pieces to each.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hanzo.ai/authz"
	authzedge "hanzo.ai/authz/edge"
	luxlog "lux.network/log"
	"zap-proto.io/zip"
)

// bigToken is a token signed by tj of the size IAM issues: over 5.3 KB, which is
// more than one cookie holds.
func bigToken(t *testing.T, tj *testJWKS) string {
	t.Helper()
	for pad := 1000; ; pad += 200 {
		raw := tj.signToken(t, iamToken("hanzo", map[string]any{
			"orgs": []map[string]any{{"org": "acme", "role": "member"}},
			"pad":  strings.Repeat("x", pad),
		}))
		if len(raw) >= 5300 {
			return raw
		}
	}
}

// cookiePieces stores raw as authz/edge.Cookies does and returns the Cookie header
// a browser sends back, and its pieces.
func cookiePieces(t *testing.T, raw string) (header string, pieces []string) {
	t.Helper()
	for _, c := range authzedge.Cookies(http.Cookie{Name: "__Host-hanzo_iam_token", Path: "/", Secure: true, HttpOnly: true}, raw, nil) {
		if n := len(c.Name) + len(c.Value); n >= 4096 {
			t.Fatalf("cookie %s is %d bytes; a browser drops it", c.Name, n)
		}
		pieces = append(pieces, c.Name+"="+c.Value)
	}
	if len(pieces) < 2 {
		t.Fatalf("a %d byte token came back in %d cookie(s); it must be split", len(raw), len(pieces))
	}
	return strings.Join(pieces, "; "), pieces
}

func TestRelayGateAdmitsASessionInCookiePieces(t *testing.T) {
	tj := newTestJWKS(t)
	cfg, closeJWKS := gateConfig(t, tj, true)
	defer closeJWKS()
	header, pieces := cookiePieces(t, bigToken(t, tj))

	f := forwardWithHeaders(t, "/v1/chat/completions", map[string][]string{"Cookie": {header}})
	if deny, err := newGate(cfg)(context.Background(), &f); err != nil || deny != nil {
		t.Fatalf("session in cookie pieces refused at the relay gate: deny=%v err=%v", deny, err)
	}
	if f.UserID == "" {
		t.Error("relay wrote no identity for a verified session")
	}
	f = forwardWithHeaders(t, "/v1/chat/completions", map[string][]string{"Cookie": {pieces[0]}})
	if deny, _ := newGate(cfg)(context.Background(), &f); deny == nil {
		t.Error("a session missing its second cookie piece was admitted by the relay gate")
	}
}

func TestZipBoundaryAdmitsASessionInCookiePieces(t *testing.T) {
	tj := newTestJWKS(t)
	jwks := tj.serveJWKS(t)
	defer jwks.Close()
	header, pieces := cookiePieces(t, bigToken(t, tj))

	app := zip.New(zip.Config{Logger: luxlog.New("test"), AppName: "gateway", ReadBufferSize: tokenReadBuffer})
	app.Use(zipAuth(edgeAuthConfig(jwks.URL)))
	var user string
	app.Raw(http.MethodGet, "/x", func(c *zip.Ctx) error {
		user = c.Header(authz.HeaderUser)
		return c.String(200, "ok")
	})
	get := func(cookie string) int {
		req := httptest.NewRequest("GET", "/x", nil)
		req.Host = "api.hanzo.ai"
		req.Header.Set("Cookie", cookie)
		resp, err := app.Fiber().Test(req)
		if err != nil {
			t.Fatalf("Fiber Test: %v", err)
		}
		return resp.StatusCode
	}
	if got := get(header); got != 200 || user == "" {
		t.Fatalf("session in cookie pieces at the zip boundary: status=%d user=%q", got, user)
	}
	if got := get(pieces[0]); got != 401 {
		t.Errorf("a session missing its second cookie piece got %d at the zip boundary, want 401", got)
	}
}
