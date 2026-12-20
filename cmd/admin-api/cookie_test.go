package main

import (
	"crypto/mldsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"hanzo.ai/authz"
	authzedge "hanzo.ai/authz/edge"

	"github.com/hanzoai/gateway/v2/token"
)

// pqSigner is the identity IAM issues under: an ML-DSA-65 key published as an AKP JWK.
type pqSigner struct {
	key *mldsa.PrivateKey
	srv *httptest.Server
}

func newPQSigner(t *testing.T) *pqSigner {
	t.Helper()
	key, err := authz.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	jwks, _ := json.Marshal(map[string]any{"keys": []authz.JWK{authz.PublicJWK("k1", key.PublicKey())}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(jwks) }))
	t.Cleanup(srv.Close)
	return &pqSigner{key: key, srv: srv}
}

func (s *pqSigner) sign(t *testing.T, shape func(*authz.Claims)) string {
	t.Helper()
	now := time.Now()
	c := authz.Claims{Owner: "hanzo", Name: "root"}
	c.Issuer, c.Subject = sudoIssuer, "u-1"
	c.Audience = jwt.ClaimStrings{"hanzo-admin"}
	c.IssuedAt, c.ExpiresAt = jwt.NewNumericDate(now.Add(-time.Minute)), jwt.NewNumericDate(now.Add(10*time.Minute))
	shape(&c)
	tok := jwt.NewWithClaims(authz.SigningMethodMLDSA65, c)
	tok.Header["kid"] = "k1"
	raw, err := tok.SignedString(s.key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A SuperAdmin's session token, over 5.3 KB, is stored as pieces under
// __Host-hanzo_iam_token, name.1, ... and the gate joins them (authz/edge.Verify
// reads the Cookie header through Token).
func TestGate_AdmitsASuperAdminSessionInCookiePieces(t *testing.T) {
	s := newPQSigner(t)
	cfg := &config{validator: token.NewValidator(token.Config{JWKSURL: s.srv.URL, Issuers: []string{sudoIssuer}})}
	srv := &server{cfg: cfg, agg: &aggregator{cfg: cfg}}

	var raw string
	for pad := 1000; len(raw) < 5300; pad += 200 {
		raw = s.sign(t, func(c *authz.Claims) {
			c.Name = strings.Repeat("x", pad)
			c.Orgs = []authz.Membership{{Org: authz.AdminOrg, Role: authz.Owner}}
		})
	}
	var pieces []string
	for _, c := range authzedge.Cookies(http.Cookie{Name: "__Host-hanzo_iam_token", Path: "/", Secure: true}, raw, nil) {
		pieces = append(pieces, c.Name+"="+c.Value)
	}
	if len(pieces) < 2 {
		t.Fatalf("a %d byte token came back in %d cookie(s); it must be split", len(raw), len(pieces))
	}

	get := func(cookie string) int {
		req := httptest.NewRequest(http.MethodGet, "/v1/admin/me", nil)
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		srv.gate(srv.handleMe)(rec, req)
		return rec.Code
	}
	if got := get(strings.Join(pieces, "; ")); got != http.StatusOK {
		t.Errorf("SuperAdmin session in cookie pieces: %d, want 200", got)
	}
	if got := get(pieces[0]); got != http.StatusForbidden {
		t.Errorf("a session missing its second cookie piece: %d, want 403", got)
	}
}

// The browser session is forwarded to cloud whole: every Cookie line, every piece.
func TestGate_ForwardsEveryCookieLineToCloud(t *testing.T) {
	var seen string
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get("Cookie")
		http.NotFound(w, r)
	}))
	defer cloud.Close()
	srv := newTestServer(cloud.URL, "")

	req := httptest.NewRequest(http.MethodGet, "/v1/admin/me", nil)
	req.Header.Add("Cookie", "__Host-hanzo_iam_token=aaa")
	req.Header.Add("Cookie", "__Host-hanzo_iam_token.1=bbb")
	srv.gate(srv.handleMe)(httptest.NewRecorder(), req)
	if want := "__Host-hanzo_iam_token=aaa; __Host-hanzo_iam_token.1=bbb"; seen != want {
		t.Errorf("cloud was sent Cookie %q, want %q", seen, want)
	}
}
