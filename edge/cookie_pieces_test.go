// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package edge

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"hanzo.ai/authz"
	authzedge "hanzo.ai/authz/edge"
	"lux.network/zap/forward"
)

// A session token of the size IAM issues (over 5.3 KB) is stored as pieces under
// __Host-hanzo_iam_token, name.1, ... — more than one cookie holds. The edge
// verifier is handed the joined token by both readers in this package: Admit
// (auth.go) and the forward gate (tokenFromForwardHeaders).
func cookiePieceHeader(t *testing.T, raw string) (header, first string) {
	t.Helper()
	var pieces []string
	for _, c := range authzedge.Cookies(http.Cookie{Name: "__Host-hanzo_iam_token", Path: "/", Secure: true}, raw, nil) {
		pieces = append(pieces, c.Name+"="+c.Value)
	}
	if len(pieces) < 2 {
		t.Fatalf("a %d byte token came back in %d cookie(s); it must be split", len(raw), len(pieces))
	}
	return strings.Join(pieces, "; "), pieces[0]
}

func pieceVerifier(raw string) AuthConfig {
	return AuthConfig{
		Enabled:     true,
		RequireAuth: true,
		Verifier: stubVerifier{claims: map[string]*authz.Claims{
			raw: {Subject: "bob", Owner: "hanzo", Orgs: []authz.Membership{{Org: "acme", Role: authz.Member}}},
		}},
	}
}

func TestAdmitJoinsCookiePieces(t *testing.T) {
	raw := strings.Repeat("a", 5300)
	header, first := cookiePieceHeader(t, raw)
	p := NewAuthPolicy(pieceVerifier(raw))

	h := http.Header{"Cookie": {header}}
	claims, _, ref := p.Admit(http.MethodGet, "api.hanzo.ai", "/v1/x", HTTPHeaders{h})
	if ref != nil || claims == nil || claims.Subject != "bob" {
		t.Fatalf("session in cookie pieces refused: claims=%v ref=%+v", claims, ref)
	}
	h = http.Header{"Cookie": {first}}
	if _, _, ref := p.Admit(http.MethodGet, "api.hanzo.ai", "/v1/x", HTTPHeaders{h}); ref == nil {
		t.Fatal("a session missing its second cookie piece was admitted")
	}
}

func TestForwardGateJoinsCookiePieces(t *testing.T) {
	raw := strings.Repeat("a", 5300)
	header, first := cookiePieceHeader(t, raw)
	gate := NewAuthPolicy(pieceVerifier(raw)).ForwardGate()

	hdrs, _ := json.Marshal(map[string][]string{"Cookie": {header}})
	f := &forward.Forward{Path: "/v1/ai/chat", Headers: hdrs}
	if resp, err := gate(context.Background(), f); err != nil || resp != nil {
		t.Fatalf("session in cookie pieces refused: resp=%+v err=%v", resp, err)
	}
	if f.UserID != "bob" {
		t.Errorf("forward identity: %+v", f)
	}
	hdrs, _ = json.Marshal(map[string][]string{"Cookie": {first}})
	f = &forward.Forward{Path: "/v1/ai/chat", Headers: hdrs}
	if resp, _ := gate(context.Background(), f); resp == nil || resp.Status != http.StatusUnauthorized {
		t.Fatalf("a session missing its second cookie piece was admitted: resp=%+v", resp)
	}
}
