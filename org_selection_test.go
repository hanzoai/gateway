package gateway

import (
	"net/http"
	"testing"
)

// With auth off the gateway validates nothing, so the org a client selects is an
// intent for the tier behind it (cloud checks it against the signed `orgs`).
// Which orgs a caller may reach — admin to lux or zoo, a member to none but its
// own — is that tier's decision; the gateway's is only whether the intent
// survives the strip, and that no other identity header does.
func TestForwardOrgSelectionWhenAuthDisabled(t *testing.T) {
	cases := []struct {
		name    string
		forward bool
		sent    string
		want    string
	}{
		{"admin selects lux", true, "lux", "lux"},
		{"admin selects zoo", true, "zoo", "zoo"},
		{"other org by a non-admin is still only an intent", true, "hanzo", "hanzo"},
		{"no header means none: the tier defaults to the home org", true, "", ""},
		{"unsafe org grants nothing", true, "zoo\r\nX-User-IsAdmin: true", ""},
		{"whitespace org grants nothing", true, "zoo ", ""},
		{"flag off strips the selection", false, "lux", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gate := newAuthGate(AuthConfig{Enabled: false, ForwardOrg: tc.forward})
			h := http.Header{}
			h.Set("Authorization", "Bearer x")
			h.Set("X-User-Id", "forged")
			h.Set("X-User-IsAdmin", "true")
			h.Set("X-User-Email", "a@evil.com")
			if tc.sent != "" {
				h["X-Org-Id"] = []string{tc.sent}
			}
			if r := gate.admit(http.MethodGet, "api.hanzo.ai", "/v1/kms/secrets", httpHeaders{h}); r != nil {
				t.Fatalf("refused: %+v", r)
			}
			if got := h.Get("X-Org-Id"); got != tc.want {
				t.Errorf("X-Org-Id = %q, want %q", got, tc.want)
			}
			for _, n := range []string{"X-User-Id", "X-User-IsAdmin", "X-User-Email"} {
				if v := h.Get(n); v != "" {
					t.Errorf("%s survived the strip: %q", n, v)
				}
			}
			if h.Get("Authorization") == "" {
				t.Error("the credential the tier behind validates must pass through")
			}
		})
	}
}
