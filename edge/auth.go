// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package edge

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hanzoai/authz"
	authzedge "github.com/hanzoai/authz/edge"
	"github.com/hanzoai/gateway/v2/token"
	"lux.network/zap/forward"
)

// DefaultJWKSTTL is the default signing-key cache lifetime at the edge.
const DefaultJWKSTTL = 5 * time.Minute

// Canonical non-spoofable edge decision headers. StripClaimed removes all
// X-Edge-* headers from untrusted client requests before policy runs; only the
// edge boundary may set them to guarantee at most one rate-limit charge and one
// billing decision per request across ingress, gateway, and cloud.
const (
	HeaderEdgeRateLimitCharged = "X-Edge-RateLimit-Charged"
	HeaderEdgeBillingDecided   = "X-Edge-Billing-Decided"
)

// vendorPrefixes are defense-in-depth header prefixes stripped unconditionally
// at the edge so no client-supplied vendor or edge-decision header can reach a
// backend.
var vendorPrefixes = []string{"X-IAM-", "X-HANZO-", "X-EDGE-"}

// PermissionBits maps canonical commerce/platform permission names to bit
// positions. Values match commerce/util/permission/permission.go.
var PermissionBits = map[string]int64{
	"live":  1 << 2, // 4
	"test":  1 << 3, // 8
	"admin": 1 << 4, // 16
}

// Headers is a mutable, enumerable request header set. Any transport satisfies
// it with Get/Set/Del (authz/edge.Headers) plus Names enumeration.
type Headers interface {
	authzedge.Headers
	// Names invokes fn once per header name present on the request.
	// Implementations must tolerate fn deleting the name it was handed.
	Names(fn func(name string))
}

// HTTPHeaders adapts net/http.Header to Headers.
type HTTPHeaders struct{ http.Header }

// Names invokes fn for every header key in h.Header.
func (h HTTPHeaders) Names(fn func(string)) {
	for name := range h.Header {
		fn(name)
	}
}

// TokenVerifier validates raw JWT strings into verified authz.Claims.
// *authz/edge.Verifier satisfies this interface directly.
type TokenVerifier interface {
	VerifyRaw(raw string) (*authz.Claims, error)
}

// Refusal is a stateless edge policy rejection carrying HTTP status and JSON body.
type Refusal struct {
	Status int
	Body   map[string]string
}

// WriteJSON writes r as an application/json HTTP response.
func (r *Refusal) WriteJSON(w http.ResponseWriter) {
	if r == nil {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(r.Status)
	_ = json.NewEncoder(w).Encode(r.Body)
}

// AuthConfig configures stateless IAM verification and identity boundary policy.
type AuthConfig struct {
	// Enabled toggles JWT verification. Even when false, client-supplied
	// identity headers are stripped unconditionally (except X-Org-Id intent
	// when ForwardOrg is true).
	Enabled bool
	// ForwardOrg preserves inbound X-Org-Id intent when Enabled is false.
	ForwardOrg bool
	// JWKSURL is the IAM JWKS endpoint (default: https://hanzo.id/v1/iam/.well-known/jwks).
	JWKSURL string
	// Issuers is the trusted-issuer allowlist (default: token.IssuersFromEnv()).
	Issuers []string
	// Audiences is the acceptable JWT audience allowlist (default: token.AudiencesFromEnv()).
	Audiences []string
	// JWKSTTL controls JWKS cache TTL (default: DefaultJWKSTTL).
	JWKSTTL time.Duration
	// PublicPaths lists URL path prefixes that bypass auth (after identity strip).
	PublicPaths []string
	// PublicHosts lists bare hostnames that bypass auth (after identity strip).
	PublicHosts []string
	// RequireAuth rejects tokenless requests with 401 when true.
	RequireAuth bool
	// Verifier optionally overrides the JWKS-backed verifier (e.g. for tests or
	// in-process IAM verification).
	Verifier TokenVerifier
}

// AuthPolicy is the compiled stateless IAM edge trust boundary.
type AuthPolicy struct {
	cfg         AuthConfig
	verifier    TokenVerifier
	publicHosts map[string]bool
}

// NewAuthPolicy compiles cfg into an immutable AuthPolicy.
func NewAuthPolicy(cfg AuthConfig) *AuthPolicy {
	p := &AuthPolicy{cfg: cfg}
	if !cfg.Enabled {
		return p
	}
	if cfg.Verifier != nil {
		p.verifier = cfg.Verifier
	} else {
		jwksURL := cfg.JWKSURL
		if jwksURL == "" {
			jwksURL = "https://hanzo.id/v1/iam/.well-known/jwks"
		}
		issuers := cfg.Issuers
		if len(issuers) == 0 {
			issuers = token.IssuersFromEnv()
		}
		audiences := cfg.Audiences
		if len(audiences) == 0 {
			audiences = token.AudiencesFromEnv()
		}
		ttl := cfg.JWKSTTL
		if ttl <= 0 {
			ttl = DefaultJWKSTTL
		}
		p.verifier = token.NewValidator(token.Config{
			JWKSURL:   jwksURL,
			Issuers:   issuers,
			Audiences: audiences,
			JWKSTTL:   ttl,
		})
	}
	p.publicHosts = make(map[string]bool, len(cfg.PublicHosts))
	for _, h := range cfg.PublicHosts {
		if h = strings.TrimSpace(h); h != "" {
			p.publicHosts[hostOnly(h)] = true
		}
	}
	return p
}

// Admit runs the stateless trust boundary against a single request:
//  1. Unconditionally strips all client-supplied identity and X-Edge-* headers
//     and returns any client-selected X-Org-Id intent.
//  2. Allows public hosts/paths and opaque API keys (sk-/pk-/fw_/hz_/hk-) with
//     no edge-minted identity headers.
//  3. Verifies IAM JWTs via JWKS and writes canonical X-* identity headers +
//     X-User-Permissions (MoneyBits).
//
// Returns (claims, selectedOrg, nil) on allow; claims is nil on anonymous,
// public, disabled, or API-key pass-through paths. Returns (nil, "", *Refusal)
// on 401 refusal.
func (p *AuthPolicy) Admit(method, host, path string, h Headers) (*authz.Claims, string, *Refusal) {
	selectedOrg := StripClaimed(h)

	if !p.cfg.Enabled {
		if p.cfg.ForwardOrg && selectedOrg != "" {
			h.Set(authz.HeaderOrg, selectedOrg)
		}
		return nil, selectedOrg, nil
	}

	if p.publicHosts[hostOnly(host)] {
		return nil, "", nil
	}

	for _, pp := range p.cfg.PublicPaths {
		if pp != "" && strings.HasPrefix(path, pp) {
			return nil, "", nil
		}
	}

	tok := authzedge.Bearer(h)
	if tok == "" {
		tok = authzedge.Cookie(h)
	}
	if tok == "" {
		if p.cfg.RequireAuth {
			return nil, "", Unauthorized()
		}
		return nil, "", nil
	}

	if authz.IsAPIKey(tok) {
		return nil, "", nil
	}

	claims, err := p.verifier.VerifyRaw(tok)
	if err != nil {
		return nil, "", &Refusal{
			Status: http.StatusUnauthorized,
			Body: map[string]string{
				"error":   "unauthorized",
				"message": "Invalid token",
				"detail":  err.Error(),
			},
		}
	}

	WriteIdentity(h, claims, selectedOrg)
	return claims, selectedOrg, nil
}

// Require enforces that an already-admitted request carries a verified user
// identity header (no second cryptographic verification).
func (p *AuthPolicy) Require(h authzedge.Headers) *Refusal {
	if !p.cfg.Enabled || h.Get(authz.HeaderUser) != "" {
		return nil
	}
	return Unauthorized()
}

// Middleware wraps next with the stateless IAM auth trust boundary.
func (p *AuthPolicy) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := "/"
		if r.URL != nil && r.URL.Path != "" {
			path = r.URL.Path
		}
		if _, _, ref := p.Admit(r.Method, r.Host, path, HTTPHeaders{r.Header}); ref != nil {
			ref.WriteJSON(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ForwardGate compiles p into a lux.network/zap/forward.Gate so ZAP Forward
// relays enforce the exact same stateless auth policy as HTTP edges.
func (p *AuthPolicy) ForwardGate() forward.Gate {
	if !p.cfg.Enabled {
		return func(context.Context, *forward.Forward) (*forward.Response, error) {
			return nil, nil
		}
	}
	return func(_ context.Context, f *forward.Forward) (*forward.Response, error) {
		selectedOrg := f.TenantID
		f.TenantID = ""
		f.UserID = ""
		f.IsAdmin = false
		f.Permissions = 0

		for _, pp := range p.cfg.PublicPaths {
			if pp != "" && strings.HasPrefix(f.Path, pp) {
				return nil, nil
			}
		}

		tok := tokenFromForwardHeaders(f.Headers)
		if tok == "" {
			if p.cfg.RequireAuth {
				return denyForwardJSON(http.StatusUnauthorized, "unauthorized", "Authentication required"), nil
			}
			return nil, nil
		}
		if authz.IsAPIKey(tok) {
			return nil, nil
		}

		claims, err := p.verifier.VerifyRaw(tok)
		if err != nil {
			return denyForwardJSON(http.StatusUnauthorized, "unauthorized", "Invalid token"), nil
		}

		f.TenantID, _ = claims.EffectiveOrg(selectedOrg)
		f.UserID = claims.UserID()
		f.IsAdmin = claims.Sudo()
		f.Permissions = MoneyBits(claims)
		return nil, nil
	}
}

// StripClaimed removes all canonical identity headers and vendor/edge-prefix
// headers from h, returning any inbound X-Org-Id intent.
func StripClaimed(h Headers) string {
	claimed := authzedge.Strip(h)
	h.Names(func(name string) {
		upper := strings.ToUpper(name)
		for _, p := range vendorPrefixes {
			if strings.HasPrefix(upper, p) {
				h.Del(name)
				return
			}
		}
	})
	return claimed
}

// MoneyBits computes the commerce permission bit-field earned by claims.
// Admin bit requires platform Sudo() (org=="admin"); live bit follows IsAdmin.
func MoneyBits(claims *authz.Claims) int64 {
	if claims == nil {
		return 0
	}
	var bits int64
	if claims.IsAdmin {
		bits |= PermissionBits["live"]
	}
	if claims.Sudo() {
		bits |= PermissionBits["admin"]
	}
	return bits
}

// WriteIdentity writes canonical identity headers and X-User-Permissions for
// verified claims onto h.
func WriteIdentity(h authzedge.Headers, claims *authz.Claims, selected string) {
	authzedge.Apply(h, claims, selected, nil)
	if bits := MoneyBits(claims); bits != 0 {
		h.Set(authz.HeaderUserPermissions, strconv.FormatInt(bits, 10))
	}
}

// Unauthorized returns the canonical 401 refusal payload.
func Unauthorized() *Refusal {
	return &Refusal{
		Status: http.StatusUnauthorized,
		Body: map[string]string{
			"error":   "unauthorized",
			"message": "Authentication required",
		},
	}
}

func hostOnly(host string) string {
	if before, _, ok := strings.Cut(host, ":"); ok {
		return before
	}
	return host
}

func tokenFromForwardHeaders(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var hdrs map[string][]string
	if err := json.Unmarshal(raw, &hdrs); err != nil {
		return ""
	}
	return authzedge.Token(http.Header(hdrs))
}

func denyForwardJSON(status int, errCode, message string) *forward.Response {
	body, _ := json.Marshal(map[string]string{"error": errCode, "message": message})
	hdrs, _ := json.Marshal(map[string][]string{
		"Content-Type": {"application/json"},
	})
	return &forward.Response{Status: status, Body: body, Headers: hdrs}
}
