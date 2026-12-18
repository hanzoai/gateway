// Copyright © 2026 Hanzo AI. MIT License.

// Package edge exposes the stateless Hanzo Gateway API boundary as a
// framework-independent, zero-duplication Go library.
//
// It can be composed directly inside hanzoai/ingress (zero extra network hop),
// mounted inside the unified cloud binary, or run standalone in cmd/gateway.
// Every transport shares one definition of:
//
//   - Credentialed CORS origin allowlist and preflight negotiation (CORSPolicy)
//   - IAM JWT/JWKS verification, client-identity header stripping, and
//     canonical X-* identity minting (AuthPolicy)
//   - Pluggable edge rate limiting (RateLimiter, WindowLimiter)
//   - Typed HTTP/JSON <-> lux.network/zap/forward framing and SSE reverse-push
//     streaming bridge (EncodeForward, DecodeResponse, StreamRegistry, WrapPQConn)
package edge

import (
	"net"
	"net/http"
	"os"
	"strings"
)

const (
	// CORSAllowMethods is the canonical Access-Control-Allow-Methods header value.
	CORSAllowMethods = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
	// CORSMaxAge is the canonical Access-Control-Max-Age header value (24h).
	CORSMaxAge = "86400"
)

// DefaultDevOrigins are the local development origins admitted by default.
var DefaultDevOrigins = []string{
	"http://localhost:3000",
	"http://localhost:3001",
	"http://localhost:3100",
	"http://localhost:5173",
	"http://localhost:8080",
	"http://127.0.0.1:3000",
}

// DefaultBrandOrigins returns the canonical apex domains admitted for
// credentialed browser calls and public widget keys. Subdomains match by suffix.
func DefaultBrandOrigins() []string {
	return []string{
		// Hanzo
		"hanzo.ai",
		"hanzo.app",
		"hanzo.chat",
		"hanzo.bot",
		"hanzo.id",
		// Lux Network + subdomains
		"lux.network",
		"lux.financial",
		"lux.finance",
		"lux.market",
		"lux.industries",
		"lux.exchange",
		"lux.blog",
		"lux.chat",
		"lux.id",
		// Zoo
		"zoo.ngo",
		"zoo.network",
		"zoo.id",
		// Pars
		"pars.network",
		"pars.id",
		// External customers
		"karma.style",
		// Local dev
		"localhost",
	}
}

// CORSConfig configures a CORSPolicy.
type CORSConfig struct {
	// ExactOrigins lists exact scheme://host[:port] origins admitted with
	// credentials. When nil, DefaultDevOrigins are included.
	ExactOrigins []string
	// BrandDomains lists apex hostnames admitted with credentials (exact and
	// *.domain suffix match). When nil, DefaultBrandOrigins() is used.
	BrandDomains []string
	// ExposeHeaders optionally sets Access-Control-Expose-Headers on admitted
	// responses so browser SDKs can read rate-limit and payment headers.
	ExposeHeaders string
	// DisableDefaultDevOrigins suppresses DefaultDevOrigins when ExactOrigins is nil.
	DisableDefaultDevOrigins bool
	// DisableDefaultBrandDomains suppresses DefaultBrandOrigins when BrandDomains is nil.
	DisableDefaultBrandDomains bool
}

// CORSPolicy is the compiled credentialed-CORS decision. Build it once and
// consult it per request via Admit or Middleware.
type CORSPolicy struct {
	exact         map[string]bool
	brands        map[string]bool
	exposeHeaders string
}

// NewCORSPolicy compiles cfg into an immutable CORSPolicy.
func NewCORSPolicy(cfg CORSConfig) *CORSPolicy {
	exact := make(map[string]bool, len(DefaultDevOrigins)+len(cfg.ExactOrigins))
	if !cfg.DisableDefaultDevOrigins {
		for _, o := range DefaultDevOrigins {
			exact[o] = true
		}
	}
	for _, o := range cfg.ExactOrigins {
		if o = strings.TrimSpace(o); o != "" {
			exact[o] = true
		}
	}

	brands := make(map[string]bool, len(cfg.BrandDomains)+24)
	if !cfg.DisableDefaultBrandDomains && len(cfg.BrandDomains) == 0 {
		for _, d := range DefaultBrandOrigins() {
			brands[d] = true
		}
	} else {
		for _, d := range cfg.BrandDomains {
			if d = strings.TrimSpace(d); d != "" {
				brands[d] = true
			}
		}
	}

	return &CORSPolicy{
		exact:         exact,
		brands:        brands,
		exposeHeaders: strings.TrimSpace(cfg.ExposeHeaders),
	}
}

// CORSPolicyFromEnv compiles the default policy augmented by GATEWAY_CORS_ORIGINS
// (comma-separated exact origins).
func CORSPolicyFromEnv() *CORSPolicy {
	var extra []string
	if raw := os.Getenv("GATEWAY_CORS_ORIGINS"); raw != "" {
		for o := range strings.SplitSeq(raw, ",") {
			if o = strings.TrimSpace(o); o != "" {
				extra = append(extra, o)
			}
		}
	}
	return NewCORSPolicy(CORSConfig{ExactOrigins: extra})
}

// Allowed reports whether origin is admitted for credentialed cross-origin reads.
func (p *CORSPolicy) Allowed(origin string) bool {
	if p == nil || origin == "" {
		return false
	}
	if p.exact[origin] {
		return true
	}
	return IsAllowedOrigin(ExtractOriginHost(origin), p.brands)
}

// Admit returns the CORSAnswer an Origin has earned, or nil when the origin is
// absent or not allowlisted (emitting zero Access-Control-* headers).
func (p *CORSPolicy) Admit(origin string) *CORSAnswer {
	if !p.Allowed(origin) {
		return nil
	}
	return &CORSAnswer{
		origin:        origin,
		exposeHeaders: p.exposeHeaders,
	}
}

// Middleware wraps next with credentialed CORS handling and 204 OPTIONS
// preflight negotiation. Non-allowlisted origins receive no Access-Control-*
// headers and pass through untouched.
func (p *CORSPolicy) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ans := p.Admit(r.Header.Get("Origin"))
		if ans == nil {
			next.ServeHTTP(w, r)
			return
		}
		getResp := w.Header().Get
		setResp := w.Header().Set
		if r.Method == http.MethodOptions {
			ans.WriteCredentials(getResp, setResp)
			ans.WritePreflight(r.Header.Get("Access-Control-Request-Headers"), getResp, setResp)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// Write credential headers before delegating so streaming/flushed
		// responses carry them on the wire; Vary is merged cleanly.
		ans.WriteCredentials(getResp, setResp)
		next.ServeHTTP(w, r)
	})
}

// CORSAnswer represents the response headers earned by an admitted Origin.
type CORSAnswer struct {
	origin        string
	exposeHeaders string
}

// WriteCredentials writes Access-Control-Allow-Origin,
// Access-Control-Allow-Credentials, optional Access-Control-Expose-Headers,
// and merges Origin into Vary without overwriting existing Vary tokens.
func (a *CORSAnswer) WriteCredentials(get func(name string) string, set func(name, value string)) {
	set("Access-Control-Allow-Origin", a.origin)
	set("Access-Control-Allow-Credentials", "true")
	if a.exposeHeaders != "" {
		set("Access-Control-Expose-Headers", a.exposeHeaders)
	}
	existing := ""
	if get != nil {
		existing = get("Vary")
	}
	set("Vary", MergeVary(existing, "Origin"))
}

// WritePreflight writes Access-Control-Allow-Headers (validated RFC 9110 tokens
// echoed from ask), Access-Control-Allow-Methods, Access-Control-Max-Age, and
// merges Origin + Access-Control-Request-Headers into Vary.
func (a *CORSAnswer) WritePreflight(ask string, get func(name string) string, set func(name, value string)) {
	set("Access-Control-Allow-Headers", CORSAllowHeaders(ask))
	set("Access-Control-Allow-Methods", CORSAllowMethods)
	set("Access-Control-Max-Age", CORSMaxAge)
	existing := ""
	if get != nil {
		existing = get("Vary")
	}
	set("Vary", MergeVary(existing, "Origin", "Access-Control-Request-Headers"))
}

// MergeVary merges tokens into an existing comma-separated Vary header value,
// preserving order and deduplicating case-insensitively.
func MergeVary(existing string, tokens ...string) string {
	var out []string
	seen := make(map[string]bool, 8)
	add := func(raw string) {
		for tok := range strings.SplitSeq(raw, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			key := strings.ToLower(tok)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, tok)
		}
	}
	add(existing)
	for _, t := range tokens {
		add(t)
	}
	return strings.Join(out, ", ")
}

// CORSAllowHeaders echoes well-formed RFC 9110 field-name tokens from an
// Access-Control-Request-Headers preflight ask, rejecting any malformed token.
func CORSAllowHeaders(ask string) string {
	names := make([]string, 0, 8)
	for name := range strings.SplitSeq(ask, ",") {
		if name = strings.TrimSpace(name); HeaderToken(name) {
			names = append(names, name)
		}
	}
	return strings.Join(names, ", ")
}

// HeaderToken reports whether s is a valid RFC 9110 token (tchar+).
func HeaderToken(s string) bool {
	const tchar = "!#$%&'*+-.^_`|~0123456789" +
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	return s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !strings.ContainsRune(tchar, r)
	}) < 0
}

// ExtractOriginHost returns the bare hostname from an Origin or Referer value.
func ExtractOriginHost(origin string) string {
	if origin == "" {
		return ""
	}
	if idx := strings.Index(origin, "://"); idx >= 0 {
		origin = origin[idx+3:]
	}
	if idx := strings.IndexByte(origin, '/'); idx >= 0 {
		origin = origin[:idx]
	}
	host, _, err := net.SplitHostPort(origin)
	if err != nil {
		return origin
	}
	return host
}

// IsAllowedOrigin reports whether host matches any entry in allowed (exact or
// subdomain suffix ".domain").
func IsAllowedOrigin(host string, allowed map[string]bool) bool {
	if host == "" {
		return false
	}
	if allowed[host] {
		return true
	}
	for origin := range allowed {
		if strings.HasSuffix(host, "."+origin) {
			return true
		}
	}
	return false
}
