// Copyright © 2026 Hanzo AI. MIT License.

// routes.go is the gateway's host/path reverse-proxy routing TABLE — stdlib +
// yaml, with ZERO dependency on the upstream Lura SDK or any HTTP framework. It
// parses the config, compiles one httputil.ReverseProxy per prefix (with
// FlushInterval = -1 for immediate audio/SSE streaming and native 101 WebSocket
// upgrade pass-through), and holds them behind a hot-reloadable lock.
//
// Both HTTP edges read this single table through [routeTable.resolve]:
//   - [zipHostProxy] in zip_proxy.go: native fasthttp/zip transport supporting
//     full-duplex WebSocket 101 hijacking and immediate unbuffered streaming.
//   - [hostProxyMiddleware] in legacy_transports.go: gin/net/http transport for
//     the standalone legacy edge binary.
//
// Note: [Mount] in mount.go (co-resident unified cloud binary) deliberately
// omits host proxying because inside the unified binary cloud is in-process and
// owns its own mount table; forwarding api.hanzo.ai to cloudAPIURL() there
// would proxy the process to itself.
//
// The CORS policy that used to live here moved to cors.go; this file is the
// routing table and proxy construction policy.
package gateway

import (
	"fmt"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// RoutesConfig is the YAML structure for gateway routing.
// Loaded from KMS (GATEWAY_ROUTES_KMS_PATH) or local file (GATEWAY_ROUTES_FILE).
type RoutesConfig struct {
	Redirects  map[string]string       `yaml:"redirects" json:"redirects"`
	Routes     map[string][]RouteEntry `yaml:"routes" json:"routes"`
	Subdomains map[string]string       `yaml:"subdomains" json:"subdomains"`
}

// RouteEntry maps a path prefix to a backend URL.
type RouteEntry struct {
	Prefix  string `yaml:"prefix" json:"prefix"`
	Backend string `yaml:"backend" json:"backend"`
	Rewrite string `yaml:"rewrite,omitempty" json:"rewrite,omitempty"` // optional: rewrite prefix
}

// pathBackend maps a path prefix to a backend URL.
type pathBackend struct {
	prefix string
	target *url.URL
}

// compiledRoute is a pre-built proxy entry for a path prefix. Keeping target
// and rewrite alongside proxy lets both the net/http (gin) edge and the native
// fasthttp (zip) edge share one compiled routing table.
type compiledRoute struct {
	prefix  string
	target  *url.URL
	rewrite string
	proxy   *httputil.ReverseProxy
}

type compiledSubProxy struct {
	pattern string
	target  *url.URL
	proxy   *httputil.ReverseProxy
}

// routeMatch is the framework-free result of resolving a (host, path) pair
// against the routing table.
type routeMatch struct {
	redirect string
	target   *url.URL
	prefix   string
	rewrite  string
	proxy    *httputil.ReverseProxy
}

// routeTable holds the compiled routing state. Thread-safe for hot-reload.
type routeTable struct {
	mu          sync.RWMutex
	exactRoutes map[string][]compiledRoute
	redirects   map[string]string
	subProxies  []compiledSubProxy
}

var routes = &routeTable{}

// resolve looks up (host, path) against the routing table using one shared
// precedence order across both the zip and legacy edges:
//  1. 301 host redirects
//  2. unified cloud API hosts (api.hanzo.ai, api.cloud.hanzo.ai) -> cloudTarget unchanged
//  3. exact host prefix match (longest prefix first)
//  4. subdomain pattern match
//  5. platform fallback hosts (hanzo.ai, hanzo.app, *.hanzo.app) -> cloudTarget unchanged
func (rt *routeTable) resolve(host, path string, cloudTarget *url.URL, cloudProxy *httputil.ReverseProxy) (routeMatch, bool) {
	h := normalizeRouteHost(host)

	rt.mu.RLock()
	redirects := rt.redirects
	exactRoutes := rt.exactRoutes
	subProxies := rt.subProxies
	rt.mu.RUnlock()

	if target, ok := redirects[h]; ok {
		return routeMatch{redirect: target + path}, true
	}

	if apiCloudHosts[h] {
		return routeMatch{target: cloudTarget, proxy: cloudProxy}, true
	}

	if compiled, ok := exactRoutes[h]; ok {
		for _, r := range compiled {
			if strings.HasPrefix(path, r.prefix) {
				return routeMatch{
					target:  r.target,
					prefix:  r.prefix,
					rewrite: r.rewrite,
					proxy:   r.proxy,
				}, true
			}
		}
	}

	for _, sp := range subProxies {
		if strings.Contains(h, sp.pattern) {
			return routeMatch{target: sp.target, proxy: sp.proxy}, true
		}
	}

	if isCloudFallbackHost(h) {
		return routeMatch{target: cloudTarget, proxy: cloudProxy}, true
	}

	return routeMatch{}, false
}

// normalizeRouteHost strips any port, lowercases, and trims a trailing FQDN
// root dot so host lookups behave identically across net/http and fasthttp.
func normalizeRouteHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostOnly(host))), ".")
}

// isAPICloudHost reports whether host is a unified cloud API host whose full
// surface (including apiHanzoAIEndpoints) proxies unchanged to cloudAPIURL().
func isAPICloudHost(host string) bool {
	return apiCloudHosts[normalizeRouteHost(host)]
}

// LoadRoutes loads routing config from YAML. Called at startup and on hot-reload.
func LoadRoutes(cfg *RoutesConfig) error {
	exact := make(map[string][]compiledRoute, len(cfg.Routes))

	for host, entries := range cfg.Routes {
		// Sort by longest prefix first.
		sorted := make([]RouteEntry, len(entries))
		copy(sorted, entries)
		sort.Slice(sorted, func(i, j int) bool {
			return len(sorted[i].Prefix) > len(sorted[j].Prefix)
		})

		compiled := make([]compiledRoute, 0, len(sorted))
		for _, e := range sorted {
			u, err := url.Parse(e.Backend)
			if err != nil {
				return fmt.Errorf("bad backend URL %q for %s%s: %w", e.Backend, host, e.Prefix, err)
			}
			var p *httputil.ReverseProxy
			if e.Rewrite != "" {
				p = newRewriteProxy(u, e.Prefix, e.Rewrite)
			} else {
				p = newProxy(u)
			}
			compiled = append(compiled, compiledRoute{
				prefix:  e.Prefix,
				target:  u,
				rewrite: e.Rewrite,
				proxy:   p,
			})
		}
		exact[normalizeRouteHost(host)] = compiled
	}

	subs := make([]compiledSubProxy, 0, len(cfg.Subdomains))
	for pattern, target := range cfg.Subdomains {
		u, err := url.Parse(target)
		if err != nil {
			return fmt.Errorf("bad subdomain backend %q for %s: %w", target, pattern, err)
		}
		subs = append(subs, compiledSubProxy{
			pattern: strings.ToLower(pattern),
			target:  u,
			proxy:   newProxy(u),
		})
	}

	redirects := make(map[string]string, len(cfg.Redirects))
	for h, target := range cfg.Redirects {
		redirects[normalizeRouteHost(h)] = target
	}

	routes.mu.Lock()
	routes.exactRoutes = exact
	routes.redirects = redirects
	routes.subProxies = subs
	routes.mu.Unlock()

	return nil
}

// LoadRoutesFromFile loads routes from a YAML file.
func LoadRoutesFromFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read routes file %s: %w", path, err)
	}
	return loadRoutesFromYAML(data)
}

// loadRoutesFromYAML parses a YAML payload and installs the routes table.
// Shared by LoadRoutesFromFile and the KMS code path so both go through one
// validation/parse step.
func loadRoutesFromYAML(data []byte) error {
	var cfg RoutesConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("failed to parse routes yaml: %w", err)
	}
	return LoadRoutes(&cfg)
}

// loadRoutesFromEnv loads routes from KMS path or local file.
// Priority: GATEWAY_ROUTES_KMS_PATH > GATEWAY_ROUTES_FILE > ./routes.yaml
//
// KMS path is delegated to the package-level kmsResolver. When
// GATEWAY_KMS_ENDPOINT is set (plus IAM_CLIENT_ID/SECRET), the HTTP resolver
// is wired automatically. Tests inject a stub via SetKMSResolver.
func loadRoutesFromEnv() error {
	initKMSResolverFromEnv()

	if kmsPath := os.Getenv("GATEWAY_ROUTES_KMS_PATH"); kmsPath != "" {
		data, err := kmsResolver.FetchRoutes(kmsPath)
		if err != nil {
			return fmt.Errorf("failed to fetch routes from KMS path %s: %w", kmsPath, err)
		}
		if err := loadRoutesFromYAML(data); err != nil {
			return fmt.Errorf("kms routes payload invalid: %w", err)
		}
		return nil
	}

	filePath := os.Getenv("GATEWAY_ROUTES_FILE")
	if filePath == "" {
		filePath = "routes.yaml"
	}
	return LoadRoutesFromFile(filePath)
}

// newProxy creates an httputil.ReverseProxy that preserves the request path
// and query string, strips backend CORS headers (gateway handles CORS), and
// flushes streamed chunks immediately (FlushInterval = -1) so SSE and raw
// binary audio streams (audio/pcm, audio/wav) never stall behind proxy buffers.
func newProxy(target *url.URL) *httputil.ReverseProxy {
	p := httputil.NewSingleHostReverseProxy(target)
	original := p.Director
	p.Director = func(req *http.Request) {
		original(req)
		req.Host = req.URL.Host
	}
	p.FlushInterval = -1
	p.ModifyResponse = stripBackendCORS
	return p
}

// stripBackendCORS removes credentialed and origin-reflected CORS headers from
// backend responses so the gateway middleware remains the single source of
// credentialed CORS policy. It touches only Access-Control-* headers, leaving
// 101 Switching Protocols upgrade headers (Upgrade, Connection,
// Sec-WebSocket-*) and response bodies completely untouched.
//
// Exception: non-credentialed wildcard `Access-Control-Allow-Origin: *` (such
// as public anonymous catalog endpoints /v1/models, /v1/pricing, /v1/iam/stats)
// is preserved so callers whose Origin does not match the credentialed
// allowlist still receive `ACAO: *`. When the caller's Origin DOES match the
// credentialed allowlist, corsPreflightMiddleware overwrites ACAO with the
// specific origin + credentials at response-write time.
func stripBackendCORS(resp *http.Response) error {
	keepWildcard := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin")) == "*" &&
		!strings.EqualFold(strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Credentials")), "true")
	resp.Header.Del("Access-Control-Allow-Origin")
	resp.Header.Del("Access-Control-Allow-Methods")
	resp.Header.Del("Access-Control-Allow-Headers")
	resp.Header.Del("Access-Control-Allow-Credentials")
	resp.Header.Del("Access-Control-Max-Age")
	resp.Header.Del("Access-Control-Expose-Headers")
	if keepWildcard {
		resp.Header.Set("Access-Control-Allow-Origin", "*")
	}
	return nil
}

// newPassthroughProxy creates an httputil.ReverseProxy that forwards the
// request path, raw query string, upgrade headers (Upgrade, Connection,
// Sec-WebSocket-*, OpenAI-Beta), and streamed bodies unchanged to the target
// while preserving the inbound Host header, setting X-Forwarded-Host cleanly,
// and flushing chunks immediately (FlushInterval = -1).
func newPassthroughProxy(target *url.URL) *httputil.ReverseProxy {
	p := httputil.NewSingleHostReverseProxy(target)
	original := p.Director
	p.Director = func(req *http.Request) {
		origHost := req.Host
		original(req)
		// The streaming endpoints send small, independently flushed frames. Stop
		// Go's default Transport and browser negotiation from inserting a gzip
		// reader or writer between Cloud and the consumer. The WebSocket upgrade
		// negotiates its own extensions and must pass through unchanged.
		if (req.Method == http.MethodPost && req.URL.Path == "/v1/zap") ||
			(req.Method == http.MethodGet && req.URL.Path == "/v1/sse") {
			req.Header.Set("Accept-Encoding", "identity")
		}
		if origHost != "" {
			req.Host = origHost
			req.Header.Set("X-Forwarded-Host", origHost)
		}
	}
	p.FlushInterval = -1
	p.ModifyResponse = stripBackendCORS
	return p
}

// newRewriteProxy creates an httputil.ReverseProxy that rewrites path prefixes
// and flushes streamed responses immediately (FlushInterval = -1).
func newRewriteProxy(target *url.URL, oldPrefix, newPrefix string) *httputil.ReverseProxy {
	p := httputil.NewSingleHostReverseProxy(target)
	original := p.Director
	p.Director = func(req *http.Request) {
		if strings.HasPrefix(req.URL.Path, oldPrefix) {
			req.URL.Path = newPrefix + req.URL.Path[len(oldPrefix):]
		}
		original(req)
		req.Host = req.URL.Host
	}
	p.FlushInterval = -1
	p.ModifyResponse = stripBackendCORS
	return p
}

// isStreamingContentType reports whether ct is a streaming media type (SSE,
// raw PCM/WAV audio, NDJSON, or binary octet stream) whose chunks must be
// flushed to the client immediately without waiting for EOF.
func isStreamingContentType(ct string) bool {
	if ct == "" {
		return false
	}
	base, _, err := mime.ParseMediaType(ct)
	if err != nil {
		base = strings.ToLower(strings.TrimSpace(ct))
	}
	if strings.HasPrefix(base, "audio/") {
		return true
	}
	switch base {
	case "text/event-stream", "application/octet-stream", "application/x-ndjson":
		return true
	default:
		return false
	}
}

// apiHanzoAIEndpoints is the canonical set of AI, realtime WebSocket, voice,
// audio, chat prefill, vision session, and ZAP prefixes served on api.hanzo.ai
// via the unified cloud passthrough. apiCloudHosts forwards the full host
// surface unchanged to cloudAPIURL(), and both the native zip edge and the
// legacy gin edge share this route table.
var apiHanzoAIEndpoints = []string{
	"/v1/chat/completions",
	"/v1/chat/prefill",
	"/v1/completions",
	"/v1/messages",
	"/v1/models",
	"/v1/embeddings",
	"/v1/images/generations",
	"/v1/audio/",
	"/v1/realtime",
	"/v1/voice",
	"/v1/vision/sessions",
	"/v1/zap",
	"/zap",
}

// defaultCloudAPIURL is the in-cluster cloud (HIP-0106 cloud binary)
// HTTP endpoint that serves /v1/* models traffic natively.
const defaultCloudAPIURL = "http://cloud.hanzo.svc.cluster.local:8000"

// cloudAPIURL resolves the cloud HTTP target. Overridable via
// GATEWAY_CLOUD_API_URL for operators (alternate service DNS) and tests
// (httptest backend). Falls back to defaultCloudAPIURL when unset or
// unparseable so a malformed override can never silently break routing.
func cloudAPIURL() *url.URL {
	raw := strings.TrimSpace(os.Getenv("GATEWAY_CLOUD_API_URL"))
	if raw == "" {
		raw = defaultCloudAPIURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		u, _ = url.Parse(defaultCloudAPIURL)
	}
	return u
}

// apiCloudHosts is the host whose ENTIRE surface is the unified cloud API.
// ONE API host — api.hanzo.ai (no .cloud.). It resolves to the hanzoai/cloud
// binary (HIP-0106), which owns ALL /v1/* routing — AI inference top-level
// (/v1/chat, /v1/messages, …) plus every per-service control plane (/v1/cloud,
// /v1/iam, /v1/kms, /v1/o11y, …). The gateway is a STATELESS edge: auth +
// ratelimit + meter already ran in the upstream middleware, so it forwards "/*"
// straight to cloud with NO per-route allow-list. ONE routing source of truth =
// cloud's mount table, not a second map here.
var apiCloudHosts = map[string]bool{
	"api.hanzo.ai": true,
	// api.cloud.hanzo.ai is the upstream Host the ingress `console-v1-host` (and
	// `cloud-api-host`) middlewares rewrite console.hanzo.ai/v1/* and
	// cloud-api.hanzo.ai/v1/* to before this gateway. Without it here those hosts
	// fell through to the per-service exactRoutes (which carry /v1/billing,
	// /v1/commerce, … but NOT the visor control plane), so /v1/gpus, /v1/machines,
	// /v1/clusters, /v1/fleet 404'd — breaking the console GPUs + Machines pages for
	// EVERY customer. Treating it as a unified-cloud-API host forwards the WHOLE /v1
	// surface to cloud (which owns visor + all control-plane routing), exactly like
	// api.hanzo.ai. SECURITY unchanged: NewAuthMiddleware runs BEFORE the host
	// passthrough for ALL hosts — it unconditionally strips client identity headers
	// and rewrites X-Org-Id from the validated JWT — so this carries a gateway-
	// sanitized request, never a client-trusted X-Org-Id.
	"api.cloud.hanzo.ai": true,
}

// isCloudFallbackHost reports whether host is a Hanzo platform domain whose
// unmapped requests pass straight through to cloud (preserving req.Host for
// host-based tenant routing such as CLOUD_STOREFRONT_HOSTS) when no explicit
// routes.yaml rule handles them.
func isCloudFallbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	switch h {
	case "hanzo.ai", "hanzo.app":
		return true
	}
	return strings.HasSuffix(h, ".hanzo.app") && len(h) > len(".hanzo.app")
}
