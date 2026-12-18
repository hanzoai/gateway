// Copyright © 2026 Hanzo AI. MIT License.

// cors.go delegates the gateway's credentialed-CORS policy to
// github.com/hanzoai/gateway/v2/edge so every edge transport (gin, zip, and
// composable hanzoai/ingress middleware) executes the exact same allowlist
// and preflight negotiation rules with zero duplication.
package gateway

import gwedge "github.com/hanzoai/gateway/v2/edge"

type corsPolicy struct {
	inner   *gwedge.CORSPolicy
	allowed func(origin string) bool
}

func newCORSPolicy() corsPolicy {
	p := gwedge.CORSPolicyFromEnv()
	return corsPolicy{inner: p, allowed: p.Allowed}
}

func (p corsPolicy) admit(origin string) *corsAnswer {
	if p.inner != nil {
		ans := p.inner.Admit(origin)
		if ans == nil {
			return nil
		}
		return &corsAnswer{inner: ans}
	}
	if origin == "" || p.allowed == nil || !p.allowed(origin) {
		return nil
	}
	return &corsAnswer{
		inner: gwedge.NewCORSPolicy(gwedge.CORSConfig{
			ExactOrigins:               []string{origin},
			DisableDefaultDevOrigins:   true,
			DisableDefaultBrandDomains: true,
		}).Admit(origin),
	}
}

type corsAnswer struct{ inner *gwedge.CORSAnswer }

func (a *corsAnswer) credentials(get func(name string) string, set func(name, value string)) {
	a.inner.WriteCredentials(get, set)
}

func (a *corsAnswer) negotiation(ask string, get func(name string) string, set func(name, value string)) {
	a.inner.WritePreflight(ask, get, set)
}

func mergeVary(existing string, tokens ...string) string {
	return gwedge.MergeVary(existing, tokens...)
}

func corsAllowHeaders(ask string) string {
	return gwedge.CORSAllowHeaders(ask)
}

func headerToken(s string) bool {
	return gwedge.HeaderToken(s)
}

func newCORSOriginAllower() func(origin string) bool {
	return gwedge.CORSPolicyFromEnv().Allowed
}
