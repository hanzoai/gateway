package gateway

import (
	"net/http"

	"github.com/valyala/fasthttp"

	"github.com/hanzoai/authz"
	"github.com/hanzoai/authz/edge"
	gwedge "github.com/hanzoai/gateway/v2/edge"
	"github.com/hanzoai/gateway/v2/token"
)

// Headers is the canonical mutable, enumerable edge header interface, aliased
// directly to github.com/hanzoai/gateway/v2/edge.Headers so every transport
// shares one contract with zero duplication.
type Headers = gwedge.Headers

type httpHeaders struct{ http.Header }

func (h httpHeaders) Names(fn func(string)) {
	gwedge.HTTPHeaders{Header: h.Header}.Names(fn)
}

// fastHeaders adapts a zip/fasthttp request header set to Headers.
type fastHeaders struct {
	edge.Headers
	raw *fasthttp.RequestHeader
}

func newFastHeaders(h *fasthttp.RequestHeader) fastHeaders {
	return fastHeaders{Headers: edge.Of(h), raw: h}
}

func (f fastHeaders) Names(fn func(string)) {
	names := make([]string, 0, f.raw.Len())
	f.raw.VisitAll(func(k, _ []byte) { names = append(names, string(k)) })
	for _, n := range names {
		fn(n)
	}
}

func stripClaimed(h Headers) string {
	return gwedge.StripClaimed(h)
}

func writeIdentity(h edge.Headers, claims *authz.Claims, selected string) {
	gwedge.WriteIdentity(h, claims, selected)
}

func moneyBits(claims *authz.Claims) int64 {
	return gwedge.MoneyBits(claims)
}

func extraIssuers(primary string) []string {
	var out []string
	for _, iss := range token.IssuersFromEnv() {
		if iss != primary {
			out = append(out, iss)
		}
	}
	return out
}

func newValidator(cfg AuthConfig) *edge.Verifier {
	return token.NewValidator(token.Config{
		JWKSURL:   cfg.JWKSURL,
		Issuers:   append([]string{cfg.Issuer}, extraIssuers(cfg.Issuer)...),
		Audiences: cfg.Audiences,
		JWKSTTL:   jwksTTL,
	})
}
