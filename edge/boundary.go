// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package edge

import (
	"context"
	"errors"
	"net/http"

	"github.com/hanzoai/authz"
	"lux.network/zap/forward"
)

// BillingDecider evaluates an optional single billing decision at the edge.
// Returning nil admits the request; returning a non-nil *Refusal rejects it
// (e.g. 402 Payment Required or 503 Service Unavailable).
type BillingDecider interface {
	Decide(ctx context.Context, r *http.Request, claims *authz.Claims, selectedOrg string) *Refusal
}

// BillingDeciderFunc adapts a function to BillingDecider.
type BillingDeciderFunc func(ctx context.Context, r *http.Request, claims *authz.Claims, selectedOrg string) *Refusal

// Decide calls f.
func (f BillingDeciderFunc) Decide(ctx context.Context, r *http.Request, claims *authz.Claims, selectedOrg string) *Refusal {
	return f(ctx, r, claims, selectedOrg)
}

// BoundaryConfig composes the stateless API edge boundary into one value:
// CORS -> MaxBodyBytes -> Strip forged X-Edge-* -> Single-Charge RateLimiter ->
// IAM AuthPolicy -> Optional Single-Decision Billing -> next.
type BoundaryConfig struct {
	// CORS configures credentialed CORS policy. Ignored if CORSPolicy is set
	// or DisableCORS is true.
	CORS CORSConfig
	// CORSPolicy optionally supplies a pre-compiled CORSPolicy.
	CORSPolicy *CORSPolicy
	// DisableCORS skips CORS handling when true.
	DisableCORS bool
	// Auth configures IAM JWT/JWKS verification and identity header stripping.
	Auth AuthConfig
	// RateLimiter optionally applies edge rate limiting (at most ONE charge
	// per request across ingress, gateway, and cloud).
	RateLimiter RateLimiter
	// Billing optionally applies a single billing decision after IAM auth
	// (at most ONE decision per request; stamps X-Edge-Billing-Decided: 1).
	Billing BillingDecider
	// MaxBodyBytes optionally bounds inbound request bodies via
	// http.MaxBytesReader (0 = unbounded at boundary).
	MaxBodyBytes int64
}

// Boundary is the single composable stateless edge handler shared across
// hanzoai/ingress, the unified cloud binary, and standalone gateway processes.
type Boundary struct {
	cors         *CORSPolicy
	auth         *AuthPolicy
	rateLimiter  RateLimiter
	billing      BillingDecider
	maxBodyBytes int64
}

// NewBoundary compiles cfg into an immutable Boundary.
func NewBoundary(cfg BoundaryConfig) (*Boundary, error) {
	if cfg.MaxBodyBytes < 0 {
		return nil, errors.New("edge: MaxBodyBytes must be non-negative")
	}
	var cp *CORSPolicy
	if !cfg.DisableCORS {
		if cfg.CORSPolicy != nil {
			cp = cfg.CORSPolicy
		} else {
			cp = NewCORSPolicy(cfg.CORS)
		}
	}
	return &Boundary{
		cors:         cp,
		auth:         NewAuthPolicy(cfg.Auth),
		rateLimiter:  cfg.RateLimiter,
		billing:      cfg.Billing,
		maxBodyBytes: cfg.MaxBodyBytes,
	}, nil
}

// CORSPolicy returns the compiled CORS policy (nil when DisableCORS is true).
func (b *Boundary) CORSPolicy() *CORSPolicy { return b.cors }

// AuthPolicy returns the compiled IAM auth policy.
func (b *Boundary) AuthPolicy() *AuthPolicy { return b.auth }

// ForwardGate returns a lux.network/zap/forward.Gate enforcing the boundary's
// AuthPolicy on ZAP Forward envelopes.
func (b *Boundary) ForwardGate() forward.Gate { return b.auth.ForwardGate() }

// Wrap composes the stateless boundary around next in canonical order:
//  1. CORS (OPTIONS preflights answer 204 before auth or rate limiting)
//  2. Request body cap (http.MaxBytesReader when MaxBodyBytes > 0)
//  3. Strip untrusted client X-Edge-* decision headers (unless already marked
//     in-process via request context, so nested boundaries never double-charge
//     and untrusted clients can never spoof X-Edge-RateLimit-Charged/Billing)
//  4. Single-charge RateLimiter (stamps X-Edge-RateLimit-Charged: 1)
//  5. IAM AuthPolicy (strips client identity, verifies JWT, mints X-* headers)
//  6. Optional single-decision Billing (stamps X-Edge-Billing-Decided: 1)
//  7. next
func (b *Boundary) Wrap(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}

	core := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Preserve trusted in-process charge state across StripClaimed so
		// composed layers record ONE charge and ONE billing decision, while
		// any client-supplied X-Edge-* header on a fresh request is stripped.
		alreadyRL := isCtxRateLimitCharged(r.Context())
		alreadyBill := isCtxBillingDecided(r.Context())

		path := "/"
		if r.URL != nil && r.URL.Path != "" {
			path = r.URL.Path
		}
		claims, selectedOrg, ref := b.auth.Admit(r.Method, r.Host, path, HTTPHeaders{r.Header})
		if ref != nil {
			ref.WriteJSON(w)
			return
		}
		if alreadyRL {
			r.Header.Set(HeaderEdgeRateLimitCharged, "1")
		}
		if alreadyBill {
			r.Header.Set(HeaderEdgeBillingDecided, "1")
		}

		if b.billing != nil && !alreadyBill {
			if bref := b.billing.Decide(r.Context(), r, claims, selectedOrg); bref != nil {
				bref.WriteJSON(w)
				return
			}
			r.Header.Set(HeaderEdgeBillingDecided, "1")
			r = r.WithContext(WithBillingDecided(r.Context()))
		}

		next.ServeHTTP(w, r)
	})

	var h http.Handler = core
	if b.rateLimiter != nil {
		// Strip forged X-Edge-RateLimit-Charged from external clients before
		// RateLimitMiddleware checks IsRateLimitCharged; keep in-process ctx state.
		rlWrapped := RateLimitMiddleware(b.rateLimiter, h)
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isCtxRateLimitCharged(r.Context()) {
				r.Header.Del(HeaderEdgeRateLimitCharged)
			}
			if !isCtxBillingDecided(r.Context()) {
				r.Header.Del(HeaderEdgeBillingDecided)
			}
			rlWrapped.ServeHTTP(w, r)
		})
	}
	if b.maxBodyBytes > 0 {
		limit := b.maxBodyBytes
		inner := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, limit)
			}
			inner.ServeHTTP(w, r)
		})
	}
	if b.cors != nil {
		h = b.cors.Middleware(h)
	}
	return h
}

func isCtxRateLimitCharged(ctx context.Context) bool {
	v, ok := ctx.Value(ctxKeyRateLimitCharged).(bool)
	return ok && v
}

func isCtxBillingDecided(ctx context.Context) bool {
	v, ok := ctx.Value(ctxKeyBillingDecided).(bool)
	return ok && v
}
