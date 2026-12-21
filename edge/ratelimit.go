// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package edge

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"hanzo.ai/ttl"
)

type edgeChargeCtxKey uint8

const (
	ctxKeyRateLimitCharged edgeChargeCtxKey = iota + 1
	ctxKeyBillingDecided
)

// WithRateLimitCharged marks ctx as having already incurred its single edge
// rate-limit charge so nested middleware or co-resident Cloud never double-charges.
func WithRateLimitCharged(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKeyRateLimitCharged, true)
}

// IsRateLimitCharged reports whether req has already incurred its single
// rate-limit charge in-process (context) or via a verified edge boundary header.
func IsRateLimitCharged(r *http.Request) bool {
	if r == nil {
		return false
	}
	if v, ok := r.Context().Value(ctxKeyRateLimitCharged).(bool); ok && v {
		return true
	}
	return r.Header.Get(HeaderEdgeRateLimitCharged) == "1"
}

// WithBillingDecided marks ctx as having already received its single billing
// decision so downstream services do not perform a second billing gate.
func WithBillingDecided(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKeyBillingDecided, true)
}

// IsBillingDecided reports whether req already carries a verified billing
// decision from the edge boundary.
func IsBillingDecided(r *http.Request) bool {
	if r == nil {
		return false
	}
	if v, ok := r.Context().Value(ctxKeyBillingDecided).(bool); ok && v {
		return true
	}
	return r.Header.Get(HeaderEdgeBillingDecided) == "1"
}

// RateLimitDecision is the verdict returned by a RateLimiter hook.
type RateLimitDecision struct {
	Allowed    bool
	Limit      int
	Remaining  int
	ResetAt    time.Time
	RetryAfter time.Duration
	Layer      string // optional HIP-1348 attribution layer
	Code       string // optional machine code (default: "rate_limited")
	Message    string // optional user-facing message
}

// RateLimiter is the stateless edge rate-limit hook interface. Callers may
// plug in WindowLimiter, an adaptive concurrency limiter, or a shared store.
type RateLimiter interface {
	Allow(r *http.Request) RateLimitDecision
}

// RateLimitFunc adapts a function to RateLimiter.
type RateLimitFunc func(r *http.Request) RateLimitDecision

// Allow calls f(r).
func (f RateLimitFunc) Allow(r *http.Request) RateLimitDecision { return f(r) }

// DefaultWindowMaxKeys caps in-memory per-key buckets in WindowLimiter so
// high-cardinality floods can never cause unbounded memory growth.
const DefaultWindowMaxKeys = 65536

// WindowStore is an optional distributed KV backend for WindowLimiter. When
// configured and healthy, Increment atomically increments key's counter within
// window and returns the updated count and window reset time. On error,
// WindowLimiter falls back transparently to its bounded local ttl.Cache.
type WindowStore interface {
	Increment(ctx context.Context, key string, limit int, window time.Duration) (count int, resetAt time.Time, err error)
}

// WindowLimiterConfig configures a per-key sliding-window RateLimiter.
type WindowLimiterConfig struct {
	// MaxRequests is the maximum requests allowed per key within Window.
	MaxRequests int
	// Window is the sliding window duration (default: 1 minute).
	Window time.Duration
	// GlobalMax optionally caps total requests across all keys within Window.
	GlobalMax int
	// MaxKeys bounds the in-memory per-key LRU bucket cache (default: 65536).
	MaxKeys int
	// Store optionally backs per-key enforcement with a distributed KV store,
	// falling back to the bounded local ttl.Cache on nil or transient error.
	Store WindowStore
	// KeyFunc extracts the rate-limit bucket key from r (default: client IP).
	KeyFunc func(r *http.Request) string
	// Now overrides time.Now for deterministic testing.
	Now func() time.Time
}

type slidingWindow struct {
	stamps []time.Time
}

func (w *slidingWindow) prune(now time.Time, window time.Duration) int {
	cutoff := now.Add(-window)
	start := 0
	for start < len(w.stamps) && !w.stamps[start].After(cutoff) {
		start++
	}
	if start > 0 {
		w.stamps = w.stamps[start:]
	}
	return len(w.stamps)
}

func (w *slidingWindow) resetAt(now time.Time, window time.Duration) time.Time {
	if len(w.stamps) == 0 {
		return now.Add(window)
	}
	return w.stamps[0].Add(window)
}

// WindowLimiter is the canonical concurrency-safe sliding-window RateLimiter
// for hanzoai/gateway. Per-key local state is strictly bounded by a
// hanzo.ai/ttl LRU cache (zero background goroutines, O(1) eviction), with
// optional distributed KV enforcement via WindowStore.
type WindowLimiter struct {
	mu      sync.Mutex
	cfg     WindowLimiterConfig
	windows *ttl.Cache[string, *slidingWindow]
	global  slidingWindow
}

// NewWindowLimiter constructs a WindowLimiter from cfg.
func NewWindowLimiter(cfg WindowLimiterConfig) *WindowLimiter {
	if cfg.Window <= 0 {
		cfg.Window = time.Minute
	}
	if cfg.MaxKeys <= 0 {
		cfg.MaxKeys = DefaultWindowMaxKeys
	}
	if cfg.KeyFunc == nil {
		cfg.KeyFunc = DefaultClientIP
	}
	entryTTL := cfg.Window
	if cfg.Now != nil {
		// Deterministic clock tests drive expiry through slidingWindow.prune(now).
		entryTTL = 0
	} else {
		cfg.Now = time.Now
	}
	return &WindowLimiter{
		cfg:     cfg,
		windows: ttl.New[string, *slidingWindow](cfg.MaxKeys, entryTTL),
	}
}

// Len returns the number of active per-key buckets currently retained in the
// bounded local cache.
func (l *WindowLimiter) Len() int {
	if l == nil || l.windows == nil {
		return 0
	}
	return l.windows.Len()
}

// Allow evaluates both global and per-key sliding windows for r.
func (l *WindowLimiter) Allow(r *http.Request) RateLimitDecision {
	if l == nil || l.cfg.MaxRequests <= 0 {
		return RateLimitDecision{Allowed: true}
	}
	ctx := context.Background()
	if r != nil {
		ctx = r.Context()
	}
	return l.AllowKey(ctx, l.cfg.KeyFunc(r))
}

// AllowKey evaluates both global and per-key limits for key directly, allowing
// non-HTTP (ZAP/gRPC) gateway entrypoints to share the exact same limiter.
func (l *WindowLimiter) AllowKey(ctx context.Context, key string) RateLimitDecision {
	if l == nil || l.cfg.MaxRequests <= 0 {
		return RateLimitDecision{Allowed: true}
	}

	now := l.cfg.Now()

	if l.cfg.Store != nil {
		count, resetAt, err := l.cfg.Store.Increment(ctx, key, l.cfg.MaxRequests, l.cfg.Window)
		if err == nil {
			if resetAt.IsZero() {
				resetAt = now.Add(l.cfg.Window)
			}
			if count > l.cfg.MaxRequests {
				return RateLimitDecision{
					Allowed:    false,
					Limit:      l.cfg.MaxRequests,
					Remaining:  0,
					ResetAt:    resetAt,
					RetryAfter: max(resetAt.Sub(now), time.Second),
					Code:       "rate_limited",
					Message:    "Rate limit exceeded",
				}
			}
			return RateLimitDecision{
				Allowed:   true,
				Limit:     l.cfg.MaxRequests,
				Remaining: max(l.cfg.MaxRequests-count, 0),
				ResetAt:   resetAt,
			}
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.cfg.GlobalMax > 0 {
		gc := l.global.prune(now, l.cfg.Window)
		if gc >= l.cfg.GlobalMax {
			reset := l.global.resetAt(now, l.cfg.Window)
			retry := max(reset.Sub(now), time.Second)
			return RateLimitDecision{
				Allowed:    false,
				Limit:      l.cfg.GlobalMax,
				Remaining:  0,
				ResetAt:    reset,
				RetryAfter: retry,
				Code:       "rate_limited",
				Message:    "Global rate limit exceeded",
			}
		}
	}

	w, ok := l.windows.Get(key)
	if !ok || w == nil {
		w = &slidingWindow{}
	}
	count := w.prune(now, l.cfg.Window)
	if count >= l.cfg.MaxRequests {
		reset := w.resetAt(now, l.cfg.Window)
		retry := max(reset.Sub(now), time.Second)
		return RateLimitDecision{
			Allowed:    false,
			Limit:      l.cfg.MaxRequests,
			Remaining:  0,
			ResetAt:    reset,
			RetryAfter: retry,
			Code:       "rate_limited",
			Message:    "Rate limit exceeded",
		}
	}

	w.stamps = append(w.stamps, now)
	l.windows.Set(key, w)
	if l.cfg.GlobalMax > 0 {
		l.global.stamps = append(l.global.stamps, now)
	}

	rem := max(l.cfg.MaxRequests-len(w.stamps), 0)
	return RateLimitDecision{
		Allowed:   true,
		Limit:     l.cfg.MaxRequests,
		Remaining: rem,
		ResetAt:   w.resetAt(now, l.cfg.Window),
	}
}

// RateLimitMiddleware wraps next with rl, guaranteeing at most ONE charge per
// request (skipping if IsRateLimitCharged is already true), writing standard
// X-RateLimit-* headers, stamping X-Edge-RateLimit-Charged: 1 on allow, and
// answering 429 JSON with Retry-After on rejection.
func RateLimitMiddleware(rl RateLimiter, next http.Handler) http.Handler {
	if rl == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsRateLimitCharged(r) {
			next.ServeHTTP(w, r)
			return
		}
		dec := rl.Allow(r)
		if dec.Limit > 0 {
			w.Header().Set("X-RateLimit-Limit", strconv.Itoa(dec.Limit))
			w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(max(dec.Remaining, 0)))
			if !dec.ResetAt.IsZero() {
				w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(dec.ResetAt.Unix(), 10))
			}
		}
		if !dec.Allowed {
			secs := int(math.Ceil(dec.RetryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			code := dec.Code
			if code == "" {
				code = "rate_limited"
			}
			msg := dec.Message
			if msg == "" {
				msg = "Rate limit exceeded"
			}
			body := map[string]string{
				"error":   code,
				"message": msg,
			}
			if dec.Layer != "" {
				body["layer"] = dec.Layer
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(body)
			return
		}
		r.Header.Set(HeaderEdgeRateLimitCharged, "1")
		next.ServeHTTP(w, r.WithContext(WithRateLimitCharged(r.Context())))
	})
}

// DefaultClientIP returns the client IP from RemoteAddr (host only). Callers
// behind trusted proxies may supply a custom KeyFunc honoring X-Forwarded-For.
func DefaultClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}
