// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package edge

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubWindowStore struct {
	mu     sync.Mutex
	counts map[string]int
	err    error
	calls  atomic.Int64
}

func (s *stubWindowStore) Increment(_ context.Context, key string, _ int, window time.Duration) (int, time.Time, error) {
	s.calls.Add(1)
	if s.err != nil {
		return 0, time.Time{}, s.err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.counts == nil {
		s.counts = make(map[string]int)
	}
	s.counts[key]++
	return s.counts[key], time.Now().Add(window), nil
}

func TestWindowLimiter_BoundedMaxKeysPreventsOOM(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	rl := NewWindowLimiter(WindowLimiterConfig{
		MaxRequests: 10,
		Window:      time.Minute,
		MaxKeys:     32,
		Now:         func() time.Time { return now },
	})

	for i := 0; i < 500; i++ {
		dec := rl.AllowKey(context.Background(), fmt.Sprintf("ip-%d", i))
		if !dec.Allowed {
			t.Fatalf("unique key %d unexpectedly rejected", i)
		}
	}
	if got := rl.Len(); got > 32 {
		t.Fatalf("WindowLimiter.Len() = %d, want <= 32 (bounded LRU)", got)
	}
}

func TestWindowLimiter_SlidingWindowAndGlobalMax(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	rl := NewWindowLimiter(WindowLimiterConfig{
		MaxRequests: 2,
		GlobalMax:   3,
		Window:      time.Minute,
		Now:         func() time.Time { return now },
	})

	if !rl.AllowKey(context.Background(), "a").Allowed {
		t.Fatal("a #1 should be allowed")
	}
	if !rl.AllowKey(context.Background(), "a").Allowed {
		t.Fatal("a #2 should be allowed")
	}
	if dec := rl.AllowKey(context.Background(), "a"); dec.Allowed || dec.Remaining != 0 {
		t.Fatalf("a #3 = %+v, want denied", dec)
	}
	if !rl.AllowKey(context.Background(), "b").Allowed {
		t.Fatal("b #1 should be allowed (global 3/3)")
	}
	if dec := rl.AllowKey(context.Background(), "c"); dec.Allowed || dec.Message != "Global rate limit exceeded" {
		t.Fatalf("c #1 = %+v, want global limit denial", dec)
	}

	now = now.Add(61 * time.Second)
	if dec := rl.AllowKey(context.Background(), "a"); !dec.Allowed || dec.Remaining != 1 {
		t.Fatalf("after window slide a = %+v, want allowed with remaining=1", dec)
	}
}

func TestWindowLimiter_StoreAndLocalFallback(t *testing.T) {
	store := &stubWindowStore{}
	rl := NewWindowLimiter(WindowLimiterConfig{
		MaxRequests: 2,
		Window:      time.Minute,
		Store:       store,
	})

	ctx := context.Background()
	if dec := rl.AllowKey(ctx, "org-1"); !dec.Allowed || dec.Remaining != 1 {
		t.Fatalf("store #1 = %+v, want allowed rem=1", dec)
	}
	if dec := rl.AllowKey(ctx, "org-1"); !dec.Allowed || dec.Remaining != 0 {
		t.Fatalf("store #2 = %+v, want allowed rem=0", dec)
	}
	if dec := rl.AllowKey(ctx, "org-1"); dec.Allowed {
		t.Fatalf("store #3 = %+v, want denied", dec)
	}
	if store.calls.Load() != 3 {
		t.Fatalf("store calls = %d, want 3", store.calls.Load())
	}

	// Simulate transient KV store outage -> seamless fallback to bounded local ttl.Cache.
	store.err = errors.New("kv unavailable")
	if dec := rl.AllowKey(ctx, "org-2"); !dec.Allowed || dec.Remaining != 1 {
		t.Fatalf("fallback #1 = %+v, want allowed rem=1", dec)
	}
	if dec := rl.AllowKey(ctx, "org-2"); !dec.Allowed || dec.Remaining != 0 {
		t.Fatalf("fallback #2 = %+v, want allowed rem=0", dec)
	}
	if dec := rl.AllowKey(ctx, "org-2"); dec.Allowed {
		t.Fatalf("fallback #3 = %+v, want denied", dec)
	}
}

func TestWindowLimiter_MiddlewareAndConcurrencyRace(t *testing.T) {
	rl := NewWindowLimiter(WindowLimiterConfig{
		MaxRequests: 5,
		Window:      time.Minute,
		MaxKeys:     64,
	})

	h := RateLimitMiddleware(rl, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsRateLimitCharged(r) {
			t.Error("expected IsRateLimitCharged=true downstream")
		}
		w.WriteHeader(http.StatusOK)
	}))

	var allowed, limited atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "https://api.hanzo.ai/v1/models", nil)
			req.RemoteAddr = "203.0.113.10:12345"
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			switch rec.Code {
			case http.StatusOK:
				allowed.Add(1)
			case http.StatusTooManyRequests:
				if rec.Header().Get("Retry-After") == "" {
					t.Error("429 missing Retry-After header")
				}
				limited.Add(1)
			default:
				t.Errorf("unexpected status %d", rec.Code)
			}
		}()
	}
	wg.Wait()

	if allowed.Load() != 5 || limited.Load() != 15 {
		t.Fatalf("allowed=%d limited=%d, want 5 and 15", allowed.Load(), limited.Load())
	}
}
