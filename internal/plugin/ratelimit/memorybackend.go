// krakendrate contains a collection of curated rate limit adaptors for the KrakenD framework
package krakendrate

import (
	"context"
	"sync"
	"time"

	"hanzo.ai/ttl"
)

// DefaultMaxEntries caps entries per MemoryBackend shard so rate-limit state
// stays strictly memory-bounded without background eviction tickers.
const DefaultMaxEntries = 65536

func MemoryBackendBuilder(_ context.Context, entryTTL, _ time.Duration,
	_, amount uint64,
) []Backend {
	if amount == 0 {
		return []Backend{}
	}
	perShard := max(DefaultMaxEntries/int(amount), 64)
	rv := make([]Backend, amount)
	for idx := range rv {
		rv[idx] = &MemoryBackend{
			cache: ttl.New[string, any](perShard, entryTTL),
		}
	}
	return rv
}

func NewMemoryBackend(_ context.Context, entryTTL time.Duration) *MemoryBackend {
	return &MemoryBackend{
		cache: ttl.New[string, any](DefaultMaxEntries, entryTTL),
	}
}

// MemoryBackend implements the Backend interface on a bounded hanzo.ai/ttl
// cache (O(1) LRU eviction, lazy TTL expiry, zero background goroutines).
type MemoryBackend struct {
	mu    sync.Mutex
	cache *ttl.Cache[string, any]
}

// Load implements the Backend interface.
func (m *MemoryBackend) Load(key string, f func() any) any {
	if v, ok := m.cache.Get(key); ok {
		return v
	}
	newData := f()
	m.mu.Lock()
	defer m.mu.Unlock()
	if v, ok := m.cache.Get(key); ok {
		return v
	}
	m.cache.Set(key, newData)
	return newData
}

// Store implements the Backend interface.
func (m *MemoryBackend) Store(key string, v any) error {
	m.cache.Set(key, v)
	return nil
}
