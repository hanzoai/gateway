package krakendrate

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestMemoryBackend_BoundedTTLAndRace(t *testing.T) {
	b := NewMemoryBackend(context.Background(), time.Minute)
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			k := fmt.Sprintf("k-%d", id%8)
			v := b.Load(k, func() any { return k })
			if v != k {
				t.Errorf("Load(%q) = %v, want %q", k, v, k)
			}
		}(i)
	}
	wg.Wait()

	if err := b.Store("explicit", 42); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if got := b.Load("explicit", func() any { return 0 }); got != 42 {
		t.Fatalf("Load(explicit) = %v, want 42", got)
	}
}
