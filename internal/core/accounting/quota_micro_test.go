package accounting

import (
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sandclave/sandclave/internal/core/runtime"
)

func TestConcurrentMicroUSDOverdraftPrevented(t *testing.T) {
	ctx := context.Background()
	st, err := runtime.OpenSQLite(filepath.Join(t.TempDir(), "rt.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	dbPath := filepath.Join(t.TempDir(), "holds.db")
	// Limit: 1000 micro-USD per day ($0.001). Each request attempts to reserve 400 micro-USD.
	// Only 2 concurrent reservations may succeed (800 <= 1000); 8+ others must be rejected cleanly.
	q, err := NewShared(dbPath, st, func(string) (int64, error) { return 0, nil }, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	q.SetMicroLimit(func(string) (int64, error) { return 1000, nil }, 0)

	// Token quota holds must remain strictly separate from cost_micro_usd holds:
	// reserve 1 token first; micro-USD holds must still be 0.
	tokLease, err := q.Reserve(ctx, "u1", 1)
	if err != nil {
		t.Fatalf("token Reserve unexpected failure: %v", err)
	}
	if tokLease != nil {
		tokLease.Release()
	}

	const workers = 10
	var admitted atomic.Int32
	var wg sync.WaitGroup
	leases := make(chan *Lease, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, err := q.ReserveMicroUSD(ctx, "u1", 400)
			if err == nil && l != nil {
				admitted.Add(1)
				leases <- l
			}
		}()
	}
	wg.Wait()
	close(leases)

	for l := range leases {
		l.Release()
	}
	if got := admitted.Load(); got != 2 {
		t.Fatalf("concurrent admitted micro-USD holds = %d, want 2 (no overdraft allowed)", got)
	}
}
