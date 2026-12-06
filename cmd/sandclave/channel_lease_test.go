package main

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/lease"
)

func TestRunLeasedChannelFailoverAndStandby(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "leases.db")
	m1, err := lease.Open(dbPath, "pod-1", 500*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("open lease mgr 1: %v", err)
	}
	defer m1.Close()

	m2, err := lease.Open(dbPath, "pod-2", 500*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("open lease mgr 2: %v", err)
	}
	defer m2.Close()

	var started1, stopped1 atomic.Int32
	var started2, stopped2 atomic.Int32

	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel1()
	defer cancel2()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = runLeasedChannel(ctx1, m1, "tg-main", 300*time.Millisecond, 50*time.Millisecond, 30*time.Millisecond, func(c context.Context) error {
			started1.Add(1)
			go func() {
				<-c.Done()
				stopped1.Add(1)
			}()
			return nil
		}, nil)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for started1.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if started1.Load() != 1 {
		t.Fatalf("expected pod-1 to acquire channel lease and start once, got %d", started1.Load())
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = runLeasedChannel(ctx2, m2, "tg-main", 300*time.Millisecond, 50*time.Millisecond, 30*time.Millisecond, func(c context.Context) error {
			started2.Add(1)
			go func() {
				<-c.Done()
				stopped2.Add(1)
			}()
			return nil
		}, nil)
	}()

	// Give pod-2 several standby polls to verify it does not start while pod-1 holds the lease.
	time.Sleep(150 * time.Millisecond)
	if started2.Load() != 0 {
		t.Fatalf("expected standby pod-2 not to start while pod-1 holds lease, got %d", started2.Load())
	}

	// Cancel pod-1: it must fence and release immediately so pod-2 takes over.
	cancel1()
	deadline = time.Now().Add(2 * time.Second)
	for (stopped1.Load() == 0 || started2.Load() == 0) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if stopped1.Load() != 1 {
		t.Fatalf("expected pod-1 to stop on cancel, got %d", stopped1.Load())
	}
	if started2.Load() != 1 {
		t.Fatalf("expected pod-2 to fail over and start, got %d", started2.Load())
	}

	cancel2()
	wg.Wait()
	if stopped2.Load() != 1 {
		t.Fatalf("expected pod-2 to stop on cancel, got %d", stopped2.Load())
	}
}

type fakeLeaseMgr struct {
	mu      sync.Mutex
	acquire bool
	err     error
	relCnt  int
}

func (f *fakeLeaseMgr) AcquireFor(_ context.Context, _ string, _ time.Duration) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.acquire, f.err
}

func (f *fakeLeaseMgr) Release(_ context.Context, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.relCnt++
	return nil
}

func TestRunLeasedChannelSelfFenceOnLoss(t *testing.T) {
	mgr := &fakeLeaseMgr{acquire: true}
	var started, stopped atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = runLeasedChannel(ctx, mgr, "feishu-main", 200*time.Millisecond, 25*time.Millisecond, 25*time.Millisecond, func(c context.Context) error {
			started.Add(1)
			go func() {
				<-c.Done()
				stopped.Add(1)
			}()
			return nil
		}, nil)
	}()

	deadline := time.Now().Add(time.Second)
	for started.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if started.Load() != 1 {
		t.Fatalf("expected initial start, got %d", started.Load())
	}

	// Simulate lease loss / transient DB error on renewal -> must self-fence immediately.
	mgr.mu.Lock()
	mgr.acquire = false
	mgr.err = errors.New("db hiccup")
	mgr.mu.Unlock()

	deadline = time.Now().Add(time.Second)
	for stopped.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if stopped.Load() != 1 {
		t.Fatalf("expected immediate self-fence on renewal failure, got stopped=%d", stopped.Load())
	}

	// Simulate lease re-acquired -> must invoke start cleanly again.
	mgr.mu.Lock()
	mgr.acquire = true
	mgr.err = nil
	mgr.mu.Unlock()

	deadline = time.Now().Add(time.Second)
	for started.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if started.Load() != 2 {
		t.Fatalf("expected restart after re-acquiring lease, got started=%d", started.Load())
	}

	cancel()
	<-done
}
