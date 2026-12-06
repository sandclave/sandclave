package scheduler

import (
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDurableTimersSurviveUnloadAndRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "timers.db")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	svc1 := New(nil)
	svc1.SetPollInterval(15 * time.Millisecond)
	if err := svc1.SetStore(ctx, dbPath, "pod-1"); err != nil {
		t.Fatal(err)
	}
	defer svc1.Close()

	svc2 := New(nil)
	svc2.SetPollInterval(15 * time.Millisecond)
	if err := svc2.SetStore(ctx, dbPath, "pod-2"); err != nil {
		t.Fatal(err)
	}
	defer svc2.Close()

	var fired sync.Mutex
	var events []string
	var fireCount atomic.Int32
	onFire := func(who string) func(owner string, id TimerID, scopeJSON string) {
		return func(owner string, id TimerID, scopeJSON string) {
			fired.Lock()
			events = append(events, who+":"+owner+":"+string(id)+":"+scopeJSON)
			fired.Unlock()
			fireCount.Add(1)
		}
	}
	svc1.SetDurableDeliver(onFire("pod-1"))
	svc2.SetDurableDeliver(onFire("pod-2"))

	// Register a one-shot after timer with scope on pod-1, then close pod-1 to simulate pod exit/restart.
	id, err := svc1.AfterWithScope("bot|chat-1", 60*time.Millisecond, `{"Principal":"user:u1"}`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if svc1.OwnerPending("bot|chat-1") != 0 {
		t.Fatalf("expected durable timer not to block OwnerPending idle unload")
	}
	// CancelOwnerOnUnload must NOT delete durable DB timer.
	svc1.CancelOwnerOnUnload("bot|chat-1")
	_ = svc1.Close()

	deadline := time.Now().Add(2 * time.Second)
	for fireCount.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if fireCount.Load() != 1 {
		t.Fatalf("expected peer pod-2 to fire durable timer exactly once, got %d (%v)", fireCount.Load(), events)
	}
	fired.Lock()
	defer fired.Unlock()
	if len(events) != 1 || events[0] != `pod-2:bot|chat-1:`+string(id)+`:{"Principal":"user:u1"}` {
		t.Fatalf("unexpected fire event: %v", events)
	}
}
