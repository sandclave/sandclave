package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/vm"
)

// directive is the leading comment line every chunk has to declare. The route
// fixtures here are chunks: vm.State.Start refuses one that declares nothing, so
// they go through this the way a deployment's route handler does.
func directive() string { return fmt.Sprintf("// af-prelude-version: %d\n", vm.PreludeVersion) }

func testLogger(t *testing.T) *slog.Logger {
	t.Helper()
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// routeReporting is a route handler that names itself in the log for every
// inbound it routes, so a test can tell which version of the handler answered.
func routeReporting(marker string) string {
	return directive() + `
function loop() {
  while (true) {
    const item = session.inbox();
    log.info("` + marker + `:" + item.agent);
  }
}
`
}

// TestReloadSwapsRouteHandler: routing is policy, so a route edit is applied to
// the running router — no process restart. The handler runs in the router's
// service state rather than in a session, so the swap is a state rebuild at the
// safe point (parked on inbox, between messages) from the new source; the next
// inbound is routed by the new handler.
func TestReloadSwapsRouteHandler(t *testing.T) {
	ch := make(chan string, 32)
	r := New(routeReporting("V1"), "", nil, slog.New(chanHandler{ch: ch}))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)

	r.Submit(Inbound{Channel: "webhook", Agent: "main", Message: session.Message{ID: "m1", Type: "user"}})
	if line := waitLine(t, ch, "V1:"); line != "V1:main" {
		t.Fatalf("first inbound routed by the wrong handler: %q", line)
	}

	r.Reload(routeReporting("V2"))
	waitLine(t, ch, "router reloaded")

	r.Submit(Inbound{Channel: "webhook", Agent: "main", Message: session.Message{ID: "m2", Type: "user"}})
	if line := waitLine(t, ch, "V2:"); line != "V2:main" {
		t.Fatalf("inbound after the reload routed by the wrong handler: %q", line)
	}
}

// TestReloadBeforeRunIsApplied: the watcher polls on its own goroutine, so a
// reload can land before any state is parked. Nothing is lost and nothing
// blocks: the new source is what the next state is built from, so the first
// inbound is already routed by the new handler.
func TestReloadBeforeRunIsApplied(t *testing.T) {
	ch := make(chan string, 32)
	r := New(routeReporting("V1"), "", nil, slog.New(chanHandler{ch: ch}))

	// Reload before Run: nothing is listening yet.
	r.Reload(routeReporting("V2"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)

	r.Submit(Inbound{Channel: "webhook", Agent: "main", Message: session.Message{ID: "m1", Type: "user"}})
	if line := waitLine(t, ch, "V2:"); line != "V2:main" {
		t.Fatalf("the reload was not applied: %q", line)
	}
}

// Submit must stamp a message id at the ingress choke point (the audit
// item_id) and record the event to the journal with its status.
func TestSubmitStampsIDAndJournals(t *testing.T) {
	var got []string
	r := New("loop-src", "", nil, testLogger(t))
	r.Journal = func(in Inbound, status string) {
		got = append(got, in.Message.ID+"|"+status)
	}
	in := Inbound{
		Channel: "telegram",
		Agent:   "main",
		Message: session.Message{Type: "user", From: "u", Text: "hi"},
	}
	r.Submit(in)

	if len(got) != 1 {
		t.Fatalf("journal calls: %v", got)
	}
	id := got[0][:len(got[0])-len("|routed")]
	if id == "" {
		t.Fatal("message id not stamped")
	}
	if got[0] != id+"|routed" {
		t.Fatalf("status: %q", got[0])
	}
	// The queued event carries the same id and the channel default.
	queued := <-r.shardFor(in).mailbox
	if queued.Message.ID != id {
		t.Fatalf("queued id %q != journaled id %q", queued.Message.ID, id)
	}
	if queued.Message.Channel != "telegram" {
		t.Fatalf("channel default: %q", queued.Message.Channel)
	}
}

// A channel-provided id is kept (not overwritten), and a full queue journals
// the drop.
func TestSubmitKeepsIDAndJournalsDrop(t *testing.T) {
	var statuses []string
	r := New("loop-src", "", nil, testLogger(t))
	r.Journal = func(in Inbound, status string) { statuses = append(statuses, status) }
	sample := Inbound{Channel: "c", Message: session.Message{ID: "x"}}
	sh := r.shardFor(sample)
	// Fill the target shard's queue.
	for i := 0; i < cap(sh.mailbox); i++ {
		r.Submit(sample)
	}
	r.Submit(Inbound{Channel: "c", Message: session.Message{ID: "overflow"}})
	if statuses[len(statuses)-1] != "dropped_queue" {
		t.Fatalf("last status: %v", statuses[len(statuses)-1])
	}
	first := <-sh.mailbox
	if first.Message.ID != "x" {
		t.Fatalf("provided id overwritten: %q", first.Message.ID)
	}
}

func TestSubmitOverflowCallsFailCallback(t *testing.T) {
	r := NewWithOptions("loop-src", "", nil, Options{MailboxSize: 2, Workers: 1}, testLogger(t))
	for i := 0; i < 2; i++ {
		r.Submit(Inbound{Channel: "c", Message: session.Message{ID: fmt.Sprintf("fill-%d", i)}})
	}
	gotErr := make(chan error, 1)
	r.Submit(Inbound{
		Channel: "c",
		Message: session.Message{ID: "overflow"},
		Fail:    func(err error) { gotErr <- err },
	})
	select {
	case err := <-gotErr:
		if !errors.Is(err, ErrQueueFull) {
			t.Fatalf("Fail err = %v, want ErrQueueFull", err)
		}
	case <-time.After(time.Second):
		t.Fatal("overflow did not invoke Fail callback")
	}
	r.fmu.Lock()
	leaked := len(r.failures)
	r.fmu.Unlock()
	if leaked != 0 {
		t.Fatalf("failures map leaked %d entries", leaked)
	}
}

func TestRouterOptionsAndSharding(t *testing.T) {
	def := New("loop-src", "", nil, testLogger(t))
	if def.MailboxCap() != DefaultMailboxSize || def.Workers() != DefaultWorkers {
		t.Fatalf("default Router = (%d cap, %d workers), want (%d, %d)",
			def.MailboxCap(), def.Workers(), DefaultMailboxSize, DefaultWorkers)
	}

	ch := make(chan string, 32)
	r := NewWithOptions(directive()+`
function loop() {
  while (true) {
    const item = session.inbox();
    log.info("GOT:" + item.message.id);
  }
}
`, "", nil, Options{MailboxSize: 64, Workers: 4}, slog.New(chanHandler{ch: ch}))
	if r.Workers() != 4 || r.MailboxCap() != 64 {
		t.Fatalf("custom Router = (%d cap, %d workers), want (64, 4)", r.MailboxCap(), r.Workers())
	}

	// Same (channel, chat_id) must hash to the same shard for FIFO ordering.
	chatA1 := Inbound{Channel: "telegram", Agent: "main", Message: session.Message{ID: "a1", Type: "user", Payload: map[string]any{"chat_id": 42}}}
	chatA2 := Inbound{Channel: "telegram", Agent: "main", Message: session.Message{ID: "a2", Type: "user", Payload: map[string]any{"chat_id": 42}}}
	if r.shardFor(chatA1) != r.shardFor(chatA2) {
		t.Fatal("messages for the same chat_id mapped to different shards")
	}

	// Stateless openai.chat requests with different request_ids spread across shards.
	seenShards := map[int]bool{}
	for i := 0; i < 32; i++ {
		in := Inbound{
			Channel: "api",
			Agent:   "main",
			Message: session.Message{
				ID:      fmt.Sprintf("m-%d", i),
				Type:    "user",
				Payload: map[string]any{"api": "openai.chat", "request_id": fmt.Sprintf("req-%d", i)},
			},
		}
		seenShards[r.shardFor(in).id] = true
	}
	if len(seenShards) < 2 {
		t.Fatalf("expected stateless openai.chat requests to spread across shards, got %v", seenShards)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r.Submit(Inbound{
				Channel: "api",
				Agent:   "main",
				Message: session.Message{
					ID:      fmt.Sprintf("c-%d", i),
					Type:    "user",
					Payload: map[string]any{"api": "openai.chat", "request_id": fmt.Sprintf("req-%d", i)},
				},
			})
		}(i)
	}
	wg.Wait()

	got := map[string]bool{}
	for i := 0; i < 12; i++ {
		line := waitLine(t, ch, "GOT:")
		got[line] = true
	}
	if len(got) != 12 {
		t.Fatalf("routed %d unique messages, want 12", len(got))
	}
}
