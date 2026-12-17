package studio

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/session"
)

type fakeRouter struct {
	mu        sync.Mutex
	onDeliver func(agent, key string, msg session.Message)
	busy      bool
	live      bool
	stopped   []string
}

func (f *fakeRouter) Deliver(agent, key string, msg session.Message) error {
	if f.onDeliver != nil {
		f.onDeliver(agent, key, msg)
	}
	return nil
}

func (f *fakeRouter) StopSession(id string) {
	f.mu.Lock()
	f.stopped = append(f.stopped, id)
	f.mu.Unlock()
}

func (f *fakeRouter) SessionBusy(string) (bool, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.busy, f.live
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// TestChatStreamsOneTurn: a turn is turn.start → reply → turn.end, and the
// caller sees all three before Chat returns.
func TestChatStreamsOneTurn(t *testing.T) {
	var b *Broker
	r := &fakeRouter{live: true}
	b = NewBroker(r, nil, Config{ChatTimeout: 2 * time.Second}, discard())
	var saw [3]bool
	r.onDeliver = func(agent, key string, msg session.Message) {
		key2 := agent + "|" + key
		b.Trace(session.TraceEvent{SessionID: key2, Kind: "turn.start", Turn: msg.ID})
		_ = b.Deliver(msg.ReplyTo, "hello", nil)
		b.Trace(session.TraceEvent{SessionID: key2, Kind: "turn.end", Turn: msg.ID})
	}

	var events []string
	res, err := b.Chat(context.Background(), ChatRequest{Agent: "echo", Thread: "t1", Text: "hi"}, func(ev ChatEvent) {
		events = append(events, ev.Type)
		switch ev.Type {
		case "trace":
			if ev.Trace.Kind == "turn.start" {
				saw[0] = true
			}
			if ev.Trace.Kind == "turn.end" {
				saw[2] = true
			}
		case "reply":
			saw[1] = true
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if !saw[0] || !saw[1] || !saw[2] {
		t.Fatalf("missing events: %v (%v)", saw, events)
	}
	if len(res.Replies) != 1 || res.Replies[0].Text != "hello" {
		t.Fatalf("replies = %+v", res.Replies)
	}
	if res.Thread != "t1" || res.Session != "echo|studio:t1" {
		t.Fatalf("result identity = %+v", res)
	}
}

// TestChatFinishesWhenTheLoopExits: a one-shot loop never parks on the inbox,
// so no turn.end arrives. The busy/live signal must still close the turn.
func TestChatFinishesWhenTheLoopExits(t *testing.T) {
	var b *Broker
	r := &fakeRouter{live: true}
	b = NewBroker(r, nil, Config{ChatTimeout: 5 * time.Second}, discard())
	r.onDeliver = func(agent, key string, msg session.Message) {
		key2 := agent + "|" + key
		b.Trace(session.TraceEvent{SessionID: key2, Kind: "turn.start", Turn: msg.ID})
		_ = b.Deliver(msg.ReplyTo, "done", nil)
		r.mu.Lock()
		r.live = false // the session exited
		r.mu.Unlock()
	}
	res, err := b.Chat(context.Background(), ChatRequest{Agent: "echo", Text: "hi"}, func(ChatEvent) {})
	if err != nil {
		t.Fatal(err)
	}
	if res.TimedOut || len(res.Replies) != 1 {
		t.Fatalf("result = %+v, want one reply and no timeout", res)
	}
}

func TestChatTimesOut(t *testing.T) {
	var b *Broker
	r := &fakeRouter{live: true, busy: true}
	b = NewBroker(r, nil, Config{ChatTimeout: 150 * time.Millisecond}, discard())
	r.onDeliver = func(agent, key string, msg session.Message) {
		b.Trace(session.TraceEvent{SessionID: agent + "|" + key, Kind: "turn.start", Turn: msg.ID})
	}
	res, err := b.Chat(context.Background(), ChatRequest{Agent: "slow", Text: "hi"}, func(ChatEvent) {})
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut {
		t.Fatalf("result = %+v, want timed out", res)
	}
}

func TestChatRefusesEmptyAndUnknownUser(t *testing.T) {
	b := NewBroker(&fakeRouter{live: true}, nil, Config{}, discard())
	if _, err := b.Chat(context.Background(), ChatRequest{Agent: "a", Text: "  "}, func(ChatEvent) {}); err == nil {
		t.Fatal("empty text accepted")
	}
	b2 := NewBroker(&fakeRouter{live: true}, nil, Config{ValidateUser: func(string) bool { return false }}, discard())
	if _, err := b2.Chat(context.Background(), ChatRequest{Agent: "a", Text: "hi", ActAs: "nope"}, func(ChatEvent) {}); err == nil {
		t.Fatal("unknown act-as user accepted")
	}
}

// TestChatEndsWhenTheLoopFails: a loop that fails mid-turn sends no turn.end
// and no reply. The chat must end on the failure, with an error the caller
// can show, instead of running out the timeout and reporting "timed out".
func TestChatEndsWhenTheLoopFails(t *testing.T) {
	var b *Broker
	r := &fakeRouter{live: true}
	b = NewBroker(r, nil, Config{ChatTimeout: 30 * time.Second}, discard())
	r.onDeliver = func(agent, key string, msg session.Message) {
		sk := agent + "|" + key
		b.Trace(session.TraceEvent{SessionID: sk, Kind: "turn.start", Turn: msg.ID})
		// A reply sent before the failure still belongs to the turn.
		_ = b.Deliver(msg.ReplyTo, "partial", nil)
		b.Trace(session.TraceEvent{SessionID: sk, Kind: "error", Err: "attempt to index nil with 'text'"})
	}
	var events []string
	var errText string
	start := time.Now()
	res, err := b.Chat(context.Background(), ChatRequest{Agent: "a", Text: "hi"}, func(ev ChatEvent) {
		events = append(events, ev.Type)
		if ev.Type == "error" {
			errText = ev.Err
		}
	})
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("chat took %s: it waited for the timeout", took)
	}
	var loopErr *LoopError
	if !errors.As(err, &loopErr) || loopErr.Reason != "attempt to index nil with 'text'" {
		t.Fatalf("err = %v, want a LoopError carrying the loop's message", err)
	}
	if res.TimedOut {
		t.Fatal("a failed loop was reported as a timeout")
	}
	if len(res.Replies) != 1 || res.Replies[0].Text != "partial" {
		t.Fatalf("replies = %+v, want the one sent before the failure", res.Replies)
	}
	// The error is the last word: the reply is flushed before it, and no
	// "done" follows. (Replies and trace events travel on separate channels,
	// so their order relative to each other is not fixed.)
	if len(events) != 4 || events[len(events)-1] != "error" {
		t.Fatalf("events = %v, want two traces and a reply, then the error", events)
	}
	for _, ev := range events {
		if ev == "done" {
			t.Fatalf("events = %v: a failed turn was also reported done", events)
		}
	}
	if !strings.Contains(errText, "attempt to index nil") {
		t.Fatalf("error event = %q", errText)
	}
}

// TestChatOutlivesAnEarlierTurnsFailure: a failure traced before this turn
// started belongs to an earlier message. The loop restarts and then answers
// ours, so the chat must keep waiting.
func TestChatOutlivesAnEarlierTurnsFailure(t *testing.T) {
	var b *Broker
	r := &fakeRouter{live: true}
	b = NewBroker(r, nil, Config{ChatTimeout: 5 * time.Second}, discard())
	r.onDeliver = func(agent, key string, msg session.Message) {
		sk := agent + "|" + key
		b.Trace(session.TraceEvent{SessionID: sk, Kind: "error", Err: "left over from the previous turn"})
		b.Trace(session.TraceEvent{SessionID: sk, Kind: "turn.start", Turn: msg.ID})
		_ = b.Deliver(msg.ReplyTo, "hello", nil)
		b.Trace(session.TraceEvent{SessionID: sk, Kind: "turn.end", Turn: msg.ID})
	}
	res, err := b.Chat(context.Background(), ChatRequest{Agent: "a", Text: "hi"}, func(ChatEvent) {})
	if err != nil {
		t.Fatalf("an earlier turn's failure ended this one: %v", err)
	}
	if len(res.Replies) != 1 || res.TimedOut {
		t.Fatalf("result = %+v, want one reply", res)
	}
}

// TestChatEndsWhenSafetySkipsTheTurn: a classifier block skips the turn
// outright (the refusal is sent, then the session waits for the next
// message), so neither turn.start nor turn.end is traced.
func TestChatEndsWhenSafetySkipsTheTurn(t *testing.T) {
	var b *Broker
	r := &fakeRouter{live: true} // not busy: parked on the inbox again
	b = NewBroker(r, nil, Config{ChatTimeout: 30 * time.Second}, discard())
	r.onDeliver = func(agent, key string, msg session.Message) {
		sk := agent + "|" + key
		b.Trace(session.TraceEvent{SessionID: sk, Kind: "safety", Op: "ingress", Turn: msg.ID, Err: "classifier:block"})
		_ = b.Deliver(msg.ReplyTo, "I can't help with that.", nil)
	}
	start := time.Now()
	res, err := b.Chat(context.Background(), ChatRequest{Agent: "a", Text: "hi"}, func(ChatEvent) {})
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("chat took %s: it waited for the timeout", took)
	}
	if res.TimedOut || len(res.Replies) != 1 {
		t.Fatalf("result = %+v, want the refusal and no timeout", res)
	}
}

// TestChatWaitsThroughALegacySafetyDrop: a non-classifier drop empties the
// message but still runs the turn. The session is busy from dequeue to
// turn.end, so the refusal trace alone must not end the chat early.
func TestChatWaitsThroughALegacySafetyDrop(t *testing.T) {
	var b *Broker
	r := &fakeRouter{live: true, busy: true}
	b = NewBroker(r, nil, Config{ChatTimeout: 5 * time.Second}, discard())
	r.onDeliver = func(agent, key string, msg session.Message) {
		sk := agent + "|" + key
		b.Trace(session.TraceEvent{SessionID: sk, Kind: "safety", Op: "ingress", Turn: msg.ID, Err: "signal-gate"})
		go func() {
			// Longer than the broker's poll tick: an early finish would
			// return before any of this is traced.
			time.Sleep(350 * time.Millisecond)
			b.Trace(session.TraceEvent{SessionID: sk, Kind: "turn.start", Turn: msg.ID})
			_ = b.Deliver(msg.ReplyTo, "late", nil)
			b.Trace(session.TraceEvent{SessionID: sk, Kind: "turn.end", Turn: msg.ID})
		}()
	}
	res, err := b.Chat(context.Background(), ChatRequest{Agent: "a", Text: "hi"}, func(ChatEvent) {})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Replies) != 1 || res.Replies[0].Text != "late" {
		t.Fatalf("result = %+v: the chat ended before the dropped turn ran", res)
	}
}

// TestCheckIsWhatChatRefuses: Check and Chat agree, so a caller that checked
// first never sees Chat refuse the same request.
func TestCheckIsWhatChatRefuses(t *testing.T) {
	b := NewBroker(&fakeRouter{live: true}, nil, Config{ValidateUser: func(id string) bool { return id == "u_known" }}, discard())
	if err := b.Check(ChatRequest{Agent: "a", Text: " "}); !errors.Is(err, ErrEmptyText) {
		t.Fatalf("empty text: %v", err)
	}
	if err := b.Check(ChatRequest{Agent: "a", Text: "hi", ActAs: "u_gone"}); err == nil || !strings.Contains(err.Error(), "u_gone") {
		t.Fatalf("unknown act-as: %v", err)
	}
	if err := b.Check(ChatRequest{Agent: "a", Text: "hi", ActAs: " u_known "}); err != nil {
		t.Fatalf("known act-as refused: %v", err)
	}
	if err := b.Check(ChatRequest{Agent: "a", Text: "hi"}); err != nil {
		t.Fatalf("tenant-less turn refused: %v", err)
	}
}

func TestThreadOf(t *testing.T) {
	cases := map[string]string{
		"echo|studio:abc":    "abc",
		"echo|webhook:123":   "",
		"echo":               "",
		"a|b|studio:ignored": "",
	}
	for in, want := range cases {
		if got := ThreadOf(in); got != want {
			t.Errorf("ThreadOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRingIsBoundedAndSequenced(t *testing.T) {
	r := newRing(3)
	for i := 0; i < 5; i++ {
		r.push(session.TraceEvent{Kind: "op.end"})
	}
	got := r.snapshot()
	if len(got) != 3 {
		t.Fatalf("ring kept %d events, want 3", len(got))
	}
	if got[2].Seq != 5 {
		t.Fatalf("last seq = %d, want 5", got[2].Seq)
	}
}

func TestThreadsListsOnlyStudioSessions(t *testing.T) {
	b := NewBroker(&fakeRouter{live: true}, nil, Config{}, discard())
	b.Trace(session.TraceEvent{SessionID: "echo|studio:t1", Kind: "turn.start"})
	b.Trace(session.TraceEvent{SessionID: "echo|webhook:chat9", Kind: "turn.start"})
	threads := b.Threads()
	if len(threads) != 1 || threads[0].Thread != "t1" || threads[0].Agent != "echo" {
		t.Fatalf("threads = %+v", threads)
	}
}

func TestStopThreadUsesTheStudioSessionKey(t *testing.T) {
	r := &fakeRouter{live: true}
	b := NewBroker(r, nil, Config{}, discard())
	b.StopThread("echo", "t1")
	if len(r.stopped) != 1 || r.stopped[0] != "echo|studio:t1" {
		t.Fatalf("stopped = %v", r.stopped)
	}
}

func TestChatStreamsApprovalPromptWhileWaiting(t *testing.T) {
	r := &fakeRouter{live: true, busy: false}
	b := NewBroker(r, nil, Config{ChatTimeout: 5 * time.Second}, discard())
	r.onDeliver = func(agent, key string, msg session.Message) {
		sk := agent + "|" + key
		b.Trace(session.TraceEvent{SessionID: sk, Kind: "turn.start", Turn: msg.ID})
		_ = b.DeliverApproval(msg.ReplyTo, gateway.ApprovalPrompt{
			ID:          "appr-1",
			SessionKey:  sk,
			Agent:       agent,
			Action:      "builtin:fs.write",
			Destination: "sandbox:app",
			Description: "Write file",
			ArgsPreview: map[string]any{"path": "a.txt", "token": "[REDACTED]"},
			ExpiresAt:   time.Now().Add(time.Minute).Unix(),
		})
		go func() {
			time.Sleep(250 * time.Millisecond)
			_ = b.Deliver(msg.ReplyTo, "written after approval", nil)
			b.Trace(session.TraceEvent{SessionID: sk, Kind: "turn.end", Turn: msg.ID})
		}()
	}

	var types []string
	var gotApproval *gateway.ApprovalPrompt
	res, err := b.Chat(context.Background(), ChatRequest{Agent: "echo", Thread: "t-appr", Text: "write it"}, func(ev ChatEvent) {
		types = append(types, ev.Type)
		if ev.Type == "approval" {
			gotApproval = ev.Approval
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotApproval == nil || gotApproval.ID != "appr-1" || gotApproval.ArgsPreview["token"] != "[REDACTED]" {
		t.Fatalf("expected approval prompt event, got %+v (events=%v)", gotApproval, types)
	}
	if len(res.Replies) != 1 || res.Replies[0].Text != "written after approval" {
		t.Fatalf("replies = %+v", res.Replies)
	}
}

func TestBrokerSessionTraceAndSessions(t *testing.T) {
	b := NewBroker(&fakeRouter{live: true}, nil, Config{}, discard())

	if b.HasTrace("bot|telegram:-1001") {
		t.Fatal("expected HasTrace false before events")
	}
	if got := b.SessionTraceSnapshot("bot|telegram:-1001"); len(got) != 0 {
		t.Fatalf("expected empty snapshot without creating ring, got %+v", got)
	}
	if got := b.Sessions(); len(got) != 0 {
		t.Fatalf("expected zero sessions before tracing, got %+v", got)
	}

	b.Trace(session.TraceEvent{SessionID: "bot|telegram:-1001", Agent: "bot", Kind: "turn.skip", Text: "not_mentioned", OK: true})
	time.Sleep(10 * time.Millisecond)
	b.Trace(session.TraceEvent{SessionID: "bot|studio:t1", Agent: "bot", Kind: "turn.start"})

	if !b.HasTrace("bot|telegram:-1001") {
		t.Fatal("expected HasTrace true for traced telegram session")
	}
	tgSnap := b.SessionTraceSnapshot("bot|telegram:-1001")
	if len(tgSnap) != 1 || tgSnap[0].Kind != "turn.skip" || tgSnap[0].Text != "not_mentioned" {
		t.Fatalf("unexpected telegram trace snapshot: %+v", tgSnap)
	}

	sessions := b.Sessions()
	if len(sessions) != 2 {
		t.Fatalf("sessions = %+v, want 2", sessions)
	}
	if sessions[0].Session != "bot|studio:t1" || sessions[1].Channel != "telegram" || sessions[1].Chat != "-1001" {
		t.Fatalf("unexpected session summaries order/fields: %+v", sessions)
	}
}

type fakeJournal struct {
	mu      sync.Mutex
	entries []runtime.JournalEntry
}

func (f *fakeJournal) RecordMessage(_ context.Context, e runtime.JournalEntry) error {
	f.mu.Lock()
	f.entries = append(f.entries, e)
	f.mu.Unlock()
	return nil
}

func (f *fakeJournal) ListMessages(_ context.Context, _ runtime.JournalFilter) ([]runtime.JournalEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]runtime.JournalEntry, len(f.entries))
	copy(out, f.entries)
	return out, nil
}

func (f *fakeJournal) JournalRowCount(_ context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return int64(len(f.entries)), nil
}

func (f *fakeJournal) PruneMessages(_ context.Context, _ time.Time) (int64, error) {
	return 0, nil
}

func TestBrokerSessionTraceForTurnAndLookups(t *testing.T) {
	j := &fakeJournal{}
	b := NewBroker(&fakeRouter{live: true}, j, Config{TraceEvents: 4}, discard())

	sk := "bot|telegram:-1001"
	// Turn t1: start, op.end, untagged error (legacy), then t2 starts & finishes.
	b.Trace(session.TraceEvent{SessionID: sk, Agent: "bot", Turn: "t1", Kind: "turn.start"})
	b.Trace(session.TraceEvent{SessionID: sk, Agent: "bot", Turn: "t1", Kind: "op.end", Op: "llm.chat", OK: true})
	b.Trace(session.TraceEvent{SessionID: sk, Agent: "bot", Kind: "error", Err: "boom"})
	b.Trace(session.TraceEvent{SessionID: sk, Agent: "bot", Turn: "t2", Kind: "turn.start"})
	b.Trace(session.TraceEvent{SessionID: sk, Agent: "bot", Turn: "t2", Kind: "op.end", Op: "shell.run", OK: true})
	b.Trace(session.TraceEvent{SessionID: sk, Agent: "bot", Turn: "t2", Kind: "turn.end"})

	// Ring size is 4, so t1's 2 tagged events + untagged error were evicted (only last 4 remain: error, t2*3? Wait: 6 total, drop 2 => error, t2*3).
	if b.HasTurnTrace(sk, "t1") {
		t.Fatal("expected t1 to be evicted from size-4 ring")
	}
	if !b.HasTurnTrace(sk, "t2") {
		t.Fatal("expected t2 to still be present in ring")
	}
	if got := b.SessionForTurn("t1", ""); got != "" {
		t.Fatalf("SessionForTurn(evicted t1) = %q, want empty", got)
	}
	if got := b.SessionForTurn("t2", ""); got != sk {
		t.Fatalf("SessionForTurn(t2) = %q, want %q", got, sk)
	}
	if got := b.SessionForTurn("t2", "cell:c1/"); got != "" {
		t.Fatalf("SessionForTurn with non-matching prefix = %q, want empty", got)
	}
	if got := b.SessionTraceForTurn(sk, "t1"); len(got) != 0 {
		t.Fatalf("expected evicted t1 trace to be empty, got %+v", got)
	}
	t2Events := b.SessionTraceForTurn(sk, "t2")
	if len(t2Events) != 3 {
		t.Fatalf("t2 events = %+v, want 3", t2Events)
	}
	for _, ev := range t2Events {
		if ev.Turn != "t2" {
			t.Fatalf("unexpected event in t2 trace: %+v", ev)
		}
	}

	// Larger ring: verify multi-turn filtering + enclosed legacy untagged error.
	b2 := NewBroker(&fakeRouter{live: true}, j, Config{TraceEvents: 20}, discard())
	sk2 := "cell:c1/bot|telegram:-1002"
	b2.Trace(session.TraceEvent{SessionID: sk2, Agent: "cell:c1/bot", Turn: "t1", Kind: "turn.start"})
	b2.Trace(session.TraceEvent{SessionID: sk2, Agent: "cell:c1/bot", Turn: "t1", Kind: "op.end", Op: "llm.chat", OK: true})
	b2.Trace(session.TraceEvent{SessionID: sk2, Agent: "cell:c1/bot", Kind: "error", Err: "boom"})
	b2.Trace(session.TraceEvent{SessionID: sk2, Agent: "cell:c1/bot", Turn: "t2", Kind: "turn.start"})
	b2.Trace(session.TraceEvent{SessionID: sk2, Agent: "cell:c1/bot", Turn: "t2", Kind: "op.end", Op: "shell.run", OK: true})
	b2.Trace(session.TraceEvent{SessionID: sk2, Agent: "cell:c1/bot", Turn: "t2", Kind: "turn.end"})

	t1Events := b2.SessionTraceForTurn(sk2, "t1")
	if len(t1Events) != 3 || t1Events[2].Kind != "error" {
		t.Fatalf("t1Events = %+v, want 3 events ending with enclosed error", t1Events)
	}
	if got := b2.SessionForTurn("t1", "cell:c1/"); got != sk2 {
		t.Fatalf("SessionForTurn(t1, cell:c1/) = %q, want %q", got, sk2)
	}

	// Untagged-only ring preserves legacy fallback.
	sk3 := "bot|telegram:-1003"
	b2.Trace(session.TraceEvent{SessionID: sk3, Agent: "bot", Kind: "turn.skip", Text: "not_mentioned", OK: true})
	if !b2.HasTurnTrace(sk3, "any-id") {
		t.Fatal("expected untagged-only ring to report HasTurnTrace true")
	}
	if got := b2.SessionTraceForTurn(sk3, "any-id"); len(got) != 1 || got[0].Kind != "turn.skip" {
		t.Fatalf("untagged fallback = %+v", got)
	}

	// journalInbound records canonical session key: agent|studio:<thread>.
	b2.journalInbound(context.Background(), "cell:c1/bot", "th-9", "", session.Message{
		ID:      "m-9",
		Channel: ChannelName,
		From:    "studio:operator",
		Type:    "user",
		Text:    "hi",
		Ts:      100,
	})
	if len(j.entries) != 1 || j.entries[0].SessionID != "cell:c1/bot|studio:th-9" {
		t.Fatalf("journalInbound SessionID = %+v, want cell:c1/bot|studio:th-9", j.entries)
	}
}

func TestBrokerSubscribeStreamAndRecentTraceEvents(t *testing.T) {
	b := NewBroker(&fakeRouter{live: true}, &fakeJournal{}, Config{TraceEvents: 20}, discard())
	t0 := time.Unix(1700000000, 0).UTC()

	// Seed history across two agents.
	b.Trace(session.TraceEvent{SessionID: "a|studio:t1", Agent: "a", Kind: "turn.start", Ts: t0})
	b.Trace(session.TraceEvent{SessionID: "b|telegram:1", Agent: "b", Kind: "op.end", Op: "llm.chat", OK: true, Ts: t0.Add(time.Second)})
	b.Trace(session.TraceEvent{SessionID: "a|studio:t1", Agent: "a", Kind: "op.end", Op: "shell.run", OK: true, Ts: t0.Add(2 * time.Second)})

	recentA := b.RecentTraceEvents(func(ev session.TraceEvent) bool { return ev.Agent == "a" }, 10)
	if len(recentA) != 2 || recentA[0].Kind != "turn.start" || recentA[1].Op != "shell.run" {
		t.Fatalf("RecentTraceEvents(a) = %+v", recentA)
	}
	recentCapped := b.RecentTraceEvents(nil, 2)
	if len(recentCapped) != 2 || recentCapped[0].Agent != "b" || recentCapped[1].Op != "shell.run" {
		t.Fatalf("RecentTraceEvents(limit=2) = %+v", recentCapped)
	}

	ch, unsub := b.SubscribeStream(func(ev session.TraceEvent) bool { return ev.Agent == "a" })
	defer unsub()

	b.Trace(session.TraceEvent{SessionID: "b|telegram:1", Agent: "b", Kind: "turn.end", Ts: t0.Add(3 * time.Second)})
	b.Trace(session.TraceEvent{SessionID: "a|studio:t2", Agent: "a", Kind: "op.start", Op: "llm.chat", Target: "gpt-4o", Ts: t0.Add(4 * time.Second)})

	select {
	case ev := <-ch:
		if ev.Agent != "a" || ev.Op != "llm.chat" || ev.Target != "gpt-4o" {
			t.Fatalf("unexpected streamed event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for streamed event")
	}

	// Idempotent unsubscribe and non-blocking when channel is full.
	chFull, unsubFull := b.SubscribeStream(nil)
	for i := 0; i < 300; i++ {
		b.Trace(session.TraceEvent{SessionID: "a|studio:t2", Agent: "a", Kind: "op.end", Op: "store.get", OK: true, Ts: t0.Add(time.Duration(i) * time.Millisecond)})
	}
	unsubFull()
	unsubFull()
	_ = chFull
}

func TestTraceDetailsAreLocalAndPerTurn(t *testing.T) {
	on, off := true, false
	for _, setting := range []*bool{nil, &off, &on} {
		local := setting != nil
		r := &fakeRouter{live: true}
		b := NewBroker(r, nil, Config{LocalTraceDetails: setting, MetadataOnly: true, ChatTimeout: time.Second}, discard())
		if b.LocalTraceDetails() != local || b.TraceDetailsDefault() != (setting == &on) {
			t.Fatal("incorrect broker default")
		}
		for _, request := range []*bool{nil, &on, &off, nil} {
			r.onDeliver = func(agent, key string, msg session.Message) {
				if !local && msg.TraceDetails != nil || local && msg.TraceDetails != request {
					t.Fatalf("local=%v request=%v got details=%v", local, request, msg.TraceDetails)
				}
				raw, err := json.Marshal(msg)
				if err != nil || strings.Contains(strings.ToLower(string(raw)), "tracedetails") || strings.Contains(string(raw), "trace_details") {
					t.Fatal("trace control crossed message wire")
				}
				b.Trace(session.TraceEvent{SessionID: agent + "|" + key, Kind: "turn.start", Turn: msg.ID})
				b.Trace(session.TraceEvent{SessionID: agent + "|" + key, Kind: "turn.end", Turn: msg.ID})
			}
			res, err := b.Chat(t.Context(), ChatRequest{Agent: "echo", Thread: "t1", Text: "hi", TraceDetails: request}, func(ChatEvent) {})
			if err != nil || res.TimedOut {
				t.Fatalf("chat %v %v", res, err)
			}
		}
		ev := session.TraceEvent{SessionID: "echo|studio:t2", Kind: "op.start", Capture: "payloads", Text: "exporter only"}
		b.Trace(ev)
		ev.Capture, ev.Text = "details", "local turn"
		b.Trace(ev)
		b.HandleRemoteTrace(ev)
		events := b.TraceSnapshot("echo", "t2")
		if len(events) != 3 || events[0].Text != "" || events[0].Capture != "off" || (events[1].Text != "") != local || events[2].Text != "" {
			t.Fatalf("local=%v got %+v", local, events)
		}
	}
}
