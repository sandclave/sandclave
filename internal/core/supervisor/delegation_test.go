package supervisor

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/pool"
	"github.com/sandclave/sandclave/internal/core/session"
)

type captureDriver struct {
	name string
	mu   sync.Mutex
	out  chan string
}

func (d *captureDriver) Name() string { return d.name }
func (d *captureDriver) Deliver(_ string, text string, _ []media.Part) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.out <- text
	return nil
}

func newDelegationSupervisor(t *testing.T, defs map[string]*AgentDef) (*Supervisor, chan string) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	gw := gateway.NewRegistry(log)
	out := make(chan string, 16)
	gw.Register(&captureDriver{name: "test", out: out})
	sup := New(defs, gw, pool.New(4), nil, log)
	ctx, cancel := context.WithCancel(context.Background())
	sup.Start(ctx)
	t.Cleanup(func() {
		cancel()
		waitCtx, waitCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer waitCancel()
		sup.Wait(waitCtx)
	})
	return sup, out
}

func TestDelegationEndToEnd(t *testing.T) {
	// 1. Success: lead -> agent.request("agent:worker") -> worker validates request_id & payload.text -> agent.reply -> lead sends result.
	leadLoop := directive() + `
function loop(): void {
  while (true) {
    const msg = session.inbox();
    if (msg.type !== "user" || !msg.text) {
      session.skip("expected_user_text");
      continue;
    }
    try {
      const reply = agent.request("agent:worker", { text: msg.text }, 3);
      const out = typeof reply.payload?.text === "string" ? reply.payload.text : "invalid_reply";
      session.send(out);
    } catch (err) {
      session.send("err:" + (err instanceof Error ? err.message : String(err)));
    }
  }
}
`
	workerLoop := directive() + `
function loop(): void {
  while (true) {
    const msg = session.inbox();
    if (msg.type !== "agent") {
      session.skip("expected_agent_msg");
      continue;
    }
    const reqId = msg.provenance?.request_id;
    const text = msg.payload?.text;
    if (typeof reqId !== "string" || !reqId) {
      session.skip("missing_request_id");
      continue;
    }
    if (typeof text !== "string" || !text) {
      agent.reply(reqId, { error: "expected_text" });
      continue;
    }
    agent.reply(reqId, { text: "pong: " + text });
  }
}
`
	sup, out := newDelegationSupervisor(t, map[string]*AgentDef{
		"lead": {
			Info:         &session.Info{Name: "lead", HistoryBudget: 100},
			CanContact:   map[string]bool{"worker": true},
			Capabilities: map[string]bool{"agent.request": true, "agent.send": true},
			Handlers:     map[string]session.OpHandler{},
			LoopSrc:      leadLoop,
		},
		"worker": {
			Info:         &session.Info{Name: "worker", HistoryBudget: 100},
			Capabilities: map[string]bool{},
			Handlers:     map[string]session.OpHandler{},
			LoopSrc:      workerLoop,
		},
	})

	if err := sup.Deliver("lead", "k1", session.Message{
		ID:      "u1",
		Type:    "user",
		From:    "user:alice",
		Channel: "test",
		ReplyTo: "r1",
		Text:    "ping",
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-out:
		if got != "pong: ping" {
			t.Fatalf("got %q, want %q", got, "pong: ping")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for delegated reply")
	}

	// 2. Missing request_id (via agent.send): worker skips cleanly and stays alive for subsequent request.
	if err := sup.Send(context.Background(), session.Identity{
		SessionID:    "lead|k1",
		Agent:        "lead",
		CanContact:   map[string]bool{"worker": true},
		Capabilities: map[string]bool{"agent.send": true},
	}, "agent:worker", map[string]any{"text": "fire-and-forget"}); err != nil {
		t.Fatal(err)
	}
	if err := sup.Deliver("lead", "k1", session.Message{
		ID:      "u2",
		Type:    "user",
		From:    "user:alice",
		Channel: "test",
		ReplyTo: "r2",
		Text:    "after-skip",
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-out:
		if got != "pong: after-skip" {
			t.Fatalf("after skip got %q, want %q", got, "pong: after-skip")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for reply after skipped agent.send")
	}
}

func TestDelegationTimeoutAndUnauthorizedContact(t *testing.T) {
	// 3. Timeout: stalling worker causes agent.request to fail cleanly on timeout.
	leadTimeoutLoop := directive() + `
function loop(): void {
  while (true) {
    const msg = session.inbox();
    try {
      agent.request("agent:staller", { text: msg.text || "" }, 0.1);
      session.send("unexpected_ok");
    } catch (err) {
      session.send("timeout_err:" + (err instanceof Error ? err.message : String(err)));
    }
  }
}
`
	stallerLoop := directive() + `
function loop(): void {
  while (true) {
    session.inbox();
    // Deliberately never calls agent.reply(...)
  }
}
`
	// 4. Unauthorized contact: lead without can_contact["secret"] fails cleanly.
	leadUnauthLoop := directive() + `
function loop(): void {
  while (true) {
    const msg = session.inbox();
    try {
      agent.request("agent:secret", { text: msg.text || "" }, 1);
      session.send("unexpected_ok");
    } catch (err) {
      session.send("unauth_err:" + (err instanceof Error ? err.message : String(err)));
    }
  }
}
`
	sup, out := newDelegationSupervisor(t, map[string]*AgentDef{
		"lead_timeout": {
			Info:         &session.Info{Name: "lead_timeout", HistoryBudget: 100},
			CanContact:   map[string]bool{"staller": true},
			Capabilities: map[string]bool{"agent.request": true},
			Handlers:     map[string]session.OpHandler{},
			LoopSrc:      leadTimeoutLoop,
		},
		"staller": {
			Info:     &session.Info{Name: "staller", HistoryBudget: 100},
			Handlers: map[string]session.OpHandler{},
			LoopSrc:  stallerLoop,
		},
		"lead_unauth": {
			Info:         &session.Info{Name: "lead_unauth", HistoryBudget: 100},
			CanContact:   map[string]bool{}, // no secret
			Capabilities: map[string]bool{"agent.request": true},
			Handlers:     map[string]session.OpHandler{},
			LoopSrc:      leadUnauthLoop,
		},
		"secret": {
			Info:     &session.Info{Name: "secret", HistoryBudget: 100},
			Handlers: map[string]session.OpHandler{},
			LoopSrc:  stallerLoop,
		},
	})

	if err := sup.Deliver("lead_timeout", "k1", session.Message{
		ID: "t1", Type: "user", From: "user:u", Channel: "test", ReplyTo: "r1", Text: "go",
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-out:
		if !strings.HasPrefix(got, "timeout_err:") {
			t.Fatalf("expected timeout_err, got %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for timeout_err")
	}

	if err := sup.Deliver("lead_unauth", "k1", session.Message{
		ID: "u1", Type: "user", From: "user:u", Channel: "test", ReplyTo: "r2", Text: "go",
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-out:
		if !strings.HasPrefix(got, "unauth_err:") {
			t.Fatalf("expected unauth_err, got %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for unauth_err")
	}
}
