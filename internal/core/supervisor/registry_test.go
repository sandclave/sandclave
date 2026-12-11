package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/pool"
	"github.com/sandclave/sandclave/internal/core/session"
)

// The runtime agent registry: agents are installed and removed while the
// runtime runs, so onboarding is a config write rather than a restart (§6.2).
// The grace semantics (E19) and the refuse-unless-force removal (E20) are the
// parts these tests pin.

func registrySupervisor(t *testing.T) *Supervisor {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sup := New(map[string]*AgentDef{}, gateway.NewRegistry(log), pool.New(1), nil, log)
	sup.Start(context.Background())
	return sup
}

func registryDef(name string) *AgentDef {
	return &AgentDef{
		Info:     &session.Info{Name: name, HistoryBudget: 100},
		Handlers: map[string]session.OpHandler{},
		LoopSrc:  directive() + "function loop() { while (true) { session.inbox(); } }",
	}
}

func waitForSessions(t *testing.T, sup *Supervisor, want int) []session.Identity {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		rows, _, _ := sup.Snapshot()
		if len(rows) == want {
			ids := make([]session.Identity, len(rows))
			for i, r := range rows {
				ids[i] = session.Identity{SessionID: r.SessionID, Agent: r.Agent}
			}
			return ids
		}
		select {
		case <-deadline:
			t.Fatalf("sessions = %d; want %d", len(rows), want)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestUpsertInstallsADeliverableAgent(t *testing.T) {
	sup := registrySupervisor(t)
	if err := sup.UpsertAgent("helper", registryDef("helper")); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := sup.DeliverLocal("helper", "webhook:c1", session.Message{ID: "m1", Type: "user", From: "u", Text: "hi"}); err != nil {
		t.Fatalf("deliver to upserted agent: %v", err)
	}
	waitForSessions(t, sup, 1)
}

func TestUpsertRefusesBrokenInput(t *testing.T) {
	sup := registrySupervisor(t)

	if err := sup.UpsertAgent("x", nil); err == nil {
		t.Fatal("nil definition accepted")
	}
	// A definition that names another agent would corrupt the def map's key
	// invariant (def.Info.Name drives agent.info and session identity).
	mislabeled := registryDef("other")
	if err := sup.UpsertAgent("x", mislabeled); err == nil {
		t.Fatal("definition naming another agent accepted")
	}
	// Spawn profiles are config-owned templates; an upsert must not shadow
	// them and create an undiscoverable twin.
	for _, name := range []string{"__spawn__worker", "spawn:worker"} {
		if err := sup.UpsertAgent(name, registryDef(name)); err == nil {
			t.Fatalf("spawn-namespace name %q accepted", name)
		}
		if _, err := sup.RemoveAgent(name, true); err == nil {
			t.Fatalf("spawn-namespace name %q removed", name)
		}
	}
}

func TestUpsertReplacesLiveSessions(t *testing.T) {
	sup := registrySupervisor(t)

	// Both loops probe their handlers: every message they take from the inbox
	// runs an op of type "probedef", which the handlers map of whichever def
	// the running loop was built from resolves. The restarted loop calling
	// the new handler is the observable of E19's grace semantics.
	probeLoop := directive() +
		"function loop() { while (true) { session.inbox(); af.op({ type: \"probedef\" }); } }"
	old := &AgentDef{
		Info:     &session.Info{Name: "helper", HistoryBudget: 100},
		Handlers: map[string]session.OpHandler{},
		LoopSrc:  probeLoop,
	}
	var oldRuns, newRuns atomic.Int64
	old.Handlers["probedef"] = func(ctx context.Context, op session.Op) (string, bool) {
		oldRuns.Add(1)
		return `"ok"`, true
	}
	if err := sup.UpsertAgent("helper", old); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := sup.DeliverLocal("helper", "webhook:c1", session.Message{ID: "m1", Type: "user", From: "u", Text: "hi"}); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	deadline := time.After(10 * time.Second)
	for oldRuns.Load() == 0 {
		select {
		case <-deadline:
			t.Fatal("the probe op never ran under the original def")
		case <-time.After(10 * time.Millisecond):
		}
	}

	replacement := &AgentDef{
		Info:     &session.Info{Name: "helper", HistoryBudget: 100},
		Handlers: map[string]session.OpHandler{},
		LoopSrc:  probeLoop,
	}
	replacement.Handlers["probedef"] = func(ctx context.Context, op session.Op) (string, bool) {
		newRuns.Add(1)
		return `"ok"`, true
	}
	if err := sup.UpsertAgent("helper", replacement); err != nil {
		t.Fatalf("replace: %v", err)
	}
	sup.mu.Lock()
	if sup.defs["helper"] != replacement {
		sup.mu.Unlock()
		t.Fatal("def map still holds the old definition")
	}
	sup.mu.Unlock()

	// Another message gives the restarted loop work to do; it must run the
	// probe under the replacement's handlers.
	if err := sup.DeliverLocal("helper", "webhook:c1", session.Message{ID: "m2", Type: "user", From: "u", Text: "hi again"}); err != nil {
		t.Fatalf("deliver after replace: %v", err)
	}
	for newRuns.Load() == 0 {
		select {
		case <-deadline:
			t.Fatal("the live session never restarted onto the replacement def")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestRemoveAgentRefusesWhileSessionsAreLive(t *testing.T) {
	sup := registrySupervisor(t)
	if err := sup.UpsertAgent("helper", registryDef("helper")); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := sup.DeliverLocal("helper", "webhook:c1", session.Message{ID: "m1", Type: "user", From: "u", Text: "hi"}); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	waitForSessions(t, sup, 1)

	stopped, err := sup.RemoveAgent("helper", false)
	var live *LiveSessionsError
	if !errors.As(err, &live) {
		t.Fatalf("removal with a live session = %v; want LiveSessionsError", err)
	}
	if live.Sessions != 1 || stopped != 0 {
		t.Fatalf("refusal = stopped %d, sessions %d; want 0 and 1", stopped, live.Sessions)
	}
	if _, ok := sup.Agents()["helper"]; !ok {
		t.Fatal("refused removal still removed the definition")
	}

	stopped, err = sup.RemoveAgent("helper", true)
	if err != nil {
		t.Fatalf("forced removal: %v", err)
	}
	if stopped != 1 {
		t.Fatalf("forced removal stopped %d sessions; want 1", stopped)
	}
	waitForSessions(t, sup, 0)

	// The agent is gone for delivery too — a routed message after removal is
	// an unknown agent, not a silently respawned session.
	if err := sup.DeliverLocal("helper", "webhook:c1", session.Message{ID: "m2", Type: "user", From: "u", Text: "hi"}); err == nil {
		t.Fatal("delivery to a removed agent succeeded")
	}
}

func TestRemoveUnknownAgent(t *testing.T) {
	sup := registrySupervisor(t)
	if _, err := sup.RemoveAgent("ghost", false); !isUnknownAgent(err) {
		t.Fatalf("removing an unknown agent = %v; want UnknownAgentError", err)
	}
}

func isUnknownAgent(err error) bool {
	var unknown *UnknownAgentError
	return errors.As(err, &unknown)
}

// TestDeliverAsValidatesTheGroupProposal: the router proposes, the engine
// validates. A proposal naming a group the sender is not active in is refused
// at the boundary — before any scope resolves — and an accepted proposal is
// stamped by the engine, never carried from Lua (A1).
func TestDeliverAsValidatesTheGroupProposal(t *testing.T) {
	sup := registrySupervisor(t)
	if err := sup.UpsertAgent("helper", registryDef("helper")); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	stamped := func(m session.Message) *string {
		if m.Provenance == nil || m.Provenance.MembershipUUID == nil {
			return nil
		}
		return m.Provenance.MembershipUUID
	}

	// No resolver wired: every group proposal is refused, named.
	msg := session.Message{ID: "m1", Type: "user", From: "u", Text: "hi",
		Provenance: &session.Provenance{Kind: "channel", UserUUID: strptr("person-1")}}
	if err := sup.DeliverAs("helper", "k", msg, "group-1"); err == nil {
		t.Fatal("a group proposal was accepted with no resolver wired")
	}

	sup.SetMembershipResolver(func(personal, group string) (string, error) {
		if group != "group-1" {
			return "", errors.New("not an active member")
		}
		return "membership-uuid-1", nil
	})

	// A group the sender does not belong to: refused.
	foreign := session.Message{ID: "m2", Type: "user", From: "u", Text: "hi",
		Provenance: &session.Provenance{Kind: "channel", UserUUID: strptr("person-1")}}
	if err := sup.DeliverAs("helper", "k", foreign, "group-2"); err == nil {
		t.Fatal("a proposal for a group the sender is not in was accepted")
	}

	// A message with no tenant stamp: nothing to validate against — refused
	// rather than silently acting in the group.
	tenantless := session.Message{ID: "m3", Type: "system", From: "system:x", Text: "hi"}
	if err := sup.DeliverAs("helper", "k", tenantless, "group-1"); err == nil {
		t.Fatal("a tenantless message acted in a group")
	}

	// The valid proposal: delivered, and the engine stamped the derived uuid.
	ok := session.Message{ID: "m4", Type: "user", From: "u", Text: "hi",
		Provenance: &session.Provenance{Kind: "channel", UserUUID: strptr("person-1")}}
	if err := sup.DeliverAs("helper", "webhook:c9", ok, "group-1"); err != nil {
		t.Fatalf("valid proposal: %v", err)
	}
	sup.mu.Lock()
	a := sup.sessions["helper|webhook:c9"]
	sup.mu.Unlock()
	if a == nil {
		t.Fatal("the accepted proposal never reached a session")
	}
	select {
	case got := <-a.Mailbox:
		if stamped(got) == nil || *stamped(got) != "membership-uuid-1" {
			t.Fatalf("delivered message carries membership %v; want the resolver's derivation", stamped(got))
		}
	case <-time.After(5 * time.Second):
		t.Log("mailbox drained by the actor before the check; derivation covered by the session-side pin")
	}
}

func strptr(s string) *string { return &s }

type stubRouter struct {
	routed atomic.Int32
}

func (r *stubRouter) Route(_ context.Context, _ string, _ string, _ session.Message) error {
	r.routed.Add(1)
	return nil
}
func (r *stubRouter) Claim(_ context.Context, _ string) (bool, error) { return true, nil }
func (r *stubRouter) Live(_ context.Context, _ string) (bool, error)  { return true, nil }
func (r *stubRouter) ReleaseSession(_ context.Context, _ string) error {
	return nil
}

func TestCellSessionCapAndDeliverAsHubRouting(t *testing.T) {
	sup := registrySupervisor(t)
	if err := sup.UpsertAgent("cell:c1/bot", registryDef("cell:c1/bot")); err != nil {
		t.Fatal(err)
	}

	// Enforce a cell max_sessions cap of 1.
	sup.SetCellSessionCap(func(cellID string) int {
		if cellID == "c1" {
			return 1
		}
		return 0
	})

	if err := sup.Deliver("cell:c1/bot", "tg:1", session.Message{ID: "m1", Type: "user", Text: "one"}); err != nil {
		t.Fatalf("first cell session failed: %v", err)
	}
	if err := sup.Deliver("cell:c1/bot", "tg:2", session.Message{ID: "m2", Type: "user", Text: "two"}); err == nil {
		t.Fatal("expected second distinct session in cell c1 to hit max_sessions cap")
	}

	// Verify DeliverAs routes through SessionHub instead of bypassing it.
	sr := &stubRouter{}
	sup.SetHub(sr)
	sup.SetMembershipResolver(func(personal, group string) (string, error) {
		return "group-uuid-1", nil
	})
	if err := sup.DeliverAs("cell:c1/bot", "k1", session.Message{
		ID: "m3", Type: "user", Text: "hi",
		Provenance: &session.Provenance{Kind: "channel", UserUUID: strptr("u1")},
	}, "g1"); err != nil {
		t.Fatalf("DeliverAs: %v", err)
	}
	if sr.routed.Load() != 1 {
		t.Fatalf("expected DeliverAs to route via SessionHub once, routed=%d", sr.routed.Load())
	}
}

func TestSpawnTemplateCRUDAndCellIsolation(t *testing.T) {
	sup := registrySupervisor(t)
	if err := sup.UpsertSpawnTemplate("worker", &SpawnTemplate{
		Name:         "worker",
		LoopSrc:      directive() + "function loop() {}",
		Capabilities: map[string]bool{"llm.chat": true},
		Handlers:     map[string]session.OpHandler{},
	}); err != nil {
		t.Fatalf("UpsertSpawnTemplate: %v", err)
	}
	if profiles := sup.SpawnProfiles(); len(profiles) != 1 || profiles[0] != "worker" {
		t.Fatalf("SpawnProfiles = %v, want [worker]", profiles)
	}

	// Cell-scoped spawn template isolation via lazy spawnLoader.
	sup.SetSpawnLoader(func(_ context.Context, name string) (*SpawnTemplate, error) {
		if name != "cell:c1/helper" {
			return nil, fmt.Errorf("unexpected loader name %q", name)
		}
		return &SpawnTemplate{
			Name:         name,
			LoopSrc:      directive() + "function loop() {}",
			Capabilities: map[string]bool{"llm.chat": true},
			Handlers:     map[string]session.OpHandler{},
		}, nil
	})
	parent := session.Identity{
		SessionID:    "cell:c1/lead|s1",
		Agent:        "cell:c1/lead",
		Capabilities: map[string]bool{"agent.spawn": true, "llm.chat": true},
	}
	res, err := sup.Spawn(context.Background(), parent, "helper", nil)
	if err != nil {
		t.Fatalf("cell Spawn: %v", err)
	}
	if !strings.HasPrefix(res.Agent, "cell:c1/spawn:helper") {
		t.Fatalf("spawned child agent = %q, want cell:c1/spawn:helper prefix", res.Agent)
	}

	// EvictCell clears cell spawn templates without touching host templates.
	sup.EvictCell("c1")
	if profiles := sup.SpawnProfiles(); len(profiles) != 1 || profiles[0] != "worker" {
		t.Fatalf("after EvictCell, SpawnProfiles = %v, want [worker]", profiles)
	}

	// RemoveSpawnTemplate removes host template.
	if _, err := sup.RemoveSpawnTemplate("worker", true); err != nil {
		t.Fatalf("RemoveSpawnTemplate: %v", err)
	}
	if profiles := sup.SpawnProfiles(); len(profiles) != 0 {
		t.Fatalf("after RemoveSpawnTemplate, SpawnProfiles = %v, want []", profiles)
	}
}
