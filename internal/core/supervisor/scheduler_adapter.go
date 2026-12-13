package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/sandclave/sandclave/internal/core/scheduler"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/sessionhub"
)

// timerFireSeq numbers timer fires within this process. The clock alone does
// not make a fire id unique: Windows reads time in 100ns steps and macOS in
// microseconds, so two fires in quick succession can share a timestamp.
var timerFireSeq atomic.Uint64

// schedulerAdapter adapts the scheduler.Service to the session.SchedulerService
// interface. Timer fires are delivered as core-stamped timer messages into the
// owning session's mailbox.
type schedulerAdapter struct {
	svc *scheduler.Service
	sup *Supervisor
	log *slog.Logger
}

func newSchedulerAdapter(svc *scheduler.Service, sup *Supervisor, log *slog.Logger) *schedulerAdapter {
	a := &schedulerAdapter{svc: svc, sup: sup, log: log}
	svc.SetDurableDeliver(func(owner string, id scheduler.TimerID, scopeJSON string) {
		var scope session.SchedulerScope
		if scopeJSON != "" && scopeJSON != "{}" {
			_ = json.Unmarshal([]byte(scopeJSON), &scope)
		}
		a.deliver(owner, id, scope)
	})
	return a
}

func (a *schedulerAdapter) deliver(owner string, timerID scheduler.TimerID, scope session.SchedulerScope) {
	principal := scope.Principal
	if principal == "" {
		principal = "system:scheduler"
	}
	msg := session.Message{
		// One id per fire, not per timer. The inbox deduplicates on
		// (session, origin|id), so a repeated id would make a tick look like a
		// retry and silently drop it. The counter makes ids unique within the
		// process whatever the clock's resolution; the timestamp keeps them
		// unique across restarts, when the counter starts again.
		ID:   fmt.Sprintf("timer:%s:%s:%d.%d", owner, timerID, time.Now().UnixNano(), timerFireSeq.Add(1)),
		Type: "timer",
		From: "system:scheduler",
		Ts:   time.Now().Unix(),
		Payload: map[string]any{
			"timer_id": string(timerID),
		},
		// Kind "timer" is deliberately NOT a maintenance provenance. A timer
		// scheduled by a tenant turn must run as that tenant, not with the
		// all-scope access engine triggers have. It carries the tenant and
		// membership captured when it was registered.
		Provenance: &session.Provenance{
			Kind:           "timer",
			Principal:      principal,
			UserUUID:       scope.UserUUID,
			MembershipUUID: scope.MembershipUUID,
		},
	}
	a.sup.mu.Lock()
	actor, ok := a.sup.sessions[owner]
	a.sup.mu.Unlock()
	if !ok {
		if a.svc.IsDurable() {
			agent, key, valid := sessionhub.SplitSessionKey(owner)
			if !valid {
				a.log.Warn("timer has malformed owner; dropping tick", "owner", owner, "timer", string(timerID))
				return
			}
			if err := a.sup.Deliver(agent, key, msg); err != nil {
				a.log.Warn("durable timer wake failed", "session", owner, "timer", string(timerID), "err", err)
			}
		}
		return
	}
	// With a hub installed, a timer tick is traffic like any other: it must go
	// to whichever instance owns the session. Writing straight to the local
	// mailbox is how a stalled instance kept running a session whose lease a
	// peer had already taken — two copies of one conversation.
	if a.sup.hub != nil {
		agent, key, ok := sessionhub.SplitSessionKey(owner)
		if !ok {
			a.log.Warn("timer has malformed owner; dropping tick", "owner", owner, "timer", string(timerID))
			return
		}
		ctx := a.sup.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		if err := a.sup.hub.Route(ctx, agent, key, msg); err != nil {
			a.log.Warn("timer tick could not be routed; dropping it", "session", owner, "timer", string(timerID), "err", err)
		}
		return
	}
	select {
	case actor.Mailbox <- msg:
	default:
		a.log.Warn("timer mailbox full; dropping tick", "session", owner)
	}
}

func (a *schedulerAdapter) Every(owner string, intervalSec float64) (string, error) {
	return a.EveryScoped(owner, intervalSec, session.SchedulerScope{})
}

func encodeSchedulerScope(scope session.SchedulerScope) string {
	b, _ := json.Marshal(scope)
	return string(b)
}

func (a *schedulerAdapter) EveryScoped(owner string, intervalSec float64, scope session.SchedulerScope) (string, error) {
	deliver := func(owner string, id scheduler.TimerID) { a.deliver(owner, id, scope) }
	id, err := a.svc.EveryWithScope(owner, time.Duration(intervalSec*float64(time.Second)), encodeSchedulerScope(scope), deliver)
	if err != nil {
		return "", err
	}
	return string(id), nil
}

func (a *schedulerAdapter) After(owner string, delaySec float64) (string, error) {
	return a.AfterScoped(owner, delaySec, session.SchedulerScope{})
}

func (a *schedulerAdapter) AfterScoped(owner string, delaySec float64, scope session.SchedulerScope) (string, error) {
	deliver := func(owner string, id scheduler.TimerID) { a.deliver(owner, id, scope) }
	id, err := a.svc.AfterWithScope(owner, time.Duration(delaySec*float64(time.Second)), encodeSchedulerScope(scope), deliver)
	if err != nil {
		return "", err
	}
	return string(id), nil
}

func (a *schedulerAdapter) Cron(owner string, expr string) (string, error) {
	return a.CronScoped(owner, expr, session.SchedulerScope{})
}

func (a *schedulerAdapter) CronScoped(owner string, expr string, scope session.SchedulerScope) (string, error) {
	deliver := func(owner string, id scheduler.TimerID) { a.deliver(owner, id, scope) }
	id, err := a.svc.CronWithScope(owner, expr, encodeSchedulerScope(scope), deliver)
	if err != nil {
		return "", err
	}
	return string(id), nil
}

func (a *schedulerAdapter) Cancel(owner string, timerID string) error {
	return a.svc.CancelOwned(owner, scheduler.TimerID(timerID))
}

// CancelOwner cancels all timers owned by a session. Called by the lifecycle
// cleanup when a session permanently exits.
func (a *schedulerAdapter) CancelOwner(owner string) {
	a.svc.CancelOwner(owner)
}

// CancelOwnerOnUnload cancels only non-durable local timers when unloading an
// actor or handing off a session lease, leaving durable DB timers active.
func (a *schedulerAdapter) CancelOwnerOnUnload(owner string) {
	a.svc.CancelOwnerOnUnload(owner)
}

// OwnerPending reports how many live timers one session owns (idle unload).
func (a *schedulerAdapter) OwnerPending(owner string) int {
	return a.svc.OwnerPending(owner)
}

// Ensure the adapter satisfies both interfaces.
var _ session.SchedulerService = (*schedulerAdapter)(nil)
var _ session.ScopedSchedulerService = (*schedulerAdapter)(nil)
