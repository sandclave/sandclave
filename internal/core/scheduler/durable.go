package scheduler

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/sandclave/sandclave/internal/core/storedb"
)

const defaultDurablePoll = 100 * time.Millisecond

var durableDDL = []string{
	`CREATE TABLE IF NOT EXISTS scheduled_timers (
		id            TEXT PRIMARY KEY,
		owner         TEXT NOT NULL,
		kind          TEXT NOT NULL,
		spec          TEXT NOT NULL DEFAULT '',
		interval_ms   BIGINT NOT NULL DEFAULT 0,
		scope_json    TEXT NOT NULL DEFAULT '{}',
		next_fire_ms  BIGINT NOT NULL,
		lease_owner   TEXT NOT NULL DEFAULT '',
		lease_until_ms BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_scheduled_timers_due ON scheduled_timers(next_fire_ms)`,
	`CREATE INDEX IF NOT EXISTS idx_scheduled_timers_owner ON scheduled_timers(owner)`,
}

// SetStore enables durable SQL-backed persistence and distributed firing for
// after/every/cron timers via storedb. ctx controls the background poll loop.
func (s *Service) SetStore(ctx context.Context, target, instanceOwner string) error {
	db, err := storedb.Open(target)
	if err != nil {
		return fmt.Errorf("scheduler store: %w", err)
	}
	ddlCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, stmt := range durableDDL {
		if err := db.ExecDDL(ddlCtx, stmt); err != nil {
			_ = db.Close()
			return fmt.Errorf("scheduler schema: %w", err)
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	loopCtx, loopCancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.db = db
	s.instanceOwner = instanceOwner
	if s.pollInterval <= 0 {
		s.pollInterval = defaultDurablePoll
	}
	pollEvery := s.pollInterval
	if s.stopPoll != nil {
		s.stopPoll()
	}
	s.stopPoll = loopCancel
	s.mu.Unlock()

	go s.pollLoop(loopCtx, pollEvery)
	return nil
}

// SetPollInterval overrides the durable timer poll cadence (for tests).
func (s *Service) SetPollInterval(d time.Duration) {
	s.mu.Lock()
	s.pollInterval = d
	s.mu.Unlock()
}

// Close stops durable polling and closes the database pool if open.
func (s *Service) Close() error {
	s.mu.Lock()
	cancel := s.stopPoll
	db := s.db
	s.stopPoll = nil
	s.db = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if db != nil {
		return db.Close()
	}
	return nil
}

// IsDurable reports whether timers are backed by a persistent store.
func (s *Service) IsDurable() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db != nil
}

// SetDurableDeliver sets the fire callback used for durable DB timers (e.g. from supervisor).
func (s *Service) SetDurableDeliver(fn func(owner string, id TimerID, scopeJSON string)) {
	s.mu.Lock()
	s.durableDeliver = fn
	s.mu.Unlock()
}

func (s *Service) insertDurableTimer(owner, kind, spec string, interval time.Duration, nextFire time.Time, scopeJSON string) (TimerID, error) {
	if owner == "" {
		return "", fmt.Errorf("scheduler: owner is required")
	}
	if scopeJSON == "" {
		scopeJSON = "{}"
	}
	id := TimerID("timer-" + uuid.NewString())
	s.mu.Lock()
	db := s.db
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := db.Exec(ctx, `
 INSERT INTO scheduled_timers (id, owner, kind, spec, interval_ms, scope_json, next_fire_ms, lease_owner, lease_until_ms)
		SELECT ?, ?, ?, ?, ?, ?, ?, '', 0 WHERE (SELECT COUNT(*) FROM scheduled_timers WHERE owner=?) < 256`,
		string(id), owner, kind, spec, interval.Milliseconds(), scopeJSON, nextFire.UnixMilli(), owner)
	if err != nil {
		return "", fmt.Errorf("scheduler persist %s: %w", kind, err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", fmt.Errorf("scheduler: owner timer limit reached")
	}
	s.log.Debug("durable timer registered", "id", id, "owner", owner, "kind", kind)
	return id, nil
}

func (s *Service) pollLoop(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.tickDurable(ctx)
		}
	}
}

func (s *Service) tickDurable(ctx context.Context) {
	s.mu.Lock()
	db := s.db
	deliver := s.durableDeliver
	ownerName := s.instanceOwner
	s.mu.Unlock()
	if db == nil || deliver == nil {
		return
	}
	now := time.Now()
	nowMS := now.UnixMilli()
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := db.Query(qctx, `
		SELECT id, owner, kind, spec, interval_ms, scope_json, next_fire_ms
		FROM scheduled_timers
		WHERE next_fire_ms <= ?
		ORDER BY next_fire_ms ASC LIMIT 32`, nowMS)
	if err != nil {
		return
	}
	type dueTimer struct {
		id         string
		owner      string
		kind       string
		spec       string
		intervalMS int64
		scopeJSON  string
		fireMS     int64
	}
	var due []dueTimer
	for rows.Next() {
		var r dueTimer
		if err := rows.Scan(&r.id, &r.owner, &r.kind, &r.spec, &r.intervalMS, &r.scopeJSON, &r.fireMS); err == nil {
			due = append(due, r)
		}
	}
	rows.Close()

	for _, r := range due {
		var claimed bool
		switch r.kind {
		case "after":
			res, err := db.Exec(qctx, `DELETE FROM scheduled_timers WHERE id = ? AND next_fire_ms = ?`, r.id, r.fireMS)
			if err == nil {
				if n, _ := res.RowsAffected(); n == 1 {
					claimed = true
				}
			}
		case "every":
			step := r.intervalMS
			if step < 100 {
				step = 100
			}
			nextMS := r.fireMS + step
			if nextMS <= nowMS {
				nextMS = nowMS + step
			}
			res, err := db.Exec(qctx, `
				UPDATE scheduled_timers SET next_fire_ms = ?, lease_owner = ?
				WHERE id = ? AND next_fire_ms = ?`, nextMS, ownerName, r.id, r.fireMS)
			if err == nil {
				if n, _ := res.RowsAffected(); n == 1 {
					claimed = true
				}
			}
		case "cron":
			sched, perr := parseCron(r.spec)
			if perr != nil {
				continue
			}
			nextT := sched.next(now)
			if nextT.IsZero() {
				_, _ = db.Exec(qctx, `DELETE FROM scheduled_timers WHERE id = ? AND next_fire_ms = ?`, r.id, r.fireMS)
				continue
			}
			res, err := db.Exec(qctx, `
				UPDATE scheduled_timers SET next_fire_ms = ?, lease_owner = ?
				WHERE id = ? AND next_fire_ms = ?`, nextT.UnixMilli(), ownerName, r.id, r.fireMS)
			if err == nil {
				if n, _ := res.RowsAffected(); n == 1 {
					claimed = true
				}
			}
		}
		if claimed {
			go deliver(r.owner, TimerID(r.id), r.scopeJSON)
		}
	}
}
