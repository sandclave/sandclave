package runtime

import (
	"context"
	"fmt"
	"math"
	"time"
)

// usageSchema is the per-user token ledger, appended to the store migration.
//
// It has two layers on purpose. usage_daily is the rollup every quota check and
// dashboard reads: one row per (user, day, agent, model), folded with a single
// INSERT … ON CONFLICT DO UPDATE, which is atomic without a transaction (the
// store has none anywhere, and a read-modify-write here would race under
// concurrent LLM calls). usage_events is the per-call detail, opt-in because it
// is the high-volume table.
const usageSchema = `
	CREATE TABLE IF NOT EXISTS usage_daily (
		user_id               TEXT NOT NULL,
		day                   TEXT NOT NULL,
		agent                 TEXT NOT NULL,
		model                 TEXT NOT NULL,
		input                 INTEGER NOT NULL DEFAULT 0,
		output                INTEGER NOT NULL DEFAULT 0,
		cached                INTEGER NOT NULL DEFAULT 0,
		cache_write           INTEGER NOT NULL DEFAULT 0,
		reasoning             INTEGER NOT NULL DEFAULT 0,
		calls                 INTEGER NOT NULL DEFAULT 0,
		failed                INTEGER NOT NULL DEFAULT 0,
		cost_micro_usd        INTEGER NOT NULL DEFAULT 0,
		worker_cpu_ms         INTEGER NOT NULL DEFAULT 0,
		cpu_time_ms           INTEGER NOT NULL DEFAULT 0,
		wall_time_ms          INTEGER NOT NULL DEFAULT 0,
		memory_mb_ms          INTEGER NOT NULL DEFAULT 0,
		sandbox_ingress_bytes INTEGER NOT NULL DEFAULT 0,
		sandbox_egress_bytes  INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (user_id, day, agent, model)
	);
	CREATE INDEX IF NOT EXISTS usage_daily_day ON usage_daily (day);
	-- The per-agent rollup a deployment-wide agent budget reads.
	CREATE INDEX IF NOT EXISTS usage_daily_agent_day ON usage_daily (agent, day);

	CREATE TABLE IF NOT EXISTS usage_events (
		id                    INTEGER PRIMARY KEY AUTOINCREMENT,
		ts                    INTEGER NOT NULL,
		user_id               TEXT NOT NULL,
		agent                 TEXT NOT NULL,
		model                 TEXT NOT NULL,
		kind                  TEXT NOT NULL,
		input                 INTEGER NOT NULL DEFAULT 0,
		output                INTEGER NOT NULL DEFAULT 0,
		cached                INTEGER NOT NULL DEFAULT 0,
		cache_write           INTEGER NOT NULL DEFAULT 0,
		reasoning             INTEGER NOT NULL DEFAULT 0,
		ok                    INTEGER NOT NULL DEFAULT 1,
		cost_micro_usd        INTEGER NOT NULL DEFAULT 0,
		worker_cpu_ms         INTEGER NOT NULL DEFAULT 0,
		cpu_time_ms           INTEGER NOT NULL DEFAULT 0,
		wall_time_ms          INTEGER NOT NULL DEFAULT 0,
		memory_mb_ms          INTEGER NOT NULL DEFAULT 0,
		sandbox_ingress_bytes INTEGER NOT NULL DEFAULT 0,
		sandbox_egress_bytes  INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS usage_events_user_ts ON usage_events (user_id, ts);
`

// UsageRecord is one metered LLM-family call, attributed to the user whose turn
// made it. An empty UserID is the shared service bucket: engine-fired work
// (scheduler, maintenance) has no user and must not be charged to one.
type UsageRecord struct {
	UserID              string
	Agent               string
	Model               string
	Kind                string // chat | stream | embed | rerank | worker | sandbox
	Input               int
	Output              int
	Cached              int
	CacheWrite          int
	Reasoning           int
	CostMicroUSD        int64
	WorkerCPUMS         int64
	CPUTimeMS           int64
	WallTimeMS          int64
	MemoryMBMS          int64
	SandboxIngressBytes int64
	SandboxEgressBytes  int64
	OK                  bool
	At                  time.Time
}

// UsageTotals is the rollup for one ledger slice. Calls counts attempts and
// Failed the ones the provider refused, so "how many invocations" and "how many
// worked" are both answerable; tokens are only added by successful calls.
type UsageTotals struct {
	Input               int64   `json:"input"`
	Output              int64   `json:"output"`
	Cached              int64   `json:"cached"`
	CacheWrite          int64   `json:"cache_write"`
	Reasoning           int64   `json:"reasoning"`
	Calls               int64   `json:"calls"`
	Failed              int64   `json:"failed"`
	CostMicroUSD        int64   `json:"cost_micro_usd,omitempty"`
	WorkerCPUMS         int64   `json:"worker_cpu_ms,omitempty"`
	CPUTimeMS           int64   `json:"cpu_time_ms,omitempty"`
	WallTimeMS          int64   `json:"wall_time_ms,omitempty"`
	MemoryMBMS          int64   `json:"memory_mb_ms,omitempty"`
	MemoryMBMin         float64 `json:"memory_mb_min,omitempty"`
	SandboxIngressBytes int64   `json:"sandbox_ingress_bytes,omitempty"`
	SandboxEgressBytes  int64   `json:"sandbox_egress_bytes,omitempty"`
}

// ComputeMemoryMBMS converts reserved sandbox bytes × wall milliseconds to
// MiB·ms (60,000 MiB·ms = 1 MB·min).
func ComputeMemoryMBMS(memBytes, wallTimeMS int64) int64 {
	if memBytes <= 0 || wallTimeMS <= 0 {
		return 0
	}
	return int64(math.Round((float64(memBytes) / float64(1<<20)) * float64(wallTimeMS)))
}

// MemoryMBMinFromMBMS converts integer MiB·ms to MB·min rounded to 4 decimals.
func MemoryMBMinFromMBMS(mbMS int64) float64 {
	if mbMS <= 0 {
		return 0
	}
	return math.Round((float64(mbMS)/60000.0)*10000) / 10000
}

func (u *UsageTotals) finalize() {
	if u.CPUTimeMS == 0 && u.WorkerCPUMS > 0 {
		u.CPUTimeMS = u.WorkerCPUMS
	}
	if u.WorkerCPUMS == 0 && u.CPUTimeMS > 0 {
		u.WorkerCPUMS = u.CPUTimeMS
	}
	u.MemoryMBMin = MemoryMBMinFromMBMS(u.MemoryMBMS)
}

// Billable is what a quota charges for this slice: input + output, the same
// rule the budget pool already applies. A provider's input count already
// includes the cached prompt tokens and its output count already includes
// reasoning tokens, so adding those would double-charge; they are recorded for
// visibility instead. Discounting cache hits is a policy knob for later, once
// there is a price table to discount against.
func (u UsageTotals) Billable() int64 { return u.Input + u.Output }

// DayKey is the UTC day bucket a timestamp belongs to.
func DayKey(t time.Time) string { return t.UTC().Format("2006-01-02") }

// RecordUsage folds one call into the daily rollup and, when withEvent is set,
// appends the per-call detail row.
func (s *sqliteStore) RecordUsage(rec UsageRecord, withEvent bool) error {
	if rec.At.IsZero() {
		rec.At = time.Now()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// A failed call still counts as an invocation and retains physical sandbox
	// compute/memory/traffic consumed before termination, but bills no tokens.
	failed := 0
	if !rec.OK {
		failed = 1
		rec.Input, rec.Output, rec.Cached, rec.CacheWrite, rec.Reasoning = 0, 0, 0, 0, 0
		if rec.WorkerCPUMS <= 0 && rec.CPUTimeMS <= 0 {
			rec.CostMicroUSD = 0
		}
	}
	if rec.CPUTimeMS == 0 && rec.WorkerCPUMS > 0 {
		rec.CPUTimeMS = rec.WorkerCPUMS
	}
	if rec.WorkerCPUMS == 0 && rec.CPUTimeMS > 0 {
		rec.WorkerCPUMS = rec.CPUTimeMS
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO usage_daily
			(user_id, day, agent, model, input, output, cached, cache_write, reasoning, calls, failed, cost_micro_usd, worker_cpu_ms,
			 cpu_time_ms, wall_time_ms, memory_mb_ms, sandbox_ingress_bytes, sandbox_egress_bytes)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (user_id, day, agent, model) DO UPDATE SET
			input                 = input + excluded.input,
			output                = output + excluded.output,
			cached                = cached + excluded.cached,
			cache_write           = cache_write + excluded.cache_write,
			reasoning             = reasoning + excluded.reasoning,
			calls                 = calls + 1,
			failed                = failed + excluded.failed,
			cost_micro_usd        = cost_micro_usd + excluded.cost_micro_usd,
			worker_cpu_ms         = worker_cpu_ms + excluded.worker_cpu_ms,
			cpu_time_ms           = cpu_time_ms + excluded.cpu_time_ms,
			wall_time_ms          = wall_time_ms + excluded.wall_time_ms,
			memory_mb_ms          = memory_mb_ms + excluded.memory_mb_ms,
			sandbox_ingress_bytes = sandbox_ingress_bytes + excluded.sandbox_ingress_bytes,
			sandbox_egress_bytes  = sandbox_egress_bytes + excluded.sandbox_egress_bytes`,
		rec.UserID, DayKey(rec.At), rec.Agent, rec.Model,
		rec.Input, rec.Output, rec.Cached, rec.CacheWrite, rec.Reasoning, failed,
		rec.CostMicroUSD, rec.WorkerCPUMS, rec.CPUTimeMS, rec.WallTimeMS, rec.MemoryMBMS,
		rec.SandboxIngressBytes, rec.SandboxEgressBytes); err != nil {
		return fmt.Errorf("record usage: %w", err)
	}

	if !withEvent {
		return nil
	}
	// The detail row goes through the same normalisation the rollup just did, so
	// the two agree about what a failed call cost.
	return s.AppendEvent(rec.UserID, EventFrom(rec))
}

// UsageForDay returns one user's totals for a UTC day.
func (s *sqliteStore) UsageForDay(userID, day string) (UsageTotals, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var t UsageTotals
	err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(input),0), COALESCE(SUM(output),0), COALESCE(SUM(cached),0),
		       COALESCE(SUM(cache_write),0), COALESCE(SUM(reasoning),0), COALESCE(SUM(calls),0),
		       COALESCE(SUM(failed),0), COALESCE(SUM(cost_micro_usd),0), COALESCE(SUM(worker_cpu_ms),0),
		       COALESCE(SUM(cpu_time_ms),0), COALESCE(SUM(wall_time_ms),0), COALESCE(SUM(memory_mb_ms),0),
		       COALESCE(SUM(sandbox_ingress_bytes),0), COALESCE(SUM(sandbox_egress_bytes),0)
		FROM usage_daily WHERE user_id = ? AND day = ?`, userID, day).
		Scan(&t.Input, &t.Output, &t.Cached, &t.CacheWrite, &t.Reasoning, &t.Calls, &t.Failed, &t.CostMicroUSD, &t.WorkerCPUMS,
			&t.CPUTimeMS, &t.WallTimeMS, &t.MemoryMBMS, &t.SandboxIngressBytes, &t.SandboxEgressBytes)
	if err != nil {
		return UsageTotals{}, err
	}
	t.finalize()
	return t, nil
}

// UsageForAgentDay returns one agent's totals for a UTC day, across every user
// it served. It is the figure a deployment-wide agent budget is measured
// against: a pool that counted only its own process would grant the full budget
// per instance, and forgive everything already spent on a restart.
func (s *sqliteStore) UsageForAgentDay(agent, day string) (UsageTotals, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var t UsageTotals
	err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(input),0), COALESCE(SUM(output),0), COALESCE(SUM(cached),0),
		       COALESCE(SUM(cache_write),0), COALESCE(SUM(reasoning),0), COALESCE(SUM(calls),0),
		       COALESCE(SUM(failed),0), COALESCE(SUM(cost_micro_usd),0), COALESCE(SUM(worker_cpu_ms),0),
		       COALESCE(SUM(cpu_time_ms),0), COALESCE(SUM(wall_time_ms),0), COALESCE(SUM(memory_mb_ms),0),
		       COALESCE(SUM(sandbox_ingress_bytes),0), COALESCE(SUM(sandbox_egress_bytes),0)
		FROM usage_daily WHERE agent = ? AND day = ?`, agent, day).
		Scan(&t.Input, &t.Output, &t.Cached, &t.CacheWrite, &t.Reasoning, &t.Calls, &t.Failed, &t.CostMicroUSD, &t.WorkerCPUMS,
			&t.CPUTimeMS, &t.WallTimeMS, &t.MemoryMBMS, &t.SandboxIngressBytes, &t.SandboxEgressBytes)
	if err != nil {
		return UsageTotals{}, err
	}
	t.finalize()
	return t, nil
}

// UsageRow is one ledger slice as an operator view sees it.
type UsageRow struct {
	UserID string `json:"user_id"`
	Day    string `json:"day"`
	Agent  string `json:"agent"`
	Model  string `json:"model"`
	UsageTotals
}

// UsageDaily returns every slice for a UTC day, largest first — the console's
// per-user accounting view.
func (s *sqliteStore) UsageDaily(day string) ([]UsageRow, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `
		SELECT user_id, day, agent, model, input, output, cached, cache_write, reasoning, calls, failed, cost_micro_usd, worker_cpu_ms,
		       cpu_time_ms, wall_time_ms, memory_mb_ms, sandbox_ingress_bytes, sandbox_egress_bytes
		FROM usage_daily WHERE day = ?
		ORDER BY (input + output) DESC, cpu_time_ms DESC, user_id`, day)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UsageRow{}
	for rows.Next() {
		var r UsageRow
		if err := rows.Scan(&r.UserID, &r.Day, &r.Agent, &r.Model,
			&r.Input, &r.Output, &r.Cached, &r.CacheWrite, &r.Reasoning, &r.Calls, &r.Failed, &r.CostMicroUSD, &r.WorkerCPUMS,
			&r.CPUTimeMS, &r.WallTimeMS, &r.MemoryMBMS, &r.SandboxIngressBytes, &r.SandboxEgressBytes); err != nil {
			return nil, err
		}
		r.UsageTotals.finalize()
		out = append(out, r)
	}
	return out, rows.Err()
}

// UsageHistory returns one user's daily rows for the window ending today,
// newest first — the per-user trend a frontend renders.
func (s *sqliteStore) UsageHistory(userID string, days int) ([]UsageRow, error) {
	if days <= 0 || days > 90 {
		days = 7
	}
	from := DayKey(time.Now().AddDate(0, 0, -(days - 1)))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `
		SELECT user_id, day, agent, model, input, output, cached, cache_write, reasoning, calls, failed, cost_micro_usd, worker_cpu_ms,
		       cpu_time_ms, wall_time_ms, memory_mb_ms, sandbox_ingress_bytes, sandbox_egress_bytes
		FROM usage_daily WHERE user_id = ? AND day >= ?
		ORDER BY day DESC, model`, userID, from)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UsageRow{}
	for rows.Next() {
		var r UsageRow
		if err := rows.Scan(&r.UserID, &r.Day, &r.Agent, &r.Model,
			&r.Input, &r.Output, &r.Cached, &r.CacheWrite, &r.Reasoning, &r.Calls, &r.Failed, &r.CostMicroUSD, &r.WorkerCPUMS,
			&r.CPUTimeMS, &r.WallTimeMS, &r.MemoryMBMS, &r.SandboxIngressBytes, &r.SandboxEgressBytes); err != nil {
			return nil, err
		}
		r.UsageTotals.finalize()
		out = append(out, r)
	}
	return out, rows.Err()
}

// UsageEvent is one metered call's detail row.
type UsageEvent struct {
	Ts    int64  `json:"ts"`
	Kind  string `json:"kind"`
	Model string `json:"model"`
	Agent string `json:"agent"`
	UsageTotals
	OK bool `json:"ok"`
}

// UsageEvents returns a user's recent per-call rows, newest first (the detail
// view behind the rollup; only populated when usage.events is enabled).
func (s *sqliteStore) UsageEvents(userID string, since time.Time, limit int) ([]UsageEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `
		SELECT ts, kind, model, agent, input, output, cached, cache_write, reasoning, ok, cost_micro_usd, worker_cpu_ms,
		       cpu_time_ms, wall_time_ms, memory_mb_ms, sandbox_ingress_bytes, sandbox_egress_bytes
		FROM usage_events WHERE user_id = ? AND ts >= ?
		ORDER BY ts DESC LIMIT ?`, userID, since.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UsageEvent{}
	for rows.Next() {
		var e UsageEvent
		var ok int
		if err := rows.Scan(&e.Ts, &e.Kind, &e.Model, &e.Agent,
			&e.Input, &e.Output, &e.Cached, &e.CacheWrite, &e.Reasoning, &ok, &e.CostMicroUSD, &e.WorkerCPUMS,
			&e.CPUTimeMS, &e.WallTimeMS, &e.MemoryMBMS, &e.SandboxIngressBytes, &e.SandboxEgressBytes); err != nil {
			return nil, err
		}
		e.OK = ok != 0
		e.UsageTotals.finalize()
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneUsage drops ledger rows older than cutoff. The daily rollup is pruned by
// day string, the event log by timestamp.
func (s *sqliteStore) PruneUsage(before time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM usage_daily WHERE day < ?`, DayKey(before)); err != nil {
		return err
	}
	_, err := s.PruneEvents(before)
	return err
}

// AppendEvent writes one per-call detail row. RecordUsage writes the rollup and
// the event together; this is the event on its own, which is what a deployment
// whose detail lives on a log plane calls instead.
func (s *sqliteStore) AppendEvent(userID string, ev UsageEvent) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ok := 0
	if ev.OK {
		ok = 1
	}
	if ev.CPUTimeMS == 0 && ev.WorkerCPUMS > 0 {
		ev.CPUTimeMS = ev.WorkerCPUMS
	}
	if ev.WorkerCPUMS == 0 && ev.CPUTimeMS > 0 {
		ev.WorkerCPUMS = ev.CPUTimeMS
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO usage_events
			(ts, user_id, agent, model, kind, input, output, cached, cache_write, reasoning, ok, cost_micro_usd, worker_cpu_ms,
			 cpu_time_ms, wall_time_ms, memory_mb_ms, sandbox_ingress_bytes, sandbox_egress_bytes)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.Ts, userID, ev.Agent, ev.Model, ev.Kind,
		ev.Input, ev.Output, ev.Cached, ev.CacheWrite, ev.Reasoning, ok, ev.CostMicroUSD, ev.WorkerCPUMS,
		ev.CPUTimeMS, ev.WallTimeMS, ev.MemoryMBMS, ev.SandboxIngressBytes, ev.SandboxEgressBytes); err != nil {
		return fmt.Errorf("record usage event: %w", err)
	}
	return nil
}

// PruneEvents drops per-call detail rows older than cutoff, reporting how many
// went — retention that deletes data says how much.
func (s *sqliteStore) PruneEvents(before time.Time) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := s.db.ExecContext(ctx, `DELETE FROM usage_events WHERE ts < ?`, before.Unix())
	if err != nil {
		return 0, fmt.Errorf("prune usage events: %w", err)
	}
	n, err := res.RowsAffected()
	return n, err
}
