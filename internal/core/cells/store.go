package cells

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/sandclave/sandclave/internal/core/storedb"
)

const (
	StatusActive    = "active"
	StatusSuspended = "suspended"

	ChannelSourceBYO     = "byo"
	ChannelSourceManaged = "managed"

	ClaimStatusPending = "pending"
	ClaimStatusReady   = "ready"
	ClaimStatusFailed  = "failed"
	ClaimStatusExpired = "expired"
)

var (
	ErrNotFound = errors.New("cell resource not found")
	ErrConflict = errors.New("cell resource already exists")
	ErrQuota    = errors.New("cell resource quota reached")
)

var ddl = []string{
	`CREATE TABLE IF NOT EXISTS cells (
		id                        TEXT PRIMARY KEY,
		owner_user_id             TEXT NOT NULL DEFAULT '',
		status                    TEXT NOT NULL DEFAULT 'active',
		plan                      TEXT NOT NULL DEFAULT 'free',
		max_agents                INTEGER NOT NULL DEFAULT 20,
		max_channels              INTEGER NOT NULL DEFAULT 10,
		max_sessions              INTEGER NOT NULL DEFAULT 50,
		daily_micro_usd_cap       BIGINT NOT NULL DEFAULT 0,
		daily_tokens_cap          BIGINT NOT NULL DEFAULT 0,
		max_memory_bytes          BIGINT NOT NULL DEFAULT 0,
		max_task_memory_bytes     BIGINT NOT NULL DEFAULT 0,
		max_storage_bytes         BIGINT NOT NULL DEFAULT 0,
		daily_bandwidth_bytes_cap BIGINT NOT NULL DEFAULT 0,
		daily_cpu_time_ms_cap     BIGINT NOT NULL DEFAULT 0,
		daily_memory_mb_min_cap   BIGINT NOT NULL DEFAULT 0,
		inbox_max_depth           INTEGER NOT NULL DEFAULT 0,
		cell_inbox_max_depth      INTEGER NOT NULL DEFAULT 0,
		max_message_bytes         INTEGER NOT NULL DEFAULT 0,
		max_job_timeout_s         INTEGER NOT NULL DEFAULT 0,
		max_bg_job_timeout_s      INTEGER NOT NULL DEFAULT 0,
		sync_queue_wait_s         INTEGER NOT NULL DEFAULT 0,
		bg_queue_wait_s           INTEGER NOT NULL DEFAULT 0,
		max_concurrent_jobs       INTEGER NOT NULL DEFAULT 0,
		max_queued_jobs           INTEGER NOT NULL DEFAULT 0,
		max_job_cpus              DOUBLE PRECISION NOT NULL DEFAULT 0,
		max_job_pids              INTEGER NOT NULL DEFAULT 0,
		max_job_tmp_bytes         BIGINT NOT NULL DEFAULT 0,
		max_job_output_bytes      BIGINT NOT NULL DEFAULT 0,
		max_write_back_files      INTEGER NOT NULL DEFAULT 0,
		max_write_back_bytes      BIGINT NOT NULL DEFAULT 0,
		vm_slice_timeout_ms       INTEGER NOT NULL DEFAULT 0,
		vm_max_ops_per_turn       INTEGER NOT NULL DEFAULT 0,
		vm_turn_timeout_s         INTEGER NOT NULL DEFAULT 0,
		vm_memory_bytes           BIGINT NOT NULL DEFAULT 0,
		telegram_user_id          BIGINT NOT NULL DEFAULT 0,
		worker_labels_json        TEXT NOT NULL DEFAULT '[]',
		egress_profile            TEXT NOT NULL DEFAULT '',
		created_at                BIGINT NOT NULL,
		updated_at                BIGINT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS cell_tokens (
		id           TEXT PRIMARY KEY,
		cell_id      TEXT NOT NULL,
		label        TEXT NOT NULL DEFAULT '',
		token_hash   TEXT NOT NULL UNIQUE,
		scopes       TEXT NOT NULL DEFAULT 'admin',
		expires_at   BIGINT NOT NULL DEFAULT 0,
		revoked      INTEGER NOT NULL DEFAULT 0,
		created_at   BIGINT NOT NULL,
		last_used_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS cell_tokens_cell_id ON cell_tokens (cell_id)`,
	`CREATE TABLE IF NOT EXISTS cell_agents (
		cell_id         TEXT NOT NULL,
		name            TEXT NOT NULL,
		agent_yaml      TEXT NOT NULL,
		loop_src        TEXT NOT NULL,
		instructions_md TEXT NOT NULL DEFAULT '',
		updated_at      BIGINT NOT NULL,
		PRIMARY KEY (cell_id, name)
	)`,
	`CREATE TABLE IF NOT EXISTS cell_models (
		cell_id        TEXT NOT NULL,
		name           TEXT NOT NULL,
		config_json    TEXT NOT NULL,
		secret_service TEXT NOT NULL DEFAULT '',
		updated_at     BIGINT NOT NULL,
		PRIMARY KEY (cell_id, name)
	)`,
	`CREATE TABLE IF NOT EXISTS cell_channels (
		cell_id                TEXT NOT NULL,
		id                     TEXT NOT NULL,
		name                   TEXT NOT NULL,
		type                   TEXT NOT NULL,
		agent                  TEXT NOT NULL,
		config_json            TEXT NOT NULL,
		webhook_path_key       TEXT,
		secret_service         TEXT NOT NULL DEFAULT '',
		webhook_secret_service TEXT NOT NULL DEFAULT '',
		source                 TEXT NOT NULL DEFAULT 'byo',
		telegram_bot_id        BIGINT NOT NULL DEFAULT 0,
		owner_tg_user_id       BIGINT NOT NULL DEFAULT 0,
		status                 TEXT NOT NULL DEFAULT 'active',
		last_error             TEXT NOT NULL DEFAULT '',
		updated_at             BIGINT NOT NULL,
		PRIMARY KEY (cell_id, id)
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS cell_channels_webhook_key ON cell_channels (webhook_path_key)`,
	`CREATE TABLE IF NOT EXISTS telegram_bot_claims (
		id                 TEXT PRIMARY KEY,
		cell_id            TEXT NOT NULL,
		channel_name       TEXT NOT NULL,
		agent              TEXT NOT NULL,
		suggested_username TEXT NOT NULL DEFAULT '',
		suggested_name     TEXT NOT NULL DEFAULT '',
		allow_users_json   TEXT NOT NULL DEFAULT '[]',
		media_allow_json   TEXT NOT NULL DEFAULT '[]',
		media_max_bytes    INTEGER NOT NULL DEFAULT 0,
		telegram_user_id   BIGINT NOT NULL DEFAULT 0,
		request_id         INTEGER NOT NULL DEFAULT 0,
		status             TEXT NOT NULL DEFAULT 'pending',
		result_channel_id  TEXT NOT NULL DEFAULT '',
		bot_id             BIGINT NOT NULL DEFAULT 0,
		bot_username       TEXT NOT NULL DEFAULT '',
		error              TEXT NOT NULL DEFAULT '',
		expires_at         BIGINT NOT NULL,
		created_at         BIGINT NOT NULL,
		updated_at         BIGINT NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS telegram_bot_claims_cell ON telegram_bot_claims (cell_id, status)`,
	`CREATE INDEX IF NOT EXISTS telegram_bot_claims_user ON telegram_bot_claims (telegram_user_id, status)`,
	`CREATE TABLE IF NOT EXISTS cell_safety_profiles (
		cell_id     TEXT NOT NULL,
		kind        TEXT NOT NULL,
		name        TEXT NOT NULL,
		config_json TEXT NOT NULL,
		updated_at  BIGINT NOT NULL,
		PRIMARY KEY (cell_id, kind, name)
	)`,
	`CREATE TABLE IF NOT EXISTS cell_memory_profiles (
		cell_id     TEXT NOT NULL,
		name        TEXT NOT NULL,
		config_json TEXT NOT NULL,
		updated_at  BIGINT NOT NULL,
		PRIMARY KEY (cell_id, name)
	)`,
	`CREATE TABLE IF NOT EXISTS cell_plugins (
		cell_id    TEXT NOT NULL,
		pkg        TEXT NOT NULL,
		file_path  TEXT NOT NULL,
		content    TEXT NOT NULL,
		updated_at BIGINT NOT NULL,
		PRIMARY KEY (cell_id, pkg, file_path)
	)`,
	`CREATE TABLE IF NOT EXISTS cell_projects (
		cell_id       TEXT NOT NULL,
		name          TEXT NOT NULL,
		description   TEXT NOT NULL DEFAULT '',
		packages_json TEXT NOT NULL DEFAULT '[]',
		prompts_json  TEXT NOT NULL DEFAULT '[]',
		updated_at    BIGINT NOT NULL,
		PRIMARY KEY (cell_id, name)
	)`,
}

// Store persists virtual cells, scoped access tokens, and per-cell definitions
// in storedb (SQLite or PostgreSQL).
type Store struct {
	db      *storedb.DB
	target  string
	backend string
	log     *slog.Logger
	now     func() time.Time

	evMu      sync.RWMutex
	listeners []func(Event)
}

// Open opens or initializes the virtual-cell schema on target.
func Open(target string) (*Store, error) {
	db, err := storedb.Open(target)
	if err != nil {
		return nil, fmt.Errorf("cells: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, stmt := range ddl {
		if err := db.ExecDDL(ctx, stmt); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("cells schema: %w", err)
		}
	}
	for _, col := range []struct {
		table string
		name  string
		def   string
	}{
		{"cells", "telegram_user_id", "BIGINT NOT NULL DEFAULT 0"},
		{"cells", "daily_tokens_cap", "BIGINT NOT NULL DEFAULT 0"},
		{"cells", "max_memory_bytes", "BIGINT NOT NULL DEFAULT 0"},
		{"cells", "max_task_memory_bytes", "BIGINT NOT NULL DEFAULT 0"},
		{"cells", "max_storage_bytes", "BIGINT NOT NULL DEFAULT 0"},
		{"cells", "daily_bandwidth_bytes_cap", "BIGINT NOT NULL DEFAULT 0"},
		{"cells", "daily_cpu_time_ms_cap", "BIGINT NOT NULL DEFAULT 0"},
		{"cells", "daily_memory_mb_min_cap", "BIGINT NOT NULL DEFAULT 0"},
		{"cells", "inbox_max_depth", "INTEGER NOT NULL DEFAULT 0"},
		{"cells", "cell_inbox_max_depth", "INTEGER NOT NULL DEFAULT 0"},
		{"cells", "max_message_bytes", "INTEGER NOT NULL DEFAULT 0"},
		{"cells", "max_job_timeout_s", "INTEGER NOT NULL DEFAULT 0"},
		{"cells", "max_bg_job_timeout_s", "INTEGER NOT NULL DEFAULT 0"},
		{"cells", "sync_queue_wait_s", "INTEGER NOT NULL DEFAULT 0"},
		{"cells", "bg_queue_wait_s", "INTEGER NOT NULL DEFAULT 0"},
		{"cells", "max_concurrent_jobs", "INTEGER NOT NULL DEFAULT 0"},
		{"cells", "max_queued_jobs", "INTEGER NOT NULL DEFAULT 0"},
		{"cells", "max_job_cpus", "DOUBLE PRECISION NOT NULL DEFAULT 0"},
		{"cells", "max_job_pids", "INTEGER NOT NULL DEFAULT 0"},
		{"cells", "max_job_tmp_bytes", "BIGINT NOT NULL DEFAULT 0"},
		{"cells", "max_job_output_bytes", "BIGINT NOT NULL DEFAULT 0"},
		{"cells", "max_write_back_files", "INTEGER NOT NULL DEFAULT 0"},
		{"cells", "max_write_back_bytes", "BIGINT NOT NULL DEFAULT 0"},
		{"cells", "vm_slice_timeout_ms", "INTEGER NOT NULL DEFAULT 0"},
		{"cells", "vm_max_ops_per_turn", "INTEGER NOT NULL DEFAULT 0"},
		{"cells", "vm_turn_timeout_s", "INTEGER NOT NULL DEFAULT 0"},
		{"cells", "vm_memory_bytes", "BIGINT NOT NULL DEFAULT 0"},
		{"cells", "worker_labels_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"cells", "egress_profile", "TEXT NOT NULL DEFAULT ''"},
		{"cell_channels", "source", "TEXT NOT NULL DEFAULT 'byo'"},
		{"cell_channels", "telegram_bot_id", "BIGINT NOT NULL DEFAULT 0"},
		{"cell_channels", "owner_tg_user_id", "BIGINT NOT NULL DEFAULT 0"},
		{"telegram_bot_claims", "media_allow_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"telegram_bot_claims", "media_max_bytes", "INTEGER NOT NULL DEFAULT 0"},
		{"cell_agents", "loop_files_json", "TEXT NOT NULL DEFAULT ''"},
		{"cell_agents", "loop_entry", "TEXT NOT NULL DEFAULT ''"},
		{"cell_agents", "spawn", "INTEGER NOT NULL DEFAULT 0"},
		{"cell_agents", "project", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := db.EnsureColumn(ctx, col.table, col.name, col.def); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("cells migrate %s.%s: %w", col.table, col.name, err)
		}
	}
	if err := db.ExecDDL(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS cell_channels_tg_bot_id ON cell_channels (telegram_bot_id) WHERE telegram_bot_id > 0`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("cells schema index: %w", err)
	}
	return &Store{
		db:      db,
		target:  target,
		backend: storedb.BackendFor(target),
		log:     slog.Default().With("module", "cells"),
		now:     time.Now,
	}, nil
}

// Close closes the underlying storedb handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Backend returns the storage backend name ("sqlite" or "postgres").
func (s *Store) Backend() string { return s.backend }

// Cell describes one virtual runtime tenant provisioned by the control plane.
type Cell struct {
	ID                     string   `json:"id"`
	OwnerUserID            string   `json:"owner_user_id,omitempty"`
	Status                 string   `json:"status"`
	Plan                   string   `json:"plan"`
	MaxAgents              int      `json:"max_agents"`
	MaxChannels            int      `json:"max_channels"`
	MaxSessions            int      `json:"max_sessions"`
	DailyMicroUSDCap       int64    `json:"daily_micro_usd_cap"`
	DailyTokensCap         int64    `json:"daily_tokens_cap"`
	MaxMemoryBytes         int64    `json:"max_memory_bytes"`
	MaxTaskMemoryBytes     int64    `json:"max_task_memory_bytes"`
	MaxStorageBytes        int64    `json:"max_storage_bytes"`
	DailyBandwidthBytesCap int64    `json:"daily_bandwidth_bytes_cap"`
	DailyCPUTimeMSCap      int64    `json:"daily_cpu_time_ms_cap"`
	DailyMemoryMBMinCap    int64    `json:"daily_memory_mb_min_cap"`
	InboxMaxDepth          int      `json:"inbox_max_depth"`
	CellInboxMaxDepth      int      `json:"cell_inbox_max_depth"`
	MaxMessageBytes        int      `json:"max_message_bytes"`
	MaxJobTimeoutS         int      `json:"max_job_timeout_s"`
	MaxBgJobTimeoutS       int      `json:"max_bg_job_timeout_s"`
	SyncQueueWaitS         int      `json:"sync_queue_wait_s"`
	BgQueueWaitS           int      `json:"bg_queue_wait_s"`
	MaxConcurrentJobs      int      `json:"max_concurrent_jobs"`
	MaxQueuedJobs          int      `json:"max_queued_jobs"`
	MaxJobCPUs             float64  `json:"max_job_cpus"`
	MaxJobPIDs             int      `json:"max_job_pids"`
	MaxJobTmpBytes         int64    `json:"max_job_tmp_bytes"`
	MaxJobOutputBytes      int64    `json:"max_job_output_bytes"`
	MaxWriteBackFiles      int      `json:"max_write_back_files"`
	MaxWriteBackBytes      int64    `json:"max_write_back_bytes"`
	VMSliceTimeoutMS       int      `json:"vm_slice_timeout_ms"`
	VMMaxOpsPerTurn        int      `json:"vm_max_ops_per_turn"`
	VMTurnTimeoutS         int      `json:"vm_turn_timeout_s"`
	VMMemoryBytes          int64    `json:"vm_memory_bytes"`
	TelegramUserID         int64    `json:"telegram_user_id,omitempty"`
	WorkerLabels           []string `json:"worker_labels,omitempty"`
	EgressProfile          string   `json:"egress_profile,omitempty"`
	ClearEgressProfile     bool     `json:"-"`
	CreatedAt              int64    `json:"created_at"`
	UpdatedAt              int64    `json:"updated_at"`
}

const cellSelectCols = `id, owner_user_id, status, plan, max_agents, max_channels, max_sessions,
	daily_micro_usd_cap, daily_tokens_cap, max_memory_bytes, max_task_memory_bytes, max_storage_bytes,
	daily_bandwidth_bytes_cap, daily_cpu_time_ms_cap, daily_memory_mb_min_cap,
	inbox_max_depth, cell_inbox_max_depth, max_message_bytes,
	max_job_timeout_s, max_bg_job_timeout_s, sync_queue_wait_s, bg_queue_wait_s,
	max_concurrent_jobs, max_queued_jobs, max_job_cpus, max_job_pids,
	max_job_tmp_bytes, max_job_output_bytes, max_write_back_files, max_write_back_bytes,
	vm_slice_timeout_ms, vm_max_ops_per_turn, vm_turn_timeout_s, vm_memory_bytes,
	telegram_user_id, worker_labels_json, egress_profile, created_at, updated_at`

func cellScanDests(c *Cell, labelsJSON *string) []any {
	return []any{
		&c.ID, &c.OwnerUserID, &c.Status, &c.Plan, &c.MaxAgents, &c.MaxChannels, &c.MaxSessions,
		&c.DailyMicroUSDCap, &c.DailyTokensCap, &c.MaxMemoryBytes, &c.MaxTaskMemoryBytes, &c.MaxStorageBytes,
		&c.DailyBandwidthBytesCap, &c.DailyCPUTimeMSCap, &c.DailyMemoryMBMinCap,
		&c.InboxMaxDepth, &c.CellInboxMaxDepth, &c.MaxMessageBytes,
		&c.MaxJobTimeoutS, &c.MaxBgJobTimeoutS, &c.SyncQueueWaitS, &c.BgQueueWaitS,
		&c.MaxConcurrentJobs, &c.MaxQueuedJobs, &c.MaxJobCPUs, &c.MaxJobPIDs,
		&c.MaxJobTmpBytes, &c.MaxJobOutputBytes, &c.MaxWriteBackFiles, &c.MaxWriteBackBytes,
		&c.VMSliceTimeoutMS, &c.VMMaxOpsPerTurn, &c.VMTurnTimeoutS, &c.VMMemoryBytes,
		&c.TelegramUserID, labelsJSON, &c.EgressProfile, &c.CreatedAt, &c.UpdatedAt,
	}
}

func normalizeWorkerLabels(labels []string) ([]string, error) {
	if len(labels) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(labels))
	out := make([]string, 0, len(labels))
	for _, raw := range labels {
		lbl := strings.TrimSpace(raw)
		if lbl == "" {
			return nil, fmt.Errorf("worker label cannot be empty")
		}
		if len(lbl) > 64 {
			return nil, fmt.Errorf("worker label %q exceeds 64 characters", lbl)
		}
		for _, r := range lbl {
			if r == ',' || r <= 0x20 || r == 0x7f {
				return nil, fmt.Errorf("worker label %q contains invalid whitespace, comma, or control characters", lbl)
			}
		}
		if !seen[lbl] {
			seen[lbl] = true
			out = append(out, lbl)
			if len(out) > 16 {
				return nil, fmt.Errorf("at most 16 worker labels are allowed")
			}
		}
	}
	return out, nil
}

func encodeWorkerLabels(labels []string) string {
	if len(labels) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(labels)
	return string(b)
}

func decodeWorkerLabels(c *Cell, raw string) {
	c.WorkerLabels = nil
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" {
		return
	}
	var out []string
	if err := json.Unmarshal([]byte(trimmed), &out); err == nil && len(out) > 0 {
		c.WorkerLabels = out
	}
}

func generateID(bytes int) (string, error) {
	b := make([]byte, bytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// CreateCell provisions a new virtual cell. An empty ID generates a URL-safe
// UUID-derived ID.
func (s *Store) CreateCell(ctx context.Context, c Cell) (Cell, error) {
	if c.ID == "" {
		c.ID = "cell-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	}
	if !ValidID(c.ID) {
		return Cell{}, fmt.Errorf("invalid cell id %q", c.ID)
	}
	if c.Status == "" {
		c.Status = StatusActive
	}
	if c.Status != StatusActive && c.Status != StatusSuspended {
		return Cell{}, fmt.Errorf("invalid cell status %q", c.Status)
	}
	if c.Plan == "" {
		c.Plan = "free"
	}
	if c.MaxAgents <= 0 {
		c.MaxAgents = 20
	}
	if c.MaxChannels <= 0 {
		c.MaxChannels = 10
	}
	if c.MaxSessions <= 0 {
		c.MaxSessions = 50
	}
	normLabels, lerr := normalizeWorkerLabels(c.WorkerLabels)
	if lerr != nil {
		return Cell{}, lerr
	}
	c.WorkerLabels = normLabels
	c.EgressProfile = strings.TrimSpace(c.EgressProfile)
	if c.EgressProfile != "" && !ValidResourceName(c.EgressProfile) {
		return Cell{}, fmt.Errorf("invalid egress_profile %q", c.EgressProfile)
	}
	now := s.now().Unix()
	c.CreatedAt = now
	c.UpdatedAt = now
	_, err := s.db.Exec(ctx, `
		INSERT INTO cells (`+cellSelectCols+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.OwnerUserID, c.Status, c.Plan, c.MaxAgents, c.MaxChannels, c.MaxSessions,
		c.DailyMicroUSDCap, c.DailyTokensCap, c.MaxMemoryBytes, c.MaxTaskMemoryBytes, c.MaxStorageBytes,
		c.DailyBandwidthBytesCap, c.DailyCPUTimeMSCap, c.DailyMemoryMBMinCap,
		c.InboxMaxDepth, c.CellInboxMaxDepth, c.MaxMessageBytes,
		c.MaxJobTimeoutS, c.MaxBgJobTimeoutS, c.SyncQueueWaitS, c.BgQueueWaitS,
		c.MaxConcurrentJobs, c.MaxQueuedJobs, c.MaxJobCPUs, c.MaxJobPIDs,
		c.MaxJobTmpBytes, c.MaxJobOutputBytes, c.MaxWriteBackFiles, c.MaxWriteBackBytes,
		c.VMSliceTimeoutMS, c.VMMaxOpsPerTurn, c.VMTurnTimeoutS, c.VMMemoryBytes,
		c.TelegramUserID, encodeWorkerLabels(c.WorkerLabels), c.EgressProfile, c.CreatedAt, c.UpdatedAt,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Cell{}, fmt.Errorf("%w: cell %q", ErrConflict, c.ID)
		}
		return Cell{}, err
	}
	s.emit(ctx, Event{CellID: c.ID, Kind: "cell", Name: "created"})
	return c, nil
}

// GetCell fetches one cell by ID.
func (s *Store) GetCell(ctx context.Context, id string) (Cell, error) {
	var c Cell
	var labelsJSON string
	err := s.db.QueryRow(ctx, `
		SELECT `+cellSelectCols+`
		FROM cells WHERE id = ?`, id).Scan(cellScanDests(&c, &labelsJSON)...)
	if err == sql.ErrNoRows {
		return Cell{}, ErrNotFound
	}
	if err == nil {
		decodeWorkerLabels(&c, labelsJSON)
	}
	return c, err
}

// ListCells lists provisioned cells ordered newest-first.
func (s *Store) ListCells(ctx context.Context) ([]Cell, error) {
	rows, err := s.db.Query(ctx, `
		SELECT `+cellSelectCols+`
		FROM cells ORDER BY created_at DESC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Cell{}
	for rows.Next() {
		var c Cell
		var labelsJSON string
		if err := rows.Scan(cellScanDests(&c, &labelsJSON)...); err != nil {
			return nil, err
		}
		decodeWorkerLabels(&c, labelsJSON)
		out = append(out, c)
	}
	return out, rows.Err()
}

// CountCellsByPlan returns the number of provisioned cells matching a plan name (case-insensitive).
func (s *Store) CountCellsByPlan(ctx context.Context, plan string) (int, error) {
	var count int
	err := s.db.QueryRow(ctx, `SELECT COUNT(*) FROM cells WHERE LOWER(plan) = LOWER(?)`, plan).Scan(&count)
	return count, err
}

// ListExpiredCellsByPlan returns cells matching plan whose updated_at timestamp is strictly older than olderThanUnix.
func (s *Store) ListExpiredCellsByPlan(ctx context.Context, plan string, olderThanUnix int64) ([]Cell, error) {
	rows, err := s.db.Query(ctx, `
		SELECT `+cellSelectCols+`
		FROM cells WHERE LOWER(plan) = LOWER(?) AND updated_at < ?
		ORDER BY updated_at ASC`, plan, olderThanUnix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Cell{}
	for rows.Next() {
		var c Cell
		var labelsJSON string
		if err := rows.Scan(cellScanDests(&c, &labelsJSON)...); err != nil {
			return nil, err
		}
		decodeWorkerLabels(&c, labelsJSON)
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateCell updates mutable metadata/quotas/status on an existing cell.
func (s *Store) UpdateCell(ctx context.Context, c Cell) (Cell, error) {
	return s.updateCell(ctx, c, false)
}

// PatchCell accepts explicit zero guardrails. Negative sentinels preserve omitted limits.
func (s *Store) PatchCell(ctx context.Context, c Cell) (Cell, error) {
	return s.updateCell(ctx, c, true)
}
func (s *Store) updateCell(ctx context.Context, c Cell, explicit bool) (Cell, error) {
	cur, err := s.GetCell(ctx, c.ID)
	if err != nil {
		return Cell{}, err
	}
	oldPlan := cur.Plan
	oldEgress := cur.EgressProfile
	if c.Status != "" {
		if c.Status != StatusActive && c.Status != StatusSuspended {
			return Cell{}, fmt.Errorf("invalid cell status %q", c.Status)
		}
		cur.Status = c.Status
	}
	if c.OwnerUserID != "" {
		cur.OwnerUserID = c.OwnerUserID
	}
	if c.Plan != "" {
		cur.Plan = c.Plan
	}
	if c.MaxAgents > 0 || (explicit && c.MaxAgents == 0) {
		cur.MaxAgents = c.MaxAgents
	}
	if c.MaxChannels > 0 || (explicit && c.MaxChannels == 0) {
		cur.MaxChannels = c.MaxChannels
	}
	if c.MaxSessions > 0 || (explicit && c.MaxSessions == 0) {
		cur.MaxSessions = c.MaxSessions
	}
	if c.DailyMicroUSDCap > 0 || (explicit && c.DailyMicroUSDCap == 0) {
		cur.DailyMicroUSDCap = c.DailyMicroUSDCap
	}
	if c.DailyTokensCap > 0 || (explicit && c.DailyTokensCap == 0) {
		cur.DailyTokensCap = c.DailyTokensCap
	}
	if c.MaxMemoryBytes > 0 || (explicit && c.MaxMemoryBytes == 0) {
		cur.MaxMemoryBytes = c.MaxMemoryBytes
	}
	if c.MaxTaskMemoryBytes > 0 || (explicit && c.MaxTaskMemoryBytes == 0) {
		cur.MaxTaskMemoryBytes = c.MaxTaskMemoryBytes
	}
	if c.MaxStorageBytes > 0 || (explicit && c.MaxStorageBytes == 0) {
		cur.MaxStorageBytes = c.MaxStorageBytes
	}
	if c.DailyBandwidthBytesCap > 0 || (explicit && c.DailyBandwidthBytesCap == 0) {
		cur.DailyBandwidthBytesCap = c.DailyBandwidthBytesCap
	}
	if c.DailyCPUTimeMSCap > 0 || (explicit && c.DailyCPUTimeMSCap == 0) {
		cur.DailyCPUTimeMSCap = c.DailyCPUTimeMSCap
	}
	if c.DailyMemoryMBMinCap > 0 || (explicit && c.DailyMemoryMBMinCap == 0) {
		cur.DailyMemoryMBMinCap = c.DailyMemoryMBMinCap
	}
	if c.InboxMaxDepth > 0 || (explicit && c.InboxMaxDepth == 0) {
		cur.InboxMaxDepth = c.InboxMaxDepth
	}
	if c.CellInboxMaxDepth > 0 || (explicit && c.CellInboxMaxDepth == 0) {
		cur.CellInboxMaxDepth = c.CellInboxMaxDepth
	}
	if c.MaxMessageBytes > 0 || (explicit && c.MaxMessageBytes == 0) {
		cur.MaxMessageBytes = c.MaxMessageBytes
	}
	if c.MaxJobTimeoutS > 0 || (explicit && c.MaxJobTimeoutS == 0) {
		cur.MaxJobTimeoutS = c.MaxJobTimeoutS
	}
	if c.MaxBgJobTimeoutS > 0 || (explicit && c.MaxBgJobTimeoutS == 0) {
		cur.MaxBgJobTimeoutS = c.MaxBgJobTimeoutS
	}
	if c.SyncQueueWaitS > 0 || (explicit && c.SyncQueueWaitS == 0) {
		cur.SyncQueueWaitS = c.SyncQueueWaitS
	}
	if c.BgQueueWaitS > 0 || (explicit && c.BgQueueWaitS == 0) {
		cur.BgQueueWaitS = c.BgQueueWaitS
	}
	if c.MaxConcurrentJobs > 0 || (explicit && c.MaxConcurrentJobs == 0) {
		cur.MaxConcurrentJobs = c.MaxConcurrentJobs
	}
	if c.MaxQueuedJobs > 0 || (explicit && c.MaxQueuedJobs == 0) {
		cur.MaxQueuedJobs = c.MaxQueuedJobs
	}
	if c.MaxJobCPUs > 0 || (explicit && c.MaxJobCPUs == 0) {
		cur.MaxJobCPUs = c.MaxJobCPUs
	}
	if c.MaxJobPIDs > 0 || (explicit && c.MaxJobPIDs == 0) {
		cur.MaxJobPIDs = c.MaxJobPIDs
	}
	if c.MaxJobTmpBytes > 0 || (explicit && c.MaxJobTmpBytes == 0) {
		cur.MaxJobTmpBytes = c.MaxJobTmpBytes
	}
	if c.MaxJobOutputBytes > 0 || (explicit && c.MaxJobOutputBytes == 0) {
		cur.MaxJobOutputBytes = c.MaxJobOutputBytes
	}
	if c.MaxWriteBackFiles > 0 || (explicit && c.MaxWriteBackFiles == 0) {
		cur.MaxWriteBackFiles = c.MaxWriteBackFiles
	}
	if c.MaxWriteBackBytes > 0 || (explicit && c.MaxWriteBackBytes == 0) {
		cur.MaxWriteBackBytes = c.MaxWriteBackBytes
	}
	if c.VMSliceTimeoutMS > 0 || (explicit && c.VMSliceTimeoutMS == 0) {
		cur.VMSliceTimeoutMS = c.VMSliceTimeoutMS
	}
	if c.VMMaxOpsPerTurn > 0 || (explicit && c.VMMaxOpsPerTurn == 0) {
		cur.VMMaxOpsPerTurn = c.VMMaxOpsPerTurn
	}
	if c.VMTurnTimeoutS > 0 || (explicit && c.VMTurnTimeoutS == 0) {
		cur.VMTurnTimeoutS = c.VMTurnTimeoutS
	}
	if c.VMMemoryBytes > 0 || (explicit && c.VMMemoryBytes == 0) {
		cur.VMMemoryBytes = c.VMMemoryBytes
	}
	if c.TelegramUserID > 0 {
		cur.TelegramUserID = c.TelegramUserID
	}
	if c.WorkerLabels != nil {
		normLabels, lerr := normalizeWorkerLabels(c.WorkerLabels)
		if lerr != nil {
			return Cell{}, lerr
		}
		cur.WorkerLabels = normLabels
	}
	if c.ClearEgressProfile {
		cur.EgressProfile = ""
	} else if ep := strings.TrimSpace(c.EgressProfile); ep != "" {
		if !ValidResourceName(ep) {
			return Cell{}, fmt.Errorf("invalid egress_profile %q", ep)
		}
		cur.EgressProfile = ep
	}
	cur.UpdatedAt = s.now().Unix()
	if _, err := s.db.Exec(ctx, `
		UPDATE cells
		SET owner_user_id = ?, status = ?, plan = ?, max_agents = ?, max_channels = ?, max_sessions = ?,
		    daily_micro_usd_cap = ?, daily_tokens_cap = ?, max_memory_bytes = ?, max_task_memory_bytes = ?, max_storage_bytes = ?,
		    daily_bandwidth_bytes_cap = ?, daily_cpu_time_ms_cap = ?, daily_memory_mb_min_cap = ?,
		    inbox_max_depth = ?, cell_inbox_max_depth = ?, max_message_bytes = ?,
		    max_job_timeout_s = ?, max_bg_job_timeout_s = ?, sync_queue_wait_s = ?, bg_queue_wait_s = ?,
		    max_concurrent_jobs = ?, max_queued_jobs = ?, max_job_cpus = ?, max_job_pids = ?,
		    max_job_tmp_bytes = ?, max_job_output_bytes = ?, max_write_back_files = ?, max_write_back_bytes = ?,
		    vm_slice_timeout_ms = ?, vm_max_ops_per_turn = ?, vm_turn_timeout_s = ?, vm_memory_bytes = ?,
		    telegram_user_id = ?, worker_labels_json = ?, egress_profile = ?, updated_at = ?
		WHERE id = ?`,
		cur.OwnerUserID, cur.Status, cur.Plan, cur.MaxAgents, cur.MaxChannels, cur.MaxSessions,
		cur.DailyMicroUSDCap, cur.DailyTokensCap, cur.MaxMemoryBytes, cur.MaxTaskMemoryBytes, cur.MaxStorageBytes,
		cur.DailyBandwidthBytesCap, cur.DailyCPUTimeMSCap, cur.DailyMemoryMBMinCap,
		cur.InboxMaxDepth, cur.CellInboxMaxDepth, cur.MaxMessageBytes,
		cur.MaxJobTimeoutS, cur.MaxBgJobTimeoutS, cur.SyncQueueWaitS, cur.BgQueueWaitS,
		cur.MaxConcurrentJobs, cur.MaxQueuedJobs, cur.MaxJobCPUs, cur.MaxJobPIDs,
		cur.MaxJobTmpBytes, cur.MaxJobOutputBytes, cur.MaxWriteBackFiles, cur.MaxWriteBackBytes,
		cur.VMSliceTimeoutMS, cur.VMMaxOpsPerTurn, cur.VMTurnTimeoutS, cur.VMMemoryBytes,
		cur.TelegramUserID, encodeWorkerLabels(cur.WorkerLabels), cur.EgressProfile, cur.UpdatedAt, cur.ID,
	); err != nil {
		return Cell{}, err
	}
	s.emit(ctx, Event{CellID: cur.ID, Kind: "cell", Name: cur.Status})
	if cur.EgressProfile != oldEgress || !strings.EqualFold(cur.Plan, oldPlan) {
		s.emit(ctx, Event{CellID: cur.ID, Kind: "cell", Name: "egress_changed"})
	}
	return cur, nil
}

// SetCellTelegramUser remembers the verified Telegram user ID linked to a cell.
func (s *Store) SetCellTelegramUser(ctx context.Context, cellID string, tgUserID int64) error {
	if tgUserID <= 0 {
		return nil
	}
	_, err := s.db.Exec(ctx, `
		UPDATE cells SET telegram_user_id = ?, updated_at = ? WHERE id = ?`,
		tgUserID, s.now().Unix(), cellID,
	)
	return err
}

// DeleteCell removes a cell and all cell-owned definitions and tokens.
func (s *Store) DeleteCell(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, stmt := range []string{"DELETE FROM cell_projects WHERE cell_id=?",
		`DELETE FROM telegram_bot_claims WHERE cell_id = ?`,
		`DELETE FROM cell_tokens WHERE cell_id = ?`,
		`DELETE FROM cell_agents WHERE cell_id = ?`,
		`DELETE FROM cell_models WHERE cell_id = ?`,
		`DELETE FROM cell_channels WHERE cell_id = ?`,
		`DELETE FROM cell_safety_profiles WHERE cell_id = ?`,
		`DELETE FROM cell_memory_profiles WHERE cell_id = ?`,
		`DELETE FROM cell_plugins WHERE cell_id = ?`,
	} {
		if _, err := tx.Exec(ctx, stmt, id); err != nil {
			return err
		}
	}
	res, err := tx.Exec(ctx, `DELETE FROM cells WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.emit(ctx, Event{CellID: id, Kind: "cell", Name: "deleted"})
	return nil
}

// AgentRecord is one persisted agent inside a virtual cell.
type AgentRecord struct {
	CellID         string            `json:"cell_id"`
	Name           string            `json:"name"`
	AgentYAML      string            `json:"agent_yaml"`
	LoopSrc        string            `json:"loop"`
	LoopFiles      map[string]string `json:"loop_files,omitempty"`
	LoopEntry      string            `json:"loop_entry,omitempty"`
	InstructionsMD string            `json:"instructions"`
	Spawn          bool              `json:"spawn,omitempty"`
	Project        string            `json:"project,omitempty"`
	UpdatedAt      int64             `json:"updated_at"`
}

func (s *Store) ListAgents(ctx context.Context, cellID string) ([]AgentRecord, error) {
	rows, err := s.db.Query(ctx, `
		SELECT cell_id, name, agent_yaml, loop_src, loop_files_json, loop_entry, instructions_md, spawn, project, updated_at
		FROM cell_agents WHERE cell_id = ? ORDER BY name ASC`, cellID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentRecord{}
	for rows.Next() {
		var r AgentRecord
		var filesJSON string
		var spawnInt int
		if err := rows.Scan(&r.CellID, &r.Name, &r.AgentYAML, &r.LoopSrc, &filesJSON, &r.LoopEntry, &r.InstructionsMD, &spawnInt, &r.Project, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.Spawn = spawnInt != 0
		if filesJSON != "" {
			_ = json.Unmarshal([]byte(filesJSON), &r.LoopFiles)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetAgent(ctx context.Context, cellID, name string) (AgentRecord, error) {
	var r AgentRecord
	var filesJSON string
	var spawnInt int
	err := s.db.QueryRow(ctx, `
		SELECT cell_id, name, agent_yaml, loop_src, loop_files_json, loop_entry, instructions_md, spawn, project, updated_at
		FROM cell_agents WHERE cell_id = ? AND name = ?`, cellID, name).
		Scan(&r.CellID, &r.Name, &r.AgentYAML, &r.LoopSrc, &filesJSON, &r.LoopEntry, &r.InstructionsMD, &spawnInt, &r.Project, &r.UpdatedAt)
	if err == sql.ErrNoRows {
		return AgentRecord{}, ErrNotFound
	}
	if err != nil {
		return AgentRecord{}, err
	}
	r.Spawn = spawnInt != 0
	if filesJSON != "" {
		_ = json.Unmarshal([]byte(filesJSON), &r.LoopFiles)
	}
	return r, nil
}

func (s *Store) PutAgent(ctx context.Context, r AgentRecord) (AgentRecord, error) {
	return s.writeAgent(ctx, r, false)
}

// CreateAgent imports a definition without replacing a live agent or spawn profile.
func (s *Store) CreateAgent(ctx context.Context, r AgentRecord) (AgentRecord, error) {
	return s.writeAgent(ctx, r, true)
}

func (s *Store) insertAgent(ctx context.Context, cellID, query string, args []any) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Serialize concurrent imports against the same cell on SQLite and Postgres.
	if _, err := tx.Exec(ctx, "UPDATE cells SET max_agents=max_agents WHERE id=?", cellID); err != nil {
		return err
	}
	var limit, used int
	if err := tx.QueryRow(ctx, "SELECT max_agents, (SELECT COUNT(*) FROM cell_agents WHERE cell_id=?) FROM cells WHERE id=? AND status='active'", cellID, cellID).Scan(&limit, &used); err != nil {
		return err
	}
	if limit > 0 && used >= limit {
		return ErrQuota
	}
	res, err := tx.Exec(ctx, query, args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrConflict
	}
	return tx.Commit()
}

func (s *Store) writeAgent(ctx context.Context, r AgentRecord, create bool) (AgentRecord, error) {
	if !ValidResourceName(r.Name) {
		return AgentRecord{}, fmt.Errorf("invalid agent name %q", r.Name)
	}
	r.UpdatedAt = s.now().Unix()
	filesJSON := ""
	if len(r.LoopFiles) > 0 {
		b, err := json.Marshal(r.LoopFiles)
		if err != nil {
			return AgentRecord{}, err
		}
		filesJSON = string(b)
	}
	spawnInt := 0
	if r.Spawn {
		spawnInt = 1
	}
	query := `
		INSERT INTO cell_agents (cell_id, name, agent_yaml, loop_src, loop_files_json, loop_entry, instructions_md, spawn, project, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (cell_id, name) `
	if create {
		query += "DO NOTHING"
	} else {
		query += `DO UPDATE SET
			agent_yaml = excluded.agent_yaml,
			loop_src = excluded.loop_src,
			loop_files_json = excluded.loop_files_json,
			loop_entry = excluded.loop_entry,
			instructions_md = excluded.instructions_md,
			spawn = excluded.spawn,
			project = excluded.project,
			updated_at = excluded.updated_at`
	}
	args := []any{r.CellID, r.Name, r.AgentYAML, r.LoopSrc, filesJSON, r.LoopEntry, r.InstructionsMD, spawnInt, r.Project, r.UpdatedAt}
	if create {
		if err := s.insertAgent(ctx, r.CellID, query, args); err != nil {
			return AgentRecord{}, err
		}
	} else if _, err := s.db.Exec(ctx, query, args...); err != nil {
		return AgentRecord{}, err
	}
	s.emit(ctx, Event{CellID: r.CellID, Kind: "agent", Name: r.Name})
	return r, nil
}

func (s *Store) DeleteAgent(ctx context.Context, cellID, name string) error {
	res, err := s.db.Exec(ctx, `DELETE FROM cell_agents WHERE cell_id = ? AND name = ?`, cellID, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	s.emit(ctx, Event{CellID: cellID, Kind: "agent", Name: name})
	return nil
}

// ModelRecord stores one cell-owned model definition (with secret material kept
// in credentials.Store via SecretService).
type ModelRecord struct {
	CellID        string `json:"cell_id"`
	Name          string `json:"name"`
	ConfigJSON    string `json:"config_json"`
	SecretService string `json:"secret_service,omitempty"`
	UpdatedAt     int64  `json:"updated_at"`
}

func (s *Store) ListModels(ctx context.Context, cellID string) ([]ModelRecord, error) {
	rows, err := s.db.Query(ctx, `
		SELECT cell_id, name, config_json, secret_service, updated_at
		FROM cell_models WHERE cell_id = ? ORDER BY name ASC`, cellID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ModelRecord{}
	for rows.Next() {
		var r ModelRecord
		if err := rows.Scan(&r.CellID, &r.Name, &r.ConfigJSON, &r.SecretService, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetModel(ctx context.Context, cellID, name string) (ModelRecord, error) {
	var r ModelRecord
	err := s.db.QueryRow(ctx, `
		SELECT cell_id, name, config_json, secret_service, updated_at
		FROM cell_models WHERE cell_id = ? AND name = ?`, cellID, name).
		Scan(&r.CellID, &r.Name, &r.ConfigJSON, &r.SecretService, &r.UpdatedAt)
	if err == sql.ErrNoRows {
		return ModelRecord{}, ErrNotFound
	}
	return r, err
}

func (s *Store) PutModel(ctx context.Context, r ModelRecord) (ModelRecord, error) {
	if !ValidResourceName(r.Name) {
		return ModelRecord{}, fmt.Errorf("invalid model name %q", r.Name)
	}
	r.UpdatedAt = s.now().Unix()
	if _, err := s.db.Exec(ctx, `
		INSERT INTO cell_models (cell_id, name, config_json, secret_service, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (cell_id, name) DO UPDATE SET
			config_json = excluded.config_json,
			secret_service = excluded.secret_service,
			updated_at = excluded.updated_at`,
		r.CellID, r.Name, r.ConfigJSON, r.SecretService, r.UpdatedAt,
	); err != nil {
		return ModelRecord{}, err
	}
	s.emit(ctx, Event{CellID: r.CellID, Kind: "model", Name: r.Name})
	return r, nil
}

func (s *Store) DeleteModel(ctx context.Context, cellID, name string) error {
	res, err := s.db.Exec(ctx, `DELETE FROM cell_models WHERE cell_id = ? AND name = ?`, cellID, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	s.emit(ctx, Event{CellID: cellID, Kind: "model", Name: name})
	return nil
}

// ChannelRecord stores one managed channel binding inside a virtual cell.
type ChannelRecord struct {
	CellID               string `json:"cell_id"`
	ID                   string `json:"id"`
	Name                 string `json:"name"`
	Type                 string `json:"type"`
	Agent                string `json:"agent"`
	ConfigJSON           string `json:"config_json"`
	WebhookPathKey       string `json:"webhook_path_key,omitempty"`
	SecretService        string `json:"secret_service,omitempty"`
	WebhookSecretService string `json:"webhook_secret_service,omitempty"`
	Source               string `json:"source"`
	TelegramBotID        int64  `json:"telegram_bot_id,omitempty"`
	OwnerTGUserID        int64  `json:"owner_tg_user_id,omitempty"`
	Status               string `json:"status"`
	LastError            string `json:"last_error,omitempty"`
	UpdatedAt            int64  `json:"updated_at"`
}

func (s *Store) ListChannels(ctx context.Context, cellID string) ([]ChannelRecord, error) {
	rows, err := s.db.Query(ctx, `
		SELECT cell_id, id, name, type, agent, config_json, COALESCE(webhook_path_key, ''),
		       secret_service, webhook_secret_service, source, telegram_bot_id, owner_tg_user_id,
		       status, last_error, updated_at
		FROM cell_channels WHERE cell_id = ? ORDER BY id ASC`, cellID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ChannelRecord{}
	for rows.Next() {
		var r ChannelRecord
		if err := rows.Scan(
			&r.CellID, &r.ID, &r.Name, &r.Type, &r.Agent, &r.ConfigJSON,
			&r.WebhookPathKey, &r.SecretService, &r.WebhookSecretService,
			&r.Source, &r.TelegramBotID, &r.OwnerTGUserID,
			&r.Status, &r.LastError, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListAllActiveChannels returns every channel belonging to an active cell (used
// by the cell-channel reconciler to start/sync stateful outbound channels).
func (s *Store) ListAllActiveChannels(ctx context.Context) ([]ChannelRecord, error) {
	rows, err := s.db.Query(ctx, `
		SELECT ch.cell_id, ch.id, ch.name, ch.type, ch.agent, ch.config_json, COALESCE(ch.webhook_path_key, ''),
		       ch.secret_service, ch.webhook_secret_service, ch.source, ch.telegram_bot_id, ch.owner_tg_user_id,
		       ch.status, ch.last_error, ch.updated_at
		FROM cell_channels ch
		JOIN cells c ON c.id = ch.cell_id
		WHERE c.status = ?
		ORDER BY ch.cell_id ASC, ch.id ASC`, StatusActive)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ChannelRecord{}
	for rows.Next() {
		var r ChannelRecord
		if err := rows.Scan(
			&r.CellID, &r.ID, &r.Name, &r.Type, &r.Agent, &r.ConfigJSON,
			&r.WebhookPathKey, &r.SecretService, &r.WebhookSecretService,
			&r.Source, &r.TelegramBotID, &r.OwnerTGUserID,
			&r.Status, &r.LastError, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetChannel(ctx context.Context, cellID, id string) (ChannelRecord, error) {
	var r ChannelRecord
	err := s.db.QueryRow(ctx, `
		SELECT cell_id, id, name, type, agent, config_json, COALESCE(webhook_path_key, ''),
		       secret_service, webhook_secret_service, source, telegram_bot_id, owner_tg_user_id,
		       status, last_error, updated_at
		FROM cell_channels WHERE cell_id = ? AND id = ?`, cellID, id).
		Scan(
			&r.CellID, &r.ID, &r.Name, &r.Type, &r.Agent, &r.ConfigJSON,
			&r.WebhookPathKey, &r.SecretService, &r.WebhookSecretService,
			&r.Source, &r.TelegramBotID, &r.OwnerTGUserID,
			&r.Status, &r.LastError, &r.UpdatedAt,
		)
	if err == sql.ErrNoRows {
		return ChannelRecord{}, ErrNotFound
	}
	return r, err
}

func (s *Store) GetChannelByWebhookKey(ctx context.Context, key string) (ChannelRecord, Cell, error) {
	var r ChannelRecord
	var c Cell
	var labelsJSON string
	err := s.db.QueryRow(ctx, `
		SELECT ch.cell_id, ch.id, ch.name, ch.type, ch.agent, ch.config_json, COALESCE(ch.webhook_path_key, ''),
		       ch.secret_service, ch.webhook_secret_service, ch.source, ch.telegram_bot_id, ch.owner_tg_user_id,
		       ch.status, ch.last_error, ch.updated_at,
		       c.id, c.owner_user_id, c.status, c.plan, c.max_agents, c.max_channels, c.max_sessions,
		       c.daily_micro_usd_cap, c.daily_tokens_cap, c.max_memory_bytes, c.max_task_memory_bytes, c.max_storage_bytes,
		       c.daily_bandwidth_bytes_cap, c.daily_cpu_time_ms_cap, c.daily_memory_mb_min_cap,
		       c.inbox_max_depth, c.cell_inbox_max_depth, c.max_message_bytes,
		       c.max_job_timeout_s, c.max_bg_job_timeout_s, c.sync_queue_wait_s, c.bg_queue_wait_s,
		       c.max_concurrent_jobs, c.max_queued_jobs, c.max_job_cpus, c.max_job_pids,
		       c.max_job_tmp_bytes, c.max_job_output_bytes, c.max_write_back_files, c.max_write_back_bytes,
		       c.vm_slice_timeout_ms, c.vm_max_ops_per_turn, c.vm_turn_timeout_s, c.vm_memory_bytes,
		       c.telegram_user_id, c.worker_labels_json, c.egress_profile, c.created_at, c.updated_at
		FROM cell_channels ch
		JOIN cells c ON c.id = ch.cell_id
		WHERE ch.webhook_path_key = ?`, key).
		Scan(
			append([]any{
				&r.CellID, &r.ID, &r.Name, &r.Type, &r.Agent, &r.ConfigJSON,
				&r.WebhookPathKey, &r.SecretService, &r.WebhookSecretService,
				&r.Source, &r.TelegramBotID, &r.OwnerTGUserID,
				&r.Status, &r.LastError, &r.UpdatedAt,
			}, cellScanDests(&c, &labelsJSON)...)...,
		)
	if err == sql.ErrNoRows {
		return ChannelRecord{}, Cell{}, ErrNotFound
	}
	if err == nil {
		decodeWorkerLabels(&c, labelsJSON)
	}
	return r, c, err
}

// GetChannelByTelegramBotID looks up a managed or BYO channel by its numeric
// Telegram bot user ID. Returns ErrNotFound when botID <= 0 or missing.
func (s *Store) GetChannelByTelegramBotID(ctx context.Context, botID int64) (ChannelRecord, Cell, error) {
	if botID <= 0 {
		return ChannelRecord{}, Cell{}, ErrNotFound
	}
	var r ChannelRecord
	var c Cell
	var labelsJSON string
	err := s.db.QueryRow(ctx, `
		SELECT ch.cell_id, ch.id, ch.name, ch.type, ch.agent, ch.config_json, COALESCE(ch.webhook_path_key, ''),
		       ch.secret_service, ch.webhook_secret_service, ch.source, ch.telegram_bot_id, ch.owner_tg_user_id,
		       ch.status, ch.last_error, ch.updated_at,
		       c.id, c.owner_user_id, c.status, c.plan, c.max_agents, c.max_channels, c.max_sessions,
		       c.daily_micro_usd_cap, c.daily_tokens_cap, c.max_memory_bytes, c.max_task_memory_bytes, c.max_storage_bytes,
		       c.daily_bandwidth_bytes_cap, c.daily_cpu_time_ms_cap, c.daily_memory_mb_min_cap,
		       c.inbox_max_depth, c.cell_inbox_max_depth, c.max_message_bytes,
		       c.max_job_timeout_s, c.max_bg_job_timeout_s, c.sync_queue_wait_s, c.bg_queue_wait_s,
		       c.max_concurrent_jobs, c.max_queued_jobs, c.max_job_cpus, c.max_job_pids,
		       c.max_job_tmp_bytes, c.max_job_output_bytes, c.max_write_back_files, c.max_write_back_bytes,
		       c.vm_slice_timeout_ms, c.vm_max_ops_per_turn, c.vm_turn_timeout_s, c.vm_memory_bytes,
		       c.telegram_user_id, c.worker_labels_json, c.egress_profile, c.created_at, c.updated_at
		FROM cell_channels ch
		JOIN cells c ON c.id = ch.cell_id
		WHERE ch.telegram_bot_id = ?`, botID).
		Scan(
			append([]any{
				&r.CellID, &r.ID, &r.Name, &r.Type, &r.Agent, &r.ConfigJSON,
				&r.WebhookPathKey, &r.SecretService, &r.WebhookSecretService,
				&r.Source, &r.TelegramBotID, &r.OwnerTGUserID,
				&r.Status, &r.LastError, &r.UpdatedAt,
			}, cellScanDests(&c, &labelsJSON)...)...,
		)
	if err == sql.ErrNoRows {
		return ChannelRecord{}, Cell{}, ErrNotFound
	}
	if err == nil {
		decodeWorkerLabels(&c, labelsJSON)
	}
	return r, c, err
}

func (s *Store) PutChannel(ctx context.Context, r ChannelRecord) (ChannelRecord, error) {
	if r.ID == "" {
		r.ID = "ch_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	}
	if !ValidResourceName(r.ID) {
		return ChannelRecord{}, fmt.Errorf("invalid channel id %q", r.ID)
	}
	if r.Source == "" {
		r.Source = ChannelSourceBYO
	}
	if r.Status == "" {
		r.Status = StatusActive
	}
	r.UpdatedAt = s.now().Unix()
	var pathKey any
	if r.WebhookPathKey != "" {
		pathKey = r.WebhookPathKey
	}
	if _, err := s.db.Exec(ctx, `
		INSERT INTO cell_channels (
			cell_id, id, name, type, agent, config_json, webhook_path_key,
			secret_service, webhook_secret_service, source, telegram_bot_id, owner_tg_user_id,
			status, last_error, updated_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (cell_id, id) DO UPDATE SET
			name = excluded.name,
			type = excluded.type,
			agent = excluded.agent,
			config_json = excluded.config_json,
			webhook_path_key = excluded.webhook_path_key,
			secret_service = excluded.secret_service,
			webhook_secret_service = excluded.webhook_secret_service,
			source = excluded.source,
			telegram_bot_id = excluded.telegram_bot_id,
			owner_tg_user_id = excluded.owner_tg_user_id,
			status = excluded.status,
			last_error = excluded.last_error,
			updated_at = excluded.updated_at`,
		r.CellID, r.ID, r.Name, r.Type, r.Agent, r.ConfigJSON, pathKey,
		r.SecretService, r.WebhookSecretService, r.Source, r.TelegramBotID, r.OwnerTGUserID,
		r.Status, r.LastError, r.UpdatedAt,
	); err != nil {
		if isUniqueErr(err) {
			return ChannelRecord{}, fmt.Errorf("%w: telegram bot or webhook key already registered", ErrConflict)
		}
		return ChannelRecord{}, err
	}
	s.emit(ctx, Event{CellID: r.CellID, Kind: "channel", Name: r.ID})
	return r, nil
}

func (s *Store) SetChannelStatus(ctx context.Context, cellID, id, status, lastErr string) error {
	_, err := s.db.Exec(ctx, `
		UPDATE cell_channels SET status = ?, last_error = ?, updated_at = ? WHERE cell_id = ? AND id = ?`,
		status, lastErr, s.now().Unix(), cellID, id,
	)
	if err == nil {
		s.emit(ctx, Event{CellID: cellID, Kind: "channel", Name: id})
	}
	return err
}

func (s *Store) DeleteChannel(ctx context.Context, cellID, id string) error {
	res, err := s.db.Exec(ctx, `DELETE FROM cell_channels WHERE cell_id = ? AND id = ?`, cellID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	s.emit(ctx, Event{CellID: cellID, Kind: "channel", Name: id})
	return nil
}

// TelegramBotClaim tracks an in-flight Studio / Guided Tour flow to create a
// Telegram Managed Bot (Bot API 9.6) and attach it to a virtual cell.
type TelegramBotClaim struct {
	ID                string `json:"claim_id"`
	CellID            string `json:"cell_id"`
	ChannelName       string `json:"channel_name"`
	Agent             string `json:"agent"`
	SuggestedUsername string `json:"suggested_username,omitempty"`
	SuggestedName     string `json:"suggested_name,omitempty"`
	AllowUsersJSON    string `json:"allow_users_json,omitempty"`
	MediaAllowJSON    string `json:"media_allow_json,omitempty"`
	MediaMaxBytes     int    `json:"media_max_bytes,omitempty"`
	TelegramUserID    int64  `json:"telegram_user_id,omitempty"`
	RequestID         int32  `json:"request_id,omitempty"`
	Status            string `json:"status"`
	ResultChannelID   string `json:"result_channel_id,omitempty"`
	BotID             int64  `json:"bot_id,omitempty"`
	BotUsername       string `json:"bot_username,omitempty"`
	Error             string `json:"error,omitempty"`
	ExpiresAt         int64  `json:"expires_at"`
	CreatedAt         int64  `json:"created_at"`
	UpdatedAt         int64  `json:"updated_at"`
}

func (s *Store) CreateTelegramClaim(ctx context.Context, c TelegramBotClaim) (TelegramBotClaim, error) {
	if c.ID == "" {
		k, err := generateID(18)
		if err != nil {
			return TelegramBotClaim{}, err
		}
		// Keep "newbot_<id>" <= 64 chars for Telegram /start deep links.
		c.ID = "clm_" + k
	}
	if c.Status == "" {
		c.Status = ClaimStatusPending
	}
	if strings.TrimSpace(c.AllowUsersJSON) == "" {
		c.AllowUsersJSON = "[]"
	}
	if strings.TrimSpace(c.MediaAllowJSON) == "" {
		c.MediaAllowJSON = "[]"
	}
	now := s.now().Unix()
	if c.ExpiresAt <= 0 {
		c.ExpiresAt = now + 600
	}
	c.CreatedAt = now
	c.UpdatedAt = now
	if _, err := s.db.Exec(ctx, `
		INSERT INTO telegram_bot_claims (
			id, cell_id, channel_name, agent, suggested_username, suggested_name,
			allow_users_json, media_allow_json, media_max_bytes, telegram_user_id, request_id, status, result_channel_id,
			bot_id, bot_username, error, expires_at, created_at, updated_at
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.CellID, c.ChannelName, c.Agent, c.SuggestedUsername, c.SuggestedName,
		c.AllowUsersJSON, c.MediaAllowJSON, c.MediaMaxBytes, c.TelegramUserID, c.RequestID, c.Status, c.ResultChannelID,
		c.BotID, c.BotUsername, c.Error, c.ExpiresAt, c.CreatedAt, c.UpdatedAt,
	); err != nil {
		return TelegramBotClaim{}, err
	}
	return c, nil
}

func scanTelegramClaim(row interface{ Scan(...any) error }) (TelegramBotClaim, error) {
	var c TelegramBotClaim
	err := row.Scan(
		&c.ID, &c.CellID, &c.ChannelName, &c.Agent, &c.SuggestedUsername, &c.SuggestedName,
		&c.AllowUsersJSON, &c.MediaAllowJSON, &c.MediaMaxBytes, &c.TelegramUserID, &c.RequestID, &c.Status, &c.ResultChannelID,
		&c.BotID, &c.BotUsername, &c.Error, &c.ExpiresAt, &c.CreatedAt, &c.UpdatedAt,
	)
	return c, err
}

func (s *Store) GetTelegramClaim(ctx context.Context, id string) (TelegramBotClaim, error) {
	c, err := scanTelegramClaim(s.db.QueryRow(ctx, `
		SELECT id, cell_id, channel_name, agent, suggested_username, suggested_name,
		       allow_users_json, media_allow_json, media_max_bytes, telegram_user_id, request_id, status, result_channel_id,
		       bot_id, bot_username, error, expires_at, created_at, updated_at
		FROM telegram_bot_claims WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return TelegramBotClaim{}, ErrNotFound
	}
	if err != nil {
		return TelegramBotClaim{}, err
	}
	if c.Status == ClaimStatusPending && s.now().Unix() > c.ExpiresAt {
		c.Status = ClaimStatusExpired
	}
	return c, nil
}

// BindTelegramClaimUser pairs a pending claim with the Telegram user who pressed
// /start in the Manager Bot. Refuses expired claims or claims bound to another user.
func (s *Store) BindTelegramClaimUser(ctx context.Context, id string, tgUserID int64, requestID int32) (TelegramBotClaim, error) {
	c, err := s.GetTelegramClaim(ctx, id)
	if err != nil {
		return TelegramBotClaim{}, err
	}
	if c.Status == ClaimStatusExpired {
		return TelegramBotClaim{}, errors.New("telegram bot link has expired; start again from Studio")
	}
	if c.Status != ClaimStatusPending {
		return TelegramBotClaim{}, fmt.Errorf("telegram bot link is no longer pending (%s)", c.Status)
	}
	if c.TelegramUserID > 0 && c.TelegramUserID != tgUserID {
		return TelegramBotClaim{}, fmt.Errorf("%w: claim belongs to another Telegram account", ErrConflict)
	}
	c.TelegramUserID = tgUserID
	if requestID != 0 {
		c.RequestID = requestID
	} else if c.RequestID == 0 {
		c.RequestID = int32(s.now().UnixNano() & 0x7fffffff)
		if c.RequestID == 0 {
			c.RequestID = 1
		}
	}
	c.UpdatedAt = s.now().Unix()
	if _, err := s.db.Exec(ctx, `
		UPDATE telegram_bot_claims SET telegram_user_id = ?, request_id = ?, updated_at = ? WHERE id = ?`,
		c.TelegramUserID, c.RequestID, c.UpdatedAt, c.ID,
	); err != nil {
		return TelegramBotClaim{}, err
	}
	return c, nil
}

// MatchPendingTelegramClaim finds the best matching active claim for tgUserID.
// When several claims are pending for the same user, an exact case-insensitive
// match on suggested_username wins over newest creation time.
func (s *Store) MatchPendingTelegramClaim(ctx context.Context, tgUserID int64, botUsername string) (TelegramBotClaim, error) {
	if tgUserID <= 0 {
		return TelegramBotClaim{}, ErrNotFound
	}
	now := s.now().Unix()
	rows, err := s.db.Query(ctx, `
		SELECT id, cell_id, channel_name, agent, suggested_username, suggested_name,
		       allow_users_json, media_allow_json, media_max_bytes, telegram_user_id, request_id, status, result_channel_id,
		       bot_id, bot_username, error, expires_at, created_at, updated_at
		FROM telegram_bot_claims
		WHERE telegram_user_id = ? AND status = ? AND expires_at >= ?
		ORDER BY created_at DESC`,
		tgUserID, ClaimStatusPending, now,
	)
	if err != nil {
		return TelegramBotClaim{}, err
	}
	defer rows.Close()
	var list []TelegramBotClaim
	for rows.Next() {
		c, err := scanTelegramClaim(rows)
		if err != nil {
			return TelegramBotClaim{}, err
		}
		list = append(list, c)
	}
	if err := rows.Err(); err != nil {
		return TelegramBotClaim{}, err
	}
	if len(list) == 0 {
		return TelegramBotClaim{}, ErrNotFound
	}
	want := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(botUsername), "@"))
	if want != "" {
		for _, c := range list {
			if strings.ToLower(strings.TrimPrefix(strings.TrimSpace(c.SuggestedUsername), "@")) == want {
				return c, nil
			}
		}
	}
	return list[0], nil
}

func (s *Store) CompleteTelegramClaim(ctx context.Context, id, channelID string, botID int64, botUsername string) error {
	now := s.now().Unix()
	res, err := s.db.Exec(ctx, `
		UPDATE telegram_bot_claims
		SET status = ?, result_channel_id = ?, bot_id = ?, bot_username = ?, error = '', updated_at = ?
		WHERE id = ?`,
		ClaimStatusReady, channelID, botID, botUsername, now, id,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if c, gerr := s.GetTelegramClaim(ctx, id); gerr == nil {
		s.emit(ctx, Event{CellID: c.CellID, Kind: "telegram_claim", Name: id})
	}
	return nil
}

func (s *Store) FailTelegramClaim(ctx context.Context, id, errMsg string) error {
	_, err := s.db.Exec(ctx, `
		UPDATE telegram_bot_claims SET status = ?, error = ?, updated_at = ? WHERE id = ?`,
		ClaimStatusFailed, errMsg, s.now().Unix(), id,
	)
	return err
}

// SafetyRecord holds a cell-owned safety profile, classifier, or script filter.
type SafetyRecord struct {
	CellID     string `json:"cell_id"`
	Kind       string `json:"kind"` // profile | classifier | script_filter
	Name       string `json:"name"`
	ConfigJSON string `json:"config_json"`
	UpdatedAt  int64  `json:"updated_at"`
}

func (s *Store) ListSafety(ctx context.Context, cellID string) ([]SafetyRecord, error) {
	rows, err := s.db.Query(ctx, `
		SELECT cell_id, kind, name, config_json, updated_at
		FROM cell_safety_profiles WHERE cell_id = ? ORDER BY kind ASC, name ASC`, cellID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SafetyRecord{}
	for rows.Next() {
		var r SafetyRecord
		if err := rows.Scan(&r.CellID, &r.Kind, &r.Name, &r.ConfigJSON, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) PutSafety(ctx context.Context, r SafetyRecord) (SafetyRecord, error) {
	if !ValidResourceName(r.Name) {
		return SafetyRecord{}, fmt.Errorf("invalid safety %s name %q", r.Kind, r.Name)
	}
	r.UpdatedAt = s.now().Unix()
	if _, err := s.db.Exec(ctx, `
		INSERT INTO cell_safety_profiles (cell_id, kind, name, config_json, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (cell_id, kind, name) DO UPDATE SET
			config_json = excluded.config_json,
			updated_at = excluded.updated_at`,
		r.CellID, r.Kind, r.Name, r.ConfigJSON, r.UpdatedAt,
	); err != nil {
		return SafetyRecord{}, err
	}
	s.emit(ctx, Event{CellID: r.CellID, Kind: "safety", Name: r.Kind + ":" + r.Name})
	return r, nil
}

func (s *Store) DeleteSafety(ctx context.Context, cellID, kind, name string) error {
	res, err := s.db.Exec(ctx, `DELETE FROM cell_safety_profiles WHERE cell_id = ? AND kind = ? AND name = ?`, cellID, kind, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	s.emit(ctx, Event{CellID: cellID, Kind: "safety", Name: kind + ":" + name})
	return nil
}

// MemoryProfileRecord stores one cell-owned memory profile backed by main_db.
type MemoryProfileRecord struct {
	CellID     string `json:"cell_id"`
	Name       string `json:"name"`
	ConfigJSON string `json:"config_json"`
	UpdatedAt  int64  `json:"updated_at"`
}

func (s *Store) ListMemoryProfiles(ctx context.Context, cellID string) ([]MemoryProfileRecord, error) {
	rows, err := s.db.Query(ctx, `
		SELECT cell_id, name, config_json, updated_at
		FROM cell_memory_profiles WHERE cell_id = ? ORDER BY name ASC`, cellID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MemoryProfileRecord{}
	for rows.Next() {
		var r MemoryProfileRecord
		if err := rows.Scan(&r.CellID, &r.Name, &r.ConfigJSON, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) PutMemoryProfile(ctx context.Context, r MemoryProfileRecord) (MemoryProfileRecord, error) {
	if !ValidResourceName(r.Name) {
		return MemoryProfileRecord{}, fmt.Errorf("invalid memory profile name %q", r.Name)
	}
	r.UpdatedAt = s.now().Unix()
	if _, err := s.db.Exec(ctx, `
		INSERT INTO cell_memory_profiles (cell_id, name, config_json, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT (cell_id, name) DO UPDATE SET
			config_json = excluded.config_json,
			updated_at = excluded.updated_at`,
		r.CellID, r.Name, r.ConfigJSON, r.UpdatedAt,
	); err != nil {
		return MemoryProfileRecord{}, err
	}
	s.emit(ctx, Event{CellID: r.CellID, Kind: "memory", Name: r.Name})
	return r, nil
}

func (s *Store) DeleteMemoryProfile(ctx context.Context, cellID, name string) error {
	res, err := s.db.Exec(ctx, `DELETE FROM cell_memory_profiles WHERE cell_id = ? AND name = ?`, cellID, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	s.emit(ctx, Event{CellID: cellID, Kind: "memory", Name: name})
	return nil
}

// PluginFileRecord stores one file inside a cell's custom TypeScript plugin package.
type PluginFileRecord struct {
	CellID    string `json:"cell_id"`
	Pkg       string `json:"pkg"`
	FilePath  string `json:"file_path"`
	Content   string `json:"content"`
	UpdatedAt int64  `json:"updated_at"`
}

func (s *Store) ListPluginFiles(ctx context.Context, cellID string) ([]PluginFileRecord, error) {
	rows, err := s.db.Query(ctx, `
		SELECT cell_id, pkg, file_path, content, updated_at
		FROM cell_plugins WHERE cell_id = ? ORDER BY pkg ASC, file_path ASC`, cellID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PluginFileRecord{}
	for rows.Next() {
		var r PluginFileRecord
		if err := rows.Scan(&r.CellID, &r.Pkg, &r.FilePath, &r.Content, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) PutPluginFile(ctx context.Context, r PluginFileRecord) (PluginFileRecord, error) {
	if !ValidResourceName(r.Pkg) {
		return PluginFileRecord{}, fmt.Errorf("invalid plugin package name %q", r.Pkg)
	}
	r.UpdatedAt = s.now().Unix()
	if _, err := s.db.Exec(ctx, `
		INSERT INTO cell_plugins (cell_id, pkg, file_path, content, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (cell_id, pkg, file_path) DO UPDATE SET
			content = excluded.content,
			updated_at = excluded.updated_at`,
		r.CellID, r.Pkg, r.FilePath, r.Content, r.UpdatedAt,
	); err != nil {
		return PluginFileRecord{}, err
	}
	s.emit(ctx, Event{CellID: r.CellID, Kind: "plugin", Name: r.Pkg})
	return r, nil
}

func (s *Store) DeletePluginPackage(ctx context.Context, cellID, pkg string) error {
	res, err := s.db.Exec(ctx, `DELETE FROM cell_plugins WHERE cell_id = ? AND pkg = ?`, cellID, pkg)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	s.emit(ctx, Event{CellID: cellID, Kind: "plugin", Name: pkg})
	return nil
}

func (s *Store) DeletePluginFile(ctx context.Context, cellID, pkg, filePath string) error {
	res, err := s.db.Exec(ctx, `DELETE FROM cell_plugins WHERE cell_id = ? AND pkg = ? AND file_path = ?`, cellID, pkg, filePath)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	s.emit(ctx, Event{CellID: cellID, Kind: "plugin", Name: pkg})
	return nil
}

// NewRandomKey returns a random URL-safe key string (used for webhook paths and secrets).
func NewRandomKey(nBytes int) (string, error) {
	if nBytes <= 0 {
		nBytes = 24
	}
	return generateID(nBytes)
}

func isUniqueErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique") || strings.Contains(msg, "duplicate key") || strings.Contains(msg, "23505")
}

// MarshalJSONConfig marshals any config value cleanly for storage in *_json columns.
func MarshalJSONConfig(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// DecodeJSONConfig unmarshals a stored *_json column into dst.
func DecodeJSONConfig(raw string, dst any) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return json.Unmarshal([]byte(raw), dst)
}

func hexHash(b []byte) string { return hex.EncodeToString(b) }
