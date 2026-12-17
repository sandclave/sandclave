// Package workerqueue persists disaggregated shell job leases, worker tokens,
// and live worker heartbeats across SQLite and PostgreSQL via storedb.
package workerqueue

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/storedb"
)

// ErrTenantMemoryCeiling is returned when a tenant's concurrent active sandbox
// memory reservations would exceed its configured ceiling.
var ErrTenantMemoryCeiling = errors.New("tenant sandbox memory ceiling exceeded")

// ErrQueueFull is returned when a tenant's queued remote sandbox job limit is reached.
var ErrQueueFull = errors.New("tenant sandbox job queue full")

// ErrWorkerIDOwned is returned when a worker ID is already owned by another active token.
var ErrWorkerIDOwned = errors.New("worker id belongs to another token")

// ErrLeaseLost is returned when a job lease has expired or been reclaimed.
var ErrLeaseLost = errors.New("job lease lost or inactive")

const (
	StatusQueued    = "queued"
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"

	MaxTailBytes    = 16 << 10
	DefaultLeaseTTL = 45 * time.Second

	// DefaultStaleWorkerRetention is how long an inactive worker row remains
	// visible in Studio after its last poll/heartbeat before housekeeping removes it.
	DefaultStaleWorkerRetention = 15 * time.Minute
	// DefaultRevokedTokenRetention is how long a revoked worker token row
	// remains visible before housekeeping removes it.
	DefaultRevokedTokenRetention = 15 * time.Minute
	// DefaultWorkerSweepInterval is how often stale workers and revoked tokens
	// are pruned from the workerqueue store.
	DefaultWorkerSweepInterval = 5 * time.Minute
)

// Store manages worker tokens, worker registrations, and disaggregated shell jobs.
type Store struct {
	db  *storedb.DB
	now func() time.Time
}

// TokenInfo describes an issued worker runner token (secret digest omitted).
type TokenInfo struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Labels    []string `json:"labels"`
	CreatedAt int64    `json:"created_at"`
	ExpiresAt int64    `json:"expires_at,omitempty"`
	RevokedAt int64    `json:"revoked_at,omitempty"`
}

// WorkerInfo describes one registered external worker process.
type WorkerInfo struct {
	ID          string   `json:"id"`
	TokenID     string   `json:"token_id,omitempty"`
	Name        string   `json:"name"`
	Labels      []string `json:"labels"`
	Provider    string   `json:"provider"`
	Concurrency int      `json:"concurrency"`
	ActiveJobs  int      `json:"active_jobs"`
	LastSeen    int64    `json:"last_seen"`
}

// AddedEntry describes one new/mutated workspace file produced by a remote job.
type AddedEntry struct {
	Path   string `json:"path"`
	Handle string `json:"handle"`
	MIME   string `json:"mime"`
	Size   int64  `json:"size"`
	Exec   bool   `json:"exec,omitempty"`
}

// EnqueueRequest captures everything needed for an external worker to run a shell job.
type EnqueueRequest struct {
	ID                      string
	Owner                   string
	Agent                   string
	SessionKey              string
	UserUUID                string
	MembershipUUID          string
	TenantKey               string
	Profile                 string
	Environment             string
	Scope                   string
	Project                 string
	Command                 string
	Env                     map[string]string
	Image                   string
	Rootfs                  string
	Labels                  []string
	Packages                []string
	Manifest                []files.Entry
	BaseRevisions           map[string]int64
	Ignore                  []string
	WorkDir                 string
	Network                 string
	NetPolicyJSON           string
	MemBytes                int64
	CPULimit                float64
	TimeoutMS               int64
	QueueTimeoutMS          int64
	OutputLimit             int64
	PIDsLimit               int
	TmpLimit                int64
	WriteBackFiles          int
	WriteBackBytes          int64
	Background              bool
	MaxBandwidthBytes       int64
	MaxTenantMemBytes       int64
	MaxTenantConcurrentJobs int
	MaxTenantQueuedJobs     int
}

// PollRequest updates a worker's heartbeat and requests a label-compatible queued job.
type PollRequest struct {
	TokenID           string
	WorkerID          string
	Name              string
	Labels            []string
	Provider          string
	Concurrency       int
	ActiveJobs        int
	FreeSlots         int
	AvailableMemBytes int64
	LeaseTTL          time.Duration
}

// CompleteRequest submits the final outcome and output delta from a remote worker.
type CompleteRequest struct {
	TokenID, LeaseToken string
	JobID               string
	WorkerID            string
	Status              string // completed | failed | cancelled
	ExitCode            int
	TimedOut            bool
	Truncated           bool
	Error               string
	StdoutTail          string
	StderrTail          string
	Added               []AddedEntry
	Deleted             []string
	CPUMS               int64
	WallTimeMS          int64
	PeakMemBytes        int64
	OOMKilled           bool
	IngressBytes        int64
	EgressBytes         int64
}

// JobRecord is the persisted job state + specification.
type JobRecord struct {
	TokenID, LeaseToken     string `json:"-"`
	ID                      string
	Owner                   string
	Agent                   string
	SessionKey              string
	UserUUID                string
	MembershipUUID          string
	TenantKey               string
	Profile                 string
	Environment             string
	Scope                   string
	Project                 string
	Command                 string
	Env                     map[string]string
	Image                   string
	Rootfs                  string
	Labels                  []string
	Packages                []string
	Manifest                []files.Entry
	BaseRevisions           map[string]int64
	Ignore                  []string
	WorkDir                 string
	Network                 string
	NetPolicyJSON           string
	MemBytes                int64
	CPULimit                float64
	TimeoutMS               int64
	QueueExpiresAt          int64
	OutputLimit             int64
	PIDsLimit               int
	TmpLimit                int64
	WriteBackFiles          int
	WriteBackBytes          int64
	Background              bool
	MaxBandwidthBytes       int64
	MaxTenantMemBytes       int64
	MaxTenantConcurrentJobs int
	Status                  string
	WorkerID                string
	LeaseExpiresAt          int64
	CancelRequested         bool
	StdoutTail              string
	StderrTail              string
	ExitCode                int
	TimedOut                bool
	Truncated               bool
	Error                   string
	Added                   []AddedEntry
	Deleted                 []string
	CPUMS                   int64
	WallTimeMS              int64
	PeakMemBytes            int64
	OOMKilled               bool
	IngressBytes            int64
	EgressBytes             int64
	CreatedAt               int64
	StartedAt               int64
	FinishedAt              int64
	Committed               bool
	CommitState             int
	ChangesJSON             string
}

var tableDDLStatements = []string{
	"CREATE TABLE IF NOT EXISTS worker_admission (id INTEGER PRIMARY KEY)",
	"INSERT INTO worker_admission (id) VALUES (1) ON CONFLICT (id) DO NOTHING",
	"CREATE TABLE IF NOT EXISTS worker_uploads (lease TEXT NOT NULL, handle TEXT NOT NULL, size BIGINT NOT NULL, PRIMARY KEY(lease,handle))",
	`CREATE TABLE IF NOT EXISTS worker_tokens (
		id         TEXT PRIMARY KEY,
		name       TEXT NOT NULL,
		token_hash TEXT UNIQUE NOT NULL,
		labels_json TEXT NOT NULL DEFAULT '[]',
		created_at BIGINT NOT NULL,
		expires_at BIGINT NOT NULL DEFAULT 0,
		revoked_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE TABLE IF NOT EXISTS workers (
		id          TEXT PRIMARY KEY,
		token_id    TEXT NOT NULL DEFAULT '',
		name        TEXT NOT NULL,
		labels_json TEXT NOT NULL DEFAULT '[]',
		provider    TEXT NOT NULL DEFAULT '',
		concurrency INTEGER NOT NULL DEFAULT 1,
		active_jobs INTEGER NOT NULL DEFAULT 0,
		last_seen   BIGINT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS shell_jobs (
		id               TEXT PRIMARY KEY,
		owner            TEXT NOT NULL,
		agent            TEXT NOT NULL DEFAULT '',
		session_key      TEXT NOT NULL DEFAULT '',
		user_uuid        TEXT NOT NULL DEFAULT '',
		membership_uuid  TEXT NOT NULL DEFAULT '',
		tenant_key       TEXT NOT NULL DEFAULT '',
		profile          TEXT NOT NULL DEFAULT '',
		environment      TEXT NOT NULL DEFAULT '',
		scope            TEXT NOT NULL DEFAULT '',
		project          TEXT NOT NULL DEFAULT '',
		command          TEXT NOT NULL,
		env_json         TEXT NOT NULL DEFAULT '{}',
		image            TEXT NOT NULL DEFAULT '',
		rootfs           TEXT NOT NULL DEFAULT '',
		labels_json      TEXT NOT NULL DEFAULT '[]',
		packages_json    TEXT NOT NULL DEFAULT '[]',
		manifest_json    TEXT NOT NULL DEFAULT '[]',
		revisions_json   TEXT NOT NULL DEFAULT '{}',
		ignore_json      TEXT NOT NULL DEFAULT '[]',
		work_dir         TEXT NOT NULL DEFAULT '',
		network          TEXT NOT NULL DEFAULT '',
		net_policy_json  TEXT NOT NULL DEFAULT '',
		mem_bytes        BIGINT NOT NULL DEFAULT 0,
		cpu_limit           DOUBLE PRECISION NOT NULL DEFAULT 0,
		timeout_ms          BIGINT NOT NULL DEFAULT 60000,
		queue_expires_at    BIGINT NOT NULL DEFAULT 0,
		output_limit        BIGINT NOT NULL DEFAULT 262144,
		pids_limit          INTEGER NOT NULL DEFAULT 0,
		tmp_limit           BIGINT NOT NULL DEFAULT 0,
		write_back_files    INTEGER NOT NULL DEFAULT 10000,
		write_back_bytes    BIGINT NOT NULL DEFAULT 1073741824,
		is_background       INTEGER NOT NULL DEFAULT 0,
		max_bandwidth_bytes BIGINT NOT NULL DEFAULT 0,
		max_tenant_mem_bytes BIGINT NOT NULL DEFAULT 0,
		max_tenant_concurrent_jobs INTEGER NOT NULL DEFAULT 0,
		status              TEXT NOT NULL,
		worker_id           TEXT NOT NULL DEFAULT '',
		lease_expires_at    BIGINT NOT NULL DEFAULT 0,
		cancel_requested    INTEGER NOT NULL DEFAULT 0,
		stdout_tail         TEXT NOT NULL DEFAULT '',
		stderr_tail         TEXT NOT NULL DEFAULT '',
		exit_code           INTEGER NOT NULL DEFAULT 0,
		timed_out           INTEGER NOT NULL DEFAULT 0,
		truncated           INTEGER NOT NULL DEFAULT 0,
		err_msg             TEXT NOT NULL DEFAULT '',
		added_json          TEXT NOT NULL DEFAULT '[]',
		deleted_json        TEXT NOT NULL DEFAULT '[]',
		cpu_ms              BIGINT NOT NULL DEFAULT 0,
		wall_time_ms        BIGINT NOT NULL DEFAULT 0,
		peak_mem_bytes      BIGINT NOT NULL DEFAULT 0,
		oom_killed          INTEGER NOT NULL DEFAULT 0,
		ingress_bytes       BIGINT NOT NULL DEFAULT 0,
		egress_bytes        BIGINT NOT NULL DEFAULT 0,
		created_at          BIGINT NOT NULL,
		started_at       BIGINT NOT NULL DEFAULT 0,
		finished_at      BIGINT NOT NULL DEFAULT 0,
		committed        INTEGER NOT NULL DEFAULT 0,
		changes_json     TEXT NOT NULL DEFAULT ''
	)`,
}

var indexDDLStatements = []string{
	`CREATE INDEX IF NOT EXISTS idx_shell_jobs_status_lease ON shell_jobs(status, lease_expires_at)`,
	`CREATE INDEX IF NOT EXISTS idx_shell_jobs_status_deadline ON shell_jobs(status, queue_expires_at)`,
	`CREATE INDEX IF NOT EXISTS idx_shell_jobs_status_created ON shell_jobs(status, created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_shell_jobs_owner ON shell_jobs(owner, status)`,
	`CREATE INDEX IF NOT EXISTS idx_shell_jobs_tenant_status ON shell_jobs(tenant_key, status)`,
	`CREATE INDEX IF NOT EXISTS idx_shell_jobs_worker_status ON shell_jobs(worker_id, status)`,
}

// Open initializes the worker queue schema on the given storedb target.
func Open(target string) (*Store, error) {
	db, err := storedb.Open(target)
	if err != nil {
		return nil, fmt.Errorf("workerqueue: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, stmt := range tableDDLStatements {
		if err := db.ExecDDL(ctx, stmt); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("workerqueue schema: %w", err)
		}
	}
	for _, col := range []struct{ name, def string }{
		{"claimed_token_id", "TEXT NOT NULL DEFAULT ''"}, {"lease_token", "TEXT NOT NULL DEFAULT ''"},
		{"user_uuid", "TEXT NOT NULL DEFAULT ''"},
		{"membership_uuid", "TEXT NOT NULL DEFAULT ''"},
		{"tenant_key", "TEXT NOT NULL DEFAULT ''"},
		{"changes_json", "TEXT NOT NULL DEFAULT ''"},
		{"is_background", "INTEGER NOT NULL DEFAULT 0"},
		{"max_bandwidth_bytes", "BIGINT NOT NULL DEFAULT 0"},
		{"max_tenant_mem_bytes", "BIGINT NOT NULL DEFAULT 0"},
		{"max_tenant_concurrent_jobs", "INTEGER NOT NULL DEFAULT 0"},
		{"queue_expires_at", "BIGINT NOT NULL DEFAULT 0"},
		{"pids_limit", "INTEGER NOT NULL DEFAULT 0"},
		{"tmp_limit", "BIGINT NOT NULL DEFAULT 0"},
		{"wall_time_ms", "BIGINT NOT NULL DEFAULT 0"},
		{"peak_mem_bytes", "BIGINT NOT NULL DEFAULT 0"},
		{"oom_killed", "INTEGER NOT NULL DEFAULT 0"},
		{"ingress_bytes", "BIGINT NOT NULL DEFAULT 0"},
		{"egress_bytes", "BIGINT NOT NULL DEFAULT 0"},
		{"net_policy_json", "TEXT NOT NULL DEFAULT ''"},
		{"packages_json", "TEXT NOT NULL DEFAULT '[]'"},
	} {
		if err := db.EnsureColumn(ctx, "shell_jobs", col.name, col.def); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("workerqueue migrate %s: %w", col.name, err)
		}
	}
	for _, col := range []struct{ table, name, def string }{
		{"worker_tokens", "expires_at", "BIGINT NOT NULL DEFAULT 0"},
		{"workers", "token_id", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := db.EnsureColumn(ctx, col.table, col.name, col.def); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("workerqueue migrate %s.%s: %w", col.table, col.name, err)
		}
	}
	for _, stmt := range indexDDLStatements {
		if err := db.ExecDDL(ctx, stmt); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("workerqueue schema: %w", err)
		}
	}
	return &Store{db: db, now: time.Now}, nil
}

// Close releases database resources.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

func trimTail(s string) string {
	if len(s) <= MaxTailBytes {
		return s
	}
	return strings.ToValidUTF8(s[len(s)-MaxTailBytes:], "")
}

func normalizeLabels(labels []string) []string {
	if len(labels) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, l := range labels {
		v := strings.TrimSpace(l)
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func isScopedWorkerLabel(label string) bool {
	v := strings.ToLower(strings.TrimSpace(label))
	return strings.HasPrefix(v, "browser:") || strings.HasPrefix(v, "cell:")
}

func labelsMatch(required, offered []string) bool {
	reqSet := make(map[string]bool, len(required))
	for _, r := range required {
		if v := strings.TrimSpace(r); v != "" {
			reqSet[v] = true
		}
	}
	have := make(map[string]bool, len(offered))
	for _, l := range offered {
		v := strings.TrimSpace(l)
		if v == "" {
			continue
		}
		// Scoped worker labels (browser:*, cell:*) are bidirectional: a scoped
		// worker may only claim jobs that explicitly require that scope label.
		if isScopedWorkerLabel(v) && !reqSet[v] {
			return false
		}
		have[v] = true
	}
	for req := range reqSet {
		if !have[req] {
			return false
		}
	}
	return true
}

// MintToken generates a new worker bearer token ("afw_..."), persists its
// SHA-256 hash, and returns the plaintext token once alongside TokenInfo.
func (s *Store) MintToken(ctx context.Context, name string, labels []string) (string, TokenInfo, error) {
	return s.MintTokenWithTTL(ctx, name, labels, 0)
}

// MintTokenWithTTL generates a new worker bearer token with an optional TTL.
// When ttl == 0 and any label is "browser:*", a default 24h TTL is applied.
func (s *Store) MintTokenWithTTL(ctx context.Context, name string, labels []string, ttl time.Duration) (string, TokenInfo, error) {
	var rawBytes [24]byte
	if _, err := rand.Read(rawBytes[:]); err != nil {
		return "", TokenInfo{}, err
	}
	plain := "afw_" + hex.EncodeToString(rawBytes[:])
	now := s.now()
	normLabels := normalizeLabels(labels)
	var expiresAt int64
	if ttl > 0 {
		expiresAt = now.Add(ttl).Unix()
	} else {
		for _, label := range normLabels {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(label)), "browser:") {
				expiresAt = now.Add(24 * time.Hour).Unix()
				break
			}
		}
	}
	info := TokenInfo{
		ID:        "wt-" + uuid.NewString()[:8],
		Name:      strings.TrimSpace(name),
		Labels:    normLabels,
		CreatedAt: now.Unix(),
		ExpiresAt: expiresAt,
	}
	if info.Name == "" {
		info.Name = info.ID
	}
	lj, _ := json.Marshal(info.Labels)
	if _, err := s.db.Exec(ctx,
		`INSERT INTO worker_tokens (id, name, token_hash, labels_json, created_at, expires_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, 0)`,
		info.ID, info.Name, hashToken(plain), string(lj), info.CreatedAt, info.ExpiresAt); err != nil {
		return "", TokenInfo{}, fmt.Errorf("workerqueue mint token: %w", err)
	}
	return plain, info, nil
}

// RevokeToken marks a worker token as revoked.
func (s *Store) RevokeToken(ctx context.Context, id string) error {
	res, err := s.db.Exec(ctx, `UPDATE worker_tokens SET revoked_at = ? WHERE id = ? AND revoked_at = 0`, s.now().Unix(), id)
	if err != nil {
		return fmt.Errorf("workerqueue revoke token: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("worker token %q not found or already revoked", id)
	}
	return nil
}

// ListTokens lists all minted worker tokens (without hashes).
func (s *Store) ListTokens(ctx context.Context) ([]TokenInfo, error) {
	rows, err := s.db.Query(ctx, `SELECT id, name, labels_json, created_at, expires_at, revoked_at FROM worker_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TokenInfo
	for rows.Next() {
		var t TokenInfo
		var lj string
		if err := rows.Scan(&t.ID, &t.Name, &lj, &t.CreatedAt, &t.ExpiresAt, &t.RevokedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(lj), &t.Labels)
		out = append(out, t)
	}
	return out, rows.Err()
}

// AuthenticateToken validates a bearer "afw_..." token and returns its metadata.
func (s *Store) AuthenticateToken(ctx context.Context, rawToken string) (*TokenInfo, error) {
	if strings.TrimSpace(rawToken) == "" {
		return nil, nil
	}
	var t TokenInfo
	var lj string
	err := s.db.QueryRow(ctx,
		`SELECT id, name, labels_json, created_at, expires_at, revoked_at FROM worker_tokens WHERE token_hash = ?`,
		hashToken(rawToken)).Scan(&t.ID, &t.Name, &lj, &t.CreatedAt, &t.ExpiresAt, &t.RevokedAt)
	if err == sql.ErrNoRows || t.RevokedAt > 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	now := s.now().Unix()
	if t.ExpiresAt > 0 && now >= t.ExpiresAt {
		return nil, nil
	}
	if err := json.Unmarshal([]byte(lj), &t.Labels); err != nil {
		return nil, err
	}
	if t.ExpiresAt == 0 {
		for _, label := range t.Labels {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(label)), "browser:") && now >= t.CreatedAt+86400 {
				return nil, nil
			}
		}
	}
	return &t, nil
}

// ListWorkers returns all workers sorted by most recently seen.
func (s *Store) ListWorkers(ctx context.Context) ([]WorkerInfo, error) {
	rows, err := s.db.Query(ctx, `SELECT id, token_id, name, labels_json, provider, concurrency, active_jobs, last_seen FROM workers ORDER BY last_seen DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WorkerInfo
	for rows.Next() {
		var w WorkerInfo
		var lj string
		if err := rows.Scan(&w.ID, &w.TokenID, &w.Name, &lj, &w.Provider, &w.Concurrency, &w.ActiveJobs, &w.LastSeen); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(lj), &w.Labels)
		out = append(out, w)
	}
	return out, rows.Err()
}

// SweepStaleWorkers deletes worker rows whose last heartbeat is older than
// before, provided they do not currently hold an active running job lease.
func (s *Store) SweepStaleWorkers(ctx context.Context, before time.Time) (int64, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	nowMS := s.now().UnixMilli()
	if _, err := s.db.Exec(ctx, "DELETE FROM worker_uploads WHERE NOT EXISTS (SELECT 1 FROM shell_jobs WHERE shell_jobs.lease_token=worker_uploads.lease AND status=? AND lease_expires_at>=?)", StatusRunning, nowMS); err != nil {
		return 0, err
	}
	res, err := s.db.Exec(ctx, `
		DELETE FROM workers
		WHERE last_seen < ?
		  AND NOT EXISTS (
			SELECT 1 FROM shell_jobs
			WHERE shell_jobs.worker_id = workers.id
			  AND shell_jobs.status = ?
			  AND (shell_jobs.lease_expires_at = 0 OR shell_jobs.lease_expires_at >= ?)
		  )`,
		before.Unix(), StatusRunning, nowMS)
	if err != nil {
		return 0, fmt.Errorf("workerqueue sweep stale workers: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("workerqueue sweep stale workers: %w", err)
	}
	return n, nil
}

// SweepRevokedTokens deletes worker token rows that were revoked before the
// given cutoff time.
func (s *Store) SweepRevokedTokens(ctx context.Context, before time.Time) (int64, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	res, err := s.db.Exec(ctx, `
		DELETE FROM worker_tokens
		WHERE (revoked_at > 0 AND revoked_at < ?)
		   OR (expires_at > 0 AND expires_at < ?)`,
		before.Unix(), before.Unix())
	if err != nil {
		return 0, fmt.Errorf("workerqueue sweep revoked tokens: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("workerqueue sweep revoked tokens: %w", err)
	}
	return n, nil
}

func resolvedTenantKey(tenantKey, userUUID, scope string) string {
	if s := strings.TrimSpace(tenantKey); s != "" {
		return s
	}
	if s := strings.TrimSpace(userUUID); s != "" {
		return s
	}
	return strings.TrimSpace(scope)
}

// Enqueue inserts a new queued remote shell job, enforcing single-job memory
// bounds and per-tenant queue depth caps while letting excess jobs queue until
// active slots release.
func (s *Store) Enqueue(ctx context.Context, req EnqueueRequest) (string, error) {
	id := req.ID
	if id == "" {
		id = "rj-" + uuid.NewString()[:12]
	}
	if req.MaxTenantMemBytes > 0 && req.MemBytes > req.MaxTenantMemBytes {
		return "", fmt.Errorf("%w: job requires %d bytes which exceeds tenant ceiling of %d bytes",
			ErrTenantMemoryCeiling, req.MemBytes, req.MaxTenantMemBytes)
	}
	now := s.now().UnixMilli()
	var queueExpiresAt int64
	if req.QueueTimeoutMS > 0 {
		queueExpiresAt = now + req.QueueTimeoutMS
	}
	tkey := resolvedTenantKey(req.TenantKey, req.UserUUID, req.Scope)
	envJ, _ := json.Marshal(req.Env)
	lblJ, _ := json.Marshal(normalizeLabels(req.Labels))
	pkgJ, _ := json.Marshal(req.Packages)
	manJ, _ := json.Marshal(req.Manifest)
	revJ, _ := json.Marshal(req.BaseRevisions)
	ignJ, _ := json.Marshal(req.Ignore)
	bgInt := 0
	if req.Background {
		bgInt = 1
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("workerqueue enqueue tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(ctx, "UPDATE worker_admission SET id=id WHERE id=1"); err != nil {
		return "", err
	}
	if req.MaxTenantQueuedJobs > 0 && tkey != "" {
		var queuedCount int
		if qerr := tx.QueryRow(ctx,
			`SELECT COUNT(*) FROM shell_jobs WHERE tenant_key = ? AND status = ? AND cancel_requested = 0`,
			tkey, StatusQueued).Scan(&queuedCount); qerr != nil {
			return "", fmt.Errorf("workerqueue queued count check: %w", qerr)
		}
		if queuedCount >= req.MaxTenantQueuedJobs {
			return "", fmt.Errorf("%w: tenant %s already has %d queued jobs (limit %d)",
				ErrQueueFull, tkey, queuedCount, req.MaxTenantQueuedJobs)
		}
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO shell_jobs (
			id, owner, agent, session_key, user_uuid, membership_uuid, tenant_key, profile, environment, scope, project,
			command, env_json, image, rootfs, labels_json, packages_json, manifest_json, revisions_json,
			ignore_json, work_dir, network, net_policy_json, mem_bytes, cpu_limit, timeout_ms, queue_expires_at, output_limit,
			pids_limit, tmp_limit, write_back_files, write_back_bytes, is_background, max_bandwidth_bytes,
			max_tenant_mem_bytes, max_tenant_concurrent_jobs, status, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, req.Owner, req.Agent, req.SessionKey, req.UserUUID, req.MembershipUUID, tkey, req.Profile, req.Environment, req.Scope, req.Project,
		req.Command, string(envJ), req.Image, req.Rootfs, string(lblJ), string(pkgJ), string(manJ), string(revJ),
		string(ignJ), req.WorkDir, req.Network, req.NetPolicyJSON, req.MemBytes, req.CPULimit, req.TimeoutMS, queueExpiresAt, req.OutputLimit,
		req.PIDsLimit, req.TmpLimit, req.WriteBackFiles, req.WriteBackBytes, bgInt, req.MaxBandwidthBytes,
		req.MaxTenantMemBytes, req.MaxTenantConcurrentJobs, StatusQueued, now)
	if err != nil {
		return "", fmt.Errorf("workerqueue enqueue: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("workerqueue enqueue commit: %w", err)
	}
	return id, nil
}

// DispatchHint is a read-only snapshot of the same admission window used by
// Poll. It may be shared by waiting requests, but never authorizes a claim.
type DispatchHint struct {
	maintenance bool
	jobs        []candidate
}

type candidate struct {
	id                  string
	tenantKey           string
	scope               string
	project             string
	labels              []string
	memBytes            int64
	maxTenantMem        int64
	maxTenantConcurrent int
	createdAt           int64
}

func (c candidate) matches(labels []string, available int64) bool {
	return (available <= 0 || c.memBytes <= available) && labelsMatch(c.labels, labels)
}

// Both the read-only probe and transactional claim use the same window and
// occupancy rules. A full tenant or a busy project should not wake idle pollers.
func admissionWindow(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (*sql.Rows, error)
}) ([]candidate, error) {
	rows, err := db.Query(ctx, `
		SELECT id, tenant_key, user_uuid, scope, project, labels_json, mem_bytes,
		       max_tenant_mem_bytes, max_tenant_concurrent_jobs, created_at
		FROM shell_jobs
		WHERE status = ? AND cancel_requested = 0
		ORDER BY created_at ASC, id ASC LIMIT 250`, StatusQueued)
	if err != nil {
		return nil, err
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		var uid, lblRaw string
		if err := rows.Scan(&c.id, &c.tenantKey, &uid, &c.scope, &c.project, &lblRaw, &c.memBytes,
			&c.maxTenantMem, &c.maxTenantConcurrent, &c.createdAt); err != nil {
			rows.Close()
			return nil, err
		} else {
			c.tenantKey = resolvedTenantKey(c.tenantKey, uid, c.scope)
			if err := json.Unmarshal([]byte(lblRaw), &c.labels); err != nil {
				rows.Close()
				return nil, err
			}
			candidates = append(candidates, c)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	if len(candidates) == 0 {
		return nil, nil
	}
	runningProjects := map[string]bool{}
	runningCount := map[string]int{}
	runningMem := map[string]int64{}
	rRows, err := db.Query(ctx, `
		SELECT tenant_key, user_uuid, scope, project, mem_bytes
		FROM shell_jobs
		WHERE status = ? AND cancel_requested = 0`, StatusRunning)
	if err != nil {
		return nil, err
	}
	for rRows.Next() {
		var tkey, uid, scope, proj string
		var mem int64
		if scanErr := rRows.Scan(&tkey, &uid, &scope, &proj, &mem); scanErr != nil {
			rRows.Close()
			return nil, scanErr
		} else {
			resolved := resolvedTenantKey(tkey, uid, scope)
			if resolved != "" {
				runningCount[resolved]++
				runningMem[resolved] += mem
			}
			if proj != "" {
				runningProjects[scope+"\x00"+proj] = true
			}
		}
	}
	if err := rRows.Err(); err != nil {
		rRows.Close()
		return nil, err
	}
	rRows.Close()

	eligible := make([]candidate, 0, len(candidates))
	for _, c := range candidates {
		if c.project != "" && runningProjects[c.scope+"\x00"+c.project] {
			continue
		}
		if c.tenantKey != "" {
			if c.maxTenantConcurrent > 0 && runningCount[c.tenantKey] >= c.maxTenantConcurrent {
				continue
			}
			if c.maxTenantMem > 0 && runningMem[c.tenantKey]+c.memBytes > c.maxTenantMem {
				continue
			}
		}
		eligible = append(eligible, c)
	}

	sort.SliceStable(eligible, func(i, j int) bool {
		ci, cj := runningCount[eligible[i].tenantKey], runningCount[eligible[j].tenantKey]
		if ci != cj {
			return ci < cj
		}
		return eligible[i].createdAt < eligible[j].createdAt
	})

	return eligible, nil
}

func (h DispatchHint) Matches(req PollRequest) bool {
	if h.maintenance {
		return true
	}
	for _, j := range h.jobs {
		if j.matches(req.Labels, req.AvailableMemBytes) {
			return true
		}
	}
	return false
}

func (s *Store) Probe(ctx context.Context) (DispatchHint, error) {
	var hint DispatchHint
	now := s.now().UnixMilli()
	// Include overdue jobs outside the candidate window, even if the only
	// polling worker has incompatible labels. Poll is also the lease reaper.
	err := s.db.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM shell_jobs WHERE status=? AND cancel_requested=0 AND lease_expires_at>0 AND lease_expires_at<?
		) OR EXISTS (
			SELECT 1 FROM shell_jobs WHERE status=? AND cancel_requested=0 AND queue_expires_at>0 AND queue_expires_at<?
		)`, StatusRunning, now, StatusQueued, now).Scan(&hint.maintenance)
	if err != nil || hint.maintenance {
		return hint, err
	}
	hint.jobs, err = admissionWindow(ctx, s.db)
	return hint, err
}

func registerWorker(ctx context.Context, db interface {
	Exec(context.Context, string, ...any) (sql.Result, error)
}, req PollRequest, nowSec int64) error {
	labels := normalizeLabels(req.Labels)
	lj, _ := json.Marshal(labels)
	resWorker, err := db.Exec(ctx, `
		INSERT INTO workers (id, token_id, name, labels_json, provider, concurrency, active_jobs, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET
			token_id = excluded.token_id,
			name = excluded.name,
			labels_json = excluded.labels_json,
			provider = excluded.provider,
			concurrency = excluded.concurrency,
			active_jobs = excluded.active_jobs,
			last_seen = excluded.last_seen
		WHERE workers.token_id = '' OR workers.token_id = excluded.token_id
		   OR NOT EXISTS (
			   SELECT 1 FROM worker_tokens wt
			   WHERE wt.id = workers.token_id AND wt.revoked_at = 0 AND (wt.expires_at = 0 OR wt.expires_at > ?)
		   )`,
		req.WorkerID, req.TokenID, req.Name, string(lj), req.Provider, req.Concurrency, req.ActiveJobs, nowSec, nowSec)
	if err != nil {
		return fmt.Errorf("workerqueue heartbeat worker: %w", err)
	}
	if n, _ := resWorker.RowsAffected(); n == 0 {
		return ErrWorkerIDOwned
	}

	return nil
}

// Poll registers worker liveness, reclaims expired leases, expires timed-out
// queued jobs, and claims the next fair, slot- and memory-compatible queued job.
func (s *Store) Poll(ctx context.Context, req PollRequest) (*JobRecord, error) {
	if req.WorkerID == "" {
		return nil, fmt.Errorf("workerqueue: worker_id is required")
	}
	hint, err := s.Probe(ctx)
	if err != nil {
		return nil, err
	}
	if !hint.Matches(req) {
		// Keep idle workers visible without taking the admission lock.
		return nil, registerWorker(ctx, s.db, req, s.now().Unix())
	}
	// Serialize admission across processes on both SQLite and PostgreSQL.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(ctx, "UPDATE worker_admission SET id=id WHERE id=1"); err != nil {
		return nil, err
	}
	nowSec := s.now().Unix()
	nowMS := s.now().UnixMilli()
	ttl := req.LeaseTTL
	if ttl <= 0 {
		ttl = DefaultLeaseTTL
	}
	if err := registerWorker(ctx, tx, req, nowSec); err != nil {
		return nil, err
	}
	labels := normalizeLabels(req.Labels)

	// Reclaim expired worker leases (skip jobs already finished or cancelled before lease drop).
	_, err = tx.Exec(ctx, `
		UPDATE shell_jobs
		SET status = ?, worker_id = '', claimed_token_id = '', lease_token = '', lease_expires_at = 0
		WHERE status = ? AND lease_expires_at > 0 AND lease_expires_at < ? AND cancel_requested = 0`,
		StatusQueued, StatusRunning, nowMS)
	if err != nil {
		return nil, err
	}

	// Expire queued jobs whose queue wait deadline elapsed before a slot opened.
	_, err = tx.Exec(ctx, `
		UPDATE shell_jobs
		SET status = ?, err_msg = 'timed out waiting for a sandbox slot', finished_at = ?
		WHERE status = ? AND queue_expires_at > 0 AND queue_expires_at < ? AND cancel_requested = 0`,
		StatusFailed, nowMS, StatusQueued, nowMS)
	if err != nil {
		return nil, err
	}

	eligible, err := admissionWindow(ctx, tx)
	if err != nil {
		return nil, err
	}
	lease := ""
	if req.TokenID != "" {
		lease = uuid.NewString()
	}
	leaseExp := nowMS + ttl.Milliseconds()
	for _, c := range eligible {
		if !c.matches(labels, req.AvailableMemBytes) {
			continue
		}
		res, err := tx.Exec(ctx, `
			UPDATE shell_jobs
			SET status = ?, worker_id = ?, lease_expires_at = ?,queue_expires_at=0,claimed_token_id=?,lease_token=?,
				started_at = CASE WHEN started_at = 0 THEN ? ELSE started_at END
			WHERE id = ? AND status = ?`,
			StatusRunning, req.WorkerID, leaseExp, req.TokenID, lease, nowMS, c.id, StatusQueued)
		if err != nil {
			return nil, err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			if err := tx.Commit(); err != nil {
				return nil, err
			}
			return s.Get(ctx, c.id)
		}
	}
	return nil, tx.Commit()
}

// Heartbeat extends the job lease, stores truncated live output tails, and reports cancellation.
func (s *Store) Heartbeat(ctx context.Context, jobID, workerID, stdoutTail, stderrTail string, leaseTTL time.Duration) (bool, error) {
	return s.HeartbeatClaim(ctx, jobID, workerID, "", "", stdoutTail, stderrTail, leaseTTL)
}
func (s *Store) HeartbeatClaim(ctx context.Context, jobID, workerID, token, lease, stdout, stderr string, ttl time.Duration) (bool, error) {
	if strings.TrimSpace(workerID) == "" {
		return false, errors.New("worker id required")
	}
	if ttl <= 0 {
		ttl = DefaultLeaseTTL
	}
	now := s.now().UnixMilli()
	var cancelled int
	err := s.db.QueryRow(ctx, "UPDATE shell_jobs SET lease_expires_at=CASE WHEN cancel_requested=0 THEN ? ELSE lease_expires_at END,stdout_tail=?,stderr_tail=? WHERE id=? AND worker_id=? AND claimed_token_id=? AND lease_token=? AND status=? AND lease_expires_at>=? RETURNING cancel_requested", now+ttl.Milliseconds(), trimTail(stdout), trimTail(stderr), jobID, workerID, token, lease, StatusRunning, now).Scan(&cancelled)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrLeaseLost
		}
		return false, err
	}
	_, _ = s.db.Exec(ctx, "UPDATE workers SET last_seen=? WHERE id=? AND (token_id='' OR token_id=?)", s.now().Unix(), workerID, token)
	return cancelled != 0, nil
}
func (s *Store) ActiveClaim(ctx context.Context, id, token, lease string) bool {
	var n int
	return token != "" && lease != "" && s.db.QueryRow(ctx, "SELECT 1 FROM shell_jobs WHERE id=? AND claimed_token_id=? AND lease_token=? AND status=? AND cancel_requested=0 AND lease_expires_at>=?", id, token, lease, StatusRunning, s.now().UnixMilli()).Scan(&n) == nil
}

// ValidLease reports whether the worker still holds the running lease, even if
// cancellation has been requested so completion can record status=cancelled.
func (s *Store) ValidLease(ctx context.Context, id, workerID, token, lease string) bool {
	var n int
	return workerID != "" && token != "" && lease != "" && s.db.QueryRow(ctx, "SELECT 1 FROM shell_jobs WHERE id=? AND worker_id=? AND claimed_token_id=? AND lease_token=? AND status=? AND lease_expires_at>=?", id, workerID, token, lease, StatusRunning, s.now().UnixMilli()).Scan(&n) == nil
}

// ActivePackageClaim verifies an active running job matching packages (and
// optional jobID/leaseToken) for the worker token, returning the bound lease.
func (s *Store) ActivePackageClaim(ctx context.Context, token, jobID, leaseToken string, packages []string) (string, string, bool) {
	raw, err := json.Marshal(packages)
	if err != nil || token == "" || len(packages) == 0 {
		return "", "", false
	}
	query := "SELECT id, lease_token FROM shell_jobs WHERE status=? AND claimed_token_id=? AND cancel_requested=0 AND lease_expires_at>=? AND packages_json=?"
	args := []any{StatusRunning, token, s.now().UnixMilli(), string(raw)}
	if strings.TrimSpace(jobID) != "" {
		query += " AND id=?"
		args = append(args, strings.TrimSpace(jobID))
	}
	if strings.TrimSpace(leaseToken) != "" {
		query += " AND lease_token=?"
		args = append(args, strings.TrimSpace(leaseToken))
	}
	query += " ORDER BY lease_expires_at DESC LIMIT 1"
	var jid, lt string
	if err := s.db.QueryRow(ctx, query, args...).Scan(&jid, &lt); err != nil {
		return "", "", false
	}
	return jid, lt, true
}

// CanResolvePackages requires the exact package list of an active job.
func (s *Store) CanResolvePackages(ctx context.Context, token string, packages []string) bool {
	_, _, ok := s.ActivePackageClaim(ctx, token, "", "", packages)
	return ok
}

func (s *Store) HasUpload(ctx context.Context, lease, handle string, size int64) bool {
	var n int
	return s.db.QueryRow(ctx, "SELECT 1 FROM worker_uploads WHERE lease=? AND handle=? AND size=?", lease, handle, size).Scan(&n) == nil
}

func (s *Store) RecordUpload(ctx context.Context, lease, handle string, size int64) error {
	_, err := s.db.Exec(ctx, "INSERT INTO worker_uploads(lease,handle,size) VALUES(?,?,?) ON CONFLICT DO NOTHING", lease, handle, size)
	return err
}

func clampInt64(v, lo, hi int64) int64 {
	if v < lo {
		return lo
	}
	if hi > lo && v > hi {
		return hi
	}
	return v
}

// Complete writes the final execution state and output delta for a leased job.
func (s *Store) Complete(ctx context.Context, req CompleteRequest) error {
	if strings.TrimSpace(req.WorkerID) == "" {
		return errors.New("worker id required")
	}
	rec, err := s.Get(ctx, req.JobID)
	if err != nil {
		return err
	}
	cancelled := req.Status == StatusCancelled || rec.CancelRequested
	if cancelled {
		req.Added = nil
		req.Deleted = nil
	}
	if req.TokenID != "" {
		if rec.TokenID != req.TokenID || rec.LeaseToken != req.LeaseToken || req.LeaseToken == "" || rec.WorkerID != req.WorkerID {
			return errors.New("invalid worker lease")
		}
		limit := int64(1 << 20)
		if rec.OutputLimit > 0 {
			limit = min(limit, rec.OutputLimit)
		}
		for _, s := range []*string{&req.StdoutTail, &req.StderrTail} {
			if int64(len(*s)) > limit {
				*s = strings.ToValidUTF8((*s)[:limit], "")
				req.Truncated = true
			}
		}
		if !cancelled {
			if rec.WriteBackFiles > 0 && len(req.Added) > rec.WriteBackFiles {
				return errors.New("too many files")
			}
			var total int64
			allowed := map[string]int64{}
			for _, f := range rec.Manifest {
				allowed[f.Handle] = f.Size
			}
			for _, f := range req.Added {
				if f.Size < 0 || (rec.WriteBackBytes > 0 && f.Size > rec.WriteBackBytes-total) {
					return errors.New("invalid write-back size")
				}
				total += f.Size
				if size, ok := allowed[f.Handle]; !ok || size != f.Size {
					if !s.HasUpload(ctx, req.LeaseToken, f.Handle, f.Size) {
						return errors.New("file was not uploaded for this lease")
					}
				}
			}
		}
	}
	status := req.Status
	switch status {
	case StatusCompleted, StatusFailed, StatusCancelled:
	default:
		if req.Error != "" || req.ExitCode != 0 || req.TimedOut {
			status = StatusFailed
		} else {
			status = StatusCompleted
		}
	}
	toInt := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	nowMS := s.now().UnixMilli()
	elapsedMS := int64(0)
	if rec.StartedAt > 0 && nowMS > rec.StartedAt {
		elapsedMS = nowMS - rec.StartedAt
	}
	maxWallMS := max(elapsedMS+60_000, int64(24*3600*1000))
	if rec.TimeoutMS > 0 {
		maxWallMS = max(rec.TimeoutMS, elapsedMS) + 60_000
	}
	const hardMaxWallMS = int64(7 * 24 * 3600 * 1000)
	if maxWallMS > hardMaxWallMS || maxWallMS < 0 {
		maxWallMS = hardMaxWallMS
	}
	cpuCap := rec.CPULimit
	if cpuCap <= 0 {
		cpuCap = 64
	}
	cpuMult := int64(math.Ceil(max(cpuCap, 1) * 2))
	maxCPUMS := int64(1 << 40)
	if cpuMult > 0 && maxWallMS <= (int64(1<<40))/cpuMult {
		maxCPUMS = cpuMult * maxWallMS
	}
	maxMem := int64(256 << 30)
	if rec.MemBytes > 0 {
		maxMem = max(rec.MemBytes*2, rec.MemBytes+(256<<20))
	}
	maxNet := int64(1 << 40)
	if rec.MaxBandwidthBytes > 0 {
		maxNet = max(rec.MaxBandwidthBytes*2, rec.MaxBandwidthBytes+(64<<20))
	}

	addJ, _ := json.Marshal(req.Added)
	delJ, _ := json.Marshal(req.Deleted)
	res, err := s.db.Exec(ctx, `
		UPDATE shell_jobs
		SET status = CASE WHEN cancel_requested=1 THEN 'cancelled' ELSE ? END, exit_code = ?, timed_out = ?, truncated = ?, err_msg = ?,
			stdout_tail = ?, stderr_tail = ?,
			added_json = CASE WHEN cancel_requested=1 THEN '[]' ELSE ? END,
			deleted_json = CASE WHEN cancel_requested=1 THEN '[]' ELSE ? END,
			cpu_ms = ?, wall_time_ms = ?, peak_mem_bytes = ?, oom_killed = ?,
			ingress_bytes = ?, egress_bytes = ?, finished_at = ?, lease_expires_at = 0
		WHERE id = ? AND worker_id=? AND claimed_token_id=? AND lease_token=? AND status=? AND lease_expires_at>=?`,
		status, req.ExitCode, toInt(req.TimedOut), toInt(req.Truncated), req.Error,
		req.StdoutTail, req.StderrTail, string(addJ), string(delJ),
		clampInt64(req.CPUMS, 0, maxCPUMS), clampInt64(req.WallTimeMS, 0, maxWallMS),
		clampInt64(req.PeakMemBytes, 0, maxMem), toInt(req.OOMKilled),
		clampInt64(req.IngressBytes, 0, maxNet), clampInt64(req.EgressBytes, 0, maxNet),
		nowMS, req.JobID, req.WorkerID, req.TokenID, req.LeaseToken, StatusRunning, nowMS)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("job %q cannot be completed by worker %q", req.JobID, req.WorkerID)
	}
	if req.LeaseToken != "" {
		_, _ = s.db.Exec(ctx, "DELETE FROM worker_uploads WHERE lease=?", req.LeaseToken)
	}
	if req.WorkerID != "" {
		_, _ = s.db.Exec(ctx, `UPDATE workers SET last_seen = ? WHERE id = ? AND (token_id = '' OR token_id = ?)`, s.now().Unix(), req.WorkerID, req.TokenID)
	}
	return nil
}

// ResetCommitted resets committed=1 back to 0 when write-back fails so the job can be retried.
func (s *Store) ResetCommitted(ctx context.Context, jobID string) error {
	_, err := s.db.Exec(ctx, `UPDATE shell_jobs SET committed = 0 WHERE id = ? AND committed = 1`, jobID)
	return err
}

// MarkCommitted atomically claims commit ownership so write-back and session wakeup run once.
func (s *Store) MarkCommitted(ctx context.Context, jobID string) (bool, error) {
	res, err := s.db.Exec(ctx, `UPDATE shell_jobs SET committed = 1 WHERE id = ? AND committed = 0`, jobID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// SaveCommitChanges records the committed workspace delta summary and advances commit state to 2.
func (s *Store) SaveCommitChanges(ctx context.Context, jobID, changesJSON string) error {
	_, err := s.db.Exec(ctx, `UPDATE shell_jobs SET committed = 2, changes_json = ? WHERE id = ?`, changesJSON, jobID)
	return err
}

// PendingBackground advances deadlines even when no worker polls. CommitRemote
// arbitrates delivery among nodes and concurrent completion requests.
func (s *Store) PendingBackground(ctx context.Context) ([]string, error) {
	now := s.now().UnixMilli()
	if _, err := s.db.Exec(ctx, `UPDATE shell_jobs SET status=?, finished_at=?,err_msg='timed out waiting for a sandbox slot'
 WHERE status=? AND queue_expires_at>0 AND queue_expires_at<?`, StatusFailed, now, StatusQueued, now); err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(ctx, `UPDATE shell_jobs SET status=?,finished_at=? WHERE status=? AND cancel_requested=1 AND lease_expires_at>0 AND lease_expires_at<?`, StatusCancelled, now, StatusRunning, now); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(ctx, `SELECT id FROM shell_jobs WHERE is_background=1 AND committed=0 AND status IN (?,?,?) ORDER BY finished_at LIMIT 100`, StatusCancelled, StatusFailed, StatusCompleted)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// RequestCancel marks a queued or running job as cancel_requested (and cancels queued jobs immediately).
func (s *Store) RequestCancel(ctx context.Context, jobID string) (bool, error) {
	nowMS := s.now().UnixMilli()
	res, err := s.db.Exec(ctx, `UPDATE shell_jobs SET cancel_requested = 1,
        finished_at = CASE WHEN status = ? THEN ? ELSE finished_at END,
        status = CASE WHEN status = ? THEN ? ELSE status END
        WHERE id = ? AND status IN (?, ?)`,
		StatusQueued, nowMS, StatusQueued, StatusCancelled, jobID, StatusQueued, StatusRunning)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// CancelOwner marks all active jobs owned by owner for cancellation.
func (s *Store) CancelOwner(ctx context.Context, owner string) error {
	now := s.now().UnixMilli()
	_, err := s.db.Exec(ctx, `
		UPDATE shell_jobs SET cancel_requested = 1,
			finished_at = CASE WHEN status = ? THEN ? ELSE finished_at END,
			status = CASE WHEN status = ? THEN ? ELSE status END
		WHERE owner = ? AND status IN (?, ?)`,
		StatusQueued, now, StatusQueued, StatusCancelled, owner, StatusQueued, StatusRunning)
	return err
}

// CancelCell marks all active jobs belonging to a deleted cell for cancellation.
func (s *Store) CancelCell(ctx context.Context, cellID string) error {
	if strings.TrimSpace(cellID) == "" {
		return nil
	}
	now := s.now().UnixMilli()
	tenant := "cell:" + cellID
	userTenant := "user:" + tenant
	agentLike := tenant + "/%"
	_, err := s.db.Exec(ctx, `
		UPDATE shell_jobs SET cancel_requested = 1,
			finished_at = CASE WHEN status = ? THEN ? ELSE finished_at END,
			status = CASE WHEN status = ? THEN ? ELSE status END
		WHERE status IN (?, ?)
		  AND (user_uuid = ? OR scope IN (?, ?) OR agent LIKE ? OR owner LIKE ?)`,
		StatusQueued, now, StatusQueued, StatusCancelled,
		StatusQueued, StatusRunning,
		tenant, tenant, userTenant, agentLike, agentLike)
	return err
}

// RunningByOwner reports active queued/running remote jobs for owner.
func (s *Store) RunningByOwner(ctx context.Context, owner string) int {
	var n int
	_ = s.db.QueryRow(ctx, `SELECT COUNT(*) FROM shell_jobs WHERE owner = ? AND status IN (?, ?)`,
		owner, StatusQueued, StatusRunning).Scan(&n)
	return n
}

// ActiveMemoryByTenant returns the sum of reserved mem_bytes across active
// running remote jobs for a tenant.
func (s *Store) ActiveMemoryByTenant(ctx context.Context, userUUID, scope string) (int64, error) {
	var total int64
	var err error
	if userUUID != "" {
		err = s.db.QueryRow(ctx,
			`SELECT COALESCE(SUM(mem_bytes), 0) FROM shell_jobs WHERE user_uuid = ? AND status = ? AND cancel_requested = 0`,
			userUUID, StatusRunning).Scan(&total)
	} else {
		err = s.db.QueryRow(ctx,
			`SELECT COALESCE(SUM(mem_bytes), 0) FROM shell_jobs WHERE user_uuid = '' AND scope = ? AND status = ? AND cancel_requested = 0`,
			scope, StatusRunning).Scan(&total)
	}
	return total, err
}

// Get fetches one job record by id.
func (s *Store) Get(ctx context.Context, jobID string) (*JobRecord, error) {
	var j JobRecord
	var envJ, lblJ, pkgJ, manJ, revJ, ignJ, addJ, delJ string
	var isBG, cancelReq, timedOut, truncated, oomKilled, committed int
	err := s.db.QueryRow(ctx, `
		SELECT id, owner, agent, session_key, user_uuid, membership_uuid, tenant_key, profile, environment, scope, project,
			command, env_json, image, rootfs, labels_json, packages_json, manifest_json, revisions_json,
			ignore_json, work_dir, network, net_policy_json, mem_bytes, cpu_limit, timeout_ms, queue_expires_at, output_limit,
			pids_limit, tmp_limit, write_back_files, write_back_bytes, is_background, max_bandwidth_bytes,
			max_tenant_mem_bytes, max_tenant_concurrent_jobs, status, worker_id, lease_expires_at,claimed_token_id,lease_token,
			cancel_requested, stdout_tail, stderr_tail, exit_code, timed_out, truncated,
			err_msg, added_json, deleted_json, cpu_ms, wall_time_ms, peak_mem_bytes, oom_killed,
			ingress_bytes, egress_bytes, created_at, started_at, finished_at, committed, changes_json
		FROM shell_jobs WHERE id = ?`, jobID).Scan(
		&j.ID, &j.Owner, &j.Agent, &j.SessionKey, &j.UserUUID, &j.MembershipUUID, &j.TenantKey, &j.Profile, &j.Environment, &j.Scope, &j.Project,
		&j.Command, &envJ, &j.Image, &j.Rootfs, &lblJ, &pkgJ, &manJ, &revJ,
		&ignJ, &j.WorkDir, &j.Network, &j.NetPolicyJSON, &j.MemBytes, &j.CPULimit, &j.TimeoutMS, &j.QueueExpiresAt, &j.OutputLimit,
		&j.PIDsLimit, &j.TmpLimit, &j.WriteBackFiles, &j.WriteBackBytes, &isBG, &j.MaxBandwidthBytes,
		&j.MaxTenantMemBytes, &j.MaxTenantConcurrentJobs, &j.Status, &j.WorkerID, &j.LeaseExpiresAt, &j.TokenID, &j.LeaseToken,
		&cancelReq, &j.StdoutTail, &j.StderrTail, &j.ExitCode, &timedOut, &truncated,
		&j.Error, &addJ, &delJ, &j.CPUMS, &j.WallTimeMS, &j.PeakMemBytes, &oomKilled,
		&j.IngressBytes, &j.EgressBytes, &j.CreatedAt, &j.StartedAt, &j.FinishedAt, &committed, &j.ChangesJSON)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(envJ), &j.Env)
	_ = json.Unmarshal([]byte(lblJ), &j.Labels)
	_ = json.Unmarshal([]byte(pkgJ), &j.Packages)
	_ = json.Unmarshal([]byte(manJ), &j.Manifest)
	_ = json.Unmarshal([]byte(revJ), &j.BaseRevisions)
	_ = json.Unmarshal([]byte(ignJ), &j.Ignore)
	_ = json.Unmarshal([]byte(addJ), &j.Added)
	_ = json.Unmarshal([]byte(delJ), &j.Deleted)
	j.Background = isBG != 0
	j.CancelRequested = cancelReq != 0
	j.TimedOut = timedOut != 0
	j.Truncated = truncated != 0
	j.OOMKilled = oomKilled != 0
	j.Committed = committed != 0
	j.CommitState = committed
	return &j, nil
}
