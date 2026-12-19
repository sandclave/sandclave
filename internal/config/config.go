// Package config loads sandclave.yaml (phase-2 schema: memory backends, tools,
// MCP, runtime persistence, agent capabilities/skills/memory).
//
// The file is environment-expanded (${VAR}, ${VAR:-default}) before parsing,
// and parsed strictly: an unknown key is a boot error. The config reference is
// the Configuration page in the Sandclave Studio documentation.
package config

import (
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/core/storedb"
)

type Config struct {
	Version string `yaml:"version"`
	// Epoch identifies the configuration this process loaded: a hash of the
	// fragments as written, before ${VAR} expansion, so rotating a secret does
	// not move it while any change of shape does. Two instances can compare it
	// to tell whether they are running the same deployment.
	Epoch         string              `yaml:"-"`
	Runtime       Runtime             `yaml:"runtime"`
	Models        map[string]Model    `yaml:"models"`
	Memory        Memory              `yaml:"memory"`
	Profiles      Profiles            `yaml:"profiles"`
	Safety        SafetyConfig        `yaml:"safety"`
	Gateway       Gateway             `yaml:"gateway"`
	MCP           MCP                 `yaml:"mcp"`
	Tools         Tools               `yaml:"tools"`
	Search        Search              `yaml:"search"`
	Browser       Browser             `yaml:"browser"`
	Net           NetConfig           `yaml:"net"`
	Media         MediaConfig         `yaml:"media"`
	Files         FilesConfig         `yaml:"files"`
	Audit         AuditConfig         `yaml:"audit"`
	Usage         UsageConfig         `yaml:"usage"`
	Pricing       PricingConfig       `yaml:"pricing"`
	Observability ObservabilityConfig `yaml:"observability"`
	Agents        map[string]Agent    `yaml:"agents"`
	// Environments are the declared toolchains shell jobs run in: a name, a
	// pinned image or a local root filesystem, and variables. A shell profile
	// picks one; a project may pick another.
	Environments map[string]Environment `yaml:"environments"`
	Triggers     []Trigger              `yaml:"triggers"` // configdir layout; declarative task data for loops
	Prompts      map[string]Prompt      `yaml:"prompts"`
	Plugins      Plugins                `yaml:"plugins"`
	// Packages names deployable TypeScript/JS source packages, each a directory with an
	// optional manifest.yaml and *.ts/*.js files. A loop imports one with
	// "// af-import: <name>" (or is set to "package:<name>" directly). Package
	// code is version-gated and concatenated before the importing chunk.
	Packages map[string]string `yaml:"packages"`
}

// Prompt is one registry entry. Exactly one of File, Inline, or Text must be
// set; Content is filled at load time with the resolved text.
type Prompt struct {
	File    string `yaml:"file"`
	Inline  string `yaml:"inline"`
	Text    string `yaml:"text"` // alias for inline
	Content string `yaml:"-"`
}

// InstructionsRef is either a file path or a reference to a prompt-registry
// key. YAML: "./prompts/x.md" or {prompt: shared}.
type InstructionsRef struct {
	File   string
	Prompt string
}

// UnmarshalYAML accepts a scalar file path or a mapping with exactly the key
// "prompt".
func (i *InstructionsRef) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		i.File = node.Value
		return nil
	case yaml.MappingNode:
		var m map[string]string
		if err := node.Decode(&m); err != nil {
			return err
		}
		p, ok := m["prompt"]
		if !ok {
			return fmt.Errorf("instructions: expected a file path or {prompt: <key>}")
		}
		if len(m) != 1 {
			return fmt.Errorf("instructions: {prompt: <key>} must contain only the prompt key")
		}
		i.Prompt = p
		return nil
	default:
		return fmt.Errorf("instructions: must be a string or {prompt: <key>}")
	}
}

// MediaConfig selects the centralized blob-store backend for media (and, by
// default, for files when files.* sets no separate store). Handles
// ("media:<sha256>") are backend-agnostic, so loops and the journal never see
// where bytes live. Default: fs rooted beside the runtime db.
type MediaConfig struct {
	Backend    string         `yaml:"backend"` // fs (default) | s3
	Dir        string         `yaml:"dir"`     // fs root; default <runtime-persistence-dir>/media
	S3         MediaS3        `yaml:"s3"`
	ScopedS3   []ScopedS3Rule `yaml:"scoped_s3"`   // optional per-cell S3 overrides (e.g. browser OPFS bridge)
	TempURL    MediaTempURL   `yaml:"temp_url"`    // optional HMAC-signed HTTP endpoint for serving fs blobs to URL-only channels (e.g. QQ)
	Retention  string         `yaml:"retention"`   // media grant lifetime; default 168h (7d); "0" = forever
	DerivedTTL string         `yaml:"derived_ttl"` // cached transcoded variant lifetime; default 24h
	GCGrace    string         `yaml:"gc_grace"`    // blob GC grace window; default 24h; "0" disables GC
	PresignTTL string         `yaml:"presign_ttl"` // signed URL lifetime (S3 or temp_url fallback); default 10m
}

// MediaTempURL configures the optional HMAC-signed temporary HTTP endpoint
// that lets URL-only channels (such as QQ) fetch media stored on local disk
// without S3. Requires gateway.public_url to be set.
type MediaTempURL struct {
	Enabled bool   `yaml:"enabled"` // opt-in; disabled by default
	Path    string `yaml:"path"`    // HTTP route prefix; default /media/t/
	Secret  string `yaml:"secret"`  // HMAC signing key (secret registry); empty in single-node mints an ephemeral per-boot key
	TTL     string `yaml:"ttl"`     // signed URL lifetime; default 10m
}

// MediaTempURLPath returns the mounted route prefix for temporary media URLs.
func (m MediaTempURL) MediaTempURLPath() string {
	if m.Path != "" {
		return m.Path
	}
	return "/media/t/"
}

// MediaTempURLTTL returns the signed URL lifetime (default 10m).
func (m MediaTempURL) MediaTempURLTTL() time.Duration {
	if m.TTL == "" {
		return 10 * time.Minute
	}
	d, _ := time.ParseDuration(m.TTL)
	return d
}

// EffectivePresignTTL returns the signed URL lifetime for S3 presigned URLs or
// temporary HTTP URLs: media.presign_ttl if set, else media.temp_url.ttl, else 10m.
func (m MediaConfig) EffectivePresignTTL() time.Duration {
	if strings.TrimSpace(m.PresignTTL) != "" {
		if d, err := ParseEvery(m.PresignTTL); err == nil && d > 0 {
			return d
		}
	}
	return m.TempURL.MediaTempURLTTL()
}

// MediaRetention returns the default media grant retention (default 168h / 7d;
// "0" disables expiry).
func (m MediaConfig) MediaRetention() time.Duration {
	if m.Retention == "" {
		return 7 * 24 * time.Hour
	}
	d, _ := time.ParseDuration(m.Retention)
	return d
}

// MediaDerivedTTL returns the TTL for cached transcoded variants (default 24h).
func (m MediaConfig) MediaDerivedTTL() time.Duration {
	if m.DerivedTTL == "" {
		return 24 * time.Hour
	}
	d, _ := time.ParseDuration(m.DerivedTTL)
	return d
}

// MediaGCGrace returns the blob GC grace window for media (default 24h; "0"
// disables GC).
func (m MediaConfig) MediaGCGrace() time.Duration {
	if m.GCGrace == "" {
		return 24 * time.Hour
	}
	d, _ := time.ParseDuration(m.GCGrace)
	return d
}

// MediaS3 configures the S3 blob-store backend. Keys are env-interpolated
// (${VAR}) like model keys so secrets never sit in the file as literals.
type MediaS3 struct {
	Bucket         string `yaml:"bucket"`
	Region         string `yaml:"region"`
	Endpoint       string `yaml:"endpoint"`        // optional custom S3-compatible host (MinIO, R2, ...); empty = AWS
	PublicEndpoint string `yaml:"public_endpoint"` // optional public base URL for presigned GETs when endpoint is internal
	Prefix         string `yaml:"prefix"`          // optional object key prefix
	AccessKey      string `yaml:"access_key"`      // env-interpolated
	SecretKey      string `yaml:"secret_key"`      // env-interpolated
}

// ScopedS3Rule routes blob operations for matching virtual cells to a dedicated
// S3-compatible endpoint (such as a browser OPFS S3 bridge or BYO-S3 bucket).
type ScopedS3Rule struct {
	CellPrefix           string  `yaml:"cell_prefix"`
	CellID               string  `yaml:"cell_id"`
	S3                   MediaS3 `yaml:"s3"`
	VerifySHA256         bool    `yaml:"verify_sha256"`
	DisablePresign       bool    `yaml:"disable_presign"`
	Timeout              string  `yaml:"timeout"`
	MaxConcurrentPerCell int     `yaml:"max_concurrent_per_cell"`
}

// MatchesCell reports whether this rule applies to cellID.
func (r ScopedS3Rule) MatchesCell(cellID string) bool {
	if cellID == "" {
		return false
	}
	if r.CellID != "" {
		return cellID == r.CellID
	}
	if r.CellPrefix != "" {
		return strings.HasPrefix(cellID, r.CellPrefix)
	}
	return false
}

// ExpandPrefix returns the object key prefix for cellID, defaulting to cellID
// when S3.Prefix is empty so cells never collide in a shared bucket.
func (r ScopedS3Rule) ExpandPrefix(cellID string) string {
	pfx := strings.Trim(r.S3.Prefix, "/")
	if pfx == "" {
		return cellID
	}
	return strings.ReplaceAll(pfx, "{cell_id}", cellID)
}

// TimeoutDuration parses Timeout, defaulting to 15s.
func (r ScopedS3Rule) TimeoutDuration() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(r.Timeout)); err == nil && d > 0 {
		return d
	}
	return 15 * time.Second
}

// EffectiveMaxConcurrent returns MaxConcurrentPerCell if > 0, else 4.
func (r ScopedS3Rule) EffectiveMaxConcurrent() int {
	if r.MaxConcurrentPerCell > 0 {
		return r.MaxConcurrentPerCell
	}
	return 4
}

// FilesConfig selects the backend for the user-scoped file store. File bytes
// live in the same content-addressed blob store family as media (handles stay
// "media:<sha256>", backend-agnostic); the snapshot metadata (working tree,
// commits, refs, scratch) lives in the runtime store's files_meta table.
type FilesConfig struct {
	Backend        string         `yaml:"backend"`          // fs (default) | s3
	Dir            string         `yaml:"dir"`              // fs root; default <runtime-persistence-dir>/files
	S3             MediaS3        `yaml:"s3"`               // same fields/resolution as media.s3
	ScopedS3       []ScopedS3Rule `yaml:"scoped_s3"`        // optional per-cell S3 overrides
	MaxFileBytes   int64          `yaml:"max_file_bytes"`   // per-file ceiling; 0 = 32 MiB
	MaxTenantBytes string         `yaml:"max_tenant_bytes"` // per-tenant storage ceiling; 0/empty = unlimited
	MaxTotalBytes  string         `yaml:"max_total_bytes"`  // instance-wide storage ceiling across all scopes; 0/empty = unlimited
	ScratchTTL     string         `yaml:"scratch_ttl"`      // e.g. 24h; 0 = no expiry; default 24h
	GCGrace        string         `yaml:"gc_grace"`         // blob GC grace window; 0/empty = disabled; default 24h
}

// HasExplicitStore reports whether files configures its own separate blob store
// rather than sharing the unified media blob store.
func (f FilesConfig) HasExplicitStore() bool {
	return f.Backend != "" || f.Dir != "" || f.S3.Bucket != "" || f.S3.Endpoint != "" || len(f.ScopedS3) > 0
}

// FilesMaxBytes returns the per-file ceiling, applying the default.
func (f FilesConfig) FilesMaxBytes() int64 {
	if f.MaxFileBytes > 0 {
		return f.MaxFileBytes
	}
	return 32 << 20
}

// TenantMaxBytes returns the per-tenant storage ceiling in bytes (0 = unlimited).
func (f FilesConfig) TenantMaxBytes() int64 {
	raw := strings.TrimSpace(f.MaxTenantBytes)
	if raw == "" || raw == "0" {
		return 0
	}
	n, _ := ParseByteSize(raw)
	return n
}

// TotalMaxBytes returns the instance-wide storage ceiling in bytes (0 = unlimited).
func (f FilesConfig) TotalMaxBytes() int64 {
	raw := strings.TrimSpace(f.MaxTotalBytes)
	if raw == "" || raw == "0" {
		return 0
	}
	n, _ := ParseByteSize(raw)
	return n
}

// FilesScratchTTL parses scratch_ttl. Empty defaults to 24h; "0" disables
// expiry (records persist until deleted). Malformed values fail at validation.
func (f FilesConfig) FilesScratchTTL() time.Duration {
	if f.ScratchTTL == "" {
		return 24 * time.Hour
	}
	d, _ := time.ParseDuration(f.ScratchTTL) // validated at boot; error impossible here
	return d
}

// FilesGCGrace parses gc_grace, the blob-GC minimum blob age. Empty defaults
// to 24h; "0" disables GC entirely (the boot sweep skips it). Malformed
// values fail at validation.
func (f FilesConfig) FilesGCGrace() time.Duration {
	if f.GCGrace == "" {
		return 24 * time.Hour
	}
	d, _ := time.ParseDuration(f.GCGrace) // validated at boot; error impossible here
	return d
}

// AuditConfig controls the core-owned message journal (every inbound and
// outbound message persisted to the runtime store). It is core-owned so loops
// cannot bypass or forge it — that is what makes it an audit trail.
type AuditConfig struct {
	Enabled       *bool `yaml:"enabled"`        // default true
	RetentionDays *int  `yaml:"retention_days"` // default 90; 0 = keep forever
}

// AuditEnabled reports whether the message journal is on (default true).
func (a AuditConfig) AuditEnabled() bool { return a.Enabled == nil || *a.Enabled }

// AuditRetention returns the journal retention in days (default 90; 0 = keep
// forever).
func (a AuditConfig) AuditRetention() int {
	if a.RetentionDays == nil {
		return 90
	}
	return *a.RetentionDays
}

// UsageConfig controls the per-user token ledger: the daily rollup every quota
// check and accounting view reads, plus an optional per-call detail log.
type UsageConfig struct {
	// Events writes one row per metered call in addition to the daily rollup.
	// Off by default: the rollup answers quota and dashboard questions, and the
	// event log is the high-volume table.
	Events *bool `yaml:"events"`
	// RetentionDays prunes ledger rows older than this many days (default 30;
	// 0 = keep forever).
	RetentionDays *int `yaml:"retention_days"`
	// DefaultTokensPerDay is the deployment-wide per-user daily token limit
	// (0 = unlimited). A profile's own tokens_per_day overrides it.
	DefaultTokensPerDay int64 `yaml:"default_tokens_per_day"`
}

// UsageEvents reports whether the per-call detail log is enabled (default off).
func (u UsageConfig) UsageEvents() bool { return u.Events != nil && *u.Events }

// UsageRetention returns ledger retention in days (default 30; 0 = forever).
func (u UsageConfig) UsageRetention() int {
	if u.RetentionDays == nil {
		return 30
	}
	return *u.RetentionDays
}

// ObservabilityConfig controls external telemetry export (OTLP/HTTP and
// Langfuse) derived from runtime execution trace events.
type ObservabilityConfig struct {
	Tracing TracingConfig `yaml:"tracing"`
}

// TracingConfig exports turn/op/reply/safety spans asynchronously over
// OTLP/HTTP JSON (including Langfuse's /api/public/otel/v1/traces endpoint).
type TracingConfig struct {
	Enabled         bool              `yaml:"enabled"`
	Provider        string            `yaml:"provider"`         // otlp (default) | langfuse
	Endpoint        string            `yaml:"endpoint"`         // collector base URL or .../v1/traces
	ServiceName     string            `yaml:"service_name"`     // default "sandclave"
	Headers         map[string]string `yaml:"headers"`          // optional HTTP headers (e.g. Authorization)
	PublicKey       string            `yaml:"public_key"`       // Langfuse public key
	SecretKey       string            `yaml:"secret_key"`       // Langfuse secret key
	SampleRate      *float64          `yaml:"sample_rate"`      // [0, 1]; default 1.0 when enabled
	IncludePayloads bool              `yaml:"include_payloads"` // opt-in text capture
	BatchSize       int               `yaml:"batch_size"`       // default 64
	FlushInterval   string            `yaml:"flush_interval"`   // default "5s"
	Timeout         string            `yaml:"timeout"`          // default "10s"
}

// Sample returns the configured sampling fraction in [0, 1] (default 1.0).
func (t TracingConfig) Sample() float64 {
	if t.SampleRate == nil {
		return 1.0
	}
	return *t.SampleRate
}

const (
	// DefaultVMMemoryBytes is the default QuickJS-NG Wasm VM memory limit when
	// runtime.vm.memory_limit is unset.
	DefaultVMMemoryBytes int64 = 64 << 20
	// DefaultVMInstrBudget is the default per-resume VM watchdog budget when
	// runtime.vm.instr_budget is unset.
	DefaultVMInstrBudget int64 = 5_000_000
)

// Runtime contains instance-wide tuning and persistence.
type Runtime struct {
	// Pointers distinguish "unset" from an explicit zero. vm.memory_limit caps
	// each VM state, vm.instr_budget caps per-resume CPU watchdog ticks, and
	// scheduler.workers is the op-pool size (default 8).
	VM struct {
		MemoryLimit *string `yaml:"memory_limit"`
		InstrBudget *int64  `yaml:"instr_budget"`
	} `yaml:"vm"`
	Scheduler struct {
		Workers *int `yaml:"workers"`
	} `yaml:"scheduler"`
	// Sandbox is how shell jobs run: the gVisor runtime, the queue and the
	// limits. See SandboxConfig.
	Sandbox SandboxConfig `yaml:"sandbox"`
	// Limits are the per-tenant resource bounds (E18). Zero (the default)
	// disables each bound — they are opt-in per deployment — but a hostile
	// tenant (D14) makes the op-pool fairness unconditional: that one is not
	// configurable, it is how the pool works now.
	Limits struct {
		// SessionsPerTenant caps live sessions per tenant, enforced at the
		// supervisor's spawn boundary (routed first contact and agent.spawn).
		SessionsPerTenant int `yaml:"sessions_per_tenant"`
		// EgressPerMinute caps http.request and mail.send ops per tenant per
		// minute. A fixed window resets each minute.
		EgressPerMinute int `yaml:"egress_per_minute"`
		// EphemeralPerTenant caps concurrent one-turn sessions per tenant. It is
		// separate from sessions_per_tenant — stateless traffic must not consume
		// the conversation slots — and unset means 16, the default the OpenAI
		// channel documents. An explicit 0 disables the bound.
		EphemeralPerTenant *int `yaml:"ephemeral_per_tenant"`
	} `yaml:"limits"`
	// Sessions is the conversation lifecycle. idle_unload unloads a session
	// after that long without activity; its script locals are gone after that, so
	// a loop keeps durable state in session.state.* — the documented contract
	// (D10). Unset is 30m; "0" disables unloading.
	Sessions struct {
		IdleUnload string `yaml:"idle_unload"`
	} `yaml:"sessions"`
	Persistence string            `yaml:"persistence"`            // e.g. sqlite://./data/sandclave.db
	ConfigStore string            `yaml:"config_store,omitempty"` // file (default) | database
	Admin       AdminConfig       `yaml:"admin"`
	Studio      StudioConfig      `yaml:"studio"`
	Identity    IdentityConfig    `yaml:"identity"`
	Users       UsersConfig       `yaml:"users"`
	Credentials CredentialsConfig `yaml:"credentials"`
	Cluster     ClusterConfig     `yaml:"cluster"`
	LogPlane    LogPlaneConfig    `yaml:"log_plane"`
	Cells       CellsConfig       `yaml:"cells"`
	// Region names where this instance runs, for a deployment spread over more
	// than one. Empty (the default) means the deployment has no regions:
	// nothing carries a region label and nothing is compared.
	Region string `yaml:"region"`
	// TimezoneOffsetHours is the instance-wide UTC offset applied to cron
	// trigger matching (e.g. 8 for UTC+8, -5.5 for UTC-5:30). 0 = UTC, the
	// default. every: triggers are unaffected: an interval has no wall clock.
	TimezoneOffsetHours float64 `yaml:"timezone_offset_hours"`

	// Topology names the deployment shape this instance is part of: "single"
	// (one process) or "regional" (several instances in one region sharing one
	// PostgreSQL). Empty means single, which is what every deployment before
	// this setting was — so an existing config boots unchanged.
	//
	// It is one setting rather than a dozen because the tier decides which
	// other settings are valid: single accepts the local backends it always
	// did, while regional refuses the ones that would silently give every
	// instance its own copy of the data (a local blob directory, a SQLite
	// memory store, a per-boot admin token). The refusals live in validate;
	// the checks that need the environment (ADMIN_TOKEN) live at boot.
	Topology string `yaml:"topology"`
	// Zone names the availability zone within the region. It is a label for
	// metrics and the instance registry, never a routing decision: a regional
	// cell treats every zone the same, and a session may move between them.
	Zone string `yaml:"zone"`
	// ShutdownGrace is how long this instance reports itself unready and keeps
	// serving before it closes. A regional cell defaults to 5s so a load
	// balancer has time to stop sending new traffic and in-flight turns can
	// finish; single defaults to 0, preserving the immediate shutdown it always
	// had. "0" explicitly disables the wait.
	ShutdownGrace string `yaml:"shutdown_grace"`
	// Mode selects deployment security posture: "" / "self_hosted" (default)
	// or "hosted" (strict boundary defaults: denies unclassified actions and
	// forbids host-launched stdio MCP servers).
	Mode string `yaml:"mode"`
}

// HostedMode reports whether strict hosted security posture is enabled.
func (c *Config) HostedMode() bool {
	return c != nil && strings.EqualFold(strings.TrimSpace(c.Runtime.Mode), "hosted")
}

// TimezoneOffset is the cron matching offset as a duration. It is a fixed
// offset (not a named zone): cron schedules then never shift under daylight
// saving, matching how deployments describe "09:00 local" for a single region.
func (r Runtime) TimezoneOffset() time.Duration {
	return time.Duration(r.TimezoneOffsetHours * float64(time.Hour))
}

// VMMemoryBytes returns the per-VM soft memory limit in bytes. Unset or empty
// defaults to DefaultVMMemoryBytes (64MiB); an explicit "0" disables the limit.
func (r Runtime) VMMemoryBytes() (int64, error) {
	if r.VM.MemoryLimit == nil {
		return DefaultVMMemoryBytes, nil
	}
	raw := strings.TrimSpace(*r.VM.MemoryLimit)
	if raw == "" {
		return DefaultVMMemoryBytes, nil
	}
	return ParseByteSize(raw)
}

// VMInstrBudget returns the per-resume VM watchdog budget. Unset defaults to
// DefaultVMInstrBudget (5_000_000); 0 disables the watchdog.
func (r Runtime) VMInstrBudget() int64 {
	if r.VM.InstrBudget == nil {
		return DefaultVMInstrBudget
	}
	return *r.VM.InstrBudget
}

// EphemeralCap is the effective per-tenant bound on concurrent ephemeral
// sessions. Unset means 16 — the default the OpenAI channel documents — and an
// explicit 0 disables the bound. The pointer is what keeps those two apart: an
// int alone cannot tell "not configured" from "disabled".
func (r Runtime) EphemeralCap() int {
	if r.Limits.EphemeralPerTenant == nil {
		return 16
	}
	return *r.Limits.EphemeralPerTenant
}

// IdleUnload is how long a conversation may sit idle before the supervisor
// unloads it. Unset means 30m; an explicit 0 disables unloading. The session
// id and its durable state survive — the next message recreates the actor and
// the loop starts from the top.
func (r Runtime) IdleUnload() time.Duration {
	raw := strings.TrimSpace(r.Sessions.IdleUnload)
	if raw == "" {
		return 30 * time.Minute
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0
	}
	return d
}

// CredentialsConfig controls the encrypted per-tenant credential store. When
// enabled, the http.request op can resolve an `auth={service=...}` reference
// to a stored API key at request time. The master key is read from the named
// environment variable at boot (never from the config file).
type CredentialsConfig struct {
	Enabled      bool   `yaml:"enabled"`
	Persistence  string `yaml:"persistence"`    // sqlite path or postgres DSN; "" = follow runtime.persistence
	MasterKeyEnv string `yaml:"master_key_env"` // env var holding the master key; default "CREDENTIALS_MASTER_KEY"
	// EngineWide controls credential.get(), the raw-secret op. Empty/"allow"
	// preserves the historical behavior (an agent's credentials allow-list is
	// the only gate); "maintenance" restricts it to engine-fired turns, so a
	// tenant turn cannot read an engine-wide secret even if the agent lists it.
	// The normal per-tenant path is auth={service=...} on http.request and
	// tools.http, which never returns a value to script.
	EngineWide string `yaml:"engine_wide"`
}

// EngineWideMaintenance reports whether credential.get() is restricted to
// maintenance contexts.
func (c CredentialsConfig) EngineWideMaintenance() bool {
	return strings.EqualFold(strings.TrimSpace(c.EngineWide), "maintenance")
}

// LogPlaneConfig is where the append-only planes live: the message journal and
// the per-call usage detail.
//
// They are the two things the engine writes constantly, reads rarely (an
// operator view) and expires by age, which is what makes them worth keeping
// somewhere other than the transactional store. What must NOT move with them is
// the ledger's daily rollups: a quota check and a budget refresh read those
// before every call, and a value stale by a replication lag would let a
// deployment overspend.
//
// Empty (the default) keeps both planes in the runtime store, which is what
// every deployment had before there was a choice.
type LogPlaneConfig struct {
	// Persistence is a directory, or "file://<directory>". A backend with its
	// own scheme joins it here as one is written; an unrecognised scheme is a
	// boot error rather than a directory named after it.
	Persistence string `yaml:"persistence"`
}

// LogPlaneDir returns the directory the log plane is written to, or "" when the
// runtime store keeps the log itself.
func (c *Config) LogPlaneDir() string {
	p := strings.TrimSpace(c.Runtime.LogPlane.Persistence)
	if p == "" {
		return ""
	}
	t, err := storedb.ParseTarget(p, storedb.BackendFile)
	if err != nil {
		return p // validation refuses it with a message naming the setting
	}
	return t.Address
}

// ClusterConfig tunes session-hub timing in multi-instance deployments.
// Leases and the session inbox always live in runtime.persistence.
type ClusterConfig struct {
	SessionTTL   string `yaml:"session_ttl"`   // Go duration; default 30s
	PollInterval string `yaml:"poll_interval"` // Go duration; default 250ms
}

// ClusterSessionTTL parses session_ttl. Empty or malformed is 0, meaning the
// hub's own default; malformed values fail at validation.
func (c ClusterConfig) ClusterSessionTTL() time.Duration {
	d, _ := time.ParseDuration(c.SessionTTL)
	return d
}

// ClusterPollInterval parses poll_interval, on the same rule.
func (c ClusterConfig) ClusterPollInterval() time.Duration {
	d, _ := time.ParseDuration(c.PollInterval)
	return d
}

// TelegramManagerConfig configures the platform-level Telegram Bot API 9.6
// Manager Bot (@ManagerBot) that lets virtual-cell users provision and control
// child bots with 1-click deep links / QR codes without @BotFather token entry.
type TelegramManagerConfig struct {
	Enabled       bool   `yaml:"enabled"`
	BotToken      string `yaml:"bot_token"`
	Mode          string `yaml:"mode"`           // "webhook" (default) | "polling"
	WebhookPath   string `yaml:"webhook_path"`   // default "/webhook/tg-manager/"
	WebhookSecret string `yaml:"webhook_secret"` // shared across HA pods in webhook mode
	APIBase       string `yaml:"api_base"`       // optional override (tests)
}

// EffectiveMode returns "polling" when configured for polling, otherwise "webhook".
func (c TelegramManagerConfig) EffectiveMode() string {
	if strings.TrimSpace(c.Mode) == "polling" {
		return "polling"
	}
	return "webhook"
}

// EffectivePath returns the normalized HTTP route prefix for the Manager Bot
// webhook (default "/webhook/tg-manager/").
func (c TelegramManagerConfig) EffectivePath() string {
	p := strings.TrimSpace(c.WebhookPath)
	if p == "" {
		return "/webhook/tg-manager/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

// CellsConfig configures virtual tenant cells sharing this runtime process/cluster.
// When enabled, an external control plane provisions isolated cells via the
// root admin API and issues cell-scoped bearer tokens for Studio/API access.
type CellsConfig struct {
	Workload                string                `yaml:"workload,omitempty"` // optional strict production or demo admission
	Enabled                 bool                  `yaml:"enabled"`
	Persistence             string                `yaml:"persistence"`
	TelegramWebhookPrefix   string                `yaml:"telegram_webhook_prefix"`
	ChannelWebhookPrefix    string                `yaml:"channel_webhook_prefix,omitempty"`
	SharedModels            []string              `yaml:"shared_models"`
	SharedShellProfiles     []string              `yaml:"shared_shell_profiles"`
	DefaultShellProfile     string                `yaml:"default_shell_profile"`
	DefaultWorkerLabels     []string              `yaml:"default_worker_labels"`
	PlanWorkerLabels        map[string][]string   `yaml:"plan_worker_labels"`
	DefaultEgressProfile    string                `yaml:"default_egress_profile"`
	PlanEgressProfiles      map[string]string     `yaml:"plan_egress_profiles"`
	DefaultMaxAgents        int                   `yaml:"default_max_agents"`
	DefaultMaxChannels      int                   `yaml:"default_max_channels"`
	DefaultMaxSessions      int                   `yaml:"default_max_sessions"`
	DefaultMaxMemory        string                `yaml:"default_max_memory"`
	DefaultMaxTaskMemory    string                `yaml:"default_max_task_memory"`
	DefaultMaxStorage       string                `yaml:"default_max_storage"`
	DefaultDailyBandwidth   string                `yaml:"default_daily_bandwidth"`
	DefaultDailyCPUTimeMS   int64                 `yaml:"default_daily_cpu_time_ms"`
	DefaultDailyMemoryMBMin float64               `yaml:"default_daily_memory_mb_min"`
	DefaultInboxMaxDepth    int                   `yaml:"default_inbox_max_depth"`
	DefaultCellInboxDepth   int                   `yaml:"default_cell_inbox_max_depth"`
	DefaultMaxMessageBytes  int                   `yaml:"default_max_message_bytes"`
	DefaultMaxJobTimeoutS   int                   `yaml:"default_max_job_timeout_s"`
	DefaultMaxBgJobTimeoutS int                   `yaml:"default_max_bg_job_timeout_s"`
	DefaultSyncQueueWaitS   int                   `yaml:"default_sync_queue_wait_s"`
	DefaultBgQueueWaitS     int                   `yaml:"default_bg_queue_wait_s"`
	DefaultMaxConcurrentJob int                   `yaml:"default_max_concurrent_jobs"`
	DefaultMaxQueuedJobs    int                   `yaml:"default_max_queued_jobs"`
	DefaultMaxJobCPUs       float64               `yaml:"default_max_job_cpus"`
	DefaultMaxJobPIDs       int                   `yaml:"default_max_job_pids"`
	DefaultMaxJobTmpBytes   string                `yaml:"default_max_job_tmp_bytes"`
	DefaultMaxJobOutputByte string                `yaml:"default_max_job_output_bytes"`
	DefaultWriteBackFiles   int                   `yaml:"default_max_write_back_files"`
	DefaultWriteBackBytes   string                `yaml:"default_max_write_back_bytes"`
	DefaultVMSliceTimeoutMS int                   `yaml:"default_vm_slice_timeout_ms"`
	DefaultVMMaxOpsPerTurn  int                   `yaml:"default_vm_max_ops_per_turn"`
	DefaultVMTurnTimeoutS   int                   `yaml:"default_vm_turn_timeout_s"`
	DefaultVMMemoryBytes    string                `yaml:"default_vm_memory_bytes"`
	MaxDemoCells            int                   `yaml:"max_demo_cells"`
	DemoCellTTL             string                `yaml:"demo_cell_ttl"`
	TelegramManager         TelegramManagerConfig `yaml:"telegram_manager"`
}

// DemoCellTTLDuration returns the configured TTL for plan="demo" cells
// (default 1h; returns 0 when explicitly disabled via "0", "off", or "disabled").
func (c CellsConfig) DemoCellTTLDuration() time.Duration {
	s := strings.TrimSpace(strings.ToLower(c.DemoCellTTL))
	switch s {
	case "":
		return time.Hour
	case "0", "off", "disabled":
		return 0
	default:
		d, err := time.ParseDuration(strings.TrimSpace(c.DemoCellTTL))
		if err != nil || d <= 0 {
			return 0
		}
		return d
	}
}

// WebhookPrefix returns the normalized HTTP subtree prefix for managed
// Telegram webhooks (default "/webhook/tg/").
func (c CellsConfig) WebhookPrefix() string {
	p := strings.TrimSpace(c.TelegramWebhookPrefix)
	if p == "" {
		return "/webhook/tg/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

// ChannelPrefix returns the normalized HTTP subtree prefix for generic
// virtual-cell channel endpoints (default "/webhook/cell/").
func (c CellsConfig) ChannelPrefix() string {
	p := strings.TrimSpace(c.ChannelWebhookPrefix)
	if p == "" {
		return "/webhook/cell/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

// MaxAgents returns the default per-cell agent limit (default 20).
func (c CellsConfig) MaxAgents() int {
	if c.DefaultMaxAgents > 0 {
		return c.DefaultMaxAgents
	}
	return 20
}

// MaxChannels returns the default per-cell channel limit (default 10).
func (c CellsConfig) MaxChannels() int {
	if c.DefaultMaxChannels > 0 {
		return c.DefaultMaxChannels
	}
	return 10
}

// MaxSessions returns the default per-cell active session limit (default 50).
func (c CellsConfig) MaxSessions() int {
	if c.DefaultMaxSessions > 0 {
		return c.DefaultMaxSessions
	}
	return 50
}

func (c CellsConfig) parseOptionalSize(raw string) int64 {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0" {
		return 0
	}
	n, _ := ParseByteSize(s)
	return n
}

func (c CellsConfig) MaxMemoryBytes() int64      { return c.parseOptionalSize(c.DefaultMaxMemory) }
func (c CellsConfig) MaxTaskMemoryBytes() int64  { return c.parseOptionalSize(c.DefaultMaxTaskMemory) }
func (c CellsConfig) MaxStorageBytes() int64     { return c.parseOptionalSize(c.DefaultMaxStorage) }
func (c CellsConfig) DailyBandwidthBytes() int64 { return c.parseOptionalSize(c.DefaultDailyBandwidth) }
func (c CellsConfig) MaxJobTmpBytes() int64      { return c.parseOptionalSize(c.DefaultMaxJobTmpBytes) }
func (c CellsConfig) MaxJobOutputBytes() int64   { return c.parseOptionalSize(c.DefaultMaxJobOutputByte) }
func (c CellsConfig) MaxWriteBackBytes() int64   { return c.parseOptionalSize(c.DefaultWriteBackBytes) }
func (c CellsConfig) VMMemoryBytes() int64       { return c.parseOptionalSize(c.DefaultVMMemoryBytes) }

// IsIsolatedSandboxProvider reports whether provider is an isolated sandbox
// backend safe for untrusted virtual-cell workloads.
func IsIsolatedSandboxProvider(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "remote", "gvisor", "microsandbox":
		return true
	default:
		return false
	}
}

// NormalizeWorkerLabels trims, validates, and deduplicates worker capability
// labels (max 16 labels, max 64 chars each, no commas, whitespace, or control chars).
func NormalizeWorkerLabels(labels []string) ([]string, error) {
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

// WorkerLabelsForPlan returns the configured worker labels for plan (case-insensitive),
// falling back to DefaultWorkerLabels when plan has no explicit mapping.
func (c CellsConfig) WorkerLabelsForPlan(plan string) []string {
	target := strings.TrimSpace(plan)
	if target != "" && len(c.PlanWorkerLabels) > 0 {
		for k, v := range c.PlanWorkerLabels {
			if strings.EqualFold(strings.TrimSpace(k), target) {
				norm, err := NormalizeWorkerLabels(v)
				if err != nil {
					return nil
				}
				return norm
			}
		}
	}
	norm, err := NormalizeWorkerLabels(c.DefaultWorkerLabels)
	if err != nil {
		return nil
	}
	return norm
}

// EgressProfileForPlan returns the configured egress profile name for plan
// (case-insensitive), falling back to DefaultEgressProfile when plan has no
// explicit mapping. An explicit empty value in PlanEgressProfiles clears the
// default for that plan (falling back to root net.egress).
func (c CellsConfig) EgressProfileForPlan(plan string) string {
	target := strings.TrimSpace(plan)
	if target != "" && len(c.PlanEgressProfiles) > 0 {
		for k, v := range c.PlanEgressProfiles {
			if strings.EqualFold(strings.TrimSpace(k), target) {
				return strings.TrimSpace(v)
			}
		}
	}
	return strings.TrimSpace(c.DefaultEgressProfile)
}

// HasSharedShellProfile reports whether name is allow-listed for virtual cells.
func (c CellsConfig) HasSharedShellProfile(name string) bool {
	target := strings.TrimSpace(name)
	if target == "" {
		return false
	}
	for _, p := range c.SharedShellProfiles {
		if strings.TrimSpace(p) == target {
			return true
		}
	}
	return false
}

// CellSandboxEnabled reports whether virtual cells may run sandboxed shell.exec
// jobs under the configured sandbox provider.
func (c CellsConfig) CellSandboxEnabled(sandboxProvider string) bool {
	return len(c.SharedShellProfiles) > 0 && IsIsolatedSandboxProvider(sandboxProvider)
}

type AdminConfig struct {
	// Socket adds a local-only admin listener: a unix domain socket path on
	// Unix, or a named pipe such as \.\pipegentflow-admin on Windows.
	// It is intended for Studio/admin clients on the same machine; the bearer
	// token is still required. Empty disables it.
	Socket string `yaml:"socket"`
	// TCP serves the admin plane on the shared HTTP listener. nil means
	// enabled; set false to serve it only on Socket. At least one transport
	// must remain.
	TCP *bool `yaml:"tcp"`
	// CORSOrigins is the allow-list for browser clients of the admin API. The
	// standalone Studio app is the reason it exists: it runs on its own origin
	// and authenticates with the bearer token, so its origin must be named
	// here. Empty (the default) keeps the admin API same-origin only.
	CORSOrigins []string `yaml:"cors_origins"`
	// Operators adds named admin bearer tokens (name -> token). Every one has
	// the same authority as ADMIN_TOKEN, but actions are attributed to the
	// name in the request's operator header and logs, so a shared break-glass
	// token is no longer the only audit identity. Token values may be env
	// references or cred:<service>; they are resolved at boot.
	Operators map[string]string `yaml:"operators"`
}

// namedPipePrefix is the Windows named pipe namespace.
const namedPipePrefix = `\\.\pipe\`

// TCPEnabled reports whether the admin plane is served on the HTTP listener.
func (c AdminConfig) TCPEnabled() bool { return c.TCP == nil || *c.TCP }

// StudioConfig configures the admin API that backs the standalone Studio app
// (agent builder, playground, trace). The app itself is a separate process;
// these settings size the runtime side.
type StudioConfig struct {
	// Enabled gates /admin/api/studio. nil (absent) means enabled — the API is
	// inert without the admin token, and disabling it only removes the app.
	Enabled *bool `yaml:"enabled"`
	// Workspace is the directory a single-file deployment writes studio loops
	// and prompts under. Empty means <config dir>/studio.
	Workspace string `yaml:"workspace"`
	// TraceEvents bounds each session's in-memory trace ring (default 2000).
	TraceEvents int `yaml:"trace_events"`
	// TraceSessions bounds how many session rings are retained (default 200).
	TraceSessions int `yaml:"trace_sessions"`
	// LocalTraceDetails defaults to true only in the bundled desktop process.
	// False leaves individual Playground turns available for explicit capture.
	LocalTraceDetails *bool `yaml:"local_trace_details,omitempty"`
	// TracePayloads includes message, reply and operation payloads in trace events. Off by
	// default: metadata (op, model, duration, tokens, errors) is always kept.
	TracePayloads bool `yaml:"trace_payloads"`
	// ChatTimeout is how long one playground turn may take (default 120s).
	ChatTimeout string `yaml:"chat_timeout"`
}

// IsEnabled reports whether the studio API is on (the default).
func (s StudioConfig) IsEnabled() bool { return s.Enabled == nil || *s.Enabled }

// Timeout parses ChatTimeout, falling back to 120s. Malformed values are a
// boot error in validate.
func (s StudioConfig) Timeout() time.Duration {
	if s.ChatTimeout == "" {
		return 120 * time.Second
	}
	d, err := time.ParseDuration(s.ChatTimeout)
	if err != nil {
		return 120 * time.Second
	}
	return d
}

// IdentityConfig configures the optional user-identity layer and the policy
// applied to senders whose channel handle has not been linked to a profile.
type IdentityConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Persistence string `yaml:"persistence"` // sqlite path or postgres DSN; "" = follow runtime.persistence
	// RequireRegistration (default true) keeps an unknown channel handle in the
	// shared service stratum — no personal scope, no quota identity — until it
	// is linked to a profile. Set false to restore auto-claiming a profile on
	// first contact.
	RequireRegistration *bool `yaml:"require_registration"`
	// Unregistered selects what happens to a channel handle that is not linked
	// to a profile: "allow" (default) keeps it in the shared service stratum,
	// "reject" drops the inbound and asks the person to link/register.
	Unregistered string `yaml:"unregistered"`
}

// RegistrationRequired reports whether an unknown handle must be linked to a
// profile before it gets any per-user state. Defaults to true.
func (i IdentityConfig) RegistrationRequired() bool {
	return i.RequireRegistration == nil || *i.RequireRegistration
}

// RejectUnregistered reports whether unlinked handles are refused.
func (i IdentityConfig) RejectUnregistered() bool {
	return strings.EqualFold(strings.TrimSpace(i.Unregistered), "reject")
}

// UsersConfig configures the public /v1/users profile API (profile registration
// and channel linking). Requires runtime.identity.enabled.
type UsersConfig struct {
	// Enabled exposes the /v1/users API on the shared httpd listener. Off by
	// default: the surface is public, so opening it is a deliberate act.
	Enabled bool `yaml:"enabled"`
	// Registration selects who may create a profile: "open" (default) or
	// "invite", where an operator issues single-use codes first.
	Registration string `yaml:"registration"`
	// LinkTTL is how long a channel-link challenge stays valid (default 10m).
	LinkTTL string `yaml:"link_ttl"`
	// CORSOrigins is the allow-list of browser origins permitted to call the
	// user API with credentials. Empty (the default) means no CORS headers at
	// all — an external frontend cannot call the API until an operator names
	// its origin. Each entry is a full origin ("https://app.example.com"), no
	// trailing slash.
	CORSOrigins []string `yaml:"cors_origins"`
	// JITProvisioning creates a profile on a verified first login (default
	// true). Set false when every profile must be provisioned by an operator
	// before anyone can sign in.
	JITProvisioning *bool `yaml:"jit_provisioning"`
	// OIDC, when set, makes the engine trust access tokens from an external
	// identity provider. Login — passwords, OAuth, MFA, session lifetimes and
	// revocation — lives there; the engine only verifies what it is handed.
	OIDC *OIDCConfig `yaml:"oidc"`
	// PushSameTenant makes session.push_user refuse a target other than the
	// current turn's tenant. The default (false) preserves deployments whose
	// agents notify users across tenants as an operator service; a multi-tenant
	// chat product should set it true.
	PushSameTenant bool `yaml:"push_same_tenant"`
}

// OIDCConfig describes the identity provider whose tokens this deployment
// accepts.
type OIDCConfig struct {
	// Issuer is the expected `iss` claim, and the base for key discovery when
	// JWKSURL is empty.
	Issuer string `yaml:"issuer"`
	// Audience, when set, must appear in the token's `aud` claim. Setting it is
	// what stops a token minted for another service being replayed here.
	Audience string `yaml:"audience"`
	// JWKSURL overrides OpenID discovery (<issuer>/.well-known/openid-configuration).
	JWKSURL string `yaml:"jwks_url"`
	// Claim names carrying the profile fields; empty means sub/email/name.
	SubjectClaim string `yaml:"subject_claim"`
	EmailClaim   string `yaml:"email_claim"`
	NameClaim    string `yaml:"name_claim"`
}

// RegistrationMode returns the normalized registration mode ("open" default).
func (u UsersConfig) RegistrationMode() string {
	if u.Registration == "" {
		return "open"
	}
	return u.Registration
}

// LinkChallengeTTL returns the channel-link challenge lifetime (default 10m).
func (u UsersConfig) LinkChallengeTTL() time.Duration {
	if u.LinkTTL == "" {
		return 10 * time.Minute
	}
	d, _ := time.ParseDuration(u.LinkTTL) // validated at boot; error impossible here
	return d
}

// JITEnabled reports whether a verified first login creates a profile (default
// true).
func (u UsersConfig) JITEnabled() bool {
	return u.JITProvisioning == nil || *u.JITProvisioning
}

// OriginAllowed reports whether a browser origin may call the user API. The
// list is empty by default, which means no origin may: opening the API to a
// frontend is a deliberate act, and an unreviewed wildcard would let any page a
// user visits call the API as them.
func (u UsersConfig) OriginAllowed(origin string) bool {
	if origin == "" {
		return false
	}
	for _, o := range u.CORSOrigins {
		if o == origin {
			return true
		}
	}
	return false
}

// Model is a named LLM provider configuration. The omitempty tags keep the
// web console's persist output clean (only set fields are written back).
type Model struct {
	Provider     string `yaml:"provider"`
	Model        string `yaml:"model"`
	APIKey       string `yaml:"api_key,omitempty"`
	BaseURL      string `yaml:"base_url,omitempty"`
	Timeout      string `yaml:"timeout,omitempty"`
	Retry        int    `yaml:"retry,omitempty"`
	MaxTokens    int    `yaml:"max_tokens,omitempty"`
	MaxTokensCap int    `yaml:"max_tokens_cap,omitempty"`
	// Thinking is the default thinking level for this model: off | low |
	// medium | high | xhigh | max, one vocabulary mapped per provider at
	// request time (see internal/drivers/llm/thinking.go). Empty sends
	// nothing and the provider uses its own default. Overridable per call
	// via llm.chat opts.thinking.
	Thinking string `yaml:"thinking,omitempty"`
	// Stream, when set to false, makes chat calls to this model one ordinary
	// request instead of a streamed one. It is for endpoints whose streaming
	// is broken for some responses (a proxy that cannot relay streamed tool
	// calls, say). Replies then arrive whole, so llm.stream yields one delta.
	// Chat Completions (provider: openai) only; unset means streamed.
	Stream *bool `yaml:"stream,omitempty"`
	// ServerTools names provider-native server-side tools to enable on every
	// request for this model (e.g. "web_search", "x_search", "google_search").
	// Unlike client-side function tools (opts.Tools), these are executed by the
	// provider inside the completion; the runtime only injects the native tool
	// entry into the request body. The values are provider-specific strings,
	// keeping the runtime generic.
	ServerTools []string `yaml:"server_tools,omitempty"`
	// KeySource selects whose key a request carries. "" or "config" (the
	// default) sends api_key. "user" ignores api_key and sends the acting
	// user's own key, which the runtime's per-user key resolver fetches from
	// the credential store under Credential. That makes each person's calls
	// bill to their own provider account. There is no fallback to an operator
	// key: a call with no user in context, or a user with no key, fails.
	KeySource string `yaml:"key_source,omitempty"`
	// Credential names the credential-store service holding a key_source:user
	// model's per-user key. Defaults to "llm_key".
	Credential string `yaml:"credential,omitempty"`
}

// UserKeyed reports whether this model takes the acting user's own key.
func (m Model) UserKeyed() bool { return m.KeySource == "user" }

// IsDecisionProvider reports whether provider names a dedicated decision-only
// endpoint (OpenAI /v1/decisions, Gemini /v1beta/decisions, or Jev SystemOne).
func IsDecisionProvider(provider string) bool {
	switch provider {
	case "openai-decisions", "gemini-decisions", "systemone":
		return true
	}
	return false
}

// CredentialService is the credential-store service of a user-keyed model.
func (m Model) CredentialService() string {
	if m.Credential == "" {
		return "llm_key"
	}
	return m.Credential
}

func (m Model) TimeoutD() time.Duration {
	if m.Timeout == "" {
		return 60 * time.Second
	}
	d, err := ParseEvery(m.Timeout)
	if err != nil || d <= 0 {
		return 60 * time.Second
	}
	return d
}

// ValidateModelOptions checks per-model provider, timeout, thinking, stream, and
// server_tools compatibility. Shared by boot validation and live model upserts.
