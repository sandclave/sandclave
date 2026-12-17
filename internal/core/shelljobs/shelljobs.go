// Package shelljobs runs shell commands for sessions as one-off sandbox jobs.
//
// It is the meeting point of three things that know nothing about each other:
// the files store's project trees (internal/core/workspace lays one out on
// disk and writes changes back), the declared environments, and the sandbox
// runner (internal/drivers/sandbox). A job is queued, given the project's
// workspace and an environment's root filesystem, run once with a time limit,
// and its changes are stored. Nothing of it remains afterwards except what it
// wrote into the project.
package shelljobs

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	stdruntime "runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/core/workspace"
	"github.com/sandclave/sandclave/internal/drivers/nixpkg"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
)

var (
	// ErrTenantMemoryCeiling is returned when a tenant's concurrent active sandbox
	// memory reservations would exceed its configured ceiling.
	ErrTenantMemoryCeiling = workerqueue.ErrTenantMemoryCeiling
	// ErrQueueFull is returned when a tenant's remote job queue limit is reached.
	ErrQueueFull = workerqueue.ErrQueueFull
	// ErrBandwidthCapExceeded is returned when a tenant's daily active sandbox
	// bandwidth cap is already exhausted before execution.
	ErrBandwidthCapExceeded = errors.New("daily sandbox bandwidth cap exceeded")
	// ErrComputeCapExceeded is returned when a tenant's daily active sandbox
	// CPU or MB·min compute cap is already exhausted.
	ErrComputeCapExceeded = errors.New("daily sandbox compute cap exceeded")
)

// TenantPolicy resolves a tenant's sandbox limits and current UTC-day consumption.
type TenantPolicy struct {
	TenantID               string
	MaxMemoryBytes         int64         // concurrent sandbox RAM ceiling (0 = unlimited)
	MaxTaskMemoryBytes     int64         // single-task RAM ceiling (0 = inherit deployment)
	DailyBandwidthBytesCap int64         // daily active sandbox ingress+egress cap (0 = unlimited)
	DailyCPUTimeMSCap      int64         // daily real cpu_time_ms cap (0 = unlimited)
	DailyMemoryMBMinCap    int64         // daily MB·min cap (0 = unlimited)
	UsedBandwidthBytes     int64         // today's sandbox_ingress_bytes + sandbox_egress_bytes
	UsedCPUTimeMS          int64         // today's cpu_time_ms
	UsedMemoryMBMS         int64         // today's memory_mb_ms
	MaxJobTimeout          time.Duration // sync run max timeout override (0 = deployment default)
	MaxBgJobTimeout        time.Duration // background run max timeout override (0 = deployment default)
	SyncQueueWait          time.Duration // sync queue wait timeout (0 = deployment default)
	BgQueueWait            time.Duration // background queue wait timeout (0 = deployment default)
	MaxConcurrentJobs      int           // max concurrently running jobs for tenant (0 = unlimited)
	MaxQueuedJobs          int           // max queued jobs waiting for tenant (0 = unlimited)
	MaxJobCPUs             float64       // per-job vCPU cap (0 = deployment default)
	MaxJobPIDs             int           // per-job PID cap (0 = deployment default)
	MaxJobTmpBytes         int64         // per-job /tmp size cap (0 = deployment default)
	MaxJobOutputBytes      int64         // per-stream output cap (0 = deployment default)
	MaxWriteBackFiles      int           // per-job write-back file count cap (0 = deployment default)
	MaxWriteBackBytes      int64         // per-job write-back total bytes cap (0 = deployment default)
	WorkerLabels           []string      // forced worker capability labels unioned into job labels
	AllowedEnvironments    []string      // optional allowlist of environments for this tenant (empty = all)
}

// JobUsage captures native physical resource consumption for one finished sandbox job.
type JobUsage struct {
	JobID        string
	TenantID     string
	Scope        string
	Agent        string
	Environment  string
	Provider     string // "local" | "remote"
	CPUTimeMS    int64
	WallTimeMS   int64
	MemBytes     int64
	PeakMemBytes int64
	MemoryMBMS   int64
	IngressBytes int64
	EgressBytes  int64
	ExitCode     int
	TimedOut     bool
	OOMKilled    bool
	OK           bool
}

// LocalNetHandle represents an isolated Linux netns + netstack router attached to
// a local public-network sandbox job.
type LocalNetHandle interface {
	NetNSPath() string
	ResolvConf() string
	NetworkStats() (ingressBytes, egressBytes int64)
	Close() error
}

// ManifestPath is where a project may customise the shell profile its agent
// is bound to.
const ManifestPath = ".sandclave/shell.yaml"

// DefaultProject is the project a job runs in when neither the call nor the
// profile names one.
const DefaultProject = "workspace"

// Config is the deployment's sandbox settings (runtime.sandbox).
type Config struct {
	Concurrency          int           // jobs running at once on this instance
	PerScope             int           // jobs running at once for one user (or agent, without a user)
	QueueTimeout         time.Duration // how long a job may wait for its turn
	Timeout              time.Duration // a job's time limit when nothing sets one
	MaxTimeout           time.Duration // the most a synchronous job may ask for
	BackgroundMaxTimeout time.Duration // the most a background job may ask for
	Limits               sandbox.Limits
	WriteBack            workspace.Limits
	Remote               bool
}

// withDefaults fills in what a deployment left unset.
func (c Config) withDefaults() Config {
	if c.Concurrency <= 0 {
		c.Concurrency = 4
	}
	if c.PerScope <= 0 {
		c.PerScope = 2
	}
	if c.PerScope > c.Concurrency {
		c.PerScope = c.Concurrency
	}
	if c.QueueTimeout <= 0 {
		c.QueueTimeout = 30 * time.Second
	}
	if c.Timeout <= 0 {
		c.Timeout = 60 * time.Second
	}
	if c.MaxTimeout <= 0 {
		c.MaxTimeout = 10 * time.Minute
	}
	if c.Timeout > c.MaxTimeout {
		c.Timeout = c.MaxTimeout
	}
	if c.BackgroundMaxTimeout < c.MaxTimeout {
		c.BackgroundMaxTimeout = 2 * time.Hour
		if c.BackgroundMaxTimeout < c.MaxTimeout {
			c.BackgroundMaxTimeout = c.MaxTimeout
		}
	}
	if c.Limits.PIDs <= 0 {
		c.Limits.PIDs = 512
	}
	if c.Limits.MemoryBytes <= 0 {
		c.Limits.MemoryBytes = 1 << 30
	}
	return c
}

// Profile is an agent's bound shell profile, as far as a job is concerned.
type Profile struct {
	Environment string
	Project     string
	WorkDir     string
	Env         map[string]string
	Timeout     time.Duration
	Ignore      []string
	Labels      []string
	Packages    []string
	MemoryBytes int64
	CPUs        float64
	Network     string
	NetPolicy   *netguard.Policy
}

// Request is one command to run.
type Request struct {
	// Scope is the files-store scope the turn acts in. The engine resolves
	// it; a loop cannot name one.
	Scope string
	// Owner is the session the job belongs to.
	Owner          string
	Agent          string
	UserUUID       string
	MembershipUUID string
	Command        string
	Profile        Profile

	// Per-call settings. Each overrides the project manifest, which overrides
	// the profile.
	Project         string
	Environment     string
	WorkDir         string
	Env             map[string]string
	Packages        []string
	ReplacePackages bool
	Timeout         time.Duration
	// Mount is where the workspace appears in the sandbox; empty is /workspace.
	Mount string
	// Background lifts the time limit to the background ceiling.
	Background bool
}

// Result is a finished job.
type Result struct {
	ExitCode    int
	Stdout      string
	Stderr      string
	Duration    time.Duration
	Queued      time.Duration
	TimedOut    bool
	Truncated   bool
	Project     string
	Environment string
	Changes     *workspace.Changes
}

// Service runs jobs.
type Service struct {
	cfg    Config
	runner sandbox.Runner
	envs   *sandbox.Envs
	ws     *workspace.Manager
	fm     *files.Manager
	log    *slog.Logger

	slots          chan struct{} // instance-wide concurrency
	projects       *keyed        // one job per project workspace
	scopes         *keyed        // a bounded number per user
	memSem         *tenantMemTracker
	wq             *workerqueue.Store
	media          *media.Service
	tenantPolicy   func(ctx context.Context, userUUID, scope string) (TenantPolicy, error)
	onUsage        func(JobUsage)
	studioProbe    *studioProbe
	nativePolicy   func(int64, netguard.Policy) (netguard.Policy, error)
	netFactory     func(maxTotalBytes int64) (LocalNetHandle, error)
	netFactoryPol  func(maxTotalBytes int64, policy netguard.Policy) (LocalNetHandle, error)
	onRemoteDone   func(*workerqueue.JobRecord, Job)
	onRemoteQueued func()
	nix            *nixpkg.Engine
	shimsDir       string
	shimsImage     string
	provider       string
	maxPackages    int
	allowPackages  []string
	denyPackages   []string

	commitMu   sync.Mutex
	commitWait map[string]chan struct{}

	bg *background
}

// SetNixEngine installs the worker-side Nix package engine used for local
// sandbox runs.
func (s *Service) SetNixEngine(n *nixpkg.Engine) {
	s.nix = n
}

// LocalPackagesEnabled reports configuration, not whether a particular
// package is allowed or can be resolved by a remote worker.
func (s *Service) LocalPackagesEnabled() bool { return s.nix != nil }

// SetAptInterceptor configures the read-only apt-get/apt/dpkg/sudo shim
// directory and sandbox provider name for local sandbox runs.
func (s *Service) SetAptInterceptor(shimsDir, provider string) {
	s.shimsDir = shimsDir
	s.provider = provider
}

// SetAptInterceptorImage configures the read-only EROFS shim image and sandbox
// provider name for non-Linux microsandbox runs.
func (s *Service) SetAptInterceptorImage(shimsImage, provider string) {
	s.shimsImage = shimsImage
	s.provider = provider
}

// SetPackagePolicy configures package count and allow/deny pattern limits.
func (s *Service) SetPackagePolicy(maxPackages int, allow, deny []string) {
	s.maxPackages = maxPackages
	s.allowPackages = append([]string(nil), allow...)
	s.denyPackages = append([]string(nil), deny...)
}

// SetTenantPolicy installs the per-tenant sandbox policy and daily usage resolver.
func (s *Service) SetTenantPolicy(fn func(ctx context.Context, userUUID, scope string) (TenantPolicy, error)) {
	s.tenantPolicy = fn
}

// EffectiveShellInfo resolves the JS-facing `agent.info().shell` view for the
// active turn/tenant, converting all timeouts to seconds and clamping limits
// against deployment defaults and per-tenant guardrails.
func (s *Service) EffectiveShellInfo(ctx context.Context, userUUID, scope string, raw map[string]any) map[string]any {
	if raw == nil {
		return nil
	}
	str := func(k, def string) string {
		if v, ok := raw[k].(string); ok && v != "" {
			return v
		}
		return def
	}
	provider := str("provider", "sandbox")
	network := str("network", "none")

	maxTimeout := s.cfg.MaxTimeout
	bgMaxTimeout := s.cfg.BackgroundMaxTimeout
	limits := s.cfg.Limits
	labels := append([]string(nil), stringSliceFromAny(raw["labels"])...)
	var allowedEnvs []string

	if s.tenantPolicy != nil {
		if pol, err := s.tenantPolicy(ctx, userUUID, scope); err == nil {
			if pol.MaxJobTimeout > 0 {
				maxTimeout = pol.MaxJobTimeout
			}
			if pol.MaxBgJobTimeout > 0 {
				bgMaxTimeout = pol.MaxBgJobTimeout
			}
			if pol.MaxTaskMemoryBytes > 0 {
				limits.MemoryBytes = pol.MaxTaskMemoryBytes
			}
			if pol.MaxMemoryBytes > 0 && (limits.MemoryBytes <= 0 || pol.MaxMemoryBytes < limits.MemoryBytes) {
				limits.MemoryBytes = pol.MaxMemoryBytes
			}
			if pol.MaxJobCPUs > 0 {
				limits.CPUs = pol.MaxJobCPUs
			}
			if pol.MaxJobPIDs > 0 {
				limits.PIDs = pol.MaxJobPIDs
			}
			if pol.MaxJobTmpBytes > 0 {
				limits.TmpBytes = pol.MaxJobTmpBytes
			}
			if pol.MaxJobOutputBytes > 0 {
				limits.OutputBytes = pol.MaxJobOutputBytes
			}
			if len(pol.WorkerLabels) > 0 {
				labels = unionLabels(labels, pol.WorkerLabels)
			}
			if len(pol.AllowedEnvironments) > 0 {
				allowedEnvs = append([]string(nil), pol.AllowedEnvironments...)
			}
		}
	}

	if m := int64FromAny(raw["memory_bytes"]); m > 0 && (limits.MemoryBytes <= 0 || m < limits.MemoryBytes) {
		limits.MemoryBytes = m
	}
	if c := float64FromAny(raw["cpu_limit"]); c > 0 && (limits.CPUs == 0 || c < limits.CPUs) {
		limits.CPUs = c
	}

	effTimeout := durationFromAny(raw["timeout"])
	if effTimeout <= 0 {
		effTimeout = s.cfg.Timeout
	}
	if maxTimeout > 0 && effTimeout > maxTimeout {
		effTimeout = maxTimeout
	}

	out := map[string]any{
		"provider":               provider,
		"environment":            str("environment", ""),
		"project":                str("project", ""),
		"workdir":                str("workdir", ""),
		"network":                network,
		"timeout":                effTimeout.Seconds(),
		"max_timeout":            maxTimeout.Seconds(),
		"background_max_timeout": bgMaxTimeout.Seconds(),
		"memory_bytes":           limits.MemoryBytes,
		"cpu_limit":              limits.CPUs,
		"pids":                   limits.PIDs,
		"tmp_bytes":              limits.TmpBytes,
		"output_bytes":           limits.OutputBytes,
		"ignore":                 stringSliceFromAny(raw["ignore"]),
		"labels":                 labels,
		"packages":               stringSliceFromAny(raw["packages"]),
		"env":                    stringMapFromAny(raw["env"]),
	}
	if len(allowedEnvs) > 0 {
		out["allowed_environments"] = allowedEnvs
	}
	return out
}

func durationFromAny(v any) time.Duration {
	switch x := v.(type) {
	case time.Duration:
		return x
	case float64:
		if x > 0 {
			return time.Duration(x * float64(time.Second))
		}
	case int:
		if x > 0 {
			return time.Duration(x) * time.Second
		}
	case int64:
		if x > 0 {
			return time.Duration(x) * time.Second
		}
	}
	return 0
}

func int64FromAny(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case float64:
		return int64(x)
	}
	return 0
}

func float64FromAny(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	}
	return 0
}

func stringSliceFromAny(v any) []string {
	switch x := v.(type) {
	case []string:
		return append([]string(nil), x...)
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func stringMapFromAny(v any) map[string]string {
	switch x := v.(type) {
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, val := range x {
			out[k] = val
		}
		return out
	case map[string]any:
		out := make(map[string]string, len(x))
		for k, val := range x {
			if s, ok := val.(string); ok {
				out[k] = s
			}
		}
		return out
	}
	return nil
}

// SetUsageRecorder installs a callback invoked once per sandbox job with true physical usage.
func (s *Service) SetUsageRecorder(fn func(JobUsage)) {
	s.onUsage = fn
}

// SetNetFactory installs a network namespace/router factory for local network:public jobs.
func (s *Service) SetNetFactory(fn func(maxTotalBytes int64) (LocalNetHandle, error)) {
	s.netFactory = fn
}

// SetNetFactoryWithPolicy installs a policy-aware network namespace/router factory
// for local network:public jobs.
func (s *Service) SetNetFactoryWithPolicy(fn func(maxTotalBytes int64, policy netguard.Policy) (LocalNetHandle, error)) {
	s.netFactoryPol = fn
}

// SetMedia installs the centralized media service used to grant workspace
// output handles produced by local and remote sandbox jobs to the caller scope.
func (s *Service) SetMedia(svc *media.Service) {
	s.media = svc
}

// SetWorkerQueue wires the SQL-backed worker queue used when runtime.sandbox.provider is "remote".
func (s *Service) SetWorkerQueue(wq *workerqueue.Store) {
	s.wq = wq
}

// SetRemoteDone installs a handler called once after a remote background job completes and commits.
func (s *Service) SetRemoteDone(fn func(*workerqueue.JobRecord, Job)) {
	s.onRemoteDone = fn
}

// SetOnRemoteQueued installs a hook called whenever a remote shell job is queued.
func (s *Service) SetOnRemoteQueued(fn func()) {
	s.onRemoteQueued = fn
}

func (s *Service) isRemote() bool {
	return s.cfg.Remote && s.wq != nil
}

// New builds the service. fm may be nil when the files store is disabled, in
// which case every job fails saying so.
func New(cfg Config, runner sandbox.Runner, envs *sandbox.Envs, ws *workspace.Manager, fm *files.Manager, log *slog.Logger) *Service {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	cfg = cfg.withDefaults()
	s := &Service{
		cfg:      cfg,
		runner:   runner,
		envs:     envs,
		ws:       ws,
		fm:       fm,
		log:      log.With("module", "shelljobs"),
		slots:    make(chan struct{}, cfg.Concurrency),
		projects: newKeyed(),
		scopes:   newKeyed(),
		memSem:   newTenantMemTracker(),
	}
	s.bg = newBackground(s)
	return s
}

// Available reports why no job can run on this instance, or nil.
func (s *Service) Available() error {
	if s.fm == nil {
		return fmt.Errorf("%w: the files store is disabled, and a job's workspace is a project in it", sandbox.ErrUnavailable)
	}
	if s.isRemote() {
		return nil
	}
	return s.runner.Available()
}

// manifest is a project's .sandclave/shell.yaml. It can choose among what the
// operator declared and set what is safe for a user to set; it has no field
// for an image, a network policy or a resource limit, and an unknown field is
// an error rather than a silent no-op.
type manifest struct {
	Environment string            `yaml:"environment"`
	Env         map[string]string `yaml:"env"`
	WorkDir     string            `yaml:"workdir"`
	Timeout     string            `yaml:"timeout"`
	Ignore      []string          `yaml:"ignore"`
	Packages    []string          `yaml:"packages"`
}

func (s *Service) manifest(ctx context.Context, scope, project string) (manifest, error) {
	var m manifest
	e, err := s.fm.Get(ctx, scope, project, ManifestPath)
	if errors.Is(err, files.ErrNotFound) {
		return m, nil
	}
	if err != nil {
		return m, fmt.Errorf("shell: read %s: %w", ManifestPath, err)
	}
	raw, err := s.fm.ReadBlobScoped(ctx, scope, e.Handle, 64<<10)
	if err != nil {
		return m, fmt.Errorf("shell: read %s: %w", ManifestPath, err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil && err.Error() != "EOF" {
		return m, fmt.Errorf("shell: %s in project %q is not valid: %v (it may set environment, env, workdir, timeout, ignore and packages)", ManifestPath, project, err)
	}
	return m, nil
}

// plan is a request with every setting resolved.
type plan struct {
	scope, project    string
	tenantID          string
	environment       string
	workdir           string
	env               map[string]string // profile, then manifest, then call
	packages          []string
	timeout           time.Duration
	queueWait         time.Duration
	ignore            workspace.Ignore
	ignorePatterns    []string
	labels            []string
	limits            sandbox.Limits
	writeBack         workspace.Limits
	network           string
	netPolicy         *netguard.Policy
	policy            TenantPolicy
	maxBandwidthBytes int64
}

func tenantIDFor(userUUID, scope string) string {
	if strings.TrimSpace(userUUID) != "" {
		return strings.TrimSpace(userUUID)
	}
	return files.TenantFromScope(scope)
}

func unionLabels(base, extra []string) []string {
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, list := range [][]string{base, extra} {
		for _, raw := range list {
			v := strings.TrimSpace(raw)
			if v != "" && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func (s *Service) plan(ctx context.Context, req Request) (plan, error) {
	p := plan{
		scope:     req.Scope,
		tenantID:  tenantIDFor(req.UserUUID, req.Scope),
		network:   req.Profile.Network,
		netPolicy: req.Profile.NetPolicy,
	}
	if strings.TrimSpace(req.Command) == "" {
		return p, errors.New("shell: missing command")
	}
	if req.Scope == "" {
		return p, errors.New("shell: the turn has no scope to run a job in")
	}
	p.project = firstNonEmpty(req.Project, req.Profile.Project, DefaultProject)
	if err := validProject(p.project); err != nil {
		return p, err
	}
	man, err := s.manifest(ctx, req.Scope, p.project)
	if err != nil {
		return p, err
	}

	p.environment = firstNonEmpty(req.Environment, man.Environment, req.Profile.Environment)
	if p.environment == "" {
		return p, fmt.Errorf("%w: no environment is configured for this agent's shell profile (declared: %s)",
			sandbox.ErrUnavailable, strings.Join(s.envs.Names(), ", "))
	}
	if !s.envs.Has(p.environment) {
		return p, fmt.Errorf("shell: unknown environment %q (declared: %s)", p.environment, strings.Join(s.envs.Names(), ", "))
	}
	p.workdir = firstNonEmpty(req.WorkDir, man.WorkDir, req.Profile.WorkDir)

	p.env = map[string]string{}
	for _, layer := range []map[string]string{req.Profile.Env, man.Env, req.Env} {
		for k, v := range layer {
			if k == "" || strings.ContainsAny(k, "=\x00") {
				return p, fmt.Errorf("shell: %q is not a usable environment variable name", k)
			}
			p.env[k] = v
		}
	}

	p.queueWait = s.cfg.QueueTimeout
	if req.Background {
		p.queueWait = s.cfg.BackgroundMaxTimeout
	}
	ceiling := s.cfg.MaxTimeout
	if req.Background {
		ceiling = s.cfg.BackgroundMaxTimeout
	}

	rawIgnore := append(append([]string{}, req.Profile.Ignore...), man.Ignore...)
	p.ignorePatterns = rawIgnore
	p.ignore = workspace.NewIgnore(rawIgnore)
	p.labels = append([]string(nil), req.Profile.Labels...)

	var rawPkgs []string
	if req.ReplacePackages {
		rawPkgs = append(rawPkgs, req.Packages...)
	} else {
		if envSpec, ok := s.envs.Spec(p.environment); ok {
			rawPkgs = append(rawPkgs, envSpec.Packages...)
		}
		rawPkgs = append(rawPkgs, req.Profile.Packages...)
		rawPkgs = append(rawPkgs, man.Packages...)
		rawPkgs = append(rawPkgs, req.Packages...)
	}
	if len(rawPkgs) > 0 {
		normPkgs, nerr := nixpkg.NormalizePackages(rawPkgs, s.maxPackages)
		if nerr != nil {
			return p, nerr
		}
		if perr := nixpkg.CheckPolicy(normPkgs, s.allowPackages, s.denyPackages); perr != nil {
			return p, perr
		}
		p.packages = normPkgs
	}

	// Resolve limits from deployment defaults, then tenant policy, then tighter
	// profile overrides.
	p.limits = s.cfg.Limits
	p.writeBack = s.cfg.WriteBack
	if s.tenantPolicy != nil {
		pol, perr := s.tenantPolicy(ctx, req.UserUUID, req.Scope)
		if perr != nil {
			return p, perr
		}
		p.policy = pol
		if pol.TenantID != "" {
			p.tenantID = pol.TenantID
		}
		if !req.Background && pol.MaxJobTimeout > 0 {
			ceiling = pol.MaxJobTimeout
		}
		if req.Background && pol.MaxBgJobTimeout > 0 {
			ceiling = pol.MaxBgJobTimeout
		}
		if !req.Background && pol.SyncQueueWait > 0 {
			p.queueWait = pol.SyncQueueWait
		}
		if req.Background && pol.BgQueueWait > 0 {
			p.queueWait = pol.BgQueueWait
		}
		if pol.MaxTaskMemoryBytes > 0 {
			p.limits.MemoryBytes = pol.MaxTaskMemoryBytes
		}
		if pol.MaxMemoryBytes > 0 && (p.limits.MemoryBytes <= 0 || pol.MaxMemoryBytes < p.limits.MemoryBytes) {
			p.limits.MemoryBytes = pol.MaxMemoryBytes
		}
		if pol.MaxJobCPUs > 0 {
			p.limits.CPUs = pol.MaxJobCPUs
		}
		if pol.MaxJobPIDs > 0 {
			p.limits.PIDs = pol.MaxJobPIDs
		}
		if pol.MaxJobTmpBytes > 0 {
			p.limits.TmpBytes = pol.MaxJobTmpBytes
		}
		if pol.MaxJobOutputBytes > 0 {
			p.limits.OutputBytes = pol.MaxJobOutputBytes
		}
		if pol.MaxWriteBackFiles > 0 {
			p.writeBack.MaxFiles = pol.MaxWriteBackFiles
		}
		if pol.MaxWriteBackBytes > 0 {
			p.writeBack.MaxBytes = pol.MaxWriteBackBytes
		}
		if len(pol.WorkerLabels) > 0 {
			p.labels = unionLabels(p.labels, pol.WorkerLabels)
		}
		if len(pol.AllowedEnvironments) > 0 && !containsString(pol.AllowedEnvironments, p.environment) {
			return p, fmt.Errorf("shell: environment %q is not allowed for this tenant (allowed: %s)", p.environment, strings.Join(pol.AllowedEnvironments, ", "))
		}
		if !(s.isRemote() && isBrowserWorkerLabels(p.labels)) {
			if pol.DailyCPUTimeMSCap > 0 && pol.UsedCPUTimeMS >= pol.DailyCPUTimeMSCap {
				return p, fmt.Errorf("%w: used %d ms of %d ms daily CPU limit",
					ErrComputeCapExceeded, pol.UsedCPUTimeMS, pol.DailyCPUTimeMSCap)
			}
			if pol.DailyMemoryMBMinCap > 0 && pol.UsedMemoryMBMS >= pol.DailyMemoryMBMinCap*60_000 {
				return p, fmt.Errorf("%w: used %.2f MB.min of %d MB.min daily memory limit",
					ErrComputeCapExceeded, runtime.MemoryMBMinFromMBMS(pol.UsedMemoryMBMS), pol.DailyMemoryMBMinCap)
			}
		}
		if strings.EqualFold(strings.TrimSpace(p.network), "public") && pol.DailyBandwidthBytesCap > 0 {
			rem := pol.DailyBandwidthBytesCap - pol.UsedBandwidthBytes
			if rem <= 0 {
				return p, fmt.Errorf("%w: used %d bytes of %d bytes daily limit",
					ErrBandwidthCapExceeded, pol.UsedBandwidthBytes, pol.DailyBandwidthBytesCap)
			}
			p.maxBandwidthBytes = rem
		}
	}
	if m := req.Profile.MemoryBytes; m > 0 && (p.limits.MemoryBytes <= 0 || m < p.limits.MemoryBytes) {
		p.limits.MemoryBytes = m
	}
	if c := req.Profile.CPUs; c > 0 && (p.limits.CPUs == 0 || c < p.limits.CPUs) {
		p.limits.CPUs = c
	}

	p.timeout = req.Timeout
	if p.timeout <= 0 && man.Timeout != "" {
		d, err := time.ParseDuration(man.Timeout)
		if err != nil || d <= 0 {
			return p, fmt.Errorf("shell: %s in project %q has an unusable timeout %q (use a duration such as 90s or 5m)", ManifestPath, p.project, man.Timeout)
		}
		p.timeout = d
	}
	if p.timeout <= 0 {
		p.timeout = req.Profile.Timeout
	}
	if p.timeout <= 0 {
		p.timeout = s.cfg.Timeout
		if req.Background {
			p.timeout = ceiling
		}
	}
	if ceiling > 0 && p.timeout > ceiling {
		p.timeout = ceiling
	}
	return p, nil
}

// Run executes one job and returns its result. An error means there is no
// result: the job could not be started, waited too long for its turn, or its
// sandbox failed. A command that exits non-zero or runs into its time limit
// is a result.
func (s *Service) Run(ctx context.Context, req Request) (*Result, error) {
	return s.run(ctx, req, nil)
}

func (s *Service) run(ctx context.Context, req Request, onOutput func(stream string, p []byte)) (*Result, error) {
	if err := s.Available(); err != nil {
		metrics.Inc("sandclave_shell_jobs_unavailable")
		return nil, err
	}
	p, err := s.plan(ctx, req)
	if err != nil {
		return nil, err
	}
	if check := s.studioProbe; check != nil && p.environment == "studio" {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-check.done:
			if check.err != nil {
				return nil, check.err
			}
			if check.offline {
				p.network = "none"
			}
		}
	}
	if s.isRemote() {
		return s.runRemoteSync(ctx, req, p)
	}
	// Resolved before queueing: the first use of an image downloads it, and
	// that wait belongs to the caller, not to a slot other jobs could use.
	env, err := s.envs.Resolve(ctx, p.environment)
	if err != nil {
		return nil, err
	}
	var nixProf *nixpkg.Profile
	if len(p.packages) > 0 {
		if s.nix == nil {
			return nil, fmt.Errorf("%w: shell job requested packages %v, but package resolution is off (check runtime.sandbox.nix.enabled and run sandclave doctor to verify Nix)", sandbox.ErrUnavailable, p.packages)
		}
		nixProf, err = s.nix.Resolve(ctx, p.packages)
		if err != nil {
			return nil, err
		}
	}

	queuedAt := time.Now()
	release, err := s.queue(ctx, p)
	if err != nil {
		return nil, err
	}
	defer release()
	queued := time.Since(queuedAt)

	ws, err := s.ws.Prepare(ctx, p.scope, p.project, p.ignore)
	if err != nil {
		return nil, err
	}
	if !ws.Has(p.workdir) {
		return nil, fmt.Errorf("shell: workdir %q does not exist in project %q", p.workdir, p.project)
	}

	vars := map[string]string{}
	for _, layer := range []map[string]string{env.Env, p.env} {
		for k, v := range layer {
			vars[k] = v
		}
	}
	spec := sandbox.Spec{
		ID:        newID(),
		Command:   req.Command,
		Env:       vars,
		Image:     env.Image,
		Rootfs:    env.Rootfs,
		Workspace: ws.Dir,
		Mount:     req.Mount,
		WorkDir:   p.workdir,
		Timeout:   p.timeout,
		Limits:    p.limits,
		Network:   p.network,

		OnOutput: onOutput,
	}
	localNet, netErr := s.prepareNetwork(&spec, p.maxBandwidthBytes, p.netPolicy)
	if netErr != nil {
		return nil, netErr
	}
	if localNet != nil {
		defer localNet.Close()
	}
	if nixProf != nil {
		nixpkg.ApplyToSpec(&spec, nixProf)
	}
	if nixProf == nil || !nixProf.IncludesShims {
		if s.shimsImage != "" {
			nixpkg.ApplyShimsImageToSpec(&spec, s.shimsImage)
		} else if s.shimsDir != "" {
			nixpkg.ApplyShimsToSpec(&spec, s.shimsDir, s.provider)
		}
	}
	metrics.Inc("sandclave_shell_jobs_started")
	res, runErr := s.runner.Run(ctx, spec)

	var ingressBytes, egressBytes int64
	if localNet != nil {
		_ = localNet.Close()
		ingressBytes, egressBytes = localNet.NetworkStats()
	}
	if res != nil && s.onUsage != nil {
		agent := req.Agent
		if agent == "" {
			agent, _, _ = strings.Cut(req.Owner, "|")
		}
		wallMS := sandbox.DurationMS(res.Duration)
		cpuMS := sandbox.DurationMS(res.CPUTime)
		memMBMS := runtime.ComputeMemoryMBMS(p.limits.MemoryBytes, wallMS)
		s.onUsage(JobUsage{
			JobID:        spec.ID,
			TenantID:     p.tenantID,
			Scope:        p.scope,
			Agent:        agent,
			Environment:  p.environment,
			Provider:     "local",
			CPUTimeMS:    cpuMS,
			WallTimeMS:   wallMS,
			MemBytes:     p.limits.MemoryBytes,
			PeakMemBytes: res.PeakMemoryBytes,
			MemoryMBMS:   memMBMS,
			IngressBytes: ingressBytes,
			EgressBytes:  egressBytes,
			ExitCode:     res.ExitCode,
			TimedOut:     res.TimedOut,
			OOMKilled:    res.OOMKilled,
			OK:           runErr == nil && !res.TimedOut && !res.OOMKilled && res.ExitCode == 0,
		})
	}

	// Whatever the command did before it ended — normally, at its time limit,
	// or with its caller gone — is in the directory now, and the directory is
	// only a cache. It is written back in every case, so the project never
	// depends on which instance a job happened to die on. The caller's context
	// may be the thing that ended the job, so write-back does not use it.
	wb := p.writeBack
	if wb.MaxFiles <= 0 && wb.MaxBytes <= 0 {
		wb = s.cfg.WriteBack
	}
	collectCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	changes, collectErr := ws.Collect(collectCtx, wb)
	if collectErr == nil && s.media != nil && changes != nil && p.scope != "" {
		for _, h := range changes.ChangedHandles {
			if h != "" {
				_ = s.media.Grant(collectCtx, p.scope, h, "shell")
			}
		}
	}
	cancel()

	if runErr != nil {
		metrics.Inc("sandclave_shell_jobs_failed")
		if collectErr == nil && len(changes.Changed)+len(changes.Deleted) > 0 {
			runErr = fmt.Errorf("%w (%d file(s) it had already changed were kept)", runErr, len(changes.Changed)+len(changes.Deleted))
		}
		s.log.Warn("shell job failed", "job", spec.ID, "owner", req.Owner, "project", p.project, "err", runErr)
		return nil, runErr
	}
	if collectErr != nil {
		metrics.Inc("sandclave_shell_jobs_failed")
		return nil, fmt.Errorf("shell: the command ran (exit %d) but its changes could not be stored: %w", res.ExitCode, collectErr)
	}
	if res.TimedOut {
		metrics.Inc("sandclave_shell_jobs_timed_out")
	}
	s.log.Info("shell job finished", "job", spec.ID, "owner", req.Owner, "project", p.project,
		"environment", p.environment, "exit", res.ExitCode, "timed_out", res.TimedOut,
		"queued_ms", queued.Milliseconds(), "ran_ms", res.Duration.Milliseconds(),
		"changed", len(changes.Changed), "deleted", len(changes.Deleted),
		"conflicts", len(changes.Conflicts), "skipped", len(changes.Skipped))
	return &Result{
		ExitCode:    res.ExitCode,
		Stdout:      res.Stdout,
		Stderr:      res.Stderr,
		Duration:    res.Duration,
		Queued:      queued,
		TimedOut:    res.TimedOut,
		Truncated:   res.Truncated,
		Project:     p.project,
		Environment: p.environment,
		Changes:     changes,
	}, nil
}

// queue waits for the job's turn: its project first, then its user's share,
// then a slot on this instance. In that order a job waiting behind another on
// the same project holds nothing anyone else needs.
func (s *Service) queue(ctx context.Context, p plan) (release func(), err error) {
	wait := p.queueWait
	if wait <= 0 {
		wait = s.cfg.QueueTimeout
	}
	waitCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	key := workspace.Key(p.scope, p.project)

	fail := func(what string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		metrics.Inc("sandclave_shell_jobs_queue_timeouts")
		return fmt.Errorf("shell: still waiting for %s after %s; try again, or raise runtime.sandbox.queue_timeout", what, wait)
	}
	releaseProject, err := s.projects.acquire(waitCtx, key, 1)
	if err != nil {
		return nil, fail(fmt.Sprintf("another command on project %q to finish", p.project))
	}
	releaseScope, err := s.scopes.acquire(waitCtx, p.scope, s.cfg.PerScope)
	if err != nil {
		releaseProject()
		return nil, fail("this user's other commands to finish")
	}
	releaseMem := func() {}
	if p.policy.MaxMemoryBytes > 0 && p.limits.MemoryBytes > 0 && p.tenantID != "" {
		releaseMem, err = s.memSem.acquire(waitCtx, p.tenantID, p.limits.MemoryBytes, p.policy.MaxMemoryBytes)
		if err != nil {
			releaseScope()
			releaseProject()
			if errors.Is(err, ErrTenantMemoryCeiling) && ctx.Err() == nil {
				return nil, err
			}
			return nil, fail("tenant memory ceiling")
		}
	}
	select {
	case s.slots <- struct{}{}:
	case <-waitCtx.Done():
		releaseMem()
		releaseScope()
		releaseProject()
		return nil, fail(fmt.Sprintf("one of the %d sandbox slots", s.cfg.Concurrency))
	}
	return func() {
		<-s.slots
		releaseMem()
		releaseScope()
		releaseProject()
	}, nil
}

func validProject(name string) error {
	if name == "" || len(name) > 128 || name == "." || name == ".." || strings.ContainsAny(name, "|/\\\x00") {
		return fmt.Errorf("shell: %q is not a usable project name", name)
	}
	return nil
}

// bytesToValidUTF8 drops a partial character from either end of a cut and
// replaces anything else that is not text, so the result can go into JSON.
func bytesToValidUTF8(b []byte) []byte {
	for len(b) > 0 && !utf8.RuneStart(b[0]) {
		b = b[1:]
	}
	return bytes.ToValidUTF8(b, []byte("\uFFFD"))
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// newID mints a job id: short, unique, and safe as a file name and as a
// sandbox name.
func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "j" + hex.EncodeToString(b[:])
}

// Environments lists the declared environment names, sorted.
func (s *Service) Environments() []string { return s.envs.Names() }

// HasEnvironment reports whether an environment is declared.
func (s *Service) HasEnvironment(name string) bool { return s.envs.Has(name) }

func (s *Service) SetNativeNetPolicy(fn func(int64, netguard.Policy) (netguard.Policy, error)) {
	s.nativePolicy = fn
}

func (s *Service) prepareNetwork(spec *sandbox.Spec, budget int64, policy *netguard.Policy) (LocalNetHandle, error) {
	if !strings.EqualFold(strings.TrimSpace(spec.Network), "public") {
		return nil, nil
	}
	var pol netguard.Policy
	if policy != nil {
		pol = *policy
	}
	var ln LocalNetHandle
	var err error
	switch {
	case s.nativePolicy != nil:
		pol, err = s.nativePolicy(budget, pol)
		if err != nil {
			return nil, err
		}
		spec.NetPolicy = &sandbox.NetworkPolicy{Guard: pol}
		return nil, nil
	case s.netFactoryPol != nil:
		ln, err = s.netFactoryPol(budget, pol)
	case s.netFactory != nil:
		ln, err = s.netFactory(budget)
	case stdruntime.GOOS != "linux" && strings.EqualFold(s.provider, "microsandbox"):
		spec.NetPolicy = &sandbox.NetworkPolicy{Guard: pol}
		return nil, nil
	default:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	spec.NetNSPath, spec.ResolvConf = ln.NetNSPath(), ln.ResolvConf()
	if h, ok := ln.(interface{ GuestLink() *os.File }); ok {
		spec.GuestLink = h.GuestLink()
	}
	return ln, nil
}
