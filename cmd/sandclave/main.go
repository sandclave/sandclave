// sandclave — phase 2 entrypoint: memory, tools, MCP, router, channels, llm.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	stdruntime "runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/adminapi"
	"github.com/sandclave/sandclave/internal/builtins"
	"github.com/sandclave/sandclave/internal/cellchannels"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/accounting"
	"github.com/sandclave/sandclave/internal/core/bundle"
	"github.com/sandclave/sandclave/internal/core/caps"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/chatreq"
	"github.com/sandclave/sandclave/internal/core/configstore"
	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/core/execguard"
	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/fleet"
	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/identity"
	"github.com/sandclave/sandclave/internal/core/inbox"
	"github.com/sandclave/sandclave/internal/core/lease"
	"github.com/sandclave/sandclave/internal/core/limits"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/memory"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/oidc"
	"github.com/sandclave/sandclave/internal/core/pool"
	"github.com/sandclave/sandclave/internal/core/reload"
	"github.com/sandclave/sandclave/internal/core/replyrelay"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/scheduler"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/sessionhub"
	"github.com/sandclave/sandclave/internal/core/storedb"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/core/supervisor"
	"github.com/sandclave/sandclave/internal/core/telemetry"
	"github.com/sandclave/sandclave/internal/core/tenancy"
	"github.com/sandclave/sandclave/internal/core/tools"
	"github.com/sandclave/sandclave/internal/core/triggers"
	"github.com/sandclave/sandclave/internal/core/users"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/drivers/browser"
	"github.com/sandclave/sandclave/internal/drivers/chatapi"
	"github.com/sandclave/sandclave/internal/drivers/github"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
	"github.com/sandclave/sandclave/internal/drivers/llm"
	"github.com/sandclave/sandclave/internal/drivers/logfile"
	"github.com/sandclave/sandclave/internal/drivers/mcp"
	"github.com/sandclave/sandclave/internal/drivers/pgvector"
	"github.com/sandclave/sandclave/internal/drivers/postgres"
	"github.com/sandclave/sandclave/internal/drivers/qdrant"
	"github.com/sandclave/sandclave/internal/drivers/redis"
	"github.com/sandclave/sandclave/internal/drivers/redisvector"
	"github.com/sandclave/sandclave/internal/drivers/s3media"
	"github.com/sandclave/sandclave/internal/drivers/search"
	"github.com/sandclave/sandclave/internal/drivers/shell"
	"github.com/sandclave/sandclave/internal/drivers/sqlite"
	"github.com/sandclave/sandclave/internal/drivers/telegram"
	"github.com/sandclave/sandclave/internal/drivers/volatile"
	"github.com/sandclave/sandclave/internal/drivers/webhook"
	"github.com/sandclave/sandclave/internal/drivers/wecom"
	"github.com/sandclave/sandclave/internal/llog"
	"github.com/sandclave/sandclave/internal/scriptpkg"
	"github.com/sandclave/sandclave/internal/workerapi"
)

// version is stamped via -ldflags "-X main.version=..." on release builds.
var version = "dev"

func main() {
	// Every command but run is standalone and never boots the engine.
	args := hoistConfigFlags(os.Args[1:])
	if handled, code := runSubcommand(args, os.Stdout, os.Stderr); handled {
		os.Exit(code)
	}
	if len(args) > 0 && args[0] == "run" {
		args = args[1:]
	}
	flags, code, ok := parseRunFlags(args, os.Stderr)
	if !ok {
		os.Exit(code)
	}
	if flags.studioSocket != "" {
		config.EnableStudioDefaults()
	}
	wantRestart, extraEnv := runEngine(flags)
	if wantRestart {
		// The desktop parent owns process replacement and issues fresh credentials.
		if flags.studioSocket != "" {
			os.Exit(75)
		}
		env := mergeEnv(os.Environ(), extraEnv)
		if err := reexecSelf(env); err != nil {
			fmt.Fprintln(os.Stderr, "sandclave: restart:", err)
			os.Exit(1)
		}
	}
}

func mergeEnv(base, overrides []string) []string {
	if len(overrides) == 0 {
		return base
	}
	overrideMap := make(map[string]string, len(overrides))
	for _, kv := range overrides {
		if k, _, ok := strings.Cut(kv, "="); ok {
			overrideMap[k] = kv
		}
	}
	out := make([]string, 0, len(base)+len(overrides))
	seen := make(map[string]bool, len(overrides))
	for _, kv := range base {
		if k, _, ok := strings.Cut(kv, "="); ok {
			if rep, has := overrideMap[k]; has {
				out = append(out, rep)
				seen[k] = true
				continue
			}
		}
		out = append(out, kv)
	}
	for _, kv := range overrides {
		if k, _, ok := strings.Cut(kv, "="); ok && !seen[k] {
			out = append(out, kv)
		}
	}
	return out
}

func runEngine(flags runFlags) (bool, []string) {
	ephemeralToken := os.Getenv("SANDCLAVE_EPHEMERAL_ADMIN_TOKEN")
	_ = os.Unsetenv("SANDCLAVE_EPHEMERAL_ADMIN_TOKEN")
	cfgPath, forceSingle := &flags.config, &flags.forceSingle

	startedAt := time.Now()

	lvl, err := llog.ParseLevel(flags.logLevel)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sandclave:", err)
		os.Exit(2)
	}
	var logOut io.Writer = os.Stderr
	if flags.logFile != "" {
		f, err := os.OpenFile(flags.logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			fmt.Fprintln(os.Stderr, "sandclave: log file:", err)
			os.Exit(1)
		}
		defer f.Close()
		logOut = io.MultiWriter(os.Stderr, f)
	}
	format := strings.ToLower(strings.TrimSpace(flags.logFormat))
	var log *slog.Logger
	switch format {
	case "text":
		log = slog.New(llog.NewTextHandler(logOut, lvl))
	case "json":
		log = slog.New(slog.NewJSONHandler(logOut, &slog.HandlerOptions{Level: lvl}))
	default:
		fmt.Fprintln(os.Stderr, "sandclave: -log-format must be text or json")
		os.Exit(2)
	}

	cfgSource, err := config.ResolveSource(*cfgPath)
	if err != nil {
		log.Error("config source", "err", err)
		os.Exit(2)
	}
	if cfgSource.Legacy {
		log.Warn("using config.yaml; rename it to sandclave.yaml so both the engine and the CLI discover the same file")
	}
	cfg, err := cfgSource.Load(log)
	if err != nil {
		log.Error("config load failed", "err", err)
		os.Exit(1)
	}

	if flags.studioSocket != "" {
		if err := configureStudioProcess(cfg, flags.studioSocket); err != nil {
			log.Error("Studio workspace refused", "err", err)
			os.Exit(2)
		}
		// The credential never appears in argv, the environment or the workspace.
		ephemeralToken, err = readStudioToken(os.Stdin)
		if err != nil {
			log.Error("missing Studio control pipe")
			os.Exit(2)
		}
	}

	var cfgStore *configstore.Store
	var cfgCacheDir string
	origStorageDir := cfgSource.Dir
	if cfg.ConfigStoreMode() == "database" {
		cfgStore, err = configstore.Open(cfg.ClusterStore())
		if err != nil {
			log.Error("database config store failed", "err", err)
			os.Exit(1)
		}
		defer cfgStore.Close()
		seedEp, seeded, err := cfgStore.SeedFromSource(context.Background(), cfgSource.ConfigPath(), cfgSource.ConfigDir())
		if err != nil {
			log.Error("database config seed failed", "err", err)
			os.Exit(1)
		}
		cfgCacheDir, err = os.MkdirTemp("", "sandclave-config-*")
		if err != nil {
			log.Error("config cache dir failed", "err", err)
			os.Exit(1)
		}
		defer os.RemoveAll(cfgCacheDir)
		isDir, entryPath, activeEp, err := cfgStore.Materialize(context.Background(), "", cfgCacheDir)
		if err != nil {
			log.Error("database config materialize failed", "err", err)
			os.Exit(1)
		}
		if isDir {
			cfgSource = config.Source{Dir: cfgCacheDir, IsDir: true}
		} else {
			cfgSource = config.Source{Path: entryPath, Dir: cfgCacheDir}
		}
		cfg, err = cfgSource.LoadWithStorageBase(origStorageDir, log)
		if err != nil {
			log.Error("database config load failed", "err", err)
			os.Exit(1)
		}
		cfg.Epoch = activeEp
		log.Info("database config store active", "epoch", activeEp, "seeded", seeded, "seed_epoch", seedEp, "cache_dir", cfgCacheDir)
	}

	// The configuration's epoch: a fleet compares these to tell a stale or
	// divergent instance from a healthy one.
	log.Info("config loaded", "source", cfgSource.String(), "epoch", cfg.Epoch, "version", cfg.Version)
	if len(cfg.Agents) == 0 {
		log.Warn("no agents configured; starting as an admin/Studio control plane (create an agent in Studio or add one to the config)")
	}

	// Register the runtime's core-contract embedded script chunks and wire
	// plugins.dir (which may shadow any registered builtin by name) plus
	// packages before the first scriptpkg.Resolve below.
	builtins.Register()
	scriptpkg.SetPluginDir(cfg.Plugins.Dir)
	scriptpkg.SetPackages(cfg.Packages)

	// Every session loads the support chunks into its script state before its loop,
	// so they are policy exactly as a loop is, and a chunk this core cannot
	// serve is refused at boot for the same reason a loop is: the deployment
	// stops here, loudly, instead of coming up and failing session by session
	// against an API its script was not written for. See scriptpkg.SupportChunks.
	if _, err := scriptpkg.SupportChunks(); err != nil {
		log.Error("support chunk refused", "err", err)
		os.Exit(1)
	}

	// Two contexts, because shutdown has two moments. sigCtx ends when the
	// operator asks the process to stop; ctx is what the router, the session
	// actors, the hub and every periodic job run on, and it ends only after the
	// drain below. Running them on the signal context would stop all serving
	// at the signal, leaving the grace period nothing to drain.
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var restartRequested atomic.Bool
	ctx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()

	// Watch stdin so a ctrl+c byte typed into a pseudo-terminal (Git
	// Bash/mintty, some IDE terminals) still stops the engine on Windows. A
	// real console is unaffected: its ctrl+c arrives as SIGINT, not a byte.
	if flags.studioSocket != "" {
		go func() {
			// Closing the pipe, including on a parent crash, uses the normal drain.
			_, _ = io.Copy(io.Discard, os.Stdin)
			stop()
		}()
	} else {
		watchStdinInterrupt(stop)
	}

	// Encrypted per-tenant credential store. Enabled via runtime.credentials;
	// the master key is read from the named env var (never the config file).
	// When disabled, credStore stays nil and http.request's `auth` fails with a
	// clear "not enabled" error instead of panicking. Opened before the memory
	// backends because their credentials resolve lazily against it.
	var credStore *credentials.Store
	if cfg.Runtime.Credentials.Enabled {
		envName := cfg.CredentialsMasterKeyEnv()
		masterKey := os.Getenv(envName)
		if masterKey == "" {
			log.Error("runtime.credentials.enabled but env var unset", "env", envName)
			os.Exit(1)
		}
		credStore, err = credentials.Open(cfg.CredentialsStore(), masterKey, log)
		if err != nil {
			log.Error("credential store open failed", "err", err)
			os.Exit(1)
		}
		defer credStore.Close()
		if !cfg.Runtime.Credentials.EngineWideMaintenance() {
			log.Warn("credential.get() exposes engine-wide secrets to ordinary turns; set runtime.credentials.engine_wide: maintenance to restrict it to engine-fired contexts")
		}
	}

	var cellsStore *cells.Store
	if cfg.Runtime.Cells.Enabled {
		if credStore == nil {
			log.Error("runtime.cells.enabled requires runtime.credentials.enabled: true and master key")
			os.Exit(1)
		}
		cellsStore, err = cells.Open(cfg.CellsStore())
		if err != nil {
			log.Error("cells store open failed", "err", err)
			os.Exit(1)
		}
		defer cellsStore.Close()
		if cfg.Runtime.Cells.Workload != "" {
			existing, err := cellsStore.ListCells(ctx)
			if err != nil {
				log.Error("cannot verify cell workload", "err", err)
				os.Exit(1)
			}
			for _, cell := range existing {
				if !cfg.Runtime.Cells.AllowsCell(cell.ID, cell.Plan, cell.WorkerLabels) {
					log.Error("cell database contains incompatible workload", "cell", cell.ID)
					os.Exit(1)
				}
			}
		}
		log.Info("virtual cells enabled", "prefix", cfg.Runtime.Cells.WebhookPrefix())
	}

	// Lazy secret resolution: raw references (${VAR} / cred:<service>) in
	// registry secret fields resolve at consumer construction — env, then this
	// store, then skip-with-warning (optional components) or a clear
	// first-call error (model api_key). The legacy single-file path expands at
	// load, so its values are literals and pass straight through.
	credResolver := &config.Resolver{Store: credStore}

	// hasCred answers credential existence for the user surface without ever
	// touching a value: a loop may ask whether its user holds a key, never what
	// the key is.
	hasCred := func(userID, service string) bool {
		if credStore == nil {
			return false
		}
		refs, err := credStore.List(context.Background(), userID)
		if err != nil {
			return false
		}
		for _, r := range refs {
			if r.Service == service {
				return true
			}
		}
		return false
	}

	// Resolve any lazy secret references in net.egress.*.proxy before compiling
	// netguard policies.
	if err := cfg.ResolveEgressSecrets(ctx, credResolver); err != nil {
		log.Error("invalid net.egress configuration", "err", err)
		os.Exit(1)
	}

	// Outbound network ACL, shared across HTTP, browser, sandbox, and SSH so
	// deployments enforce one boundary with optional per-channel narrowing.
	netPolicy, err := cfg.BaseNetPolicy()
	if err != nil {
		log.Error("invalid net policy", "err", err)
		os.Exit(1)
	}
	httpNetPolicy, err := cfg.ChannelNetPolicy("http")
	if err != nil {
		log.Error("invalid net.channels.http policy", "err", err)
		os.Exit(1)
	}
	browserNetPolicy, err := cfg.ChannelNetPolicy("browser")
	if err != nil {
		log.Error("invalid net.channels.browser policy", "err", err)
		os.Exit(1)
	}
	sandboxNetPolicy, err := cfg.ChannelNetPolicy("sandbox")
	if err != nil {
		log.Error("invalid net.channels.sandbox policy", "err", err)
		os.Exit(1)
	}
	sshNetPolicy, err := cfg.ChannelNetPolicy("ssh")
	if err != nil {
		log.Error("invalid net.channels.ssh policy", "err", err)
		os.Exit(1)
	}
	if !netPolicy.Egress.IsZero() {
		log.Info("net.egress configured",
			"interface", netPolicy.Egress.Interface,
			"local_addr", netPolicy.Egress.LocalAddr,
			"proxy", netguard.RedactProxyURL(netPolicy.Egress.ProxyURL),
			"proxy_dns", netPolicy.Egress.ProxyDNS,
			"bypass_hosts", len(netPolicy.Egress.BypassHosts),
			"allow_opt_out", cfg.EgressOptOutAllowed())
		if netPolicy.Egress.Interface != "" {
			if _, ierr := net.InterfaceByName(netPolicy.Egress.Interface); ierr != nil {
				log.Warn("net.egress.interface not found on host; outbound connections will fail closed",
					"interface", netPolicy.Egress.Interface, "err", ierr)
			}
		}
	}
	for chName, chPol := range map[string]netguard.Policy{
		"net":                  netPolicy,
		"net.channels.http":    httpNetPolicy,
		"net.channels.browser": browserNetPolicy,
		"net.channels.sandbox": sandboxNetPolicy,
		"net.channels.ssh":     sshNetPolicy,
	} {
		if chPol.Egress.ProxyDNS {
			log.Warn("egress proxy_dns is enabled: target IP SSRF checks are delegated to the upstream proxy",
				"scope", chName, "proxy", netguard.RedactProxyURL(chPol.Egress.ProxyURL))
		}
	}
	cellGuardedPol := netPolicy.ForcePublicOnly()
	netguard.SetDownloadPolicy(cellGuardedPol)
	if netPolicy.AllowPrivate {
		// Loud on purpose: this is the one setting that lets a prompt-injected
		// agent reach the host's own network, including the admin server and
		// any cloud metadata endpoint.
		log.Warn("net.allow_private is enabled: outbound connections may reach loopback, private, link-local and reserved addresses")
	}

	// SSH profile passwords may be lazy references; an unresolvable one is
	// cleared with a warning (the profile itself stays — ssh may still
	// authenticate by key).
	for name, p := range cfg.Profiles.SSH {
		if p.Password == "" {
			continue
		}
		v, ok := credResolver.Resolve(ctx, p.Password)
		if !ok {
			log.Warn("ssh profile credential unresolved; password cleared",
				"profile", name, "credential", config.CredentialName(p.Password))
			p.Password = ""
		} else {
			p.Password = v
		}
		cfg.Profiles.SSH[name] = p
	}

	// Memory backends. Pre-resolve default profiles so builtin:conversational
	// adds its default backend before we open the registry. Backend url /
	// password entries may be lazy secret references: an unresolvable one
	// skips the backend with a warning (honest degradation), never a boot
	// failure.
	memReg := memory.NewRegistry(log)
	memReg.SetTopology(cfg.Topology())
	memReg.RegisterProvider(sqlite.Provider{})
	memReg.RegisterProvider(redis.Provider{})
	memReg.RegisterProvider(postgres.Provider{})
	memReg.RegisterProvider(pgvector.Provider{})
	memReg.RegisterProvider(qdrant.Provider{})
	memReg.RegisterProvider(redisvector.Provider{})
	memReg.RegisterProvider(volatile.Provider{})
	for _, a := range cfg.Agents {
		_ = cfg.ResolveMemoryProfile(a)
	}
	// skippedBackends records backends dropped because a credential could not
	// be resolved; stores bound to them rebind to a survivor (see
	// memory.RebindSkipped) instead of failing the boot.
	skippedBackends := map[string]bool{}
	var memSurvivors []string
	for name, b := range cfg.Memory.Backends {
		cfg2, ok := resolveBackendSecrets(ctx, credResolver, name, b, log)
		if !ok {
			skippedBackends[name] = true
			continue // skipped: warning already logged
		}
		memReg.AddBackend(name, b.Provider, cfg2)
		memSurvivors = append(memSurvivors, name)
	}
	// Deterministic fallback choice: pickFallback prefers a text_search
	// survivor, but among equals the order must not depend on map iteration.
	sort.Strings(memSurvivors)
	if err := memReg.Open(ctx); err != nil {
		log.Error("memory backends failed", "err", err)
		os.Exit(1)
	}
	memMgr := memory.NewManager(memReg, log)
	warnUnenforceableGC(cfg, log)
	warnTopologyConfig(cfg, log)

	// Drivers and shared infrastructure.
	cellEgress := newCellEgressResolver(cfg, cellsStore, log)
	defer cellEgress.Close()
	llmMgr := llm.NewManager(cfg.Models, log)
	llmMgr.SetGuardedHTTPClient(&http.Client{
		Transport: cellGuardedPol.Transport(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	})
	if cellsStore != nil {
		denyClient := &http.Client{
			Transport: (netguard.Policy{DenyAll: true}).Transport(),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		llmMgr.SetGuardedHTTPClientResolver(func(rctx context.Context, modelName string) *http.Client {
			cid, _, ok := cells.ParseQualified(modelName)
			if !ok {
				return denyClient
			}
			return cellEgress.HTTPClientForCell(rctx, cid, 0)
		})
		llmMgr.SetDownloadHTTPClientResolver(func(rctx context.Context, cid string) *http.Client {
			if cid == "" {
				return denyClient
			}
			return cellEgress.MediaHTTPClientForCell(rctx, cid, 30*time.Second)
		})
	}
	if cellsStore != nil {
		llmMgr.SetModelLoader(func(lctx context.Context, modelName string) (config.Model, bool, error) {
			cid, mname, ok := cells.ParseQualified(modelName)
			if !ok {
				return config.Model{}, false, nil
			}
			rec, err := cellsStore.GetModel(lctx, cid, mname)
			if err != nil {
				if err == cells.ErrNotFound {
					return config.Model{}, false, nil
				}
				return config.Model{}, false, err
			}
			var mc config.Model
			if err := cells.DecodeJSONConfig(rec.ConfigJSON, &mc); err != nil {
				return config.Model{}, false, err
			}
			if credStore != nil && rec.SecretService != "" {
				if sec, found, err := credStore.Get(lctx, cells.SystemCredBucket(cid), rec.SecretService); err == nil && found {
					mc.APIKey = sec.Value
				}
			}
			return mc, true, nil
		})
	}
	// The chat channel's parsed requests live here, in Go, not in script (D6).
	// The channel writes; llm.forward and chat.request read. One registry
	// per process is enough: refs are UUIDs, and every channel shares the same
	// op handler maps.
	openaiRequests := chatreq.NewRegistry()
	llmMgr.SetSecretResolver(func(raw string) (string, bool) {
		return credResolver.Resolve(ctx, raw)
	})
	if credStore != nil {
		llmMgr.SetUserKeys(userCredentialKeySource{creds: credStore})
	}
	// runtime.scheduler.workers is the one place the pool size is set.
	workerCount := 8
	if w := cfg.Runtime.Scheduler.Workers; w != nil {
		workerCount = *w
	}
	if workerCount <= 0 {
		log.Error("worker pool size must be positive", "value", workerCount)
		os.Exit(1)
	}
	log.Info("op pool", "workers", workerCount)
	opPool := pool.New(workerCount)
	gw := gateway.NewRegistry(log)

	// Metrics registry + in-process history sampler. Created early so both the
	// terminal dashboard (stats panel) and the web console can read them; the
	// admin server mounts later. ~2h at 5s per counter, ring-bounded.
	metricReg := metrics.Global()
	history := metricReg.StartSampler(ctx, 5*time.Second, 1440)

	// Remote shells: a connection to a real machine, held for a session. Shell
	// commands on this host are not handles at all — they run as one-off
	// sandbox jobs, wired below once the files store exists.
	shellMgr := shell.NewManager([]shell.ShellProvider{
		shell.NewSSHProvider(log),
	}, log)

	// Scheduler: session-owned timers. Fires are delivered as timer messages,
	// never by invoking a VM state from a timer goroutine.
	schedSvc := scheduler.New(log)

	// Runtime store: the message journal, the token ledger and its per-call
	// detail, and the engine's key/value rows — file trees, session state, route
	// state, shell handles.
	//
	// Scheduler timers are NOT here: the timer service is in-memory, so a
	// restart forgets every every:/after:/cron: timer until the owning loop
	// re-registers it. (This comment used to claim timer, budget and child
	// metadata; those tables — timer_meta, child_meta, budget_usage — are no
	// longer created by anything. They are left in place rather than dropped,
	// because a boot-time DROP against an operator's database is not
	// recoverable.)
	rtStore, err := runtime.OpenStore(cfg.PersistencePath(), log)
	if err != nil {
		log.Error("runtime store failed", "err", err)
		os.Exit(1)
	}
	// The tenancy registry: groups, memberships, pools, grants. It lives in
	// the runtime store because it is core operational state — the memory
	// scope layer enforces what it records, so it must exist wherever the
	// engine does (§8: pools + ACL, groups).
	tenReg := tenancy.New(rtStore, log)
	execGuard := execguard.NewStore(rtStore)
	memReg.SetPoolResolver(func(name string) (string, error) {
		return tenReg.PoolUUIDByName(context.Background(), name)
	}) // Per-call token detail in the ledger (the daily rollup is always written).
	usageEvents := cfg.Usage.UsageEvents()

	// The log plane: the two append-only planes — the message journal and the
	// per-call usage detail — written constantly, read rarely, expired by age.
	// Empty keeps them in the runtime store, which is what every deployment had
	// before the plane could be configured; a directory puts them in an append
	// log instead (internal/drivers/logfile).
	var logPlane *logfile.Log
	if dir := cfg.LogPlaneDir(); dir != "" {
		lp, err := logfile.Open(dir)
		if err != nil {
			log.Error("log plane failed", "err", err)
			os.Exit(1)
		}
		defer lp.Close()
		logPlane = lp
		log.Info("log plane enabled", "backend", "file", "dir", dir)
	}
	// journalSink is where the audit trail goes, eventLog where the per-call
	// detail goes, and usageWriter is what the metering path calls: the rollup
	// stays in the transactional store — a quota check reads it before every
	// call — while the detail follows the plane.
	var journalSink runtime.Journal = rtStore
	var eventLog runtime.EventLog = rtStore
	var usageWriter caps.UsageRecorder = rtStore
	if logPlane != nil {
		journalSink, eventLog = logPlane, logPlane
		usageWriter = splitUsage{rollups: rtStore, events: logPlane}
	}

	// Singleton arbitration. Scheduled work — every:/cron: triggers, the file
	// GC, the retention prunes — has to run once per deployment, not once per
	// instance, and the lease is what decides which instance runs each piece. It
	// lives in the same store as everything else, so a deployment that shares a
	// database shares the arbitration for free, and one that runs alone is
	// uncontended.
	leaseMgr, err := lease.Open(cfg.ClusterStore(), lease.OwnerID(), lease.DefaultTTL, log)
	if err != nil {
		log.Error("lease manager failed", "err", err)
		os.Exit(1)
	}
	defer leaseMgr.Close()
	log.Info("instance identity", "owner", leaseMgr.Owner(), "region", cfg.Runtime.Region)

	if cfg.Runtime.Persistence != "" || cfg.IsRegional() {
		if err := schedSvc.SetStore(ctx, cfg.ClusterStore(), leaseMgr.Owner()); err != nil {
			log.Error("durable scheduler store failed", "err", err)
			os.Exit(1)
		}
		defer schedSvc.Close()
		if err := openaiRequests.SetStore(cfg.ClusterStore()); err != nil {
			log.Error("chat request store failed", "err", err)
			os.Exit(1)
		}
		defer openaiRequests.Close()
	}

	var relay *replyrelay.Relay
	if cfg.Runtime.Persistence != "" || cfg.IsRegional() {
		relay, err = replyrelay.Open(cfg.ClusterStore(), leaseMgr.Owner(), log)
		if err != nil {
			log.Error("reply relay setup failed", "err", err)
			os.Exit(1)
		}
		defer relay.Close()
		gw.SetRelay(leaseMgr.Owner(), relay.Publish)
	}

	// Instance registry: one row per process using this store, refreshed as a
	// heartbeat. It is what makes a `single` deployment refuse a stray second
	// process instead of silently behaving as an unplanned fleet, and what lets
	// an operator see every instance behind one admin API.
	fleetReg, err := fleet.Open(fleet.Config{
		Target:      cfg.PersistencePath(),
		Owner:       leaseMgr.Owner(),
		Region:      cfg.Runtime.Region,
		Zone:        cfg.Runtime.Zone,
		Version:     version,
		Topology:    cfg.Topology(),
		ConfigEpoch: cfg.Epoch,
		Log:         log,
	})
	if err != nil {
		log.Error("instance registry failed", "err", err)
		os.Exit(1)
	}
	defer fleetReg.Close()
	if !cfg.IsRegional() {
		if err := fleetReg.CheckSingle(ctx); err != nil {
			if *forceSingle {
				log.Warn("-force-single: starting despite another live instance", "err", err)
			} else {
				log.Error("single topology refuses a second instance", "err", err)
				os.Exit(1)
			}
		}
	}
	fleetReg.Start(ctx)
	var reloadConfigEpoch atomic.Pointer[func(string)]
	if cfgStore != nil {
		go cfgStore.Watch(ctx, cfg.Epoch, func(newEpoch string) {
			if cfgCacheDir != "" {
				if _, _, _, err := cfgStore.Materialize(ctx, newEpoch, cfgCacheDir); err != nil {
					log.Warn("config store materialize on update failed", "epoch", newEpoch, "err", err)
					return
				}
			}
			fleetReg.SetConfigEpoch(newEpoch)
			if fn := reloadConfigEpoch.Load(); fn != nil {
				(*fn)(newEpoch)
			}
			log.Info("config store epoch updated", "epoch", newEpoch)
		})
	}

	// The lease store differing from the runtime store is still possible in
	// `single` (runtime.cluster.persistence is deprecated, not refused), and it
	// is the smell that makes singleton work run once per instance. In a
	// regional cell validation refuses it unless it names the runtime store, so
	// only the single branch remains.
	clusterTarget := cfg.ClusterStore()
	if !cfg.IsRegional() && storedb.BackendFor(clusterTarget) != storedb.BackendFor(cfg.PersistencePath()) {
		log.Warn("the lease store is on a different backend from the runtime store: singleton work will run once per instance rather than once per deployment",
			"lease_store", storedb.Display(clusterTarget))
	}

	// Every metric this instance exposes says which instance — and which region
	// — it came from. A scrape of N instances is otherwise N indistinguishable
	// series, and the instance id here is the one the logs and the lease table
	// use, so a dashboard label leads back to the process that produced it.
	labels := map[string]string{"instance": leaseMgr.Owner()}
	if cfg.Runtime.Region != "" {
		labels["region"] = cfg.Runtime.Region
	}
	if err := metricReg.SetLabels(labels); err != nil {
		log.Warn("metric labels not set", "err", err)
	}

	// singletonFor runs fn only while this instance holds the named lease for
	// ttl. The TTL belongs to the job: a job that repeats should hold its lease
	// for at least its interval plus slack, or the lease lapses between two of
	// its own ticks and a peer runs the job as well (see housekeepingTTL).
	singletonFor := func(ctx context.Context, name string, ttl time.Duration, fn func()) {
		claimAndRun(ctx, leaseMgr, name, ttl, log, fn)
	}

	// agentDayUsage reads an agent's deployment-wide spend for today from the
	// token ledger. It is the figure a daily budget pool enforces against: a
	// pool counting only its own process would hand the full budget to every
	// instance, and forgive the day's spend whenever one restarted.
	agentDayUsage := func(agent string) func(context.Context) (int64, error) {
		return func(ctx context.Context) (int64, error) {
			t, err := rtStore.UsageForAgentDay(agent, runtime.DayKey(time.Now()))
			if err != nil {
				return 0, err
			}
			return t.Billable(), nil
		}
	}

	// Identity registry (opt-in). Opened here rather than with the rest of the
	// identity wiring below, because the per-user quota the LLM handlers
	// enforce resolves its limits from profiles.
	var identReg *identity.Registry
	if cfg.Runtime.Identity.Enabled {
		identReg, err = identity.Open(cfg.IdentityStore(), log)
		if err != nil {
			log.Error("identity registry failed", "err", err)
			os.Exit(1)
		}
		// An unlinked handle carries no personal scope unless the deployment
		// opts back into claiming a profile on first contact.
		identReg.SetAutoClaim(!cfg.Runtime.Identity.RegistrationRequired())

		// Channel traits, keyed by the name drivers report. The built-in
		// defaults are per driver *type*, and drivers report the configured
		// channel name — so a deployment that names its channels (the normal
		// case) would treat telegram as unverifiable without this.
		channelTraits := map[string]identity.ChannelTraits{}
		for _, ch := range cfg.Gateway.Channels {
			name := ch.Name
			if name == "" {
				name = ch.Type
			}
			channelTraits[name] = identity.Traits(ch.Type)
		}
		if err := identReg.SetChannelTraits(channelTraits); err != nil {
			log.Error("identity channel traits failed", "err", err)
			os.Exit(1)
		}

		// Mixed backends are legal, and usually a mistake worth saying out loud:
		// an instance whose identity store is shared but whose journal is local
		// has a fleet-wide view of who people are and a single-instance view of
		// what they said.
		if got, want := storedb.BackendFor(cfg.IdentityStore()), storedb.BackendFor(cfg.PersistencePath()); got != want {
			log.Warn("identity store and runtime store are on different backends",
				"identity", got, "runtime", want)
		}
	}

	// Per-user token quota: durable (read from the ledger, so a restart
	// forgives nothing) and only meaningful for a linked handle — traffic with
	// no profile has no account to charge.
	//
	// A regional cell keeps the in-flight holds in the shared store: two
	// instances admitting a call each against the same remaining budget is the
	// overspend the hold exists to prevent, and per-process maps cannot see
	// each other. Single keeps the in-memory map it always had.
	limitFn := func(userID string) (int64, error) {
		if cid, ok := strings.CutPrefix(userID, "cell:"); ok && cellsStore != nil {
			c, cerr := cellsStore.GetCell(context.Background(), cid)
			if cerr != nil {
				return 0, cerr
			}
			return c.DailyTokensCap, nil
		}
		if identReg != nil {
			return identReg.LimitFor(userID)
		}
		return 0, nil
	}
	var userQuota *accounting.Quota
	if cfg.IsRegional() {
		userQuota, err = accounting.NewShared(cfg.PersistencePath(), rtStore, limitFn, cfg.Usage.DefaultTokensPerDay)
		if err != nil {
			log.Error("shared quota holds failed", "err", err)
			os.Exit(1)
		}
		defer func() { _ = userQuota.Close() }()
	} else {
		userQuota = accounting.New(rtStore, limitFn, cfg.Usage.DefaultTokensPerDay)
	}
	userQuota.SetMicroLimit(func(userID string) (int64, error) {
		if cid, ok := strings.CutPrefix(userID, "cell:"); ok && cellsStore != nil {
			c, cerr := cellsStore.GetCell(context.Background(), cid)
			if cerr != nil {
				return 0, cerr
			}
			return c.DailyMicroUSDCap, nil
		}
		if identReg != nil {
			return identReg.DailyMicroLimitFor(userID)
		}
		return 0, nil
	}, 0)

	// The loop-visible projection of a profile: a display name and the handles,
	// never an email or a secret. The conversion lives here because caps cannot
	// import identity — the router's tests import caps, and identity imports
	// router, so that edge would close a cycle.
	profileFor := func(userID string) (caps.LoopProfile, bool, error) {
		if identReg == nil {
			return caps.LoopProfile{}, false, nil
		}
		p, ok, err := identReg.Get(userID)
		if err != nil || !ok {
			return caps.LoopProfile{}, false, err
		}
		return loopViewOf(p), true, nil
	}
	profilesFor := func() ([]caps.LoopProfile, error) {
		if identReg == nil {
			return nil, nil
		}
		ps, err := identReg.List()
		if err != nil {
			return nil, err
		}
		out := make([]caps.LoopProfile, 0, len(ps))
		for _, p := range ps {
			out = append(out, loopViewOf(p))
		}
		return out, nil
	}

	// Centralized media + files blob plane (Option 1B).
	//
	// Media owns one primary blob store (fs under <data_dir>/media or s3).
	// When files.* does not configure an explicit separate backend/dir/s3,
	// filesMgr shares that same blob store and one unified mark-sweep GC runs
	// over the union of files_meta handles and media grants. When files.*
	// configures its own separate store, it stays independent and mediaSvc
	// registers it as a read fallback.
	var mediaStore media.Store
	if cfg.Media.Backend == "s3" {
		s3cfg, ok := resolveMediaS3(ctx, credResolver, cfg.Media.S3, "media", log)
		if !ok {
			if cfg.IsRegional() {
				log.Error("media store S3 credentials unresolved in regional topology", "setting", "media.s3")
				os.Exit(1)
			}
		} else {
			mediaStore, err = s3media.New(s3cfg)
			if err == nil {
				err = nil
			}
		}
	} else {
		mediaDir := cfg.Media.Dir
		if mediaDir == "" {
			mediaDir = filepath.Join(cfg.DataDir(), "media")
		}
		mediaStore, err = media.Open(mediaDir)
	}
	if err != nil {
		log.Error("media store failed", "err", err)
		os.Exit(1)
	}
	mediaStore = wrapWithScopedS3(ctx, mediaStore, cfg.Media.ScopedS3, credResolver, log)

	// Optional HMAC-SHA256 temporary HTTP URL publisher for serving blobs
	// (including local fs blobs) to URL-only channels such as QQ.
	var tempURLHandler *media.HTTPPresigner
	defaultMediaStore := media.UnwrapDefault(mediaStore)
	if cfg.Media.TempURL.Enabled && defaultMediaStore != nil {
		secret := cfg.Media.TempURL.Secret
		secretOK := true
		if secret != "" {
			v, ok := credResolver.Resolve(ctx, secret)
			if !ok {
				log.Warn("media temp_url skipped: unresolved credential",
					"field", "media.temp_url.secret", "credential", config.CredentialName(secret))
				secretOK = false
			} else {
				secret = v
			}
		} else if cfg.Topology() != "single" {
			log.Warn("media.temp_url.secret is unset in a multi-instance topology; ephemeral per-boot signing keys cannot be verified across peers")
		}
		if secretOK {
			hp, herr := media.NewHTTPPresigner(defaultMediaStore, cfg.Gateway.PublicURL, cfg.Media.TempURL.MediaTempURLPath(), secret)
			if herr != nil {
				log.Error("media temp_url setup failed", "err", herr)
				os.Exit(1)
			}
			tempURLHandler = hp
		}
	}

	// User-scoped file store: shares mediaStore by default (Option 1B), or
	// opens its own separate fs/S3 store when files.* configures one explicitly.
	var filesMgr *files.Manager
	var separateFilesStore media.Store
	sharedBlobStore := false
	if !cfg.Files.HasExplicitStore() {
		if mediaStore != nil {
			filesMgr = files.New(mediaStore, rtStore, cfg.Files.FilesScratchTTL(), cfg.Files.FilesMaxBytes(), log)
			sharedBlobStore = true
		} else {
			log.Warn("files store skipped: shared media S3 store is unavailable")
		}
	} else if cfg.Files.Backend == "s3" {
		s3cfg, ok := resolveMediaS3(ctx, credResolver, cfg.Files.S3, "files", log)
		if !ok {
			if cfg.IsRegional() {
				log.Error("files store S3 credentials unresolved in regional topology", "setting", "files.s3")
				os.Exit(1)
			}
		} else {
			blobStore, serr := s3media.New(s3cfg)
			if serr != nil {
				log.Error("files store failed", "err", serr)
				os.Exit(1)
			}
			separateFilesStore = wrapWithScopedS3(ctx, blobStore, cfg.Files.ScopedS3, credResolver, log)
			filesMgr = files.New(separateFilesStore, rtStore, cfg.Files.FilesScratchTTL(), cfg.Files.FilesMaxBytes(), log)
		}
	} else {
		filesDir := cfg.Files.Dir
		if filesDir == "" {
			filesDir = filepath.Join(cfg.DataDir(), "files")
		}
		blobStore, ferr := media.Open(filesDir)
		if ferr != nil {
			log.Error("files store failed", "err", ferr)
			os.Exit(1)
		}
		separateFilesStore = wrapWithScopedS3(ctx, blobStore, cfg.Files.ScopedS3, credResolver, log)
		filesMgr = files.New(separateFilesStore, rtStore, cfg.Files.FilesScratchTTL(), cfg.Files.FilesMaxBytes(), log)
	}

	// Centralized media service: handle ingestion, per-scope grant checks,
	// image transcoding + derived-variant caching, and presigned URL delivery.
	// Prefer native S3 presigned URLs over gateway HTTP temp_url when both exist.
	var mediaPresigner media.Presigner
	if p, ok := defaultMediaStore.(media.Presigner); ok {
		mediaPresigner = p
		if tempURLHandler != nil {
			log.Warn("media.temp_url.enabled is set alongside S3 media backend; using native S3 presigned URLs instead of pod-proxied /media/t/")
		}
	} else if tempURLHandler != nil {
		mediaPresigner = tempURLHandler
	}
	mediaSvc := media.NewService(media.ServiceOptions{
		Primary:    mediaStore,
		Secondary:  separateFilesStore,
		Presigner:  mediaPresigner,
		Catalog:    media.NewCatalog(runtime.MediaKV(rtStore)),
		Retention:  cfg.Media.MediaRetention(),
		DerivedTTL: cfg.Media.MediaDerivedTTL(),
		PresignTTL: cfg.Media.EffectivePresignTTL(),
		HTTPClient: &http.Client{
			Transport: cellGuardedPol.Transport(),
			Timeout:   60 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 || req.URL == nil || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
					return http.ErrUseLastResponse
				}
				return nil
			},
		},
		EnforceScope: true,
	})

	resolveTenantStorageCap := func(ctx context.Context, scope string) (int64, error) {
		tenantID := files.TenantFromScope(scope)
		if tenantID == "" {
			return 0, nil
		}
		capBytes := cfg.Files.TenantMaxBytes()
		if cid, ok := strings.CutPrefix(tenantID, "cell:"); ok {
			if c := cfg.Runtime.Cells.MaxStorageBytes(); c > 0 {
				capBytes = c
			}
			if cellsStore != nil {
				if cell, err := cellsStore.GetCell(ctx, cid); err == nil && cell.MaxStorageBytes > 0 {
					capBytes = cell.MaxStorageBytes
				}
			}
		} else if identReg != nil {
			if prof, ok, err := identReg.Get(tenantID); err == nil && ok && prof.MaxStorageBytes > 0 {
				capBytes = prof.MaxStorageBytes
			}
		}
		return capBytes, nil
	}
	extraMediaHandles := func(ctx context.Context, tenantID string) (map[string]int64, error) {
		if mediaSvc == nil || tenantID == "" {
			return map[string]int64{}, nil
		}
		out, err := mediaSvc.ScopeHandles(ctx, "user:"+tenantID)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(tenantID, "cell:") {
			if extra, merr := mediaSvc.ScopeHandles(ctx, tenantID); merr == nil {
				for h, sz := range extra {
					if cur, ok := out[h]; !ok || sz > cur {
						out[h] = sz
					}
				}
			}
		}
		return out, nil
	}
	totalCapBytes := cfg.Files.TotalMaxBytes()
	allMediaHandles := func(ctx context.Context) (map[string]int64, error) {
		if mediaSvc == nil {
			return map[string]int64{}, nil
		}
		return mediaSvc.AllHandles(ctx)
	}
	if filesMgr != nil {
		filesMgr.SetScopeMaxBytes(resolveTenantStorageCap, extraMediaHandles)
		if totalCapBytes > 0 {
			filesMgr.SetTotalMaxBytes(totalCapBytes, allMediaHandles)
		}
	}
	if mediaSvc != nil {
		mediaSvc.SetStorageQuota(func(ctx context.Context, scope, candidateHandle string, candidateBytes int64) error {
			capBytes, err := resolveTenantStorageCap(ctx, scope)
			if err != nil {
				return err
			}
			if capBytes > 0 {
				var handles map[string]int64
				if filesMgr != nil {
					handles, err = filesMgr.ScopeHandles(ctx, scope)
				} else {
					handles, err = mediaSvc.ScopeHandles(ctx, scope)
				}
				if err != nil {
					return err
				}
				if handles == nil {
					handles = map[string]int64{}
				}
				if cur, ok := handles[candidateHandle]; !ok || candidateBytes > cur {
					handles[candidateHandle] = candidateBytes
				}
				var total int64
				for _, sz := range handles {
					total += sz
				}
				if total > capBytes {
					return fmt.Errorf("%w: %d bytes would exceed tenant storage cap of %d bytes", media.ErrStorageQuota, total, capBytes)
				}
			}
			if totalCapBytes > 0 {
				handles := map[string]int64{}
				merge := func(src map[string]int64) {
					for h, sz := range src {
						if cur, ok := handles[h]; !ok || sz > cur {
							handles[h] = sz
						}
					}
				}
				if filesMgr != nil {
					fh, ferr := filesMgr.AllHandles(ctx)
					if ferr != nil {
						return ferr
					}
					merge(fh)
				}
				mh, merr := mediaSvc.AllHandles(ctx)
				if merr != nil {
					return merr
				}
				merge(mh)
				if cur, ok := handles[candidateHandle]; !ok || candidateBytes > cur {
					handles[candidateHandle] = candidateBytes
				}
				var total int64
				for _, sz := range handles {
					total += sz
				}
				if total > totalCapBytes {
					return fmt.Errorf("%w: %d bytes would exceed runtime storage cap of %d bytes", media.ErrStorageQuota, total, totalCapBytes)
				}
			}
			return nil
		})
	}

	if filesMgr != nil {
		// Scratch expiry ticks hourly under a cluster lease.
		sweepScratch := func() {
			if n, err := filesMgr.SweepScratch(ctx); err != nil {
				log.Warn("files scratch sweep failed", "err", err)
			} else if n > 0 {
				metrics.Add("sandclave_files_scratch_swept", int64(n))
				log.Info("files scratch swept", "expired", n)
			}
		}
		singletonFor(ctx, "files-scratch", housekeepingTTL(time.Hour), sweepScratch)
		every(ctx, time.Hour, func() {
			singletonFor(ctx, "files-scratch", housekeepingTTL(time.Hour), sweepScratch)
		})
	}
	if sharedBlobStore && mediaSvc != nil && filesMgr != nil {
		// Unified mark-and-sweep over the shared blob store: preserve the
		// union of files_meta handles and unexpired media grants/variants.
		grace := cfg.Media.MediaGCGrace()
		if cfg.Media.GCGrace == "" && cfg.Files.GCGrace != "" {
			grace = cfg.Files.FilesGCGrace()
		}
		if grace > 0 {
			sweepShared := func() {
				filesLive, err := filesMgr.LiveHandles(ctx)
				if err != nil {
					log.Warn("unified blob gc skipped: failed to list live file handles", "err", err)
					return
				}
				if live, swept, err := mediaSvc.GC(ctx, grace, filesLive); err != nil {
					log.Warn("unified blob gc failed", "err", err)
				} else if swept > 0 {
					metrics.Add("sandclave_files_gc_swept", int64(swept))
					log.Info("unified blob gc swept", "live", live, "swept", swept)
				}
			}
			singletonFor(ctx, "media-gc", housekeepingTTL(time.Hour), sweepShared)
			every(ctx, time.Hour, func() {
				singletonFor(ctx, "media-gc", housekeepingTTL(time.Hour), sweepShared)
			})
		}
	} else {
		if filesMgr != nil {
			if grace := cfg.Files.FilesGCGrace(); grace > 0 {
				sweepBlobs := func() {
					if live, swept, err := filesMgr.GC(ctx, grace); err != nil {
						log.Warn("files blob gc failed", "err", err)
					} else if swept > 0 {
						metrics.Add("sandclave_files_gc_swept", int64(swept))
						log.Info("files blob gc swept", "live", live, "swept", swept)
					}
				}
				singletonFor(ctx, "files-gc", housekeepingTTL(time.Hour), sweepBlobs)
				every(ctx, time.Hour, func() {
					singletonFor(ctx, "files-gc", housekeepingTTL(time.Hour), sweepBlobs)
				})
			}
		}
		if mediaStore != nil && mediaSvc != nil {
			if grace := cfg.Media.MediaGCGrace(); grace > 0 {
				sweepMedia := func() {
					if live, swept, err := mediaSvc.GC(ctx, grace); err != nil {
						log.Warn("media blob gc failed", "err", err)
					} else if swept > 0 {
						log.Info("media blob gc swept", "live", live, "swept", swept)
					}
				}
				singletonFor(ctx, "media-gc", housekeepingTTL(time.Hour), sweepMedia)
				every(ctx, time.Hour, func() {
					singletonFor(ctx, "media-gc", housekeepingTTL(time.Hour), sweepMedia)
				})
			}
		}
	}

	// Tool registry: builtins + shell builtins + MCP discovery. The web_search
	// tool is backed by the configured search engines (config.Search); with no
	// engines it reports honest-unavailable.
	searchPolicies := make(map[string]netguard.Policy, len(cfg.Search.Engines))
	for ename, ecfg := range cfg.Search.Engines {
		epol, perr := cfg.ResolveToolEgressPolicy(netPolicy, ecfg.Egress, "search.engines."+ename)
		if perr != nil {
			log.Error("invalid search engine egress policy", "engine", ename, "err", perr)
			os.Exit(1)
		}
		searchPolicies[ename] = epol
	}
	searchSet, err := search.BuildWithPolicies(cfg.Search, credResolver, netPolicy, searchPolicies, log)
	if err != nil {
		log.Error("search engines failed", "err", err)
		os.Exit(1)
	}
	browserMgr := browser.NewManager(cfg.Browser, browserNetPolicy, log)
	defer browserMgr.Close()
	toolReg := tools.NewRegistry()
	// The Studio sandbox check starts inside openSandboxWiring. Its service
	// retains the logger it receives, even after the admin server starts.
	logRing := adminapi.NewLogRing(500)
	adminLog := slog.New(adminapi.NewTeeHandler(log.Handler(), logRing))
	sandboxLog := log
	if flags.studioSocket != "" {
		sandboxLog = adminLog
	}
	sbxW, err := openSandboxWiring(sandboxWiringDeps{
		studio:      flags.studioSocket != "",
		ctx:         ctx,
		cfg:         cfg,
		rtStore:     rtStore,
		leaseOwner:  leaseMgr.Owner(),
		filesMgr:    filesMgr,
		mediaSvc:    mediaSvc,
		shellMgr:    shellMgr,
		cellsStore:  cellsStore,
		identReg:    identReg,
		netPolicy:   sandboxNetPolicy,
		usageWriter: usageWriter,
		usageEvents: usageEvents,
		log:         sandboxLog,
	})
	if err != nil {
		log.Error("worker queue store failed", "err", err)
		os.Exit(1)
	}
	defer sbxW.workerQueue.Close()
	defer sbxW.releaseStudio()
	shellJobs := sbxW.shellJobs
	workerQueue := sbxW.workerQueue
	shellFront := sbxW.shellFront
	jobDelivery := sbxW.jobDelivery
	deliverJob := sbxW.deliverJob
	// Declarative HTTP tools: config-declared REST integrations, no Go code per
	// API. They share the same dialer guard and per-tenant credential store as
	// http.request.
	tools.RegisterHTTPToolsWithResolver(toolReg, cfg.Tools.HTTP, credStore, httpNetPolicy, func(def config.HTTPTool) (netguard.Policy, error) {
		return cfg.ResolveToolEgressPolicy(httpNetPolicy, def.Egress, "tools.http."+def.Name)
	}, log)
	mcpClients := map[string]*mcp.Client{}
	for sname, s := range cfg.MCP.Servers {
		// url selects the Streamable HTTP transport, command the stdio one;
		// config validation already rejects a server declaring neither. A
		// server declaring both is a config mistake rather than a real
		// either/or, so it is called out rather than silently resolved.
		var c *mcp.Client
		var err error
		switch {
		case s.URL != "":
			if s.Command != "" {
				log.Warn("mcp server declares both url and command; using the url (Streamable HTTP)", "server", sname)
			}
			token := s.Token
			if token != "" {
				v, ok := credResolver.Resolve(ctx, token)
				if !ok {
					log.Warn("mcp server skipped: unresolved credential",
						"server", sname, "field", "token", "credential", config.CredentialName(token))
					continue
				}
				token = v
			}
			// An operator-configured loopback endpoint (a local sidecar) is
			// trusted the same way the webhook's own config is; remote URLs
			// keep the shared address guard. This preserves the local MCP
			// setup that predates the guard without reopening private-network
			// destinations to a model-driven tool.
			policy := netPolicy
			if s.Egress != nil && !s.Egress.IsZero() {
				epol, perr := cfg.ResolveToolEgressPolicy(netPolicy, s.Egress, "mcp.servers."+sname)
				if perr != nil {
					log.Error("invalid mcp server egress policy", "server", sname, "err", perr)
					os.Exit(1)
				}
				policy = epol
			} else if u, perr := url.Parse(s.URL); perr == nil && hostIsLoopback(u.Hostname()) {
				policy = netguard.Policy{AllowPrivate: true}
			}
			c, err = mcp.NewHTTPClientWithPolicy(sname, s.URL, token, policy, log)
		default:
			if cfg.HostedMode() {
				log.Error("mcp stdio server refused in hosted mode", "server", sname)
				os.Exit(1)
			}
			if s.Sandbox != nil {
				cmd, cleanup, serr := sbxW.PrepareMCPCommand(ctx, sname, s, cfgSource.Dir, credResolver.Resolve)
				if serr != nil {
					log.Warn("mcp sandboxed server failed", "server", sname, "err", serr)
					continue
				}
				c, err = mcp.NewCommandClient(sname, cmd, cleanup, log)
			} else if s.UnsafeHost {
				log.Warn("mcp stdio server running unsandboxed on host (unsafe_host=true)", "server", sname)
				c, err = mcp.NewClient(sname, s.Command, s.Args, log)
			} else {
				log.Warn("mcp stdio server refused: configure sandbox (env, image, or rootfs) or set unsafe_host=true", "server", sname)
				continue
			}
		}
		if err != nil {
			log.Warn("mcp server failed", "server", sname, "err", err)
			continue
		}
		c.SetMedia(mediaSvc)
		mcpClients[sname] = c
		mts, err := c.ListTools(ctx)
		if err != nil {
			log.Warn("mcp list tools failed", "server", sname, "err", err)
			continue
		}
		for _, t := range mts {
			toolReg.Register(t)
			log.Debug("mcp tool registered", "tool", t.Name)
		}
	}

	// Bake config-level tool spec overrides (tools.policy.overrides) into the
	// registry — after every Register* call (builtins, shell, MCP) and
	// before any Expose. An override naming no registered tool is left for the
	// script path (it may target a tool.def-declared tool, which does not exist
	// until a chunk loads); a description referencing an unknown prompt key
	// still fails the boot, for either kind of tool.
	if err := toolReg.ApplyOverrides(cfg.Tools.Policy.Overrides, cfg.PromptTexts(), log); err != nil {
		log.Error("tool overrides failed", "err", err)
		os.Exit(1)
	}
	luaOverrides := tools.NewLuaOverrides(cfg.Tools.Policy.Overrides, toolReg.Names())
	// An override naming no registered tool is waiting on a loop to declare it.
	// Say so once at boot: the per-name warning only fires when a loop reports
	// its declared tools, which happens inside a work turn, so without this a
	// misspelling stays quiet until some agent is spoken to.
	if pending := luaOverrides.Pending(); len(pending) > 0 {
		log.Info("tools.policy.overrides: not registered; held for a script-declared tool",
			"tools", pending)
	}

	// Resolve per-agent memory and build handler maps.
	runtimeHandlers := caps.RuntimeHandlers(cfg.Triggers)
	// The resolved prompt registry (name -> text) is surfaced read-only to
	// every loop by agent.config() and is what {prompt: key} references
	// (instructions, tool descriptions) resolve against. One instance is
	// shared by every agent def, so the reload watcher refreshing a
	// file-backed entry is visible to all of them at once; the registry
	// serializes those writes against the reads agent.config() performs.
	promptReg := session.NewPromptRegistry(cfg.PromptTexts())
	promptFiles := cfg.PromptFiles()
	agentMemories := []memory.AgentMemory{}
	// Per-tenant egress rate limit (E18): netguard restricts where an agent
	// may connect, this restricts how often. Keyed on the personal uuid — the
	// tenant — and shared by every agent's handlers in the process.
	egressRate := &limits.Rate{Limit: cfg.Runtime.Limits.EgressPerMinute, Window: time.Minute}
	limitEgress := func(h session.OpHandler) session.OpHandler {
		if egressRate.Limit <= 0 {
			return h
		}
		return func(ctx context.Context, op session.Op) (string, bool) {
			if !egressRate.Allow(session.BillingUUIDFromCtx(ctx)) {
				b, _ := json.Marshal("egress rate limit exceeded for this tenant; retry after the minute rolls over")
				return string(b), false
			}
			return h(ctx, op)
		}
	}
	// Model-backed safety classifiers are built once and shared by every
	// agent profile that references them. Each client owns its cache, breaker
	// and concurrency limit; the policy (thresholds, label actions) is applied
	// per agent by the safety filter.
	aw := &agentWiring{
		cfg:             cfg,
		rtStore:         rtStore,
		cellsStore:      cellsStore,
		credStore:       credStore,
		filesMgr:        filesMgr,
		mediaStore:      mediaStore,
		mediaSvc:        mediaSvc,
		llmMgr:          llmMgr,
		memReg:          memReg,
		memMgr:          memMgr,
		memSurvivors:    memSurvivors,
		skippedBackends: skippedBackends,
		tenReg:          tenReg,
		toolReg:         toolReg,
		luaOverrides:    luaOverrides,
		execGuard:       execGuard,
		netPolicy:       netPolicy,
		cellEgress:      cellEgress,
		promptReg:       promptReg,
		userQuota:       userQuota,
		usageWriter:     usageWriter,
		usageEvents:     usageEvents,
		openaiRequests:  openaiRequests,
		shellFront:      shellFront,
		searchSet:       searchSet,
		browserMgr:      browserMgr,
		runtimeHandlers: runtimeHandlers,
		agentDayUsage:   agentDayUsage,
		profileFor:      profileFor,
		profilesFor:     profilesFor,
		hasCred:         hasCred,
		deliverJob:      deliverJob,
		limitEgress:     limitEgress,
		agentMemories:   &agentMemories,
		log:             log,
	}
	if err := aw.initClassifiers(); err != nil {
		log.Error("safety classifier failed", "err", err)
		os.Exit(1)
	}
	buildAgentDef := aw.buildAgentDef
	buildSpawnProfile := aw.buildSpawnTemplate
	buildCellAgentDef := aw.buildCellAgentDef
	buildCellAgentDefBundle := aw.buildCellAgentDefBundle
	buildCellSpawnProfile := aw.buildCellSpawnTemplate
	defs := map[string]*supervisor.AgentDef{}
	for name, a := range cfg.Agents {
		def, err := buildAgentDef(name, a)
		if err != nil {
			log.Error("agent build failed", "agent", name, "err", err)
			os.Exit(1)
		}
		defs[name] = def
	}
	if err := aw.buildSpawnTemplates(defs); err != nil {
		os.Exit(1)
	}

	memMgr.StartGC(ctx, 5*time.Minute, agentMemories)

	exit := os.Exit
	sup := supervisor.New(defs, gw, opPool, shellMgr, log)
	sup.ChatIngress = openaiRequests.IngressText
	if cellsStore != nil {
		sup.SetAgentLoader(func(lctx context.Context, agentName string) (*supervisor.AgentDef, error) {
			cid, aname, ok := cells.ParseQualified(agentName)
			if !ok {
				return nil, &supervisor.UnknownAgentError{Agent: agentName}
			}
			cell, err := cellsStore.GetCell(lctx, cid)
			if err != nil || cell.Status != cells.StatusActive {
				return nil, &supervisor.UnknownAgentError{Agent: agentName}
			}
			rec, err := cellsStore.GetAgent(lctx, cid, aname)
			if err != nil || rec.Spawn {
				return nil, &supervisor.UnknownAgentError{Agent: agentName}
			}
			var a config.Agent
			if err := yaml.Unmarshal([]byte(rec.AgentYAML), &a); err != nil {
				return nil, err
			}
			return buildCellAgentDefBundle(lctx, cid, aname, a, rec.LoopSrc, rec.LoopFiles, rec.LoopEntry, rec.InstructionsMD)
		})
		sup.SetSpawnLoader(func(lctx context.Context, tmplName string) (*supervisor.SpawnTemplate, error) {
			cid, pname, ok := cells.ParseQualified(tmplName)
			if !ok {
				return nil, &supervisor.UnknownAgentError{Agent: tmplName}
			}
			cell, err := cellsStore.GetCell(lctx, cid)
			if err != nil || cell.Status != cells.StatusActive {
				return nil, &supervisor.UnknownAgentError{Agent: tmplName}
			}
			rec, err := cellsStore.GetAgent(lctx, cid, pname)
			if err != nil || !rec.Spawn {
				return nil, &supervisor.UnknownAgentError{Agent: tmplName}
			}
			var a config.Agent
			if err := yaml.Unmarshal([]byte(rec.AgentYAML), &a); err != nil {
				return nil, err
			}
			sp, err := studio.AgentToSpawnProfile(pname, a)
			if err != nil {
				return nil, err
			}
			return buildCellSpawnProfile(lctx, cid, pname, sp, rec.LoopSrc, rec.LoopFiles, rec.LoopEntry, rec.InstructionsMD)
		})
	}
	sup.SetExecGuard(execGuard)
	sup.SetShellJobs(shellJobs)
	sup.SetShellInfoResolver(newShellInfoResolver(shellJobs))
	sup.SetMedia(mediaSvc)
	sup.SetSessionCleanup(browserMgr.CloseOwner)
	deliverJobResult := caps.JobDeliverer(func(owner string, msg session.Message) {
		agent, key, ok := sessionhub.SplitSessionKey(owner)
		if !ok {
			log.Warn("shell job result has a malformed owner; dropping it", "owner", owner)
			return
		}
		// Routed like any message: with a hub it goes to whichever instance
		// owns the session now, which need not be the one that ran the job.
		if err := sup.Deliver(agent, key, msg); err != nil {
			log.Warn("shell job result could not be delivered", "session", owner, "job", msg.ID, "err", err)
		}
	})
	(*jobDelivery).Store(&deliverJobResult)
	sup.SetPushSameTenant(cfg.Runtime.Users.PushSameTenant)

	// Studio (the standalone builder/playground app): one broker both observes
	// every session (trace rings) and acts as the synthetic "studio" channel,
	// so a playground reply arrives through the ordinary egress path — safety,
	// journaling and delivery unchanged.
	var studioBroker *studio.Broker
	var studioWS *studio.Workspace
	var channelsStore *studio.Channels
	var safetyStore *studio.Safety
	var memoryStore *studio.Memory
	if cfg.Runtime.Studio.IsEnabled() || cfg.Runtime.Cells.Enabled {
		studioBroker = studio.NewBroker(sup, journalSink, studio.Config{
			LocalTraceDetails: localTraceDetails(cfg, flags.studioSocket),
			MetadataOnly:      !cfg.Runtime.Studio.TracePayloads,
			TraceEvents:       cfg.Runtime.Studio.TraceEvents,
			TraceSessions:     cfg.Runtime.Studio.TraceSessions,
			ChatTimeout:       cfg.Runtime.Studio.Timeout(),
			ValidateUser: func(id string) bool {
				if identReg == nil {
					return false
				}
				_, ok, err := identReg.Get(id)
				return err == nil && ok
			},
		}, log)
		if relay != nil {
			studioBroker.SetRelay(leaseMgr.Owner(), func(target string, ev session.TraceEvent) error {
				return relay.PublishJSON(ctx, target, studio.ChannelName, ev.SessionID, replyrelay.KindStudioTrace, ev)
			})
		}
		gw.Register(studioBroker)
	}
	if cfg.Runtime.Studio.IsEnabled() {
		root := studioWorkspaceRoot(cfgSource, cfg.Runtime.Studio.Workspace, flags.studioSocket != "")
		studioWS = studio.NewWorkspace(cfgSource.ConfigDir(), cfgSource.ConfigPath(), root, cfg, log)
		channelsStore = studio.NewChannels(cfg, cfgSource.ConfigDir(), cfgSource.ConfigPath(), func() []string {
			names := make([]string, 0, len(sup.Agents()))
			for name, def := range sup.Agents() {
				if def.SpawnTemplate != nil {
					continue
				}
				names = append(names, name)
			}
			return names
		}, log)
		safetyStore = studio.NewSafety(cfg, cfgSource.ConfigDir(), cfgSource.ConfigPath(), log)
		memoryStore = studio.NewMemory(cfg, cfgSource.ConfigDir(), cfgSource.ConfigPath(), log)
	}

	var telemetryExporter *telemetry.Exporter
	if cfg.Observability.Tracing.Enabled {
		telemetryExporter = startTelemetryExporter(ctx, cfg.Observability.Tracing, credResolver, log)
	}
	var tracers []session.Tracer
	if studioBroker != nil {
		tracers = append(tracers, studioBroker.Trace)
	}
	if telemetryExporter != nil {
		tracers = append(tracers, telemetryExporter.Trace)
	}
	if combined := session.MultiTracer(tracers...); combined != nil {
		tracePayloads := (studioBroker != nil && cfg.Runtime.Studio.TracePayloads) ||
			(telemetryExporter != nil && cfg.Observability.Tracing.IncludePayloads)
		sup.SetTracer(combined, tracePayloads, studioBroker != nil && studioBroker.TraceDetailsDefault())
	}
	// Per-tenant resource bounds (E18). Both are opt-in: 0 disables. The op
	// pool's fairness, the sharpest bound, is not here — it is how the pool
	// works now, not a setting.
	sup.SetSessionCap(cfg.Runtime.Limits.SessionsPerTenant)
	if cellsStore != nil {
		sup.SetCellSessionCap(func(cellID string) int {
			c, err := cellsStore.GetCell(context.Background(), cellID)
			if err != nil {
				return cfg.Runtime.Cells.MaxSessions()
			}
			return c.MaxSessions
		})
		sup.SetCellRuntimeLimits(func(cellID string) supervisor.CellRuntimeLimits {
			cc := cfg.Runtime.Cells
			lim := supervisor.CellRuntimeLimits{
				SliceTimeout:  time.Duration(cc.DefaultVMSliceTimeoutMS) * time.Millisecond,
				MaxOpsPerTurn: cc.DefaultVMMaxOpsPerTurn,
				TurnTimeout:   time.Duration(cc.DefaultVMTurnTimeoutS) * time.Second,
				VMMemoryBytes: cc.VMMemoryBytes(),
			}
			if c, err := cellsStore.GetCell(context.Background(), cellID); err == nil {
				if c.VMSliceTimeoutMS > 0 {
					lim.SliceTimeout = time.Duration(c.VMSliceTimeoutMS) * time.Millisecond
				}
				if c.VMMaxOpsPerTurn > 0 {
					lim.MaxOpsPerTurn = c.VMMaxOpsPerTurn
				}
				if c.VMTurnTimeoutS > 0 {
					lim.TurnTimeout = time.Duration(c.VMTurnTimeoutS) * time.Second
				}
				if c.VMMemoryBytes > 0 {
					lim.VMMemoryBytes = c.VMMemoryBytes
				}
			}
			return lim
		})
	}
	// Ephemeral sessions have their own bound: a burst of stateless requests
	// must not consume the tenant's conversation slots.
	sup.SetEphemeralCap(cfg.Runtime.EphemeralCap())
	// Idle conversations are unloaded after runtime.sessions.idle_unload
	// (default 30m, 0 disables). The loop starts from the top on the next
	// message; durable state belongs in session.state.*.
	sup.SetIdleUnload(cfg.Runtime.IdleUnload())
	if mem, err := cfg.Runtime.VMMemoryBytes(); err != nil {
		log.Error("runtime.vm.memory_limit is not a size", "value", *cfg.Runtime.VM.MemoryLimit, "err", err)
		exit(1)
	} else {
		sup.SetVMMemory(mem)
	}
	sup.SetVMInstrBudget(cfg.Runtime.VMInstrBudget())

	// Session hub. A conversation runs on one instance at a time, and in a
	// fleet any instance may receive its traffic — a webhook load-balanced
	// across the fleet, a trigger firing wherever its lease landed, a push from
	// another node. The hub puts a per-session lease in front of delivery and
	// the shared inbox behind it: an instance that owns the session (or can
	// take it) delivers the message itself, and one that does not queues it for
	// the owner. Without a shared store both are local, the lease is
	// uncontended, and this behaves exactly as it did before.
	// A single process that is the only process needs no per-session lease: the
	// lease exists to decide which instance runs a conversation, and there is
	// only one. -force-single keeps it, because the flag's whole point is that
	// two processes may share the store after all — and then the lease is the
	// only thing keeping a session from running twice.
	useHub := useSessionHub(cfg, *forceSingle)
	var hub *sessionhub.Hub
	var hubQueue *inbox.Queue
	if useHub {
		hubQueue, err = inbox.Open(cfg.ClusterStore(), leaseMgr.Owner(), log)
		if err != nil {
			log.Error("session inbox failed", "err", err)
			exit(1)
		}
		defer hubQueue.Close()
		hubQueue.SetLimits(func(lctx context.Context, sessKey string) inbox.Limits {
			cc := cfg.Runtime.Cells
			lim := inbox.Limits{
				MaxSessionDepth: cc.DefaultInboxMaxDepth,
				MaxCellDepth:    cc.DefaultCellInboxDepth,
				MaxMessageBytes: cc.DefaultMaxMessageBytes,
			}
			if cellsStore != nil {
				if rest, ok := strings.CutPrefix(sessKey, "cell:"); ok {
					if cid, _, hasSep := strings.Cut(rest, "/"); hasSep && cid != "" {
						if c, cerr := cellsStore.GetCell(lctx, cid); cerr == nil {
							if c.InboxMaxDepth > 0 {
								lim.MaxSessionDepth = c.InboxMaxDepth
							}
							if c.CellInboxMaxDepth > 0 {
								lim.MaxCellDepth = c.CellInboxMaxDepth
							}
							if c.MaxMessageBytes > 0 {
								lim.MaxMessageBytes = c.MaxMessageBytes
							}
						}
					}
				}
			}
			return lim
		})
		hub = sessionhub.New(leaseMgr, hubQueue, sup.DeliverLocal, log)
		// A store in another region makes the hub's two periods a deployment's
		// business: the poll is the added latency a message pays when it arrives
		// on the wrong instance, and the TTL is how long a killed instance's
		// sessions stay unavailable. Unset, the hub's own defaults (250ms, 30s)
		// stand.
		if d := cfg.Runtime.Cluster.ClusterPollInterval(); d > 0 {
			hub.SetPoll(d)
		}
		if d := cfg.Runtime.Cluster.ClusterSessionTTL(); d > 0 {
			hub.SetSessionTTL(d)
		}
		sup.SetHub(hub)
		// A session this instance loses to a peer must stop locally at once, not
		// keep running turns the new owner is also running. StopSessionForLease
		// cancels the actor without retiring the id, so this instance can run the
		// conversation again if it later wins the lease back.
		hub.SetOnLost(func(sessKey string) {
			log.Warn("session lease lost to another instance; stopping the local actor", "session", sessKey)
			sup.StopSessionForLease(sessKey)
		})
		// Instance-local memory is keyed by the ownership generation: when a
		// session moves to another instance and comes back, the rows its earlier
		// life wrote here are invisible instead of being mistaken for the current
		// conversation. A single process has one generation (0), so the source
		// stays unset.
		memMgr.SetGenerationSource(hub.Generation)
		go hub.Drain(ctx)
	} else {
		log.Info("single topology: session leases and the shared inbox are off")
	}
	// Group-identity validation: the router proposes, the engine resolves.
	// A proposal naming a group the sender is not active in is refused at the
	// deliver boundary; an accepted one stamps the derived membership uuid
	// onto the message's core-owned provenance (§5.7, A1).
	sup.SetMembershipResolver(func(personalUUID, groupUUID string) (string, error) {
		member, err := tenReg.IsMember(context.Background(), groupUUID, personalUUID)
		if err != nil {
			return "", err
		}
		if !member {
			return "", fmt.Errorf("%s is not an active member of group %s", personalUUID, groupUUID)
		}
		return tenancy.MembershipUUID(personalUUID, groupUUID), nil
	})

	// Daemon failover. BootPersistent runs once per instance at startup, so a
	// daemon whose instance is killed stays down until some instance restarts.
	// Check every half session TTL: FailoverPersistent asks the lease table
	// whether anyone owns the daemon and claims it when nobody does, so a peer
	// that also notices still runs the boot turn once.
	if hub != nil {
		failoverEvery := hub.SessionTTL() / 2
		if failoverEvery < time.Second {
			failoverEvery = time.Second
		}
		every(ctx, failoverEvery, func() { sup.FailoverPersistent(ctx) })
	}

	// Expired key/value rows — a route handler's state, the file store's
	// scratch — are reclaimed once a day. A row's deadline is a promise the
	// store keeps on read; this is what keeps the space, including for rows
	// nothing reads again. The same pass reclaims delivered inbox rows (which
	// otherwise grow without bound) and instance rows whose process is long
	// gone.
	sweepRows := func() {
		if n, err := rtStore.SweepExpired(ctx); err != nil {
			log.Warn("expired row sweep failed", "err", err)
		} else if n > 0 {
			log.Info("expired rows reclaimed", "rows", n)
		}
		// Tenancy cascade: groups whose disband retention elapsed are gone
		// (SweepExpired above); their memberships, reverse indexes, pools and
		// grants follow (B7x).
		if err := tenReg.Sweep(ctx); err != nil {
			log.Warn("tenancy sweep failed", "err", err)
		}
		if hubQueue != nil {
			if n, err := hubQueue.Sweep(ctx); err != nil {
				log.Warn("inbox sweep failed", "err", err)
			} else if n > 0 {
				log.Info("delivered inbox rows reclaimed", "rows", n)
			}
		}
		if n, err := fleetReg.Sweep(ctx, time.Now().Add(-fleet.SweepAfter)); err != nil {
			log.Warn("instance registry sweep failed", "err", err)
		} else if n > 0 {
			log.Info("stale instance rows reclaimed", "rows", n)
		}
		if userQuota != nil {
			if n, err := userQuota.SweepHolds(ctx, time.Now()); err != nil {
				log.Warn("quota hold sweep failed", "err", err)
			} else if n > 0 {
				log.Info("expired quota holds reclaimed", "rows", n)
			}
		}
	}
	sweepRowsTTL := housekeepingTTL(24 * time.Hour)
	singletonFor(ctx, "rows-sweep", sweepRowsTTL, sweepRows)
	every(ctx, 24*time.Hour, func() {
		singletonFor(ctx, "rows-sweep", sweepRowsTTL, sweepRows)
	})

	// Stale workers and revoked worker tokens age out on a short periodic sweep
	// so restarted/disconnected workers and revoked tokens do not clutter the
	// Studio Workers screen indefinitely.
	if workerQueue != nil {
		sweepWorkers := func() {
			now := time.Now()
			if n, err := workerQueue.SweepStaleWorkers(ctx, now.Add(-workerqueue.DefaultStaleWorkerRetention)); err != nil {
				log.Warn("stale worker sweep failed", "err", err)
			} else if n > 0 {
				log.Info("stale workers reclaimed", "rows", n)
			}
			if n, err := workerQueue.SweepRevokedTokens(ctx, now.Add(-workerqueue.DefaultRevokedTokenRetention)); err != nil {
				log.Warn("revoked worker token sweep failed", "err", err)
			} else if n > 0 {
				log.Info("revoked worker tokens reclaimed", "rows", n)
			}
		}
		workerSweepTTL := housekeepingTTL(workerqueue.DefaultWorkerSweepInterval)
		singletonFor(ctx, "worker-queue-sweep", workerSweepTTL, sweepWorkers)
		every(ctx, workerqueue.DefaultWorkerSweepInterval, func() {
			singletonFor(ctx, "worker-queue-sweep", workerSweepTTL, sweepWorkers)
		})
	}

	// Token ledger retention: the daily rollup and (when enabled) the per-call
	// detail log age out on a daily tick, like the journal. One instance does it:
	// the delete is idempotent, but N instances deleting the same rows
	// concurrently is N times the work for no benefit.
	if days := cfg.Usage.UsageRetention(); days > 0 {
		prune := func() {
			cutoff := time.Now().AddDate(0, 0, -days)
			if err := rtStore.PruneUsage(cutoff); err != nil {
				log.Warn("usage prune failed", "err", err)
			}
			// The per-call detail may live on the log plane, where the rollup
			// prune above cannot reach it: retention is per plane.
			if logPlane != nil {
				if n, err := logPlane.PruneEvents(cutoff); err != nil {
					log.Warn("usage event prune failed", "err", err)
				} else if n > 0 {
					log.Info("usage events pruned", "rows", n, "retention_days", days)
				}
			}
		}
		pruneTTL := housekeepingTTL(24 * time.Hour)
		singletonFor(ctx, "usage-prune", pruneTTL, prune)
		every(ctx, 24*time.Hour, func() {
			singletonFor(ctx, "usage-prune", pruneTTL, prune)
		})
	}

	// Message journal (core-owned audit). Every inbound event is recorded at
	// the router and every egress at the session actor; loops and channels
	// can neither skip nor forge it. Journal errors are logged, never fatal.
	//
	// The mode is per channel and both call sites apply it: the supervisor's
	// lookup serves every actor's egress, and the inbound callback below reads
	// the same map. A chat channel defaults to metadata, so its
	// coding context is never written to the audit trail.
	var journalModesMu sync.RWMutex
	journalModes := make(map[string]session.JournalMode, len(cfg.Gateway.Channels))
	for i, ch := range cfg.Gateway.Channels {
		name := ch.Name
		if name == "" {
			name = fmt.Sprintf("%s-%d", ch.Type, i)
		}
		journalModes[name] = session.ParseJournalMode(ch.JournalMode())
	}
	var cellChanMgr *cellchannels.Manager
	journalModeFor := func(channel string) session.JournalMode {
		if cellChanMgr != nil && strings.HasPrefix(channel, "cellch:") {
			if m, ok := cellChanMgr.JournalModeFor(channel); ok {
				return m
			}
		}
		journalModesMu.RLock()
		m, ok := journalModes[channel]
		journalModesMu.RUnlock()
		if ok {
			return m
		}
		return session.JournalFull
	}
	sup.SetJournalMode(journalModeFor)
	if cfg.Audit.AuditEnabled() {
		if days := cfg.Audit.AuditRetention(); days > 0 {
			prune := func() {
				cutoff := time.Now().AddDate(0, 0, -days)
				if n, err := journalSink.PruneMessages(ctx, cutoff); err != nil {
					log.Warn("journal prune failed", "err", err)
				} else if n > 0 {
					log.Info("journal pruned", "rows", n, "retention_days", days)
				}
			}
			pruneTTL := housekeepingTTL(24 * time.Hour)
			singletonFor(ctx, "journal-prune", pruneTTL, prune)
			every(ctx, 24*time.Hour, func() {
				singletonFor(ctx, "journal-prune", pruneTTL, prune)
			})
		}
		sup.EgressJournal = func(rec session.EgressRecord) {
			errStr := rec.Err
			entryType := "agent"
			if rec.Status == "ignored" {
				entryType = "skip"
			}
			entry := runtime.JournalEntry{
				ID:              rec.InReplyTo,
				Direction:       "out",
				Status:          rec.Status,
				Channel:         rec.Channel,
				Chat:            rec.ReplyTo,
				Sender:          rec.ReplyTo,
				UserUUID:        rec.UserUUID,
				Agent:           rec.Agent,
				SessionID:       rec.SessionID,
				Type:            entryType,
				Text:            rec.Text,
				Attachments:     rec.Attachments,
				TextBytes:       rec.TextBytes,
				AttachmentBytes: rec.AttachmentBytes,
				Err:             errStr,
			}
			if entry.ID == "" {
				entry.ID = uuid.NewString()
			}
			if err := journalSink.RecordMessage(ctx, entry); err != nil {
				log.Warn("journal egress write failed", "err", err)
			}
		}
	}

	log = adminLog
	slog.SetDefault(log)

	sup.SetScheduler(schedSvc)
	sup.Start(ctx)

	// Router: routing is script (builtin:per_chat unless overridden).
	routeRef := cfg.Gateway.Route
	if routeRef == "" {
		routeRef = "plugin:per_chat"
	}
	// The second value is the route's hot-reload watch path: the plugins.dir
	// shadow or file behind the ref, "" for an unshadowed builtin (the embedded
	// handler has no file to poll). It is kept and handed to the reload watcher
	// below — routing is policy, and policy is hot-reloadable here.
	routeSrc, routeWatchPath, err := scriptpkg.Resolve(routeRef)
	if err != nil {
		log.Error("route plugin resolve failed", "err", err)
		exit(1)
	}
	routeStateCacheTTL, _ := cfg.Gateway.EffectiveRouteStateCacheTTL()
	rtr := router.NewWithOptions(routeSrc, caps.TriggersResponse(cfg.Triggers), sup, router.Options{
		MailboxSize:   cfg.Gateway.EffectiveRouterMailboxSize(),
		Workers:       cfg.Gateway.EffectiveRouterWorkers(),
		StateCacheTTL: routeStateCacheTTL,
	}, log)
	// Route handlers get durable, deployment-wide state. A handler's script state
	// is per process, so this is where remembering anything belongs: the
	// routing decision a chat reads is the same on every instance, and it
	// survives a restart.
	rtr.SetStateStore(rtStore)
	if cfg.Audit.AuditEnabled() {
		rtr.Journal = func(in router.Inbound, status string) {
			msg := in.Message
			chat := ""
			if msg.Payload != nil {
				if c, ok := msg.Payload["chat_id"]; ok {
					chat = fmt.Sprint(c)
				}
			}
			var prov map[string]any
			if msg.Provenance != nil {
				if b, err := json.Marshal(msg.Provenance); err == nil {
					_ = json.Unmarshal(b, &prov)
				}
			}
			ts := msg.Ts
			if ts == 0 {
				ts = time.Now().Unix()
			}
			// The identity sink stamps the profile behind the message on the
			// core-owned provenance; an unregistered handle stamps an empty one,
			// which is what the audit view needs to tell personal traffic from
			// anonymous traffic. Read from the provenance, never from the payload:
			// a hop's payload is rebuilt from the caller's script table.
			userUUID := ""
			if msg.Provenance != nil && msg.Provenance.UserUUID != nil {
				userUUID = *msg.Provenance.UserUUID
			}
			mode := journalModeFor(in.Channel)
			if mode == session.JournalOff {
				return
			}
			entry := runtime.JournalEntry{
				ID:              msg.ID,
				Ts:              ts,
				Direction:       "in",
				Status:          status,
				Channel:         in.Channel,
				Chat:            chat,
				Sender:          msg.From,
				UserUUID:        userUUID,
				Agent:           in.Agent,
				Type:            msg.Type,
				Text:            msg.Text,
				Attachments:     msg.Attachments,
				TextBytes:       len(msg.Text),
				AttachmentBytes: session.AttachmentBytes(msg.Attachments),
				Provenance:      prov,
			}
			// metadata keeps the row and its sizes and drops the payload; off
			// keeps nothing. For a channel that processes private code, a row
			// nobody can read is worse than no row.
			if mode == session.JournalMetadata {
				entry.Text = ""
				entry.Attachments = nil
			}
			if err := journalSink.RecordMessage(ctx, entry); err != nil {
				log.Warn("journal ingress write failed", "err", err)
			}
		}
	}
	go rtr.Run(ctx)

	// Identity layer (opt-in). When enabled, every inbound channel event is
	// resolved to an identity before the router sees it, and the supervisor
	// gains a user resolver for session.push_user. The registry itself was
	// opened earlier (the quota needs it); this wires the sink. When disabled,
	// the sink is the router directly — unchanged behavior.
	var sink router.Sink = rtr
	if identReg != nil {
		sc := identity.NewSink(rtr, identReg, log)
		// A link attempt is answered where the user made it: the sink sends
		// the confirmation in-channel through the same gateway replies use.
		sc.SetReply(func(channel, replyTo, text string) {
			if err := gw.Send(channel, replyTo, text, nil); err != nil {
				log.Warn("identity reply failed", "channel", channel, "err", err)
			}
		})
		sc.SetRejectUnregistered(cfg.Runtime.Identity.RejectUnregistered())
		sink = sc
		sup.SetUserResolver(identReg)
		// Per-user overrides: a profile's model and instruction layer reach every
		// session through agent.info(), so a loop written against the documented
		// idiom honours them without a line of script changing. Cached for a short
		// window, which is also how fast a change made on one instance reaches
		// the others.
		sup.SetProfileSettings(identity.NewSettingsSource(identReg, 0))
		// storedb.Display, not the raw target: in a fleet this is a DSN, and a
		// DSN carries a password.
		log.Info("identity layer enabled", "store", storedb.Display(cfg.IdentityStore()),
			"require_registration", cfg.Runtime.Identity.RegistrationRequired())
	}

	// Channels. All HTTP channels (webhook, github, telegram-webhook/auto)
	// now attach to one shared httpd.Server on a single listener, instead of
	// each spinning up its own port. Two phases:
	//   1. construct drivers (this mounts every path on the mux),
	//   2. bind the listener, then Start the telegram drivers — because auto
	//      probes <public_url>/health, which round-trips through the public
	//      proxy back to this listener, and a probe before bind always fails.
	mediaPol := func(ch config.Channel) (media.Policy, bool) {
		if len(ch.Media.Allow) == 0 {
			return media.Policy{}, false
		}
		return media.Policy{MaxBytes: int64(ch.Media.MaxBytes), Allow: ch.Media.Allow}, true
	}

	httpdLog := log.With("module", "httpd")
	httpSrv := httpd.New(cfg.Gateway.Listen, httpdLog)
	var workerSigningKey []byte
	if rawKey := strings.TrimSpace(cfg.Runtime.Sandbox.SigningKey); rawKey != "" {
		v, ok := credResolver.Resolve(ctx, rawKey)
		if !ok || strings.TrimSpace(v) == "" {
			if cfg.IsRegional() && cfg.Runtime.Sandbox.ProviderName() == "remote" {
				log.Error("unresolved runtime.sandbox.signing_key in regional remote sandbox mode")
				exit(1)
			}
			log.Warn("runtime.sandbox.signing_key unresolved; using ephemeral key")
		} else {
			sum := sha256.Sum256([]byte(v))
			workerSigningKey = sum[:]
		}
	} else if cfg.IsRegional() && cfg.Runtime.Sandbox.ProviderName() == "remote" {
		log.Error("runtime.sandbox.signing_key is required in regional remote sandbox mode")
		exit(1)
	}
	if wapi, err := workerapi.New(workerapi.Config{
		AllowWorker: cfg.Runtime.Cells.AllowsWorker,
		Queue:       workerQueue,
		Blobs:       filesMgr.BlobStore(),
		Nix:         sbxW.nixEngine,
		OnComplete:  shellJobs.HandleRemoteComplete,
		SigningKey:  workerSigningKey,
		MaxBlob:     cfg.Files.FilesMaxBytes(),
		Log:         log,
	}); err != nil {
		log.Error("worker API setup failed", "err", err)
		exit(1)
	} else {
		shellJobs.SetOnRemoteQueued(wapi.NotifyQueued)
		httpSrv.Mount("/worker/api/v1/", wapi)
	}
	if tempURLHandler != nil {
		httpSrv.Handle(tempURLHandler.Path(), tempURLHandler.ServeHTTP)
		log.Info("media temporary URL endpoint enabled",
			"path", tempURLHandler.Path(),
			"ttl", cfg.Media.TempURL.MediaTempURLTTL().String())
	}
	// The chat channel refuses requests while the instance drains. The admin
	// server is constructed later in this function (it needs the stores), after
	// the listener is already serving, so the check is published atomically:
	// a request can arrive between the two.
	var readyFn atomic.Pointer[func() bool]

	// User-facing profile API (opt-in): registration and channel linking on
	// the same public listener the HTTP channels attach to. Off by default —
	// the surface is public, so opening it is a deliberate act.
	if cfg.Runtime.Users.Enabled {
		if identReg == nil {
			// Config validation already rejects this pairing; the check stays
			// so a future refactor cannot mount a dead endpoint.
			log.Error("users API requires runtime.identity.enabled")
			exit(1)
		}
		// Identity provider (opt-in): the engine verifies access tokens rather
		// than logging anyone in. An unreachable issuer fails the boot — a
		// misconfigured provider should not look like "every login is wrong".
		var oidcVerifier *oidc.Verifier
		if oc := cfg.Runtime.Users.OIDC; oc != nil {
			v, err := oidc.New(oidc.Config{
				Issuer:       oc.Issuer,
				Audience:     oc.Audience,
				JWKSURL:      oc.JWKSURL,
				SubjectClaim: oc.SubjectClaim,
				EmailClaim:   oc.EmailClaim,
				NameClaim:    oc.NameClaim,
			}, log)
			if err != nil {
				log.Error("identity provider unusable", "err", err, "issuer", oc.Issuer)
				exit(1)
			}
			oidcVerifier = v
			log.Info("identity provider enabled", "issuer", oc.Issuer,
				"audience", oc.Audience, "jit_provisioning", cfg.Runtime.Users.JITEnabled())
		}
		trustedProxies, _ := cfg.Gateway.ParseTrustedProxies()
		httpSrv.Handle(users.Prefix+"/", users.New(identReg, cfg.Runtime.Users, log, users.Options{
			LinkableChannels: identReg.LinkableChannels(),
			Files:            filesMgr,
			Store:            rtStore,
			Quota:            userQuota,
			Verifier:         oidcVerifier,
			JITProvisioning:  cfg.Runtime.Users.JITEnabled(),
			Region:           cfg.Runtime.Region,
			TrustedProxies:   trustedProxies,
		}).Handler().ServeHTTP)
		log.Info("user API enabled", "prefix", users.Prefix,
			"registration", cfg.Runtime.Users.RegistrationMode(),
			"linkable", identReg.LinkableChannels(),
			"cors_origins", len(cfg.Runtime.Users.CORSOrigins))
	}
	cw := &channelWiring{
		ctx:            ctx,
		cfg:            cfg,
		rtStore:        rtStore,
		credResolver:   credResolver,
		mediaStore:     mediaStore,
		mediaSvc:       mediaSvc,
		netPolicy:      netPolicy,
		httpSrv:        httpSrv,
		gw:             gw,
		sink:           sink,
		journalSink:    journalSink,
		journalModeFor: journalModeFor,
		identReg:       identReg,
		channelsStore:  channelsStore,
		journalModesMu: &journalModesMu,
		journalModes:   &journalModes,
		mediaPol:       mediaPol,
		log:            log,
	}
	makeAllowlistDropHook := cw.makeAllowlistDropHook
	buildTelegramDriver := cw.buildTelegramDriver
	buildQQDriver := cw.buildQQDriver
	buildEmailDriver := cw.buildEmailDriver
	buildFeishuDriver := cw.buildFeishuDriver
	buildDiscordDriver := cw.buildDiscordDriver
	buildSlackDriver := cw.buildSlackDriver
	buildOneBot11Driver := cw.buildOneBot11Driver
	buildOneBot12Driver := cw.buildOneBot12Driver
	var telegramDrivers []tgBootEntry
	var qqDrivers []qqBootEntry
	var emailDrivers []emailBootEntry
	var feishuDrivers []feishuBootEntry
	var discordDrivers []discordBootEntry
	var slackDrivers []slackBootEntry
	var onebot11Drivers []onebot11BootEntry
	var onebot12Drivers []onebot12BootEntry
	var wecomDrivers []*wecom.Driver
	for i, ch := range cfg.Gateway.Channels {
		name := ch.Name
		if name == "" {
			name = fmt.Sprintf("%s-%d", ch.Type, i)
		}
		mpol, mok := mediaPol(ch)
		var mstore media.Store
		if mok {
			mstore = mediaStore
		}
		resolveField := func(field, raw string, required bool) (string, bool) {
			if raw == "" {
				return "", !required
			}
			v, ok := credResolver.Resolve(ctx, raw)
			if !ok {
				log.Warn("channel skipped: unresolved credential",
					"channel", name, "field", field, "credential", config.CredentialName(raw))
				return "", false
			}
			return v, true
		}
		switch ch.Type {
		case "webhook":
			var wopts webhook.Options
			if ch.Token != "" || !config.LoopbackListen(cfg.Gateway.Listen) {
				token, ok := resolveField("token", ch.Token, true)
				if !ok || strings.TrimSpace(token) == "" {
					log.Error("webhook requires a bearer token", "channel", name)
					continue
				}
				wopts.Token = token
			}
			if ch.Timeout != "" {
				wopts.Timeout, _ = time.ParseDuration(ch.Timeout) // validated at config load
			}
			wopts.Async = ch.Async
			d := webhook.New(name, ch.Path, ch.Agent, sink, httpSrv, mstore, mpol, wopts, netPolicy, log)
			d.SetOriginOwner(leaseMgr.Owner())
			if cfg.Runtime.Persistence != "" || cfg.IsRegional() {
				if err := d.SetStore(cfg.ClusterStore()); err != nil {
					log.Warn("webhook store disabled", "channel", name, "err", err)
				}
			}
			gw.Register(d)
		case "telegram":
			d, missingField, ok := buildTelegramDriver(name, ch)
			if !ok {
				rawField := ch.Token
				if missingField == "secret_token" {
					rawField = ch.SecretToken
				}
				log.Warn("channel skipped: unresolved credential",
					"channel", name, "field", missingField, "credential", config.CredentialName(rawField))
				continue
			}
			gw.Register(d)
			telegramDrivers = append(telegramDrivers, tgBootEntry{name: name, ch: ch, d: d})
		case "qq":
			d, ok := buildQQDriver(name, ch)
			if !ok {
				log.Warn("channel skipped: unresolved credential",
					"channel", name, "field", "secret", "credential", config.CredentialName(ch.Secret))
				continue
			}
			gw.Register(d)
			qqDrivers = append(qqDrivers, qqBootEntry{name: name, ch: ch, d: d})
		case "email":
			d, missingField, ok := buildEmailDriver(name, ch)
			if !ok {
				rawField := ch.Password
				if missingField == "smtp_password" {
					rawField = ch.SMTPPassword
				}
				log.Warn("channel skipped: unresolved credential",
					"channel", name, "field", missingField, "credential", config.CredentialName(rawField))
				continue
			}
			gw.Register(d)
			emailDrivers = append(emailDrivers, emailBootEntry{name: name, ch: ch, d: d})
		case "feishu":
			d, missingField, ok := buildFeishuDriver(name, ch)
			if !ok {
				rawField := ch.Secret
				switch missingField {
				case "token":
					rawField = ch.Token
				case "encrypt_key":
					rawField = ch.EncryptKey
				}
				log.Warn("channel skipped: unresolved credential",
					"channel", name, "field", missingField, "credential", config.CredentialName(rawField))
				continue
			}
			gw.Register(d)
			feishuDrivers = append(feishuDrivers, feishuBootEntry{name: name, ch: ch, d: d})
		case "wecom":
			secret, ok := resolveField("secret", ch.Secret, true)
			if !ok {
				continue
			}
			token, ok := resolveField("token", ch.Token, true)
			if !ok {
				continue
			}
			encryptKey, ok := resolveField("encrypt_key", ch.EncryptKey, true)
			if !ok {
				continue
			}
			d := wecom.New(name, ch.Agent, wecom.Options{
				CorpID:      ch.CorpID,
				AgentID:     ch.AgentID,
				Secret:      secret,
				Token:       token,
				EncryptKey:  encryptKey,
				Path:        ch.WeComPath(),
				PublicURL:   cfg.Gateway.PublicURL,
				APIBase:     ch.APIBase,
				Markdown:    ch.Markdown,
				HTTPClient:  cw.channelHTTPClient(60 * time.Second),
				MediaClient: cw.mediaHTTPClient(60 * time.Second),
				Media:       mediaSvc,
			}, sink, httpSrv, mediaStore, mpol, log)
			gw.Register(d)
			wecomDrivers = append(wecomDrivers, d)
		case "github":
			secret := ch.Secret
			if secret != "" {
				v, ok := credResolver.Resolve(ctx, secret)
				if !ok {
					log.Warn("channel skipped: unresolved credential",
						"channel", name, "field", "secret", "credential", config.CredentialName(secret))
					continue
				}
				secret = v
			}
			d := github.New(name, ch.Path, ch.Agent, secret, sink, httpSrv, log)
			gw.Register(d)
		case "slack":
			d, missingField, ok := buildSlackDriver(name, ch)
			if !ok {
				rawField := ch.Token
				switch missingField {
				case "app_token":
					rawField = ch.AppToken
				case "secret":
					rawField = ch.Secret
				}
				log.Warn("channel skipped: unresolved credential",
					"channel", name, "field", missingField, "credential", config.CredentialName(rawField))
				continue
			}
			gw.Register(d)
			slackDrivers = append(slackDrivers, slackBootEntry{name: name, ch: ch, d: d})
		case "discord":
			d, missingField, ok := buildDiscordDriver(name, ch)
			if !ok {
				rawField := ch.Token
				if missingField == "public_key" {
					rawField = ch.PublicKey
				}
				log.Warn("channel skipped: unresolved credential",
					"channel", name, "field", missingField, "credential", config.CredentialName(rawField))
				continue
			}
			gw.Register(d)
			discordDrivers = append(discordDrivers, discordBootEntry{name: name, ch: ch, d: d})
		case "onebot11":
			d, missingField, ok := buildOneBot11Driver(name, ch)
			if !ok {
				rawField := ch.Token
				if missingField == "secret" {
					rawField = ch.Secret
				}
				log.Warn("channel skipped: unresolved credential",
					"channel", name, "field", missingField, "credential", config.CredentialName(rawField))
				continue
			}
			gw.Register(d)
			onebot11Drivers = append(onebot11Drivers, onebot11BootEntry{name: name, ch: ch, d: d})
		case "onebot12":
			d, missingField, ok := buildOneBot12Driver(name, ch)
			if !ok {
				log.Warn("channel skipped: unresolved credential",
					"channel", name, "field", missingField, "credential", config.CredentialName(ch.Token))
				continue
			}
			gw.Register(d)
			onebot12Drivers = append(onebot12Drivers, onebot12BootEntry{name: name, ch: ch, d: d})
		case "chat", "openai":
			agents := ch.Agents
			if len(agents) == 0 && ch.Agent != "" {
				agents = []string{ch.Agent}
			}
			keys := make([]string, 0, len(ch.Keys))
			unresolved := false
			for _, raw := range ch.Keys {
				v, ok := credResolver.Resolve(ctx, raw)
				if !ok {
					log.Warn("channel skipped: unresolved credential",
						"channel", name, "field", "keys", "credential", config.CredentialName(raw))
					unresolved = true
					break
				}
				keys = append(keys, v)
			}
			if unresolved {
				continue
			}
			var timeout time.Duration
			if ch.Timeout != "" {
				timeout, _ = time.ParseDuration(ch.Timeout) // validated at config load
			}
			var mediaSvcOpt *media.Service
			if mok {
				mediaSvcOpt = mediaSvc
			}
			opts := chatapi.Options{
				Protocols:       ch.ChatProtocols(),
				Path:            ch.Path,
				Agents:          agents,
				Auth:            ch.Auth,
				Keys:            keys,
				Timeout:         timeout,
				MaxRequestBytes: ch.MaxRequestBytes,
				ExposeReasoning: ch.ExposeReasoning,
				Ready: func() bool {
					if fn := readyFn.Load(); fn != nil {
						return (*fn)()
					}
					return true // still booting: the admin plane is not up yet
				},
				StopSession: sup.StopSession,
				Store:       mstore,
				Media:       mediaSvcOpt,
				Policy:      mpol,
				Requests:    openaiRequests,
				OriginOwner: leaseMgr.Owner(),
			}
			if ch.Auth == "user_token" {
				if identReg == nil {
					log.Warn("channel skipped: auth user_token requires runtime.identity.enabled", "channel", name)
					continue
				}
				opts.TokenUser = identReg.TokenUser
			}
			d := chatapi.New(name, opts, sink, httpSrv, log)
			gw.Register(d)
		}
	}
	// Bind the shared listener now that every path is mounted, BEFORE the
	// telegram auto probe runs (a probe before bind would fail and force
	// polling). A bind failure (port in use, bad addr) is fatal and must
	// surface before "sandclave up".
	if relay != nil {
		go relay.Start(ctx, func(ev replyrelay.Event) {
			if ev.Kind == replyrelay.KindStudioTrace {
				if studioBroker != nil {
					var tev session.TraceEvent
					if json.Unmarshal([]byte(ev.Payload), &tev) == nil {
						studioBroker.HandleRemoteTrace(tev)
					}
				}
				return
			}
			if err := gw.DeliverLocalEvent(ev.Channel, ev.ReplyTo, ev.Kind, ev.Payload); err != nil {
				log.Debug("relayed delivery did not match local waiter", "channel", ev.Channel, "reply_to", ev.ReplyTo, "kind", ev.Kind, "err", err)
			}
		})
	}
	var managedTG *telegram.ManagedDriver
	var tgManager *telegram.Manager
	if cellsStore != nil {
		managedTG = telegram.NewManaged(
			cfg.Runtime.Cells.WebhookPrefix(),
			cellsStore,
			credStore,
			sink,
			httpSrv,
			mediaStore,
			mediaSvc,
			cfg.Gateway.PublicURL,
			log,
		)
		managedTG.OnDrop = makeAllowlistDropHook()
		managedTG.SetHTTPClient(&http.Client{
			Transport: cellGuardedPol.Transport(),
			Timeout:   30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		})
		managedTG.SetClientResolver(func(rctx context.Context, cid string) *http.Client {
			return cellEgress.HTTPClientForCell(rctx, cid, 30*time.Second)
		})
		gw.RegisterPrefix("tgm:", managedTG)
		cellChanMgr = cellchannels.New(cellchannels.Options{
			Prefix:             cfg.Runtime.Cells.ChannelPrefix(),
			PublicURL:          cfg.Gateway.PublicURL,
			OriginOwner:        leaseMgr.Owner(),
			Store:              cellsStore,
			Creds:              credStore,
			Sink:               sink,
			HTTPServer:         httpSrv,
			MediaStore:         mediaStore,
			MediaSvc:           mediaSvc,
			KV:                 runtime.MediaKV(rtStore),
			ChatRequests:       openaiRequests,
			WebhookStoreTarget: cfg.ClusterStore(),
			PresignTTL:         cfg.Media.EffectivePresignTTL(),
			Log:                log,
			PolicyForCell: func(rctx context.Context, cid string) netguard.Policy {
				return cellEgress.PolicyForCell(rctx, cid, "", true)
			},
			HTTPClientForCell:  cellEgress.HTTPClientForCell,
			MediaClientForCell: cellEgress.MediaHTTPClientForCell,
			AllowsCell: func(cell cells.Cell) bool {
				return cfg.Runtime.Cells.AllowsCell(cell.ID, cell.Plan, cell.WorkerLabels)
			},
			Ready: func() bool {
				if fn := readyFn.Load(); fn != nil {
					return (*fn)()
				}
				return true
			},
			StopSession: sup.StopSession,
			OnDrop:      makeAllowlistDropHook(),
		})
		gw.RegisterPrefix("cellch:", cellChanMgr)

		if cfg.Runtime.Cells.TelegramManager.Enabled {
			mgrTok, ok := credResolver.Resolve(ctx, cfg.Runtime.Cells.TelegramManager.BotToken)
			if !ok || strings.TrimSpace(mgrTok) == "" {
				log.Warn("telegram manager skipped: unresolved bot_token", "setting", "runtime.cells.telegram_manager.bot_token")
			} else {
				mgrSec := ""
				secOK := true
				if strings.TrimSpace(cfg.Runtime.Cells.TelegramManager.WebhookSecret) != "" {
					v, vok := credResolver.Resolve(ctx, cfg.Runtime.Cells.TelegramManager.WebhookSecret)
					if !vok {
						if cfg.IsRegional() {
							log.Error("unresolved telegram manager webhook_secret in regional topology", "setting", "runtime.cells.telegram_manager.webhook_secret")
							exit(1)
						}
						log.Warn("telegram manager skipped: unresolved webhook_secret", "setting", "runtime.cells.telegram_manager.webhook_secret")
						secOK = false
					} else {
						mgrSec = v
					}
				}
				if secOK {
					tgManager = telegram.NewManager(telegram.ManagerOptions{
						Token:         mgrTok,
						Mode:          cfg.Runtime.Cells.TelegramManager.EffectiveMode(),
						WebhookPath:   cfg.Runtime.Cells.TelegramManager.EffectivePath(),
						WebhookSecret: mgrSec,
						PublicURL:     cfg.Gateway.PublicURL,
						WebhookPrefix: cfg.Runtime.Cells.WebhookPrefix(),
						APIBase:       cfg.Runtime.Cells.TelegramManager.APIBase,
					}, cellsStore, credStore, managedTG, httpSrv, log)
				}
			}
		}
	}
	if err := httpSrv.Start(); err != nil {
		log.Error("httpd server failed to start", "listen", cfg.Gateway.Listen, "err", err)
		exit(1)
	}
	var chLeaseWG sync.WaitGroup
	startManagedChannel := func(parent context.Context, name string, start func(context.Context) error) (context.CancelFunc, error) {
		chCtx, chCancel := context.WithCancel(parent)
		if useHub && leaseMgr != nil {
			chLeaseWG.Add(1)
			go func() {
				defer chLeaseWG.Done()
				if err := runLeasedChannel(chCtx, leaseMgr, name, channelLeaseTTL, channelLeaseRenewEvery, channelLeaseStandbyPoll, start, log); err != nil && chCtx.Err() == nil {
					log.Error("leased channel failed", "channel", name, "err", err)
				}
			}()
			return chCancel, nil
		}
		if err := start(chCtx); err != nil {
			chCancel()
			return nil, err
		}
		return chCancel, nil
	}

	if cellChanMgr != nil {
		cellChanMgr.SetStartManaged(startManagedChannel)
		cellChanMgr.Start(ctx)
		defer cellChanMgr.Close()
	}
	var liveMu sync.Mutex
	liveTG := map[string]liveDriverEntry{}
	liveQQ := map[string]liveDriverEntry{}
	liveEmail := map[string]liveDriverEntry{}
	liveFeishu := map[string]liveDriverEntry{}
	liveDiscord := map[string]liveDriverEntry{}
	liveSlack := map[string]liveDriverEntry{}
	liveOneBot11 := map[string]liveDriverEntry{}
	liveOneBot12 := map[string]liveDriverEntry{}
	for _, entry := range telegramDrivers {
		if isTGPolling(entry.ch) {
			tgCancel, err := startManagedChannel(ctx, entry.name, entry.d.Start)
			if err != nil {
				log.Error("channel start failed", "channel", entry.name, "err", err)
				exit(1)
			}
			liveTG[entry.name] = liveDriverEntry{ch: entry.ch, cancel: tgCancel}
			continue
		}
		if entry.ch.Mode == "auto" && useHub && leaseMgr != nil {
			if _, err := startManagedChannel(ctx, entry.name, entry.d.Start); err != nil {
				log.Error("channel start failed", "channel", entry.name, "err", err)
				exit(1)
			}
			continue
		}
		if err := entry.d.Start(ctx); err != nil {
			log.Error("channel start failed", "channel", entry.name, "err", err)
			exit(1)
		}
	}
	if tgManager != nil {
		if err := tgManager.Start(ctx); err != nil {
			log.Warn("telegram manager start warning", "err", err)
		}
		if cfg.Runtime.Cells.TelegramManager.EffectiveMode() == "polling" {
			if _, err := startManagedChannel(ctx, "channel:tg-manager", tgManager.RunPolling); err != nil {
				log.Error("telegram manager polling failed", "err", err)
				exit(1)
			}
		}
	}
	for _, entry := range qqDrivers {
		if isQQWebsocket(entry.ch) {
			qqCancel, err := startManagedChannel(ctx, entry.name, entry.d.Start)
			if err != nil {
				log.Error("channel start failed", "channel", entry.name, "err", err)
				exit(1)
			}
			liveQQ[entry.name] = liveDriverEntry{ch: entry.ch, cancel: qqCancel}
			continue
		}
		if err := entry.d.Start(ctx); err != nil {
			log.Error("channel start failed", "channel", entry.name, "err", err)
			exit(1)
		}
	}
	for _, entry := range emailDrivers {
		emCancel, err := startManagedChannel(ctx, entry.name, entry.d.Start)
		if err != nil {
			log.Error("channel start failed", "channel", entry.name, "err", err)
			exit(1)
		}
		liveEmail[entry.name] = liveDriverEntry{ch: entry.ch, cancel: emCancel}
	}
	cw.liveMu = &liveMu
	cw.liveTG = liveTG
	cw.liveQQ = liveQQ
	cw.liveEmail = liveEmail
	cw.liveFeishu = liveFeishu
	cw.liveDiscord = liveDiscord
	cw.liveSlack = liveSlack
	cw.liveOneBot11 = liveOneBot11
	cw.liveOneBot12 = liveOneBot12
	cw.startManagedChannel = startManagedChannel
	cw.installHooks()
	for _, entry := range feishuDrivers {
		if isFeishuWebsocket(entry.ch) {
			fsCancel, err := startManagedChannel(ctx, entry.name, entry.d.Start)
			if err != nil {
				log.Error("channel start failed", "channel", entry.name, "err", err)
				exit(1)
			}
			liveFeishu[entry.name] = liveDriverEntry{ch: entry.ch, cancel: fsCancel}
			continue
		}
		if err := entry.d.Start(ctx); err != nil {
			log.Error("channel start failed", "channel", entry.name, "err", err)
			exit(1)
		}
	}
	for _, d := range wecomDrivers {
		if err := d.Start(ctx); err != nil {
			log.Error("channel start failed", "channel", d.Name(), "err", err)
			exit(1)
		}
	}
	for _, entry := range discordDrivers {
		if isDiscordGateway(entry.ch) {
			dcCancel, err := startManagedChannel(ctx, entry.name, entry.d.Start)
			if err != nil {
				log.Error("channel start failed", "channel", entry.name, "err", err)
				exit(1)
			}
			liveDiscord[entry.name] = liveDriverEntry{ch: entry.ch, cancel: dcCancel}
			continue
		}
		if err := entry.d.Start(ctx); err != nil {
			log.Error("channel start failed", "channel", entry.name, "err", err)
			exit(1)
		}
	}
	for _, entry := range slackDrivers {
		if isSlackSocket(entry.ch) {
			slCancel, err := startManagedChannel(ctx, entry.name, entry.d.Start)
			if err != nil {
				log.Error("channel start failed", "channel", entry.name, "err", err)
				exit(1)
			}
			liveSlack[entry.name] = liveDriverEntry{ch: entry.ch, cancel: slCancel}
			continue
		}
		if err := entry.d.Start(ctx); err != nil {
			log.Error("channel start failed", "channel", entry.name, "err", err)
			exit(1)
		}
	}
	for _, entry := range onebot11Drivers {
		if isOneBot11WS(entry.ch) {
			obCancel, err := startManagedChannel(ctx, entry.name, entry.d.Start)
			if err != nil {
				log.Error("channel start failed", "channel", entry.name, "err", err)
				exit(1)
			}
			liveOneBot11[entry.name] = liveDriverEntry{ch: entry.ch, cancel: obCancel}
			continue
		}
		if err := entry.d.Start(ctx); err != nil {
			log.Error("channel start failed", "channel", entry.name, "err", err)
			exit(1)
		}
	}
	for _, entry := range onebot12Drivers {
		if isOneBot12WS(entry.ch) {
			obCancel, err := startManagedChannel(ctx, entry.name, entry.d.Start)
			if err != nil {
				log.Error("channel start failed", "channel", entry.name, "err", err)
				exit(1)
			}
			liveOneBot12[entry.name] = liveDriverEntry{ch: entry.ch, cancel: obCancel}
			continue
		}
		if err := entry.d.Start(ctx); err != nil {
			log.Error("channel start failed", "channel", entry.name, "err", err)
			exit(1)
		}
	}

	// The reload watcher also keeps file-backed prompt entries live: it polls
	// each backing file and republishes the text to the shared registry, and
	// updates in place the instructions of every agent sourced from that key.
	var promptSrc *reload.PromptSource
	if len(promptFiles) > 0 {
		promptSrc = &reload.PromptSource{Registry: promptReg, Files: promptFiles}
	}
	watcher := reload.New(sup, promptSrc, log)
	// The route handler and the plugins.dir support chunks are policy too, and
	// they are watched on the same terms as a loop: the route is swapped by
	// rebuilding the router's service state (no session is involved — routing
	// does not run in one), and a support chunk restarts every live session,
	// because every session loads all of them.
	watcher.SetRoute(&reload.RouteSource{Ref: routeRef, WatchPath: routeWatchPath, Apply: rtr.Reload})
	watcher.SetSupport(&reload.SupportSource{Paths: scriptpkg.SupportChunkPaths(), Reload: sup.ReloadAll})
	watcher.SetPackages(&reload.PackageSource{Paths: scriptpkg.PackagePaths(), Reload: sup.ReloadAll})
	watcher.Start()

	// The admin plane: health, readiness, metrics, the admin API and the
	// console. It is served on the shared HTTP listener (and on the optional
	// local socket); it has no port of its own.
	var api *adminapi.UI
	adminSocket := strings.TrimSpace(cfg.Runtime.Admin.Socket)
	if adminSocket != "" && stdruntime.GOOS != "windows" && !filepath.IsAbs(adminSocket) {
		adminSocket = filepath.Join(cfgSource.Dir, adminSocket)
	}
	tcpAdmin := cfg.Runtime.Admin.TCPEnabled()
	// Named operator tokens are resolved before the break-glass token decision:
	// "has operators" has to mean tokens that actually resolved, or a regional
	// cell whose every operator credential is missing would believe it has
	// authentication and mint nothing.
	ops := make(map[string]string, len(cfg.Runtime.Admin.Operators))
	for name, raw := range cfg.Runtime.Admin.Operators {
		v, ok := credResolver.Resolve(ctx, raw)
		if !ok {
			log.Warn("admin operator skipped: unresolved credential", "operator", name)
			continue
		}
		ops[name] = v
	}
	var adminToken string
	var adminLocalOnly bool
	if flags.studioSocket != "" {
		adminToken, adminLocalOnly = ephemeralToken, true
	} else if os.Getenv("ADMIN_TOKEN") == "" && len(ops) == 0 && !cfg.IsRegional() && ephemeralToken != "" {
		adminToken = ephemeralToken
		adminLocalOnly = true
		log.Info("admin token preserved across restart (local clients only)")
	} else {
		var tokErr error
		adminToken, adminLocalOnly, tokErr = resolveAdminToken(os.Getenv("ADMIN_TOKEN"), len(ops) > 0, cfg.IsRegional(), log)
		if tokErr != nil {
			log.Error("admin plane has no usable authentication", "err", tokErr)
			exit(1)
		}
	}
	admin := metrics.NewAdminServer("", adminToken, metricReg, log)
	adminReady := admin.Ready
	readyFn.Store(&adminReady)
	admin.SetCORS(cfg.Runtime.Admin.CORSOrigins)
	if len(ops) > 0 {
		admin.SetOperators(ops)
	}
	admin.SetReady(true)
	if cellsStore != nil {
		admin.SetCellAuth(func(actx context.Context, raw string) (string, bool, bool) {
			v, err := cellsStore.VerifyToken(actx, raw)
			if err != nil {
				return "", false, false
			}
			return v.CellID, v.Suspended, v.Valid
		})
		cellsStore.OnEvent(func(ev cells.Event) {
			switch ev.Kind {
			case "cell":
				cellEgress.Invalidate(ev.CellID)
				if ev.Name == cells.StatusSuspended || ev.Name == "deleted" || ev.Name == "egress_changed" {
					sup.EvictCell(ev.CellID)
				}
				if managedTG != nil {
					managedTG.Invalidate(ev.CellID, "")
				}
				if cellChanMgr != nil {
					cellChanMgr.Invalidate(ev.CellID, "")
				}
			case "agent":
				sup.EvictAgent(cells.Qualify(ev.CellID, ev.Name))
			case "model":
				llmMgr.Remove(cells.Qualify(ev.CellID, ev.Name))
			case "channel":
				if managedTG != nil {
					managedTG.Invalidate(ev.CellID, ev.Name)
				}
				if cellChanMgr != nil {
					cellChanMgr.Invalidate(ev.CellID, ev.Name)
				}
			case "safety", "memory", "plugin":
				sup.EvictCell(ev.CellID)
			}
		})
		go cellsStore.Watch(ctx, nil)
	}
	admin.SetSessions(func() []metrics.SessionInfo {
		infos := []metrics.SessionInfo{}
		for _, a := range sup.Agents() {
			if a.Info == nil {
				continue // __spawn__ templates carry no session Info
			}
			infos = append(infos, metrics.SessionInfo{Agent: a.Info.Name})
		}
		return infos
	})
	{
		// The full-fidelity user bundle: one person's profile, memory, files and
		// re-encrypted credentials, for moving them between regional cells.
		bundleSvc := &bundle.Service{
			Identity: identReg,
			Memory:   memMgr,
			Memories: agentMemories,
			Files:    filesMgr,
			Creds:    credStore,
			Tenancy:  tenReg,
			Region:   cfg.Runtime.Region,
			Log:      log,
		}
		var pluginsStore *studio.Plugins
		if cfg.Runtime.Studio.IsEnabled() {
			pluginsStore = studio.NewPlugins(cfg, cfgSource.ConfigDir(), cfgSource.ConfigPath(), studio.PluginHooks{
				OnReloadSupport: func() {
					sup.ReloadAll()
					watcher.RefreshSupport(scriptpkg.SupportChunkPaths())
				},
				OnReloadRoute: func() {
					if routeRef == "plugin:per_chat" {
						if src, watchPath, err := scriptpkg.Resolve("plugin:per_chat"); err == nil {
							rtr.Reload(src)
							watcher.RefreshRoute(watchPath)
						}
					}
				},
				OnReloadPackages: func() {
					sup.ReloadAll()
					watcher.RefreshPackages(scriptpkg.PackagePaths())
				},
			}, log)
		}
		api = adminapi.New(adminapi.Deps{
			ConfigPath:  cfgSource.ConfigPath(),
			ConfigDir:   cfgSource.ConfigDir(),
			Cfg:         cfg,
			Instance:    leaseMgr.Owner(),
			Region:      cfg.Runtime.Region,
			Topology:    cfg.Topology(),
			Zone:        cfg.Runtime.Zone,
			Instances:   fleetReg.List,
			Bundle:      bundleSvc,
			Models:      llmMgr,
			History:     history,
			Creds:       credStore,
			Logs:        logRing,
			Version:     version,
			StartedAt:   startedAt,
			StudioShell: shellJobs.StudioShellStatus,
			WorkerQueue: workerQueue,
			OnConfigMutated: func(author, summary string) {
				if cfgStore == nil {
					return
				}
				var newEp string
				var pubErr error
				if cfgSource.IsDir {
					newEp, pubErr = cfgStore.PublishFromDir(ctx, cfgSource.ConfigDir(), "", author, summary)
				} else if cfgSource.ConfigPath() != "" {
					newEp, pubErr = cfgStore.PublishFile(ctx, cfgSource.ConfigPath(), author, summary)
				}
				if pubErr != nil {
					log.Warn("config store publish failed", "err", pubErr)
					return
				}
				if newEp != "" {
					cfg.Epoch = newEp
					fleetReg.SetConfigEpoch(newEp)
				}
			},
			Snapshot: func() ([]supervisor.SessionStatus, int, int) {
				return sup.Snapshot()
			},
			Agents:                sup,
			BuildAgent:            buildAgentDef,
			BuildSpawnProfile:     buildSpawnProfile,
			Tenancy:               tenReg,
			Studio:                studioBroker,
			Workspace:             studioWS,
			Projects:              projectsStoreFromWS(studioWS),
			Channels:              channelsStore,
			Safety:                safetyStore,
			Memory:                memoryStore,
			Plugins:               pluginsStore,
			Media:                 mediaSvc,
			Guard:                 execGuard,
			Journal:               journalSink,
			ResolveSecret:         credResolver.Resolve,
			Cells:                 cellsStore,
			CellsCfg:              cfg.Runtime.Cells,
			BuildCellAgent:        buildCellAgentDef,
			BuildCellAgentBundle:  buildCellAgentDefBundle,
			BuildCellSpawnProfile: buildCellSpawnProfile,
			PublicURL:             cfg.Gateway.PublicURL,
			ConfigStore:           cfg.ConfigStoreMode(),
			NetPolicy:             netPolicy,
			CellNetPolicy: func(rctx context.Context, cid string) netguard.Policy {
				return cellEgress.PolicyForCell(rctx, cid, "", true)
			},
			CellHTTPClient: func(rctx context.Context, cid string) *http.Client {
				return cellEgress.HTTPClientForCell(rctx, cid, 20*time.Second)
			},
			Restart: func() error {
				if _, err := cfgSource.LoadWithStorageBase(origStorageDir, nil); err != nil {
					return fmt.Errorf("config validation failed before restart: %w", err)
				}
				if !restartRequested.CompareAndSwap(false, true) {
					return fmt.Errorf("restart already in progress")
				}
				log.Info("runtime restart requested via admin API")
				time.AfterFunc(150*time.Millisecond, stop)
				return nil
			},
			TelegramManager: tgManager,
			OnCellChannelMutated: func(_ context.Context, cid, channelID string) {
				if managedTG != nil {
					managedTG.Invalidate(cid, channelID)
				}
				if cellChanMgr != nil {
					cellChanMgr.Invalidate(cid, channelID)
				}
			},
			DeleteCellFiles: filesMgr.DeleteCellMetadata,
			DeleteCellRuntime: func(ctx context.Context, cid string) error {
				if d, ok := rtStore.(interface {
					DeleteCellData(context.Context, string) error
				}); ok {
					return d.DeleteCellData(ctx, cid)
				}
				return nil
			},
			DeleteCellMemory: func(ctx context.Context, cid string) error {
				if h, ok := memReg.Handle("main_db"); ok {
					if d, ok := h.(interface {
						DeleteCell(context.Context, string) error
					}); ok {
						return d.DeleteCell(ctx, cid)
					}
				}
				return nil
			},
			OnCellDeleted: func(_ context.Context, cid string) {
				if managedTG != nil {
					managedTG.Invalidate(cid, "")
				}
				if cellChanMgr != nil {
					cellChanMgr.Invalidate(cid, "")
				}
			},
			StudioCatalog: func() studio.Catalog {
				curCfg := cfg
				if loaded, err := cfgSource.LoadWithStorageBase(origStorageDir, nil); err == nil && loaded != nil {
					curCfg = loaded
				}
				models := make([]string, 0)
				for name := range llmMgr.List() {
					models = append(models, name)
				}
				safety := []string{"default", "none"}
				for name := range curCfg.Profiles.Safety {
					safety = append(safety, name)
				}
				memory := []string{"conversational"}
				for name := range curCfg.Profiles.Memory {
					memory = append(memory, name)
				}
				prompts := make([]string, 0)
				for name := range curCfg.Prompts {
					prompts = append(prompts, name)
				}
				cat := studio.NewCatalog(models, toolReg.Names(), safety, memory, prompts, config.DefaultCapabilities)
				cat.UseStarterMemory(cfg.Profiles.Memory, curCfg.Profiles.Memory)
				cat.RuntimeLimits = cfg.Runtime.EffectiveLimits()
				allowed := curCfg.AllowedCapabilitySet()
				cat.Capabilities = make([]string, 0, len(studio.CapabilityNames))
				for _, name := range studio.CapabilityNames {
					if allowed[name] {
						cat.Capabilities = append(cat.Capabilities, name)
					}
				}
				for name := range curCfg.Profiles.Shell {
					cat.ShellProfiles = append(cat.ShellProfiles, name)
				}
				sort.Strings(cat.ShellProfiles)
				for name := range curCfg.Profiles.SSH {
					cat.SSHProfiles = append(cat.SSHProfiles, name)
				}
				sort.Strings(cat.SSHProfiles)
				for name := range curCfg.Profiles.Net {
					cat.NetProfiles = append(cat.NetProfiles, name)
				}
				sort.Strings(cat.NetProfiles)
				for name := range curCfg.Environments {
					cat.Environments = append(cat.Environments, name)
				}
				sort.Strings(cat.Environments)
				for name := range curCfg.Packages {
					cat.Packages = append(cat.Packages, name)
				}
				sort.Strings(cat.Packages)
				return cat
			},
			Users: adminapi.UserDeps{
				Identities: identReg,
				Store:      rtStore,
				Events:     eventLog,
				Journal:    journalSink,
				Quota:      userQuota,
				Files:      filesMgr,
				Media:      mediaSvc,
				Purge:      rtStore,
			},
		})
		admin.Mount("/admin/api/", api.API(), true)
		if tcpAdmin {
			log.Info("admin API enabled", "url", localURL(cfg.Gateway.Listen)+"/admin/api/")
		} else {
			log.Info("admin API HTTP disabled; serving on the local admin socket")
		}
	}
	if tcpAdmin {
		// Mounted after the listener is bound: the stdlib mux takes
		// registrations while serving, and binding first is what lets the
		// telegram auto probe run before this point.
		shared := admin.SharedHandler(adminLocalOnly)
		for _, p := range metrics.SharedPaths {
			httpSrv.Mount(p, shared)
		}
		where := "any client with the token"
		if adminLocalOnly {
			where = "local clients only"
		}
		log.Info("admin API on the shared listener", "listen", cfg.Gateway.Listen, "prefix", "/admin/", "reachable", where)
	}
	if adminSocket != "" {
		l, err := metrics.ListenLocalAdmin(adminSocket)
		if err != nil {
			log.Error("admin local listener failed", "socket", adminSocket, "err", err)
			exit(1)
		}
		log.Info("admin local listener", "socket", adminSocket)
		go func() {
			if err := admin.Serve(l); err != nil {
				log.Warn("admin local listener stopped", "err", err)
			}
		}()
	}

	// Engine trigger scheduler: every:/cron: triggers fire from the engine
	// itself — no agent holds the scheduler capability and no loop runs its own
	// calendar. A fire enqueues an ordinary Message{type:"cron"} (payload copied
	// from the trigger) into the target profile's session; run_on_boot fires once
	// at startup. Started here, after channels are registered, so a boot fire's
	// reply has somewhere to go.
	triggerSvc := triggers.New(
		func(profile string) (string, bool) { return triggerTarget(cfg, profile) },
		func(agent, key string, msg session.Message) error { return sup.Deliver(agent, key, msg) },
		cfg.Runtime.TimezoneOffset(),
		log,
	)
	triggerSvc.Start(ctx)
	// One instance fires each occurrence; without this the fleet would deliver
	// every trigger once per instance.
	triggerSvc.SetLeases(leaseMgr)
	triggerSvc.Reload(cfg.Triggers)
	// A configdir's triggers/*.yaml is re-read on a poll, so editing a schedule
	// needs no restart (the rest of the directory still does).
	if cfgSource.IsDir {
		go triggerSvc.WatchConfigDir(ctx, cfgSource.Dir)
	}
	if cellsStore != nil {
		if demoTTL := cfg.Runtime.Cells.DemoCellTTLDuration(); demoTTL > 0 {
			if api == nil {
				api = adminapi.New(adminapi.Deps{
					Models:      llmMgr,
					Creds:       credStore,
					Agents:      sup,
					Media:       mediaSvc,
					Cells:       cellsStore,
					WorkerQueue: workerQueue,
					NetPolicy:   netPolicy,
					CellNetPolicy: func(rctx context.Context, cid string) netguard.Policy {
						return cellEgress.PolicyForCell(rctx, cid, "", true)
					},
					CellHTTPClient: func(rctx context.Context, cid string) *http.Client {
						return cellEgress.HTTPClientForCell(rctx, cid, 20*time.Second)
					},
					DeleteCellFiles: filesMgr.DeleteCellMetadata,
					DeleteCellRuntime: func(ctx context.Context, cid string) error {
						if d, ok := rtStore.(interface {
							DeleteCellData(context.Context, string) error
						}); ok {
							return d.DeleteCellData(ctx, cid)
						}
						return nil
					},
					DeleteCellMemory: func(ctx context.Context, cid string) error {
						if h, ok := memReg.Handle("main_db"); ok {
							if d, ok := h.(interface {
								DeleteCell(context.Context, string) error
							}); ok {
								return d.DeleteCell(ctx, cid)
							}
						}
						return nil
					},
					OnCellDeleted: func(_ context.Context, cid string) {
						if managedTG != nil {
							managedTG.Invalidate(cid, "")
						}
						if cellChanMgr != nil {
							cellChanMgr.Invalidate(cid, "")
						}
					},
				})
			}
			go func() {
				ticker := time.NewTicker(5 * time.Minute)
				defer ticker.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-ticker.C:
						cutoff := time.Now().Add(-demoTTL).Unix()
						expired, lerr := cellsStore.ListExpiredCellsByPlan(ctx, "demo", cutoff)
						if lerr != nil {
							log.Warn("demo cell sweeper list failed", "err", lerr)
							continue
						}
						swept := 0
						for _, c := range expired {
							if derr := api.DeleteCell(ctx, c.ID); derr != nil {
								if !errors.Is(derr, cells.ErrNotFound) {
									log.Warn("demo cell sweeper delete failed", "cell", c.ID, "err", derr)
								}
								continue
							}
							swept++
						}
						if swept > 0 {
							log.Info("demo cell sweeper deleted expired cells", "count", swept, "ttl", demoTTL.String())
						}
					}
				}
			}()
		}
	}
	if cfgStore != nil {
		liveStaticAgents := map[string]bool{}
		for name := range cfg.Agents {
			liveStaticAgents[name] = true
		}
		reloadFn := func(newEpoch string) {
			newCfg, lerr := cfgSource.LoadWithStorageBase(origStorageDir, log)
			if lerr != nil {
				log.Warn("config store reload failed; keeping previous snapshot", "epoch", newEpoch, "err", lerr)
				return
			}
			cfg.Epoch = newEpoch
			cfg.Prompts = newCfg.Prompts
			cfg.Triggers = newCfg.Triggers
			cfg.Agents = newCfg.Agents
			cfg.Profiles = newCfg.Profiles
			scriptpkg.SetPluginDir(newCfg.Plugins.Dir)
			scriptpkg.SetPackages(newCfg.Packages)
			llmMgr.SetAll(newCfg.Models)
			for k, v := range newCfg.PromptTexts() {
				promptReg.Set(k, v)
			}
			triggerSvc.Reload(newCfg.Triggers)

			nextStatic := map[string]bool{}
			for name, a := range newCfg.Agents {
				def, berr := buildAgentDef(name, a)
				if berr != nil {
					log.Warn("config store reload agent build failed", "agent", name, "err", berr)
					continue
				}
				nextStatic[name] = true
				if uerr := sup.UpsertAgent(name, def); uerr != nil {
					log.Warn("config store reload agent upsert failed", "agent", name, "err", uerr)
				}
			}
			for prevName := range liveStaticAgents {
				if !nextStatic[prevName] {
					if _, rerr := sup.RemoveAgent(prevName, true); rerr != nil {
						log.Warn("config store reload agent remove failed", "agent", prevName, "err", rerr)
					}
				}
			}
			liveStaticAgents = nextStatic
		}
		reloadConfigEpoch.Store(&reloadFn)
	}

	// Daemon agents (persistent: true) get a synthetic boot message so their
	// sessions spawn now — after channels are registered, so a boot-turn reply
	// has somewhere to go — instead of waiting for first external traffic.
	sup.BootPersistent(ctx)

	log.Info("sandclave up", "agents", len(defs), "channels", len(cfg.Gateway.Channels))
	<-sigCtx.Done()
	// From here a second ctrl+c or SIGTERM takes the default action and kills
	// the process, so a drain that hangs can always be cut short.
	stop()

	log.Info("shutting down")
	// Report unready first, then drain: a load balancer that honours readiness
	// stops sending new traffic before the listeners close, and an in-flight
	// turn gets the window to finish. Everything keeps running on ctx during
	// the window — this is a drain, not a pause. A regional cell defaults to
	// five seconds; single keeps the old immediate exit. The triggers stop
	// first so their claims go to a peer now and the next scheduled fire is
	// not lost to the window.
	admin.SetReady(false)
	triggerSvc.Stop()
	if grace := cfg.ShutdownGrace(); grace > 0 {
		log.Info("draining before shutdown", "grace", grace.String())
		time.Sleep(grace)
	}
	cancelRun()
	chLeaseWG.Wait()
	// The actors unwind on ctx; let them finish before their leases go, or a
	// peer can claim a session while this instance is still ending its turn.
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if !sup.Wait(waitCtx) {
		log.Warn("sessions still running after shutdown wait; releasing their leases anyway")
	}
	waitCancel()
	if telemetryExporter != nil {
		texCtx, texCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := telemetryExporter.Shutdown(texCtx); err != nil {
			log.Warn("telemetry exporter shutdown error", "err", err)
		}
		texCancel()
	}
	// Before the stores close: the hub gives up its sessions so the rest of the
	// fleet picks them up at once instead of waiting out the leases. ctx is
	// cancelled by now, and the store refuses a cancelled context, so the
	// release gets its own.
	releaseCtx, releaseCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if hub != nil {
		hub.Release(releaseCtx)
	}
	releaseCancel()
	watcher.Stop()
	memMgr.Stop()
	for _, c := range mcpClients {
		_ = c.Close()
	}
	_ = memReg.Close()
	_ = rtStore.Close()
	if identReg != nil {
		_ = identReg.Close()
	}
	adminStopCtx, adminCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer adminCancel()
	_ = admin.Stop(adminStopCtx)
	// The shared httpd.Server owns the one listener; stop it once here.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	httpSrv.Stop(shutdownCtx)
	if restartRequested.Load() {
		var extraEnv []string
		if flags.studioSocket == "" && adminLocalOnly && adminToken != "" && os.Getenv("ADMIN_TOKEN") == "" {
			extraEnv = append(extraEnv, "SANDCLAVE_EPHEMERAL_ADMIN_TOKEN="+adminToken)
		}
		return true, extraEnv
	}
	return false, nil
}

func projectsStoreFromWS(ws *studio.Workspace) *studio.ProjectStore {
	if ws == nil {
		return nil
	}
	base := ws.ConfigDir
	if base == "" {
		base = ws.Root
	}
	if base == "" {
		return nil
	}
	return studio.NewProjectStore(filepath.Join(base, "projects.yaml"))
}
