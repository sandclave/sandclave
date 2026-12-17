package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	stdruntime "runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/caps"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/identity"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/shelljobs"
	"github.com/sandclave/sandclave/internal/core/shellops"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/core/workspace"
	"github.com/sandclave/sandclave/internal/drivers/nixpkg"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
	"github.com/sandclave/sandclave/internal/drivers/shell"
	"github.com/sandclave/sandclave/internal/worker"
	"github.com/sandclave/sandclave/internal/worker/netstack"
)

type shellInfoAdapter struct {
	jobs *shelljobs.Service
}

func (a shellInfoAdapter) ResolveShellInfo(ctx context.Context, agent string, raw map[string]any) map[string]any {
	if a.jobs == nil {
		return nil
	}
	return a.jobs.EffectiveShellInfo(ctx, session.PersonalUUIDFromCtx(ctx), shellops.Scope(ctx, agent), raw)
}

func newShellInfoResolver(jobs *shelljobs.Service) session.ShellInfoResolver {
	if jobs == nil {
		return nil
	}
	return shellInfoAdapter{jobs: jobs}
}

// Only describe profile defaults. A project manifest or job can select another
// image. Never send raw image names, host paths, env values or labels to an LLM.
func (w *agentWiring) shellToolContext(ctx context.Context) *caps.ShellToolContext {
	if w.shellFront == nil || w.shellFront.Jobs == nil || w.cfg == nil {
		return nil
	}
	provider, profile, _, bound := shellops.Profile(ctx)
	if !bound || provider != shellops.Sandbox {
		return nil
	}
	jobs := w.shellFront.Jobs
	summary := "Project files mount at " + sandbox.DefaultMount + "."
	if w.cfg.Environments[profile.Environment].Image == config.StudioAlpine {
		summary += " Assume only BusyBox utilities on the default Alpine Linux image."
	}
	network := " Networking is off."
	if profile.Network == "public" {
		network = " Public networking is subject to policy."
	}
	if profile.Environment == "studio" {
		status, _ := jobs.StudioShellStatus()
		switch {
		case strings.HasSuffix(status, ":offline"):
			network = " Networking is off."
		case strings.HasSuffix(status, ":starting"):
			network = " Studio is checking sandbox connectivity."
		case strings.HasSuffix(status, ":unavailable"):
			return &caps.ShellToolContext{Summary: "The Studio sandbox failed to start. Report that shell execution is unavailable."}
		}
	}
	summary += network
	switch {
	case w.cfg.Runtime.Sandbox.ProviderName() == "remote":
		summary += " Nix package support depends on the worker."
	case jobs.LocalPackagesEnabled():
		summary += " Nix packages enabled."
	default:
		return &caps.ShellToolContext{Summary: summary + " Nix packages are disabled. Use only existing tools.", PackagesDisabled: true}
	}
	return &caps.ShellToolContext{Summary: summary}
}

type sandboxWiringDeps struct {
	studio      bool
	ctx         context.Context
	cfg         *config.Config
	rtStore     runtime.Store
	leaseOwner  string
	filesMgr    *files.Manager
	mediaSvc    *media.Service
	shellMgr    *shell.Manager
	cellsStore  *cells.Store
	identReg    *identity.Registry
	netPolicy   netguard.Policy
	usageWriter caps.UsageRecorder
	usageEvents bool
	log         *slog.Logger
}

type sandboxWiring struct {
	releaseStudio func()
	shellJobs     *shelljobs.Service
	workerQueue   *workerqueue.Store
	nixEngine     *nixpkg.Engine
	shellFront    *shellops.Front
	jobDelivery   *atomic.Pointer[caps.JobDeliverer]
	deliverJob    func(owner string, msg session.Message)
	runner        sandbox.Runner
	envs          *sandbox.Envs
	sandboxDir    string
	limits        sandbox.Limits
	cfg           *config.Config
	netPolicy     netguard.Policy
	log           *slog.Logger
}

// Detection belongs at startup, never in config validation or draft previews.
// Explicit true keeps lazy resolution so missing tools produce a specific error
// on the first package request. False skips discovery and cache setup entirely.
func sandboxNixEngine(n config.NixConfig, sandboxDir string, managed bool, log *slog.Logger) (*nixpkg.Engine, error) {
	if n.Enabled != nil && !*n.Enabled {
		return nil, nil
	}
	var novaStore string
	if managed {
		n.NixBin, novaStore = studioNixPaths(n, sandboxDir, stdruntime.GOOS)
	}
	cfg := nixpkg.Config{
		Enabled:           true,
		Backend:           n.Backend,
		GuestSystem:       n.GuestSystem,
		NixBin:            n.NixBin,
		NovaStoreDir:      novaStore,
		NixpkgsRef:        n.EffectiveNixpkgsRef(),
		NixpkgsURL:        n.NixpkgsURL,
		NixpkgsSHA256:     n.NixpkgsSHA256,
		NixpkgsDir:        n.NixpkgsDir,
		Substituters:      n.EffectiveSubstituters(),
		TrustedPublicKeys: n.EffectiveTrustedPublicKeys(),
		AllowSourceBuild:  n.AllowSourceBuild,
		StoreDir:          n.EffectiveStoreDir(),
		CacheDir:          filepath.Join(sandboxDir, "nix-profiles"),
		MaxProfiles:       n.EffectiveMaxProfiles(),
		MaxPackages:       n.EffectiveMaxPackages(),
		AllowPackages:     n.AllowPackages,
		DenyPackages:      n.DenyPackages,
		ResolveTimeout:    n.EffectiveResolveTimeout(),
		Log:               log,
	}
	if n.Enabled == nil {
		return nixpkg.NewAvailableEngine(cfg)
	}
	return nixpkg.NewEngine(cfg)
}

func openSandboxWiring(d sandboxWiringDeps) (*sandboxWiring, error) {
	envSpecs := make(map[string]sandbox.EnvSpec, len(d.cfg.Environments))
	for name, e := range d.cfg.Environments {
		envSpecs[name] = sandbox.EnvSpec{Image: e.Image, Rootfs: e.Rootfs, Env: e.Env, Packages: e.Packages}
	}
	sbx := d.cfg.Runtime.Sandbox
	sandboxDir := d.cfg.SandboxDataDir()
	managed := d.studio && sbx.ProviderName() != "remote"
	studio := d.cfg.Profiles.Shell["studio"]
	builtin := managed && studio.Environment == "studio" && studio.Network == "public" && envSpecs["studio"].Image == config.StudioAlpine
	var sandboxRunner sandbox.Runner
	var sandboxInspector sandbox.Inspector
	release := func() {}
	if managed {
		sandboxRunner, sandboxInspector, release = studioSandbox(sbx, sandboxDir, envSpecs, d.log)
	} else {
		sandboxRunner, sandboxInspector = newSandboxRunner(sbx, sandboxDir, d.log)
	}
	opened := false
	defer func() {
		if !opened {
			release()
		}
	}()
	sandboxEnvs := sandbox.NewEnvs(sandboxDir, envSpecs, d.log)
	if sbx.ProviderName() == "microsandbox" {
		sandboxEnvs.SetNativeImages(true)
	}
	sbxLimits := sandbox.Limits{
		OutputBytes: sbx.OutputBytes(),
		TmpBytes:    sbx.TmpBytes(),
		MemoryBytes: sbx.MemoryBytes(),
		CPUs:        sbx.CPUs,
		PIDs:        sbx.PIDs,
	}
	shellJobs := shelljobs.New(shelljobs.Config{
		Concurrency:          sbx.Concurrency,
		PerScope:             sbx.PerUser,
		QueueTimeout:         sbx.QueueWait(),
		Timeout:              sbx.JobTimeout(),
		MaxTimeout:           sbx.JobMaxTimeout(),
		BackgroundMaxTimeout: sbx.BackgroundTimeout(),
		Limits:               sbxLimits,
		WriteBack:            workspace.Limits{MaxFiles: sbx.WriteBackFiles(), MaxBytes: sbx.WriteBackBytes()},
		Remote:               sbx.ProviderName() == "remote",
	}, sandboxRunner, sandboxEnvs,
		workspace.New(filepath.Join(sandboxDir, "workspaces"), d.filesMgr, d.log), d.filesMgr, d.log)
	shellJobs.SetStore(d.ctx, d.rtStore, d.leaseOwner)
	shellJobs.SetPackagePolicy(sbx.Nix.EffectiveMaxPackages(), sbx.Nix.AllowPackages, sbx.Nix.DenyPackages)
	nixEng, err := sandboxNixEngine(sbx.Nix, sandboxDir, managed, d.log)
	if err != nil {
		if sbx.Nix.Enabled != nil {
			return nil, err
		}
		d.log.Debug("Nix package resolution unavailable", "err", err)
	}
	if sbx.ProviderName() != "remote" {
		if nixEng != nil {
			shellJobs.SetNixEngine(nixEng)
		}
		if sbx.InterceptAptEnabled() {
			shimsBase := filepath.Join(sandboxDir, "shims")
			if stdruntime.GOOS == "windows" && sbx.ProviderName() == "microsandbox" {
				shimsImg, serr := nixpkg.BuildShimsEROFS(shimsBase)
				if serr != nil {
					return nil, serr
				}
				shellJobs.SetAptInterceptorImage(shimsImg, sbx.ProviderName())
			} else {
				shimsDir, serr := nixpkg.EnsureShims(shimsBase)
				if serr != nil {
					return nil, serr
				}
				shellJobs.SetAptInterceptor(shimsDir, sbx.ProviderName())
			}
		}
	}
	workerQueue, err := workerqueue.Open(d.cfg.ClusterStore())
	if err != nil {
		return nil, err
	}
	shellJobs.SetWorkerQueue(workerQueue)
	shellJobs.SetMedia(d.mediaSvc)
	shellFront := &shellops.Front{SSH: d.shellMgr, Jobs: shellJobs, Files: d.filesMgr}
	var jobDelivery atomic.Pointer[caps.JobDeliverer]
	deliverJob := func(owner string, msg session.Message) {
		if fn := jobDelivery.Load(); fn != nil {
			(*fn)(owner, msg)
		}
	}
	shellJobs.SetTenantPolicy(func(pctx context.Context, userUUID, scope string) (shelljobs.TenantPolicy, error) {
		return resolveTenantSandboxPolicy(pctx, d, userUUID, scope)
	})
	effectivePolicy := func(jobPolicy netguard.Policy) netguard.Policy {
		effective := d.netPolicy.Narrow(jobPolicy)
		if jobPolicy.EgressOverride {
			effective.Egress = jobPolicy.Egress.Clone()
			effective.EgressDirect = false
		} else if d.cfg != nil && d.cfg.EgressOptOutAllowed() {
			if jobPolicy.EgressDirect {
				effective.Egress = netguard.EgressConfig{}
				effective.EgressDirect = true
			} else if !jobPolicy.Egress.IsZero() {
				effective.Egress = jobPolicy.Egress.Clone()
			}
		}
		return effective
	}
	if managed && stdruntime.GOOS != "linux" && sbx.ProviderName() == "microsandbox" {
		shellJobs.SetNativeNetPolicy(func(budget int64, job netguard.Policy) (netguard.Policy, error) {
			pol := effectivePolicy(job)
			if !pol.Egress.IsZero() || budget > 0 || pol.MaxConns > 0 || pol.MaxTotalBytes > 0 || pol.MaxIngressBytes > 0 || pol.MaxEgressBytes > 0 {
				return netguard.Policy{}, fmt.Errorf("microsandbox cannot enforce the configured network route or hard traffic limits")
			}
			return pol, nil
		})
	} else {
		shellJobs.SetNetFactoryWithPolicy(func(maxTotalBytes int64, jobPolicy netguard.Policy) (shelljobs.LocalNetHandle, error) {
			effective := effectivePolicy(jobPolicy)
			totalCap := maxTotalBytes
			if effective.MaxTotalBytes > 0 && (totalCap <= 0 || effective.MaxTotalBytes < totalCap) {
				totalCap = effective.MaxTotalBytes
			}
			newNetwork := worker.NewJobNetwork
			if managed && sbx.ProviderName() == "gvisor" {
				newNetwork = worker.NewStudioJobNetwork
			}
			jn, err := newNetwork(netstack.Policy{
				NetGuard:        effective,
				AllowUDP:        effective.AllowUDP,
				MaxConns:        effective.MaxConns,
				MaxEgressBytes:  effective.MaxEgressBytes,
				MaxIngressBytes: effective.MaxIngressBytes,
				MaxTotalBytes:   totalCap,
			}, d.log)
			if err != nil {
				return nil, err
			}
			return localJobNetAdapter{h: jn}, nil
		})
	}
	shellJobs.SetUsageRecorder(func(u shelljobs.JobUsage) {
		if d.usageWriter == nil {
			return
		}
		prefix, kind := "sandbox:", "sandbox"
		if u.Provider == "remote" {
			prefix, kind = "worker:", "worker"
		}
		_ = d.usageWriter.RecordUsage(runtime.UsageRecord{
			UserID:              u.TenantID,
			Agent:               u.Agent,
			Model:               prefix + u.Environment,
			Kind:                kind,
			CPUTimeMS:           u.CPUTimeMS,
			WorkerCPUMS:         u.CPUTimeMS,
			WallTimeMS:          u.WallTimeMS,
			MemoryMBMS:          u.MemoryMBMS,
			SandboxIngressBytes: u.IngressBytes,
			SandboxEgressBytes:  u.EgressBytes,
			CostMicroUSD:        d.cfg.Pricing.EstimateWorkerCostMicroUSD(u.CPUTimeMS),
			OK:                  u.OK,
		}, d.usageEvents)
	})
	shellJobs.SetRemoteDone(func(rec *workerqueue.JobRecord, job shelljobs.Job) {
		var uPtr, mPtr *string
		if rec.UserUUID != "" {
			u := rec.UserUUID
			uPtr = &u
		}
		if rec.MembershipUUID != "" {
			m := rec.MembershipUUID
			mPtr = &m
		}
		deliverJob(rec.Owner, session.Message{
			ID:      "shell:" + job.ID,
			Type:    "shell.result",
			From:    "system:shell",
			Ts:      time.Now().Unix(),
			Payload: shellops.JobMap(job),
			Provenance: &session.Provenance{
				Kind:           "shell",
				Principal:      "session:" + rec.Owner,
				UserUUID:       uPtr,
				MembershipUUID: mPtr,
			},
		})
	})
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-d.ctx.Done():
				return
			case <-ticker.C:
				ids, err := workerQueue.PendingBackground(d.ctx)
				if err != nil {
					d.log.Warn("checking background shell deadlines", "err", err)
					continue
				}
				for _, id := range ids {
					if err := shellJobs.HandleRemoteComplete(d.ctx, id); err != nil {
						d.log.Warn("finishing background shell", "job", id, "err", err)
					}
				}
			}
		}
	}()
	if builtin {
		stopCheck := shellJobs.ProbeStudio(d.ctx, sbx.ProviderName())
		cleanup := release
		release = func() { stopCheck(); cleanup() }
	} else if sandboxInUse(d.cfg) {
		if err := shellJobs.Available(); err != nil {
			d.log.Warn("an agent has a sandbox shell profile, but shell jobs cannot run on this instance", "err", err)
		} else if enforced, note := sandboxInspector.Limiting(); !enforced {
			d.log.Warn("shell jobs will run without memory and CPU limits", "why", strings.TrimPrefix(note, "memory and CPU limits are not enforced: "))
		}
	}
	opened = true
	return &sandboxWiring{
		releaseStudio: release,
		shellJobs:     shellJobs,
		workerQueue:   workerQueue,
		nixEngine:     nixEng,
		shellFront:    shellFront,
		jobDelivery:   &jobDelivery,
		deliverJob:    deliverJob,
		runner:        sandboxRunner,
		envs:          sandboxEnvs,
		sandboxDir:    sandboxDir,
		limits:        sbxLimits,
		cfg:           d.cfg,
		netPolicy:     d.netPolicy,
		log:           d.log,
	}, nil
}

// PrepareMCPCommand prepares a long-lived stdio MCP child process wrapped inside
// the configured gVisor or Microsandbox runner, enforcing isolated mounts,
// credentials, and unified net ACLs when network: public is enabled.
func (w *sandboxWiring) PrepareMCPCommand(
	ctx context.Context,
	sname string,
	srv config.MCPServer,
	cfgDir string,
	resolveCred func(context.Context, string) (string, bool),
) (*exec.Cmd, func(), error) {
	if srv.Sandbox == nil {
		return nil, nil, fmt.Errorf("mcp server %q has no sandbox configuration", sname)
	}
	sr, ok := w.runner.(sandbox.StreamRunner)
	if !ok {
		return nil, nil, fmt.Errorf("sandbox provider %q does not support sandboxed stdio MCP servers", w.cfg.Runtime.Sandbox.ProviderName())
	}

	var (
		env *sandbox.Environment
		err error
	)
	if envName := strings.TrimSpace(srv.Sandbox.Env); envName != "" {
		env, err = w.envs.Resolve(ctx, envName)
	} else {
		rootfs := strings.TrimSpace(srv.Sandbox.Rootfs)
		if rootfs != "" && !filepath.IsAbs(rootfs) && cfgDir != "" {
			rootfs = filepath.Join(cfgDir, rootfs)
		}
		if rootfs != "" {
			if abs, aerr := filepath.Abs(rootfs); aerr == nil {
				rootfs = abs
			}
		}
		env, err = w.envs.ResolveSpec(ctx, sandbox.EnvSpec{
			Image:  strings.TrimSpace(srv.Sandbox.Image),
			Rootfs: rootfs,
		})
	}
	if err != nil {
		return nil, nil, err
	}

	safeName := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, sname)
	if safeName == "" {
		safeName = "mcp"
	}
	specID := fmt.Sprintf("mcp-%s-%d", safeName, time.Now().UnixNano())
	ws := filepath.Join(w.sandboxDir, "mcp-workspaces", specID)
	if err := os.MkdirAll(ws, 0o700); err != nil {
		return nil, nil, fmt.Errorf("create mcp sandbox workspace: %w", err)
	}

	mergedEnv := make(map[string]string, len(env.Env)+len(srv.Sandbox.EnvVars))
	for k, v := range env.Env {
		mergedEnv[k] = v
	}
	for k, raw := range srv.Sandbox.EnvVars {
		val := raw
		if resolveCred != nil {
			resolved, ok := resolveCred(ctx, raw)
			if !ok {
				_ = os.RemoveAll(ws)
				return nil, nil, fmt.Errorf("unresolved credential %q for env var %s", config.CredentialName(raw), k)
			}
			val = resolved
		}
		mergedEnv[k] = val
	}

	binds := make([]sandbox.Bind, 0, len(srv.Sandbox.Mounts))
	for _, m := range srv.Sandbox.Mounts {
		src := strings.TrimSpace(m.Source)
		if !filepath.IsAbs(src) && cfgDir != "" {
			src = filepath.Join(cfgDir, src)
		}
		if abs, aerr := filepath.Abs(src); aerr == nil {
			src = abs
		}
		binds = append(binds, sandbox.Bind{
			Source:   src,
			Dest:     strings.TrimSpace(m.Dest),
			ReadOnly: m.IsReadOnly(),
		})
	}

	netMode := strings.ToLower(strings.TrimSpace(srv.Sandbox.Network))
	if netMode == "" {
		netMode = "none"
	}
	var (
		jn         worker.JobNetworkHandle
		netNSPath  string
		resolvConf string
	)
	if netMode == "public" {
		effective := w.netPolicy
		if w.cfg != nil && !srv.Sandbox.Net.IsZero() {
			subPol, nerr := w.cfg.ResolveAgentNetPolicy(srv.Sandbox.Net, "sandbox")
			if nerr != nil {
				_ = os.RemoveAll(ws)
				return nil, nil, nerr
			}
			effective = effective.Narrow(subPol)
			if w.cfg.EgressOptOutAllowed() {
				if subPol.EgressDirect {
					effective.Egress = netguard.EgressConfig{}
					effective.EgressDirect = true
				} else if !subPol.Egress.IsZero() {
					effective.Egress = subPol.Egress.Clone()
				}
			}
		}
		jn, err = worker.NewJobNetwork(netstack.Policy{
			NetGuard:        effective,
			AllowUDP:        effective.AllowUDP,
			MaxConns:        effective.MaxConns,
			MaxEgressBytes:  effective.MaxEgressBytes,
			MaxIngressBytes: effective.MaxIngressBytes,
			MaxTotalBytes:   effective.MaxTotalBytes,
		}, w.log)
		if err != nil {
			_ = os.RemoveAll(ws)
			return nil, nil, fmt.Errorf("mcp sandbox network: %w", err)
		}
		netNSPath = jn.NetNSPath()
		resolvConf = jn.ResolvConf()
	}

	argv := make([]string, 0, 1+len(srv.Args))
	argv = append(argv, srv.Command)
	argv = append(argv, srv.Args...)

	prep, err := sr.PrepareCommand(ctx, sandbox.Spec{
		ID:         specID,
		Argv:       argv,
		Env:        mergedEnv,
		Image:      env.Image,
		Rootfs:     env.Rootfs,
		Workspace:  ws,
		Binds:      binds,
		Limits:     w.limits,
		Network:    netMode,
		NetNSPath:  netNSPath,
		ResolvConf: resolvConf,
	})
	if err != nil {
		if jn != nil {
			_ = jn.Close()
		}
		_ = os.RemoveAll(ws)
		return nil, nil, err
	}

	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			if prep.Cleanup != nil {
				prep.Cleanup()
			}
			if jn != nil {
				_ = jn.Close()
			}
			_ = os.RemoveAll(ws)
		})
	}
	return prep.Cmd, cleanup, nil
}

func resolveTenantSandboxPolicy(pctx context.Context, d sandboxWiringDeps, userUUID, scope string) (shelljobs.TenantPolicy, error) {
	sbx := d.cfg.Runtime.Sandbox
	tid := strings.TrimSpace(userUUID)
	if tid == "" {
		tid = files.TenantFromScope(scope)
	}
	pol := shelljobs.TenantPolicy{
		TenantID:               tid,
		MaxMemoryBytes:         sbx.TenantMemoryBytes(),
		MaxTaskMemoryBytes:     sbx.MaxTaskMemoryBytes(),
		DailyBandwidthBytesCap: sbx.DailyBandwidthBytes(),
		DailyCPUTimeMSCap:      sbx.DailyCPUTimeMS,
		DailyMemoryMBMinCap:    int64(sbx.DailyMemoryMBMin),
	}
	if cid, ok := strings.CutPrefix(tid, "cell:"); ok {
		pol.AllowedEnvironments = cellAllowedEnvironments(d.cfg)
		applyCellConfigSandboxPolicy(&pol, d.cfg.Runtime.Cells)
		if d.cellsStore != nil {
			cell, err := d.cellsStore.GetCell(pctx, cid)
			if err != nil {
				return pol, fmt.Errorf("shell: cell %q unavailable: %w", cid, err)
			}
			if cell.Status == cells.StatusSuspended {
				return pol, fmt.Errorf("shell: cell %q is suspended", cid)
			}
			applyCellSandboxPolicy(&pol, cell, d.cfg.Runtime.Cells)
		}
	} else if tid != "" && d.identReg != nil {
		if prof, ok, err := d.identReg.Get(tid); err == nil && ok {
			if prof.MaxMemoryBytes > 0 {
				pol.MaxMemoryBytes = prof.MaxMemoryBytes
			}
			if prof.MaxTaskMemoryBytes > 0 {
				pol.MaxTaskMemoryBytes = prof.MaxTaskMemoryBytes
			}
			if prof.DailyBandwidthBytesCap > 0 {
				pol.DailyBandwidthBytesCap = prof.DailyBandwidthBytesCap
			}
			if prof.DailyCPUTimeMSCap > 0 {
				pol.DailyCPUTimeMSCap = prof.DailyCPUTimeMSCap
			}
			if prof.DailyMemoryMBMinCap > 0 {
				pol.DailyMemoryMBMinCap = prof.DailyMemoryMBMinCap
			}
		}
	}
	if tid != "" && d.rtStore != nil {
		if tot, err := d.rtStore.UsageForDay(tid, runtime.DayKey(time.Now())); err == nil {
			pol.UsedBandwidthBytes = tot.SandboxIngressBytes + tot.SandboxEgressBytes
			pol.UsedCPUTimeMS = tot.CPUTimeMS
			pol.UsedMemoryMBMS = tot.MemoryMBMS
		}
	}
	return pol, nil
}

func cellAllowedEnvironments(cfg *config.Config) []string {
	if cfg == nil || len(cfg.Runtime.Cells.SharedShellProfiles) == 0 || cfg.Profiles.Shell == nil {
		return nil
	}
	seen := make(map[string]bool, len(cfg.Runtime.Cells.SharedShellProfiles))
	out := make([]string, 0, len(cfg.Runtime.Cells.SharedShellProfiles))
	for _, name := range cfg.Runtime.Cells.SharedShellProfiles {
		sp, ok := cfg.Profiles.Shell[strings.TrimSpace(name)]
		if !ok {
			continue
		}
		envName := strings.TrimSpace(sp.Environment)
		if envName != "" && !seen[envName] {
			seen[envName] = true
			out = append(out, envName)
		}
	}
	sort.Strings(out)
	return out
}

func applyCellConfigSandboxPolicy(pol *shelljobs.TenantPolicy, cc config.CellsConfig) {
	if lbls := cc.WorkerLabelsForPlan(""); len(lbls) > 0 {
		pol.WorkerLabels = lbls
	}
	if v := cc.MaxMemoryBytes(); v > 0 {
		pol.MaxMemoryBytes = v
	}
	if v := cc.MaxTaskMemoryBytes(); v > 0 {
		pol.MaxTaskMemoryBytes = v
	}
	if v := cc.DailyBandwidthBytes(); v > 0 {
		pol.DailyBandwidthBytesCap = v
	}
	if cc.DefaultDailyCPUTimeMS > 0 {
		pol.DailyCPUTimeMSCap = cc.DefaultDailyCPUTimeMS
	}
	if cc.DefaultDailyMemoryMBMin > 0 {
		pol.DailyMemoryMBMinCap = int64(cc.DefaultDailyMemoryMBMin)
	}
	if cc.DefaultMaxJobTimeoutS > 0 {
		pol.MaxJobTimeout = time.Duration(cc.DefaultMaxJobTimeoutS) * time.Second
	}
	if cc.DefaultMaxBgJobTimeoutS > 0 {
		pol.MaxBgJobTimeout = time.Duration(cc.DefaultMaxBgJobTimeoutS) * time.Second
	}
	if cc.DefaultSyncQueueWaitS > 0 {
		pol.SyncQueueWait = time.Duration(cc.DefaultSyncQueueWaitS) * time.Second
	}
	if cc.DefaultBgQueueWaitS > 0 {
		pol.BgQueueWait = time.Duration(cc.DefaultBgQueueWaitS) * time.Second
	}
	if cc.DefaultMaxConcurrentJob > 0 {
		pol.MaxConcurrentJobs = cc.DefaultMaxConcurrentJob
	}
	if cc.DefaultMaxQueuedJobs > 0 {
		pol.MaxQueuedJobs = cc.DefaultMaxQueuedJobs
	}
	if cc.DefaultMaxJobCPUs > 0 {
		pol.MaxJobCPUs = cc.DefaultMaxJobCPUs
	}
	if cc.DefaultMaxJobPIDs > 0 {
		pol.MaxJobPIDs = cc.DefaultMaxJobPIDs
	}
	if v := cc.MaxJobTmpBytes(); v > 0 {
		pol.MaxJobTmpBytes = v
	}
	if v := cc.MaxJobOutputBytes(); v > 0 {
		pol.MaxJobOutputBytes = v
	}
	if cc.DefaultWriteBackFiles > 0 {
		pol.MaxWriteBackFiles = cc.DefaultWriteBackFiles
	}
	if v := cc.MaxWriteBackBytes(); v > 0 {
		pol.MaxWriteBackBytes = v
	}
}

func applyCellSandboxPolicy(pol *shelljobs.TenantPolicy, cell cells.Cell, cc config.CellsConfig) {
	if len(cell.WorkerLabels) > 0 {
		pol.WorkerLabels = append([]string(nil), cell.WorkerLabels...)
	} else {
		pol.WorkerLabels = cc.WorkerLabelsForPlan(cell.Plan)
	}
	if cell.MaxMemoryBytes > 0 {
		pol.MaxMemoryBytes = cell.MaxMemoryBytes
	}
	if cell.MaxTaskMemoryBytes > 0 {
		pol.MaxTaskMemoryBytes = cell.MaxTaskMemoryBytes
	}
	if cell.DailyBandwidthBytesCap > 0 {
		pol.DailyBandwidthBytesCap = cell.DailyBandwidthBytesCap
	}
	if cell.DailyCPUTimeMSCap > 0 {
		pol.DailyCPUTimeMSCap = cell.DailyCPUTimeMSCap
	}
	if cell.DailyMemoryMBMinCap > 0 {
		pol.DailyMemoryMBMinCap = cell.DailyMemoryMBMinCap
	}
	if cell.MaxJobTimeoutS > 0 {
		pol.MaxJobTimeout = time.Duration(cell.MaxJobTimeoutS) * time.Second
	}
	if cell.MaxBgJobTimeoutS > 0 {
		pol.MaxBgJobTimeout = time.Duration(cell.MaxBgJobTimeoutS) * time.Second
	}
	if cell.SyncQueueWaitS > 0 {
		pol.SyncQueueWait = time.Duration(cell.SyncQueueWaitS) * time.Second
	}
	if cell.BgQueueWaitS > 0 {
		pol.BgQueueWait = time.Duration(cell.BgQueueWaitS) * time.Second
	}
	if cell.MaxConcurrentJobs > 0 {
		pol.MaxConcurrentJobs = cell.MaxConcurrentJobs
	}
	if cell.MaxQueuedJobs > 0 {
		pol.MaxQueuedJobs = cell.MaxQueuedJobs
	}
	if cell.MaxJobCPUs > 0 {
		pol.MaxJobCPUs = cell.MaxJobCPUs
	}
	if cell.MaxJobPIDs > 0 {
		pol.MaxJobPIDs = cell.MaxJobPIDs
	}
	if cell.MaxJobTmpBytes > 0 {
		pol.MaxJobTmpBytes = cell.MaxJobTmpBytes
	}
	if cell.MaxJobOutputBytes > 0 {
		pol.MaxJobOutputBytes = cell.MaxJobOutputBytes
	}
	if cell.MaxWriteBackFiles > 0 {
		pol.MaxWriteBackFiles = cell.MaxWriteBackFiles
	}
	if cell.MaxWriteBackBytes > 0 {
		pol.MaxWriteBackBytes = cell.MaxWriteBackBytes
	}
}
