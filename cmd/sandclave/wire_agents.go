package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/accounting"
	"github.com/sandclave/sandclave/internal/core/budget"
	"github.com/sandclave/sandclave/internal/core/caps"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/chatreq"
	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/core/execguard"
	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/memory"
	"github.com/sandclave/sandclave/internal/core/moderation"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/safety"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/shellops"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/core/supervisor"
	"github.com/sandclave/sandclave/internal/core/tenancy"
	"github.com/sandclave/sandclave/internal/core/tools"
	"github.com/sandclave/sandclave/internal/drivers/browser"
	"github.com/sandclave/sandclave/internal/drivers/llm"
	"github.com/sandclave/sandclave/internal/drivers/search"
	"github.com/sandclave/sandclave/internal/scriptpkg"
)

type agentWiring struct {
	cfg               *config.Config
	rtStore           runtime.Store
	cellsStore        *cells.Store
	credStore         *credentials.Store
	filesMgr          *files.Manager
	mediaStore        media.Store
	mediaSvc          *media.Service
	llmMgr            *llm.Manager
	memReg            *memory.Registry
	memMgr            *memory.Manager
	memSurvivors      []string
	skippedBackends   map[string]bool
	tenReg            *tenancy.Registry
	toolReg           *tools.Registry
	luaOverrides      *tools.LuaOverrides
	execGuard         *execguard.Store
	netPolicy         netguard.Policy
	cellEgress        *cellEgressResolver
	promptReg         *session.PromptRegistry
	userQuota         *accounting.Quota
	usageWriter       caps.UsageRecorder
	usageEvents       bool
	openaiRequests    *chatreq.Registry
	shellFront        *shellops.Front
	searchSet         *search.Set
	browserMgr        *browser.Manager
	runtimeHandlers   map[string]session.OpHandler
	agentDayUsage     func(string) func(context.Context) (int64, error)
	profileFor        func(string) (caps.LoopProfile, bool, error)
	profilesFor       func() ([]caps.LoopProfile, error)
	hasCred           func(string, string) bool
	deliverJob        caps.JobDeliverer
	limitEgress       func(session.OpHandler) session.OpHandler
	classifierClients map[string]*moderation.Client
	agentMemories     *[]memory.AgentMemory
	log               *slog.Logger
}

func (w *agentWiring) openModerationClient(cname string, p config.ClassifierProfile, prompt, ledgerAgent string) (*moderation.Client, error) {
	labels := make([]string, 0, len(p.Categories))
	for label := range p.Categories {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	var modPool *budget.Pool
	if p.Budget.TokensPerDay > 0 {
		modPool = budget.NewPool(p.Budget.TokensPerDay)
		modPool.SetUsageSource(w.agentDayUsage(ledgerAgent))
		modPool.StartDailyReset()
	}
	concurrency := p.MaxConcurrency
	if concurrency == 0 {
		concurrency = 8
	}
	return moderation.New(w.llmMgr, moderation.Options{
		Name:           cname,
		Model:          p.Model,
		Prompt:         prompt,
		Labels:         labels,
		MaxTokens:      p.MaxTokens,
		MaxConcurrency: concurrency,
		CacheSize:      p.Cache.Size,
		CacheTTL:       p.CacheTTLD(),
		Pool:           modPool,
		Ledger:         w.usageWriter,
		Events:         w.usageEvents,
		LedgerAgent:    ledgerAgent,
		Log:            w.log,
	})
}

func (w *agentWiring) initClassifiers() error {
	w.classifierClients = map[string]*moderation.Client{}
	for cname, p := range w.cfg.Safety.Classifiers {
		prompt := ""
		if p.Prompt != "" {
			prompt = w.cfg.Prompts[p.Prompt].Content
		}
		client, err := w.openModerationClient(cname, p, prompt, "__moderation_"+cname)
		if err != nil {
			return fmt.Errorf("classifier %s: %w", cname, err)
		}
		w.classifierClients[cname] = client
	}
	return nil
}

// wireHandlers constructs the capability-gated op handler map shared by static
// agents and spawn profile templates.
func (w *agentWiring) wireHandlers(name string, skills, capabilities, creds []string, budgetCfg config.BudgetConfig, agentNet config.NetAgentConfig, amPtr *memory.AgentMemory, kind string) map[string]session.OpHandler {
	resolveNet := func(channel string) netguard.Policy {
		if w.cfg == nil {
			return w.netPolicy
		}
		pol, err := w.cfg.ResolveAgentNetPolicy(agentNet, channel)
		if err != nil {
			w.log.Warn("failed to resolve agent net policy; failing closed", kind, name, "channel", channel, "err", err)
			return netguard.Policy{DenyAll: true}
		}
		return pol
	}
	enforce := w.cfg.Plugins.EnforceCaps() || w.cfg.HostedMode()
	effectiveCaps := capabilitySet(capabilities)
	toolPol := w.cfg.Tools.Policy
	if enforce {
		toolPol = toolPolicyFor(w.cfg.Tools.Policy, effectiveCaps)
	}
	agentSet := w.toolReg.Expose(skills, toolPol, false)
	if enforce {
		agentSet = agentSet.RequireCapabilities(effectiveCaps)
	}
	for _, s := range skills {
		if h := skillHint(s, scriptpkg.Names()); h != "" {
			w.log.Warn("skills entry names a loop, not a tool", kind, name, "skill", s, "hint", h)
		}
	}
	handlers := map[string]session.OpHandler{}
	var withheld []string
	if enforce && !effectiveCaps["scheduler"] {
		for op, h := range gateOps(true, name, effectiveCaps, "scheduler", map[string]session.OpHandler{"scheduler.every": nil, "scheduler.after": nil, "scheduler.cron": nil, "scheduler.cancel": nil}, &withheld) {
			handlers[op] = h
		}
	}

	var bpool *budget.Pool
	if budgetCfg.TokensPerDay > 0 {
		bpool = budget.NewPool(budgetCfg.TokensPerDay)
		if win, err := config.ParseEvery(budgetCfg.Window); err == nil && win > 0 {
			bpool.SetWindow(win)
		} else {
			bpool.SetUsageSource(w.agentDayUsage(name))
			bpool.StartDailyReset()
		}
	}
	llmHandlers := caps.MeteredLLMHandlers(w.llmMgr, w.mediaStore, caps.Metering{
		Pool:              bpool,
		Quota:             w.userQuota,
		Agent:             name,
		Ledger:            w.usageWriter,
		Events:            w.usageEvents,
		Log:               w.log,
		Requests:          w.openaiRequests,
		Media:             w.mediaSvc,
		EstimateCostMicro: w.cfg.Pricing.EstimateCostMicroUSD,
	})
	for k, h := range gateOps(enforce, name, effectiveCaps, "llm.chat", llmHandlers, &withheld) {
		handlers[k] = h
	}
	for k, h := range gateOps(enforce, name, effectiveCaps, "memory", caps.StoreHandlers(amPtr, w.memMgr, w.tenReg), &withheld) {
		handlers[k] = h
	}
	var grantedToolCaps map[string]bool
	if enforce || w.cfg.HostedMode() {
		grantedToolCaps = effectiveCaps
	}
	fileOps := gateOps(enforce, name, effectiveCaps, "files", caps.FileHandlersWithMedia(w.filesMgr, name, w.mediaSvc), &withheld)
	toolWiring := caps.ToolWiring{
		ShellContext: w.shellToolContext,
		Policy:       w.cfg.Tools.Policy,
		DeleteFile:   fileOps["files.delete"],
		LuaOverrides: w.luaOverrides,
		Prompts:      w.promptReg,
		Log:          w.log,
		Guard:        w.execGuard,
		HostedMode:   w.cfg.HostedMode(),
		GrantedCaps:  grantedToolCaps,
		Agent:        name,
	}
	for k, h := range gateOps(enforce, name, effectiveCaps, "tools", caps.ToolHandlers(agentSet, toolWiring), &withheld) {
		handlers[k] = h
	}
	httpPol := resolveNet("http")
	sshPol := resolveNet("ssh")
	sandboxPol := resolveNet("sandbox")
	for k, h := range gateOps(enforce, name, effectiveCaps, "shell.exec", caps.ShellHandlersWithPolicy(w.shellFront, name, w.deliverJob, sandboxPol), &withheld) {
		handlers[k] = h
	}
	for k, h := range gateOps(enforce, name, effectiveCaps, "net.ssh", caps.SSHHandlersWithPolicy(w.shellFront, name, sshPol), &withheld) {
		if k == "ssh.spawn" {
			handlers[k] = w.limitEgress(h)
		} else {
			handlers[k] = h
		}
	}
	httpHandlers := caps.HTTPHandlersWithConfig(caps.HTTPConfig{
		Log:                        w.log,
		Creds:                      w.credStore,
		Policy:                     httpPol,
		Files:                      w.filesMgr,
		Agent:                      name,
		Media:                      w.mediaSvc,
		AllowedCredentials:         append([]string(nil), creds...),
		RequireCredentialAllowlist: enforce,
		DisableOSEnv:               w.cfg.HostedMode(),
	})
	osEnvHandler := map[string]session.OpHandler{"os.env": httpHandlers["os.env"]}
	delete(httpHandlers, "os.env")
	for k, h := range gateOps(enforce, name, effectiveCaps, "net.http", httpHandlers, &withheld) {
		if k == "http.request" {
			handlers[k] = w.limitEgress(h)
		} else {
			handlers[k] = h
		}
	}
	for k, h := range gateOps(enforce, name, effectiveCaps, "os.env", osEnvHandler, &withheld) {
		handlers[k] = h
	}
	for k, h := range gateOps(enforce, name, effectiveCaps, "net.search", caps.SearchHandlers(w.searchSet), &withheld) {
		if k == "search.web" {
			handlers[k] = w.limitEgress(h)
		} else {
			handlers[k] = h
		}
	}
	browserPol := resolveNet("browser")
	for k, h := range gateOps(enforce, name, effectiveCaps, "net.browser", caps.BrowserHandlersWithPolicy(w.browserMgr, w.filesMgr, name, w.mediaSvc, browserPol), &withheld) {
		if k == "browser.open" || k == "browser.goto" {
			handlers[k] = w.limitEgress(h)
		} else {
			handlers[k] = h
		}
	}
	for k, h := range gateOps(enforce, name, effectiveCaps, "net.mail", caps.MailHandlersWithPolicy(w.log, w.credStore, httpPol, creds), &withheld) {
		handlers[k] = w.limitEgress(h)
	}
	for k, h := range fileOps {
		handlers[k] = h
	}
	for k, h := range gateOps(enforce, name, effectiveCaps, "session.state", caps.SessionStateHandlers{Store: w.rtStore}.Handlers(), &withheld) {
		handlers[k] = h
	}
	userHandlers := caps.UserHandlers{
		Profile:       w.profileFor,
		Profiles:      w.profilesFor,
		Ledger:        w.rtStore,
		Quota:         w.userQuota,
		HasCredential: w.hasCred,
	}.Handlers()
	for k, h := range gateOps(enforce, name, effectiveCaps, "users", userHandlers, &withheld) {
		handlers[k] = h
	}
	for k, h := range w.runtimeHandlers {
		handlers[k] = h
	}
	handlers["credential.get"] = caps.CredentialHandlerPolicy(w.credStore, creds, w.cfg.Runtime.Credentials.EngineWideMaintenance(), w.log)
	if len(withheld) > 0 {
		w.log.Warn("capabilities withheld from "+kind, kind, name, "ops", strings.Join(withheld, "; "))
	}
	return handlers
}

func (w *agentWiring) buildAgentDef(name string, a config.Agent) (*supervisor.AgentDef, error) {
	src, watchPath, err := scriptpkg.Resolve(a.Loop)
	if err != nil {
		if h := loopHint(a.Loop, w.toolReg.Names(), scriptpkg.Names()); h != "" {
			return nil, fmt.Errorf("loop %q: %w (hint: %s)", a.Loop, err, h)
		}
		return nil, fmt.Errorf("loop %q: %w", a.Loop, err)
	}
	instrText, instrPrompt, err := resolveInstructions(a.Instructions, w.cfg.Prompts)
	if err != nil {
		return nil, fmt.Errorf("instructions: %w", err)
	}
	instructions := &session.StringBox{}
	instructions.Store(instrText)

	var amPtr *memory.AgentMemory
	mp := w.cfg.ResolveMemoryProfile(a)
	if len(mp.Stores) > 0 {
		profile := map[string]memory.Store{}
		for sname, s := range mp.Stores {
			profile[sname] = memoryFromConfig(s)
		}
		profile, _ = memory.RebindSkipped(profile, w.skippedBackends, w.memSurvivors, w.memReg.Features, w.log)
		am, err := w.memReg.ResolveStoresFor(name, profile)
		if err != nil {
			return nil, fmt.Errorf("memory resolve: %w", err)
		}
		am.Write = mp.Write
		am.Recall = mp.Recall
		am.EmbedModel = mp.EmbedModel
		am.RerankModel = mp.RerankModel
		am.Oversample = mp.Oversample
		*w.agentMemories = append(*w.agentMemories, am)
		amPtr = &am
	}

	if a.Model != "" {
		if _, err := w.llmMgr.Get(a.Model); err != nil {
			return nil, err
		}
	}

	handlers := w.wireHandlers(name, a.Skills, a.Capabilities, a.Credentials, a.Budget, a.Net, amPtr, "agent")
	canContact := stringSet(a.CanContact)
	safeDispatcher, err := resolveSafety(w.cfg, a.Safety, w.classifierClients, name)
	if err != nil {
		return nil, err
	}
	return &supervisor.AgentDef{
		Info: &session.Info{
			Name:               name,
			Model:              a.Model,
			Instructions:       instructions,
			HistoryBudget:      a.HistoryBudget,
			Memory:             amPtr,
			Shell:              shellProfileMap(w.cfg, a.Shell),
			SSH:                sshProfileMap(w.cfg, a.SSH),
			Skills:             a.Skills,
			Capabilities:       a.Capabilities,
			InstructionsPath:   a.Instructions.File,
			InstructionsPrompt: instrPrompt,
			Prompts:            w.promptReg,
			Extras:             a.Extras,
			Credentials:        a.Credentials,
			InheritUser:        a.InheritUser,
		},
		LoopFile:         watchPath,
		LoopSrc:          src,
		InstructionsPath: a.Instructions.File,
		Handlers:         handlers,
		CanContact:       canContact,
		Capabilities:     capabilitySet(a.Capabilities),
		Safety:           safeDispatcher,
		Persistent:       a.Persistent,
	}, nil
}

func (w *agentWiring) buildSpawnTemplates(defs map[string]*supervisor.AgentDef) error {
	for pname, p := range w.cfg.Profiles.Agent {
		tmpl, err := w.buildSpawnTemplate(pname, p)
		if err != nil {
			return err
		}
		defs["__spawn__"+pname] = &supervisor.AgentDef{
			SpawnTemplate: tmpl,
			CanContact:    tmpl.CanContact,
			Capabilities:  tmpl.Capabilities,
			Handlers:      tmpl.Handlers,
		}
		defs["spawn:"+pname] = &supervisor.AgentDef{
			SpawnTemplate: tmpl,
			Info:          tmpl.Memory,
			CanContact:    tmpl.CanContact,
			Capabilities:  tmpl.Capabilities,
			Handlers:      tmpl.Handlers,
			LoopFile:      tmpl.LoopFile,
			LoopSrc:       tmpl.LoopSrc,
		}
	}
	return nil
}

func (w *agentWiring) buildSpawnTemplate(pname string, p config.SpawnProfile) (*supervisor.SpawnTemplate, error) {
	src, watchPath, err := scriptpkg.Resolve(p.Loop)
	if err != nil {
		fields := []any{"profile", pname, "err", err}
		if h := loopHint(p.Loop, w.toolReg.Names(), scriptpkg.Names()); h != "" {
			fields = append(fields, "hint", h)
		}
		w.log.Error("spawn profile loop resolve failed", fields...)
		return nil, err
	}
	instrText, instrPrompt, err := resolveInstructions(p.Instructions, w.cfg.Prompts)
	if err != nil {
		w.log.Error("spawn profile instructions read failed", "profile", pname, "err", err)
		return nil, err
	}
	instructions := &session.StringBox{}
	instructions.Store(instrText)

	var amPtr *memory.AgentMemory
	mp, hasProfile := w.cfg.Profiles.Memory[p.Memory]
	if p.Memory == "conversational" {
		mp, hasProfile = config.DefaultMemoryProfile(), true
	}
	if hasProfile {
		profile := map[string]memory.Store{}
		for sname, s := range mp.Stores {
			profile[sname] = memoryFromConfig(s)
		}
		profile, _ = memory.RebindSkipped(profile, w.skippedBackends, w.memSurvivors, w.memReg.Features, w.log)
		am, err := w.memReg.ResolveStoresFor("spawn:"+pname, profile)
		if err != nil {
			w.log.Error("spawn profile memory resolve failed", "profile", pname, "err", err)
			return nil, err
		}
		am.Write = mp.Write
		am.Recall = mp.Recall
		am.EmbedModel = mp.EmbedModel
		am.RerankModel = mp.RerankModel
		am.Oversample = mp.Oversample
		*w.agentMemories = append(*w.agentMemories, am)
		amPtr = &am
	}

	handlers := w.wireHandlers(pname, p.Skills, p.Capabilities, p.Credentials, p.Budget, p.Net, amPtr, "profile")
	profileCaps := capabilitySet(p.Capabilities)
	safeDispatcher, err := resolveSafety(w.cfg, p.Safety, w.classifierClients, pname)
	if err != nil {
		w.log.Error("spawn profile safety resolution failed", "profile", pname, "err", err)
		return nil, err
	}
	historyBudget := p.HistoryBudget
	if historyBudget <= 0 {
		historyBudget = 6000
	}
	return &supervisor.SpawnTemplate{
		Name:          pname,
		LoopFile:      watchPath,
		LoopSrc:       src,
		Model:         p.Model,
		Instructions:  p.Instructions.File,
		Shell:         shellProfileMap(w.cfg, p.Shell),
		SSH:           sshProfileMap(w.cfg, p.SSH),
		CanContact:    stringSet(p.CanContact),
		Capabilities:  profileCaps,
		Skills:        p.Skills,
		Handlers:      handlers,
		Safety:        safeDispatcher,
		InheritSafety: p.Safety == "",
		Memory: &session.Info{
			Name:               "spawn:" + pname,
			Model:              p.Model,
			Instructions:       instructions,
			HistoryBudget:      historyBudget,
			Memory:             amPtr,
			Skills:             p.Skills,
			Capabilities:       p.Capabilities,
			InstructionsPath:   p.Instructions.File,
			InstructionsPrompt: instrPrompt,
			Prompts:            w.promptReg,
			Extras:             p.Extras,
			Credentials:        p.Credentials,
			InheritUser:        p.InheritUser,
		},
	}, nil
}

func (w *agentWiring) buildCellAgentDef(bctx context.Context, cellID, name string, a config.Agent, loopSrc, instrSrc string) (*supervisor.AgentDef, error) {
	return w.buildCellAgentDefBundle(bctx, cellID, name, a, loopSrc, nil, "", instrSrc)
}

func (w *agentWiring) buildCellAgentDefBundle(bctx context.Context, cellID, name string, a config.Agent, loopSrc string, loopFiles map[string]string, loopEntry, instrSrc string) (*supervisor.AgentDef, error) {
	qname := cells.Qualify(cellID, name)
	instructions := &session.StringBox{}
	if a.Instructions.Prompt != "" {
		return nil, fmt.Errorf("host prompts are unavailable in cells")
	}
	instructions.Store(instrSrc)
	// Model resolution: cell-owned models qualify as cell:<id>/<name>;
	// platform models must be allow-listed in runtime.cells.shared_models.
	resolveModel := func(ctx context.Context, ref string) (string, error) {
		if ref == "" {
			return "", nil
		}
		if w.cellsStore != nil {
			if _, err := w.cellsStore.GetModel(ctx, cellID, ref); err == nil {
				return cells.Qualify(cellID, ref), nil
			}
		}
		if slices.Contains(w.cfg.Runtime.Cells.SharedModels, ref) {
			return ref, nil
		}
		if _, err := w.llmMgr.Get(ref); err == nil {
			return "", fmt.Errorf("unshared platform model %q", ref)
		}
		return "", fmt.Errorf("unknown model %q", ref)
	}
	resolveCellModelRef := func(ref string) (string, error) { return resolveModel(bctx, ref) }
	resolvedModel, err := resolveCellModelRef(a.Model)
	if err != nil {
		return nil, fmt.Errorf("agent %q references %w", name, err)
	}

	// Memory resolution: cell memory profiles run strictly on main_db with
	// per-qualified-agent isolation (no cross-cell pools or custom backends).
	var amPtr *memory.AgentMemory
	mp := config.DefaultMemoryProfile()
	if a.Memory.IsInline {
		mp = a.Memory.Inline
	} else if a.Memory.Profile != "" && a.Memory.Profile != "conversational" && w.cellsStore != nil {
		if profiles, err := w.cellsStore.ListMemoryProfiles(bctx, cellID); err == nil {
			foundProfile := false
			for _, p := range profiles {
				if p.Name != a.Memory.Profile {
					continue
				}
				var draft studio.MemoryProfileDraft
				_ = cells.DecodeJSONConfig(p.ConfigJSON, &draft)
				stores := map[string]config.Store{}
				for _, s := range draft.Stores {
					stores[s.Name] = config.Store{
						Backend:   "main_db",
						Table:     s.Table,
						Retention: s.Retention,
						Window:    s.Window,
						Requires:  s.Requires,
						Scope:     s.Scope,
					}
				}
				mp = config.MemoryProfile{
					Stores:      stores,
					Write:       draft.Write,
					Recall:      draft.Recall,
					EmbedModel:  draft.EmbedModel,
					RerankModel: draft.RerankModel,
					Oversample:  draft.Oversample,
				}
				foundProfile = true
				break
			}
			if !foundProfile {
				return nil, fmt.Errorf("unknown memory profile %q", a.Memory.Profile)
			}
		}
	}
	if len(mp.Stores) > 0 {
		profile := map[string]memory.Store{}
		for sname, s := range mp.Stores {
			st := memoryFromConfig(s)
			st.Backend = "main_db"
			st.Pool = ""
			profile[sname] = st
		}
		am, err := w.memReg.ResolveStoresFor(qname, profile)
		if err != nil {
			return nil, fmt.Errorf("memory resolve: %w", err)
		}
		am.Write = mp.Write
		am.Recall = mp.Recall
		if mp.EmbedModel != "" {
			em, err := resolveCellModelRef(mp.EmbedModel)
			if err != nil {
				return nil, fmt.Errorf("memory embed_model: %w", err)
			}
			am.EmbedModel = em
		}
		if mp.RerankModel != "" {
			rm, err := resolveCellModelRef(mp.RerankModel)
			if err != nil {
				return nil, fmt.Errorf("memory rerank_model: %w", err)
			}
			am.RerankModel = rm
		}
		am.Oversample = mp.Oversample
		amPtr = &am
	}

	cellSandboxEnabled := w.cfg != nil && w.cfg.Runtime.Cells.CellSandboxEnabled(w.cfg.Runtime.Sandbox.ProviderName()) && w.shellFront != nil
	var cellShellMap map[string]any
	if cellSandboxEnabled && (slices.Contains(a.Capabilities, "shell.exec") || strings.TrimSpace(a.Shell) != "") {
		shellName := strings.TrimSpace(a.Shell)
		if shellName == "" {
			shellName = strings.TrimSpace(w.cfg.Runtime.Cells.DefaultShellProfile)
		}
		if shellName != "" {
			if !w.cfg.Runtime.Cells.HasSharedShellProfile(shellName) {
				return nil, fmt.Errorf("agent %q references unshared shell profile %q", name, shellName)
			}
			cellShellMap = shellProfileMap(w.cfg, shellName)
		}
	}

	// Strip host-only capabilities in virtual cell mode.
	effectiveCaps := capabilitySet(a.Capabilities)
	for capName := range effectiveCaps {
		if !config.CellCapabilityAllowed(capName, cellSandboxEnabled) {
			delete(effectiveCaps, capName)
		}
	}
	agentSet := tools.NewRegistry().Expose(a.Skills, toolPolicyFor(w.cfg.Tools.Policy, effectiveCaps), false).
		RequireCapabilities(effectiveCaps)

	handlers := map[string]session.OpHandler{}
	enforce := true
	var withheld []string
	if enforce && !effectiveCaps["scheduler"] {
		for op, h := range gateOps(true, qname, effectiveCaps, "scheduler", map[string]session.OpHandler{"scheduler.every": nil, "scheduler.after": nil, "scheduler.cron": nil, "scheduler.cancel": nil}, &withheld) {
			handlers[op] = h
		}
	}

	llmHandlers := caps.MeteredLLMHandlers(w.llmMgr, w.mediaStore, caps.Metering{
		ResolveModel: func(ctx context.Context, ref string) (string, error) {
			if cid, local, qualified := cells.ParseQualified(ref); qualified {
				if cid != cellID || !cells.ValidResourceName(local) {
					return "", fmt.Errorf("model unavailable")
				}
				ref = local
			}
			if ref == "" {
				return "", fmt.Errorf("missing model")
			}
			return resolveModel(ctx, ref)
		},
		Quota:             w.userQuota,
		Agent:             qname,
		Ledger:            w.usageWriter,
		Events:            w.usageEvents,
		Log:               w.log,
		Requests:          w.openaiRequests,
		Media:             w.mediaSvc,
		EstimateCostMicro: w.cfg.Pricing.EstimateCostMicroUSD,
	})
	for k, h := range gateOps(enforce, qname, effectiveCaps, "llm.chat", llmHandlers, &withheld) {
		handlers[k] = h
	}
	for k, h := range gateOps(enforce, qname, effectiveCaps, "memory", caps.StoreHandlers(amPtr, w.memMgr, nil), &withheld) {
		handlers[k] = h
	}
	fileOps := gateOps(enforce, qname, effectiveCaps, "files", caps.FileHandlersWithMedia(w.filesMgr, qname, w.mediaSvc), &withheld)
	cellToolWiring := caps.ToolWiring{
		ShellContext: w.shellToolContext,
		Policy:       w.cfg.Tools.Policy,
		DeleteFile:   fileOps["files.delete"],
		LuaOverrides: nil,
		Prompts:      nil,
		Log:          w.log,
		Guard:        w.execGuard,
		HostedMode:   true,
		GrantedCaps:  effectiveCaps,
		Agent:        qname,
	}
	for k, h := range gateOps(enforce, qname, effectiveCaps, "tools", caps.ToolHandlers(agentSet, cellToolWiring), &withheld) {
		handlers[k] = h
	}
	cellHTTPPol := w.netPolicy.ForcePublicOnly()
	if w.cfg != nil {
		var (
			baseHTTP netguard.Policy
			berr     error
		)
		if w.cellEgress != nil {
			baseHTTP = w.cellEgress.PolicyForCell(bctx, cellID, "http", true)
		} else {
			baseHTTP, berr = w.cfg.ChannelNetPolicy("http")
			baseHTTP = baseHTTP.ForcePublicOnly()
		}
		if berr == nil {
			if strings.TrimSpace(a.Net.Profile) != "" || (a.Net.IsInline && a.Net.Inline.Egress != nil && !a.Net.Inline.Egress.IsZero()) {
				w.log.Warn("virtual cell agent attempted restricted net profile or egress override; failing closed",
					"cell", cellID, "agent", name)
				cellHTTPPol = netguard.Policy{DenyAll: true}
			} else if pol, err := w.cfg.ResolveAgentNetPolicy(a.Net, "http"); err != nil {
				cellHTTPPol = netguard.Policy{DenyAll: true}
			} else {
				cellHTTPPol = baseHTTP.Narrow(pol).ForcePublicOnly()
				cellHTTPPol.Egress = baseHTTP.Egress.Clone()
				cellHTTPPol.EgressDirect = false
				cellHTTPPol.EgressOverride = baseHTTP.EgressOverride
			}
		} else {
			cellHTTPPol = netguard.Policy{DenyAll: true}
		}
	}
	cellCredBucket := cells.CredBucket(cellID)
	cellHTTPHandlers := caps.HTTPHandlersWithConfig(caps.HTTPConfig{
		Log:                        w.log,
		Creds:                      w.credStore,
		Policy:                     cellHTTPPol,
		Files:                      w.filesMgr,
		Agent:                      qname,
		Media:                      w.mediaSvc,
		DisableOSEnv:               true,
		AuthBucket:                 cellCredBucket,
		AllowedCredentials:         append([]string(nil), a.Credentials...),
		RequireCredentialAllowlist: true,
	})
	for k, h := range gateOps(enforce, qname, effectiveCaps, "net.http", cellHTTPHandlers, &withheld) {
		if k == "http.request" {
			handlers[k] = w.limitEgress(h)
		} else {
			handlers[k] = h
		}
	}
	if cellSandboxEnabled {
		cellSandboxPol := w.netPolicy.ForcePublicOnly()
		if w.cfg != nil {
			var (
				baseSBX netguard.Policy
				berr    error
			)
			if w.cellEgress != nil {
				baseSBX = w.cellEgress.PolicyForCell(bctx, cellID, "sandbox", true)
			} else {
				baseSBX, berr = w.cfg.ChannelNetPolicy("sandbox")
				baseSBX = baseSBX.ForcePublicOnly()
			}
			if berr == nil {
				if strings.TrimSpace(a.Net.Profile) != "" || (a.Net.IsInline && a.Net.Inline.Egress != nil && !a.Net.Inline.Egress.IsZero()) {
					cellSandboxPol = netguard.Policy{DenyAll: true}
				} else if pol, err := w.cfg.ResolveAgentNetPolicy(a.Net, "sandbox"); err != nil {
					cellSandboxPol = netguard.Policy{DenyAll: true}
				} else {
					cellSandboxPol = baseSBX.Narrow(pol).ForcePublicOnly()
					cellSandboxPol.Egress = baseSBX.Egress.Clone()
					cellSandboxPol.EgressDirect = false
					cellSandboxPol.EgressOverride = baseSBX.EgressOverride
				}
			} else {
				cellSandboxPol = netguard.Policy{DenyAll: true}
			}
		}
		for k, h := range gateOps(enforce, qname, effectiveCaps, "shell.exec", caps.ShellHandlersWithPolicy(w.shellFront, qname, w.deliverJob, cellSandboxPol), &withheld) {
			handlers[k] = h
		}
	}
	for k, h := range fileOps {
		handlers[k] = h
	}
	for k, h := range gateOps(enforce, qname, effectiveCaps, "session.state", caps.SessionStateHandlers{Store: w.rtStore}.Handlers(), &withheld) {
		handlers[k] = h
	}
	for k, h := range w.runtimeHandlers {
		if k == "channel.push" || k == "runtime.triggers" {
			continue
		}
		handlers[k] = h
	}
	allowCred := map[string]bool{}
	for _, cn := range a.Credentials {
		allowCred[cn] = true
	}
	handlers["credential.get"] = func(cctx context.Context, op session.Op) (string, bool) {
		if op.CredName == "" || !allowCred[op.CredName] {
			b, _ := json.Marshal(fmt.Sprintf("credential.get %q denied in cell", op.CredName))
			return string(b), false
		}
		if w.credStore == nil {
			b, _ := json.Marshal("credentials are not enabled")
			return string(b), false
		}
		sec, found, err := w.credStore.Get(cctx, cellCredBucket, op.CredName)
		if err != nil || !found {
			b, _ := json.Marshal(fmt.Sprintf("credential %q not found", op.CredName))
			return string(b), false
		}
		b, _ := json.Marshal(map[string]any{"ok": true, "name": op.CredName, "value": sec.Value})
		return string(b), true
	}

	canContact := map[string]bool{}
	for _, t := range a.CanContact {
		canContact[cells.Qualify(cellID, t)] = true
	}

	safeDispatcher := safety.New(safety.None)
	if a.Safety == "" || a.Safety == "default" {
		safeDispatcher = safety.New(safety.DefaultProfile())
	} else if a.Safety != "none" && w.cellsStore != nil {
		recs, err := w.cellsStore.ListSafety(bctx, cellID)
		if err != nil {
			return nil, err
		}
		var prof *studio.SafetyProfileDraft
		classifiers := map[string]studio.ClassifierDraft{}
		sfilters := map[string]studio.ScriptFilterDraft{}
		for _, rec := range recs {
			switch rec.Kind {
			case "profile":
				if rec.Name == a.Safety {
					var d studio.SafetyProfileDraft
					_ = cells.DecodeJSONConfig(rec.ConfigJSON, &d)
					prof = &d
				}
			case "classifier":
				var d studio.ClassifierDraft
				_ = cells.DecodeJSONConfig(rec.ConfigJSON, &d)
				classifiers[rec.Name] = d
			case "script_filter":
				var d studio.ScriptFilterDraft
				_ = cells.DecodeJSONConfig(rec.ConfigJSON, &d)
				sfilters[rec.Name] = d
			}
		}
		if prof == nil {
			return nil, fmt.Errorf("safety profile %q is not configured in cell", a.Safety)
		}
		filters := make([]safety.Filter, 0, len(prof.Filters))
		for _, fname := range prof.Filters {
			if cname, ok := strings.CutPrefix(fname, "classifier:"); ok {
				d, ok := classifiers[cname]
				if !ok {
					return nil, fmt.Errorf("safety profile %q references missing classifier %q", a.Safety, cname)
				}
				clsModel, err := resolveCellModelRef(d.Model)
				if err != nil {
					return nil, fmt.Errorf("safety classifier %q: %w", cname, err)
				}
				prompt := ""
				if d.Prompt != "" {
					return nil, fmt.Errorf("host prompts are unavailable in cells")
				}
				cp := config.ClassifierProfile{
					Model:          clsModel,
					Prompt:         d.Prompt,
					Mode:           d.Mode,
					Directions:     d.Directions,
					Sources:        d.Sources,
					Threshold:      d.Threshold,
					Categories:     d.Categories,
					Timeout:        d.Timeout,
					OnError:        d.OnError,
					OnSaturated:    d.OnSaturated,
					OnBudget:       d.OnBudget,
					MaxTokens:      d.MaxTokens,
					MaxInputChars:  d.MaxInputChars,
					MaxConcurrency: d.MaxConcurrency,
					Cache:          config.ClassifierCache{Size: d.Cache.Size, TTL: d.Cache.TTL},
					Budget:         config.ClassifierBudget{TokensPerDay: d.Budget.TokensPerDay},
					Refusal:        d.Refusal,
					Fallback:       d.Fallback,
				}
				client, cerr := w.openModerationClient(cname, cp, prompt, "__moderation_"+cells.Qualify(cellID, cname))
				if cerr != nil {
					return nil, fmt.Errorf("safety classifier %q: %w", cname, cerr)
				}
				filters = append(filters, safety.NewClassifierFilter(classifierOptions(cname, cp, client, qname)))
				continue
			}
			if sname, ok := strings.CutPrefix(fname, "script:"); ok {
				d, ok := sfilters[sname]
				if !ok {
					return nil, fmt.Errorf("safety profile %q references missing script filter %q", a.Safety, sname)
				}
				sf, serr := safety.NewScriptFilter(scriptFilterOptions(sname, config.ScriptFilterProfile{
					Source: d.Source, Directions: d.Directions, Sources: d.Sources,
					Timeout: d.Timeout, InstrBudget: d.InstrBudget, OnError: d.OnError,
					Refusal: d.Refusal, Fallback: d.Fallback,
				}))
				if serr != nil {
					return nil, serr
				}
				filters = append(filters, sf)
				continue
			}
			f, ok := safety.Builtin(fname)
			if !ok {
				return nil, fmt.Errorf("safety profile %q references unknown filter %q", a.Safety, fname)
			}
			filters = append(filters, f)
		}
		safeDispatcher = safety.New(&safety.Profile{Name: a.Safety, Filters: filters})
	}

	pkgMap := map[string]map[string]string{}
	if w.cellsStore != nil {
		if pfiles, perr := w.cellsStore.ListPluginFiles(bctx, cellID); perr == nil {
			for _, pf := range pfiles {
				if pkgMap[pf.Pkg] == nil {
					pkgMap[pf.Pkg] = map[string]string{}
				}
				pkgMap[pf.Pkg][pf.FilePath] = pf.Content
			}
		}
	}
	var expandedLoop string
	if len(loopFiles) > 0 {
		expandedLoop, err = scriptpkg.ResolveVirtualBundle(loopFiles, loopEntry, nil, pkgMap)
	} else {
		expandedLoop, err = scriptpkg.ResolveVirtualSource(name+".ts", loopSrc, pkgMap)
	}
	if err != nil {
		return nil, fmt.Errorf("loop: %w", err)
	}

	cellCfgAgent := a
	cellCfgAgent.Model = resolvedModel
	return &supervisor.AgentDef{
		Info: &session.Info{
			Name:               qname,
			Model:              resolvedModel,
			Instructions:       instructions,
			HistoryBudget:      a.HistoryBudget,
			Memory:             amPtr,
			Shell:              cellShellMap,
			Skills:             a.Skills,
			Capabilities:       sortedKeys(effectiveCaps),
			InstructionsPrompt: a.Instructions.Prompt,
			Prompts:            nil,
			Extras:             a.Extras,
			Credentials:        a.Credentials,
			InheritUser:        a.InheritUser,
		},
		LoopSrc:      expandedLoop,
		Handlers:     handlers,
		CanContact:   canContact,
		Capabilities: effectiveCaps,
		Safety:       safeDispatcher,
		Persistent:   a.Persistent,
	}, nil
}

func (w *agentWiring) buildCellSpawnTemplate(bctx context.Context, cellID, name string, p config.SpawnProfile, loopSrc string, loopFiles map[string]string, loopEntry, instrSrc string) (*supervisor.SpawnTemplate, error) {
	a := studio.SpawnProfileToAgent(p)
	def, err := w.buildCellAgentDefBundle(bctx, cellID, name, a, loopSrc, loopFiles, loopEntry, instrSrc)
	if err != nil {
		return nil, err
	}
	memInfo := *def.Info
	memInfo.Name = "cell:" + cellID + "/spawn:" + name
	return &supervisor.SpawnTemplate{
		Name:          cells.Qualify(cellID, name),
		LoopSrc:       def.LoopSrc,
		Model:         memInfo.Model,
		Shell:         memInfo.Shell,
		CanContact:    def.CanContact,
		Capabilities:  def.Capabilities,
		Skills:        memInfo.Skills,
		Handlers:      def.Handlers,
		Safety:        def.Safety,
		InheritSafety: p.Safety == "",
		Memory:        &memInfo,
	}, nil
}
