package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/execguard"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/core/supervisor"
	"github.com/sandclave/sandclave/internal/drivers/llm"
	"github.com/sandclave/sandclave/internal/drivers/telegram"
	"github.com/sandclave/sandclave/internal/looptest"
	"github.com/sandclave/sandclave/internal/scriptpkg"
)

func (u *UI) isSharedCellModel(name string) bool {
	for _, m := range u.deps.CellsCfg.SharedModels {
		if m == name {
			return true
		}
	}
	return false
}

func (u *UI) cellBrokerReady(w http.ResponseWriter) (*studio.Broker, bool) {
	if u.deps.Studio == nil {
		writeErr(w, http.StatusServiceUnavailable, "the studio broker is not enabled on this instance")
		return nil, false
	}
	return u.deps.Studio, true
}

func (u *UI) cellSandboxEnabled() bool {
	if len(u.deps.CellsCfg.SharedShellProfiles) == 0 {
		return false
	}
	if u.deps.Cfg == nil {
		return true
	}
	return config.IsIsolatedSandboxProvider(u.deps.Cfg.Runtime.Sandbox.ProviderName())
}

func (u *UI) buildCellValidationConfig(ctx context.Context, cellID string) *config.Config {
	base := &config.Config{
		Models:       map[string]config.Model{},
		Agents:       map[string]config.Agent{},
		Prompts:      map[string]config.Prompt{},
		Environments: map[string]config.Environment{},
		Memory: config.Memory{
			Backends: map[string]config.Backend{
				"main_db": {Provider: "postgres", Config: map[string]any{"url": "postgres://cell/db"}},
			},
		},
		Safety: config.SafetyConfig{
			Classifiers:   map[string]config.ClassifierProfile{},
			ScriptFilters: map[string]config.ScriptFilterProfile{},
		},
		Profiles: config.Profiles{
			Safety: map[string]config.SafetyProfile{},
			Memory: map[string]config.MemoryProfile{},
			Shell:  map[string]config.ShellProfile{},
			SSH:    map[string]config.SSHProfile{},
			Agent:  map[string]config.SpawnProfile{},
		},
	}
	for _, name := range u.deps.CellsCfg.SharedModels {
		if u.deps.Models != nil {
			if m, err := u.deps.Models.Get(name); err == nil {
				base.Models[name] = m
				continue
			}
		}
		base.Models[name] = config.Model{Provider: "openai", Model: name}
	}
	if u.cellSandboxEnabled() {
		for _, rawName := range u.deps.CellsCfg.SharedShellProfiles {
			name := strings.TrimSpace(rawName)
			if name == "" {
				continue
			}
			if u.deps.Cfg != nil && u.deps.Cfg.Profiles.Shell != nil {
				if sp, ok := u.deps.Cfg.Profiles.Shell[name]; ok {
					base.Profiles.Shell[name] = sp
					if sp.Environment != "" && u.deps.Cfg.Environments != nil {
						if env, ok := u.deps.Cfg.Environments[sp.Environment]; ok {
							base.Environments[sp.Environment] = env
						}
					}
					continue
				}
			}
			base.Profiles.Shell[name] = config.ShellProfile{Provider: "sandbox", Environment: "default"}
			base.Environments["default"] = config.Environment{Image: "alpine@sha256:0000000000000000000000000000000000000000000000000000000000000000"}
		}
	}
	if u.deps.Cells != nil {
		if ms, err := u.deps.Cells.ListModels(ctx, cellID); err == nil {
			for _, rec := range ms {
				var m config.Model
				_ = cells.DecodeJSONConfig(rec.ConfigJSON, &m)
				base.Models[rec.Name] = m
			}
		}
		if ags, err := u.deps.Cells.ListAgents(ctx, cellID); err == nil {
			for _, rec := range ags {
				var a config.Agent
				_ = yaml.Unmarshal([]byte(rec.AgentYAML), &a)
				base.Agents[rec.Name] = a
			}
		}
		if sfs, err := u.deps.Cells.ListSafety(ctx, cellID); err == nil {
			for _, rec := range sfs {
				switch rec.Kind {
				case "profile":
					var d studio.SafetyProfileDraft
					_ = cells.DecodeJSONConfig(rec.ConfigJSON, &d)
					base.Profiles.Safety[rec.Name] = config.SafetyProfile{Filters: d.Filters}
				case "classifier":
					var d studio.ClassifierDraft
					_ = cells.DecodeJSONConfig(rec.ConfigJSON, &d)
					base.Safety.Classifiers[rec.Name] = config.ClassifierProfile{
						Model:          d.Model,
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
				case "script_filter":
					var d studio.ScriptFilterDraft
					_ = cells.DecodeJSONConfig(rec.ConfigJSON, &d)
					base.Safety.ScriptFilters[rec.Name] = config.ScriptFilterProfile{
						Source:      d.Source,
						Directions:  d.Directions,
						Sources:     d.Sources,
						Timeout:     d.Timeout,
						InstrBudget: d.InstrBudget,
						OnError:     d.OnError,
						Refusal:     d.Refusal,
						Fallback:    d.Fallback,
					}
				}
			}
		}
		if mps, err := u.deps.Cells.ListMemoryProfiles(ctx, cellID); err == nil {
			for _, rec := range mps {
				var d studio.MemoryProfileDraft
				_ = cells.DecodeJSONConfig(rec.ConfigJSON, &d)
				stores := map[string]config.Store{}
				for _, s := range d.Stores {
					stores[s.Name] = config.Store{
						Backend:   "main_db",
						Table:     s.Table,
						Retention: s.Retention,
						Window:    s.Window,
						Requires:  s.Requires,
						Scope:     s.Scope,
					}
				}
				base.Profiles.Memory[rec.Name] = config.MemoryProfile{
					Stores:      stores,
					Write:       d.Write,
					Recall:      d.Recall,
					EmbedModel:  d.EmbedModel,
					RerankModel: d.RerankModel,
					Oversample:  d.Oversample,
				}
			}
		}
		if agRecs, err := u.deps.Cells.ListAgents(ctx, cellID); err == nil {
			for _, rec := range agRecs {
				var a config.Agent
				if yaml.Unmarshal([]byte(rec.AgentYAML), &a) != nil {
					continue
				}
				if rec.Spawn {
					if sp, err := studio.AgentToSpawnProfile(rec.Name, a); err == nil {
						base.Profiles.Agent[rec.Name] = sp
					}
				} else {
					base.Agents[rec.Name] = a
				}
			}
		}
	}
	return base
}

func (u *UI) handleCellState(w http.ResponseWriter, r *http.Request, cellID string) {
	cell, ok := u.requireActiveCell(w, r.Context(), cellID)
	if !ok {
		return
	}
	d := u.deps
	liveByAgent := map[string]int{}
	var sessions []map[string]any
	active, idle := 0, 0
	if d.Snapshot != nil {
		rows, _, _ := d.Snapshot()
		for _, row := range rows {
			if !cells.IsCellQualified(row.Agent, cellID) {
				continue
			}
			stripped := cells.StripPrefix(row.Agent, cellID)
			liveByAgent[stripped]++
			if row.Busy {
				active++
			} else {
				idle++
			}
			sessions = append(sessions, map[string]any{
				"session_id": row.SessionID,
				"agent":      stripped,
				"parent_id":  row.ParentID,
				"busy":       row.Busy,
			})
		}
	}
	if sessions == nil {
		sessions = []map[string]any{}
	}

	agentRecs, err := d.Cells.ListAgents(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	agents := make([]map[string]any, 0, len(agentRecs))
	for _, rec := range agentRecs {
		var a config.Agent
		_ = yaml.Unmarshal([]byte(rec.AgentYAML), &a)
		agents = append(agents, map[string]any{
			"name":       rec.Name,
			"model":      a.Model,
			"loop":       "inline",
			"persistent": a.Persistent,
		})
	}

	chanRecs, err := d.Cells.ListChannels(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	channels := make([]map[string]any, 0, len(chanRecs))
	tgPrefix := d.CellsCfg.WebhookPrefix()
	cellPrefix := d.CellsCfg.ChannelPrefix()
	for i, rec := range chanRecs {
		path := ""
		mediaEnabled := false
		botUsername := ""
		src := rec.Source
		if src == "" {
			src = cells.ChannelSourceBYO
		}
		if cells.IsLegacyTelegramChannel(rec) {
			if rec.WebhookPathKey != "" {
				path = tgPrefix + rec.WebhookPathKey
			}
			var cfg telegram.ManagedBotConfig
			_ = cells.DecodeJSONConfig(rec.ConfigJSON, &cfg)
			mediaEnabled = len(cfg.MediaAllow) > 0 || cfg.MediaMaxBytes > 0
			botUsername = cfg.BotUsername
		} else {
			if rec.WebhookPathKey != "" {
				path = cellPrefix + rec.WebhookPathKey + "/"
			}
			sc, _ := cells.DecodeStoredChannelConfig(rec)
			mediaEnabled = len(sc.Config.Media.Allow) > 0 || sc.Config.Media.MaxBytes > 0
		}
		channels = append(channels, map[string]any{
			"name":          rec.Name,
			"type":          rec.Type,
			"agent":         rec.Agent,
			"path":          path,
			"media_enabled": mediaEnabled,
			"index":         i,
			"source":        src,
			"bot_username":  botUsername,
		})
	}

	var mgrUser string
	mgrEnabled := u.deps.TelegramManager != nil
	if mgrEnabled {
		mgrUser = u.deps.TelegramManager.BotUsername(r.Context())
	}

	topology := d.Topology
	if topology == "" {
		topology = "single"
	}
	storageUsed := u.tenantStorageBytes(r.Context(), cells.TenantID(cellID))
	storageMax := u.effectiveCellStorageCap(cell)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"version":             d.Version,
		"started_at":          d.StartedAt.Unix(),
		"uptime_s":            int64(time.Since(d.StartedAt).Seconds()),
		"config_path":         "virtual-cell://" + cellID,
		"config_epoch":        "",
		"config_store":        "cell",
		"can_restart":         false,
		"can_import_agent":    d.Agents != nil && (d.BuildCellAgentBundle != nil || d.BuildCellAgent != nil),
		"instance":            d.Instance,
		"region":              d.Region,
		"topology":            topology,
		"zone":                d.Zone,
		"instances":           []any{},
		"agents":              agents,
		"channels":            channels,
		"sessions":            sessions,
		"sessions_active":     active,
		"sessions_idle":       idle,
		"credentials_enabled": d.Creds != nil,
		"storage": map[string]any{
			"used_bytes": storageUsed,
			"max_bytes":  storageMax,
			"scope":      "cell",
		},
		"cell": map[string]any{
			"id":     cell.ID,
			"mode":   "virtual",
			"status": cell.Status,
			"plan":   cell.Plan,
			"limits": map[string]any{
				"max_agents":                cell.MaxAgents,
				"max_channels":              cell.MaxChannels,
				"max_sessions":              cell.MaxSessions,
				"daily_micro_usd_cap":       cell.DailyMicroUSDCap,
				"daily_tokens_cap":          cell.DailyTokensCap,
				"max_memory_bytes":          cell.MaxMemoryBytes,
				"max_task_memory_bytes":     cell.MaxTaskMemoryBytes,
				"max_storage_bytes":         storageMax,
				"daily_bandwidth_bytes_cap": cell.DailyBandwidthBytesCap,
				"daily_cpu_time_ms_cap":     cell.DailyCPUTimeMSCap,
				"daily_memory_mb_min_cap":   cell.DailyMemoryMBMinCap,
			},
			"usage": map[string]any{
				"storage_bytes": storageUsed,
			},
			"telegram_managed": map[string]any{
				"enabled":              mgrEnabled,
				"manager_bot_username": mgrUser,
				"linked_user":          cell.TelegramUserID > 0,
			},
			"hidden_screens": []string{"config", "logs", "workers", "users", "tenancy"},
		},
	})
}

func (u *UI) handleCellStudioCatalog(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	if u.deps.StudioCatalog == nil {
		writeErr(w, http.StatusServiceUnavailable, "the studio catalog is not wired on this instance")
		return
	}
	baseCat := u.deps.StudioCatalog()

	modelSet := map[string]bool{}
	for _, sm := range u.deps.CellsCfg.SharedModels {
		modelSet[sm] = true
	}
	if ms, err := u.deps.Cells.ListModels(r.Context(), cellID); err == nil {
		for _, m := range ms {
			modelSet[m.Name] = true
		}
	}
	models := make([]string, 0, len(modelSet))
	for m := range modelSet {
		models = append(models, m)
	}
	sort.Strings(models)

	safety := []string{"default", "none"}
	if sfs, err := u.deps.Cells.ListSafety(r.Context(), cellID); err == nil {
		for _, sf := range sfs {
			if sf.Kind == "profile" && sf.Name != "default" && sf.Name != "none" {
				safety = append(safety, sf.Name)
			}
		}
	}
	memory := []string{"conversational"}
	if mps, err := u.deps.Cells.ListMemoryProfiles(r.Context(), cellID); err == nil {
		for _, mp := range mps {
			if mp.Name != "conversational" {
				memory = append(memory, mp.Name)
			}
		}
	}
	pkgSet := map[string]bool{}
	if pfs, err := u.deps.Cells.ListPluginFiles(r.Context(), cellID); err == nil {
		for _, pf := range pfs {
			pkgSet[pf.Pkg] = true
		}
	}
	pkgs := make([]string, 0, len(pkgSet))
	for p := range pkgSet {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)

	cellSandbox := u.cellSandboxEnabled()
	var safeTools []string
	for _, tool := range baseCat.Tools {
		if !strings.HasPrefix(tool, "builtin:") {
			continue
		}
		safeTools = append(safeTools, tool)
	}
	allowed := (&config.Config{}).AllowedCapabilitySet()
	var safeCaps []string
	for _, capName := range baseCat.Capabilities {
		if !allowed[capName] || !config.CellCapabilityAllowed(capName, cellSandbox) {
			continue
		}
		safeCaps = append(safeCaps, capName)
	}
	var cellDefaultCaps []string
	for _, capName := range config.DefaultCapabilities {
		if config.CellCapabilityAllowed(capName, cellSandbox) {
			cellDefaultCaps = append(cellDefaultCaps, capName)
		}
	}

	cat := studio.NewCatalog(models, safeTools, safety, memory, nil, cellDefaultCaps)
	cat.Capabilities = safeCaps

	if cellSandbox {
		shellProfs := make([]string, 0, len(u.deps.CellsCfg.SharedShellProfiles))
		for _, sp := range u.deps.CellsCfg.SharedShellProfiles {
			if s := strings.TrimSpace(sp); s != "" {
				shellProfs = append(shellProfs, s)
			}
		}
		sort.Strings(shellProfs)
		cat.ShellProfiles = shellProfs
	}
	cat.Packages = pkgs
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "catalog": cat})
}

func (u *UI) handleCellStudioAgents(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	live := map[string]int{}
	if u.deps.Snapshot != nil {
		rows, _, _ := u.deps.Snapshot()
		for _, row := range rows {
			if cells.IsCellQualified(row.Agent, cellID) {
				live[cells.StripPrefix(row.Agent, cellID)]++
			}
		}
	}
	recs, err := u.deps.Cells.ListAgents(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]studioAgentRow, 0, len(recs))
	for _, rec := range recs {
		var a config.Agent
		_ = yaml.Unmarshal([]byte(rec.AgentYAML), &a)
		project := rec.Project
		if project == "" {
			project = a.Project
		}
		loopMode := "file"
		if len(rec.LoopFiles) > 0 {
			loopMode = "dir"
		}
		sessCount := live[rec.Name]
		if rec.Spawn {
			sessCount = live["spawn:"+rec.Name]
		}
		out = append(out, studioAgentRow{
			Name:          rec.Name,
			Model:         a.Model,
			Loop:          "inline",
			LoopMode:      loopMode,
			LoopFileCount: len(rec.LoopFiles),
			Project:       project,
			Spawn:         rec.Spawn,
			Persistent:    !rec.Spawn && a.Persistent,
			Capabilities:  capListOf(a.Capabilities),
			Persisted:     true,
			Sessions:      sessCount,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Spawn != out[j].Spawn {
			return !out[i].Spawn
		}
		return out[i].Name < out[j].Name
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "agents": out})
}

func (u *UI) handleCellAgentsList(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	recs, err := u.deps.Cells.ListAgents(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	views := make([]map[string]any, 0, len(recs))
	for _, rec := range recs {
		var a config.Agent
		_ = yaml.Unmarshal([]byte(rec.AgentYAML), &a)
		views = append(views, map[string]any{
			"name":         rec.Name,
			"model":        a.Model,
			"persistent":   a.Persistent,
			"capabilities": capListOf(a.Capabilities),
			"loop_file":    "inline",
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "agents": views})
}

func (u *UI) handleCellStudioAgentGet(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	name := r.PathValue("name")
	rec, err := u.deps.Cells.GetAgent(r.Context(), cellID, name)
	if err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "no such agent")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var a config.Agent
	_ = yaml.Unmarshal([]byte(rec.AgentYAML), &a)
	if rec.Project != "" && a.Project == "" {
		a.Project = rec.Project
	}
	sessions := 0
	if u.deps.Snapshot != nil {
		qname := cells.Qualify(cellID, name)
		if rec.Spawn {
			qname = "cell:" + cellID + "/spawn:" + name
		}
		rows, _, _ := u.deps.Snapshot()
		for _, row := range rows {
			if row.Agent == qname {
				sessions++
			}
		}
	}
	loopMode := "file"
	var loopFileNames []string
	if len(rec.LoopFiles) > 0 {
		loopMode = "dir"
		for k := range rec.LoopFiles {
			loopFileNames = append(loopFileNames, k)
		}
		sort.Strings(loopFileNames)
	}
	resp := map[string]any{
		"ok":           true,
		"name":         name,
		"source":       "cell",
		"agent_yaml":   rec.AgentYAML,
		"agent":        agentJSON(a),
		"loop":         rec.LoopSrc,
		"loop_mode":    loopMode,
		"instructions": rec.InstructionsMD,
		"files": studio.AgentFiles{
			Mode:      "cell",
			Managed:   true,
			Mtime:     rec.UpdatedAt,
			LoopMode:  loopMode,
			LoopEntry: rec.LoopEntry,
			LoopFiles: loopFileNames,
			Spawn:     rec.Spawn,
			Project:   a.Project,
		},
		"persisted":    true,
		"spawn":        rec.Spawn,
		"persistent":   !rec.Spawn && a.Persistent,
		"project":      a.Project,
		"model":        a.Model,
		"capabilities": capListOf(a.Capabilities),
		"skills":       a.Skills,
		"sessions":     sessions,
	}
	if rec.LoopEntry != "" {
		resp["loop_entry"] = rec.LoopEntry
	}
	if len(rec.LoopFiles) > 0 {
		resp["loop_files"] = rec.LoopFiles
	}
	writeJSON(w, http.StatusOK, resp)
}

func (u *UI) validateCellAgentBundleImpl(ctx context.Context, cellID, name string, a config.Agent, spawn bool, agentYAML, loopSrc string, loopFiles map[string]string, loopEntry, instrSrc string) []string {
	var errs []string
	if name == "" {
		errs = append(errs, "agent name is required")
	} else if !cells.ValidResourceName(name) {
		errs = append(errs, "agent name must be 1-64 chars of letters, digits, ., _, or -")
	}
	if a.Instructions.Prompt != "" {
		errs = append(errs, "host prompts are unavailable in cells")
	}
	for _, skill := range a.Skills {
		if !strings.HasPrefix(skill, "builtin:") {
			errs = append(errs, "only built-in tools are available in cells")
		}
	}
	hasEnv := cells.HasEnvRef(agentYAML) || cells.HasEnvRef(loopSrc) || cells.HasEnvRef(instrSrc)
	for _, src := range loopFiles {
		if cells.HasEnvRef(src) {
			hasEnv = true
			break
		}
	}
	if hasEnv {
		errs = append(errs, "${ENV_VAR} references are not allowed in virtual cell definitions")
	}
	if a.SSH != "" {
		errs = append(errs, "ssh profiles are not supported in virtual cell mode")
	}
	if strings.TrimSpace(a.Net.Profile) != "" {
		errs = append(errs, "virtual cell agents cannot reference host net profiles")
	}
	if a.Net.IsInline && a.Net.Inline.Egress != nil && !a.Net.Inline.Egress.IsZero() {
		errs = append(errs, "net.egress cannot be configured by virtual cell agents")
	}
	cellSandbox := u.cellSandboxEnabled()
	if a.Shell != "" {
		if !cellSandbox {
			errs = append(errs, "shell profiles are not supported on agent definitions in virtual cell mode")
		} else if !u.deps.CellsCfg.HasSharedShellProfile(a.Shell) {
			errs = append(errs, fmt.Sprintf("shell profile %q is not shared with virtual cells", a.Shell))
		}
	}
	if a.Instructions.File != "" {
		errs = append(errs, "filesystem instructions paths are not allowed in virtual cell mode; use inline instructions")
	}
	if a.Memory.IsInline {
		for sname, st := range a.Memory.Inline.Stores {
			if st.Backend != "" && st.Backend != "main_db" {
				errs = append(errs, fmt.Sprintf("inline memory store %q must use backend main_db in virtual cell mode", sname))
			}
			if st.Pool != "" || strings.EqualFold(strings.TrimSpace(st.Scope), "agent") {
				// note: "agent" is cell-agent-scoped via ResolveStoresFor(cell:<id>/<name>, ...), pool is platform-only
				if st.Pool != "" {
					errs = append(errs, fmt.Sprintf("inline memory store %q cannot reference shared platform pool %q", sname, st.Pool))
				}
			}
		}
	}
	vcfg := u.buildCellValidationConfig(ctx, cellID)
	if a.Model != "" {
		if _, ok := vcfg.Models[a.Model]; !ok {
			errs = append(errs, fmt.Sprintf("agent %q references unknown model %q", name, a.Model))
		}
	}
	// Make a safe copy for ValidateAgent (which checks filesystem Loop only if Loop is empty; set inline marker cleanly).
	checkAgent := a
	if checkAgent.Loop == "" {
		checkAgent.Loop = "inline"
	}
	if checkAgent.Memory.IsInline {
		for sname, st := range checkAgent.Memory.Inline.Stores {
			if st.Backend == "" {
				st.Backend = "main_db"
				checkAgent.Memory.Inline.Stores[sname] = st
			}
		}
	}
	for _, c := range checkAgent.Capabilities {
		if !config.CellCapabilityAllowed(c, cellSandbox) {
			errs = append(errs, fmt.Sprintf("capability %q is unavailable in this virtual cell", c))
		}
	}
	if spawn {
		vcfg.Profiles.Agent[name] = config.SpawnProfile{}
		sp, err := studio.AgentToSpawnProfile(name, checkAgent)
		if err != nil {
			errs = append(errs, err.Error())
		} else {
			vcfg.Profiles.Agent[name] = sp
			if err := vcfg.ValidateSpawnProfile(name, sp, "cell"); err != nil {
				errs = append(errs, err.Error())
			}
		}
	} else {
		vcfg.Agents[name] = checkAgent
		if err := vcfg.ValidateAgent(name, checkAgent, "cell"); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if checkAgent.Safety != "" && checkAgent.Safety != "default" && checkAgent.Safety != "none" {
		if _, ok := vcfg.Profiles.Safety[checkAgent.Safety]; !ok {
			errs = append(errs, fmt.Sprintf("agent %q references unknown safety profile %q", name, checkAgent.Safety))
		}
	}
	if len(loopFiles) > 0 {
		if err := scriptpkg.CheckVirtualBundle(name, loopFiles, loopEntry, nil, u.cellPluginMap(ctx, cellID)); err != nil {
			errs = append(errs, err.Error())
		}
	} else if strings.TrimSpace(loopSrc) == "" {
		errs = append(errs, "loop source is empty")
	} else {
		if err := scriptpkg.CheckVirtualSource(name+".ts", loopSrc, u.cellPluginMap(ctx, cellID)); err != nil {
			errs = append(errs, err.Error())
		}
	}
	return errs
}

func (u *UI) handleCellStudioValidate(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	req, a, ok := u.readAgentRequest(w, r)
	if !ok {
		return
	}
	if req.Project != "" && a.Project == "" {
		a.Project = req.Project
	}
	errs := u.validateCellAgentBundle(r.Context(), cellID, req.Name, a, req.Spawn, req.AgentYAML, req.Loop, req.LoopFiles, req.LoopEntry, req.Instructions)
	warnings := []string{}
	combinedLoop := req.Loop
	if len(req.LoopFiles) > 0 {
		var sb strings.Builder
		for _, src := range req.LoopFiles {
			sb.WriteString(src)
			sb.WriteByte('\n')
		}
		combinedLoop = sb.String()
	}
	if len(errs) == 0 {
		pkgMap := u.cellPluginMap(r.Context(), cellID)
		if len(req.LoopFiles) > 0 {
			if expanded, rerr := scriptpkg.ResolveVirtualBundle(req.LoopFiles, req.LoopEntry, nil, pkgMap); rerr == nil {
				combinedLoop = expanded
			}
		} else if expanded, rerr := scriptpkg.ResolveVirtualSource(req.Name+".ts", req.Loop, pkgMap); rerr == nil {
			combinedLoop = expanded
		}
	}
	if !definesLoop(combinedLoop) {
		warnings = append(warnings, "the loop source does not define function loop()")
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": len(errs) == 0, "errors": errs, "warnings": warnings})
}

func (u *UI) validateCellAgent(ctx context.Context, cellID, name string, a config.Agent, agentYAML, loopSrc, instrSrc string) []string {
	return u.validateCellAgentBundle(ctx, cellID, name, a, false, agentYAML, loopSrc, nil, "", instrSrc)
}

func (u *UI) validateCellAgentBundle(ctx context.Context, cellID, name string, a config.Agent, spawn bool, agentYAML, loopSrc string, loopFiles map[string]string, loopEntry, instrSrc string) []string {
	return u.validateCellAgentBundleImpl(ctx, cellID, name, a, spawn, agentYAML, loopSrc, loopFiles, loopEntry, instrSrc)
}

func (u *UI) handleCellStudioAgentPut(w http.ResponseWriter, r *http.Request, cellID string) {
	cell, ok := u.requireActiveCell(w, r.Context(), cellID)
	if !ok {
		return
	}
	req, a, ok := u.readAgentRequest(w, r)
	if !ok {
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		name = req.Name
	}
	create := r.Method == http.MethodPost
	if create && (req.Force || !req.Persist || (req.Apply != nil && !*req.Apply)) {
		writeErr(w, http.StatusBadRequest, "import requires apply and persist without force")
		return
	}
	// Refuse duplicates before constructing a live definition. CreateAgent
	// rechecks uniqueness and capacity atomically at the point of insertion.
	_, lookupErr := u.deps.Cells.GetAgent(r.Context(), cellID, name)
	if create && (lookupErr == nil || agentDef(u.deps.Agents, cells.Qualify(cellID, name)) != nil) {
		writeErr(w, http.StatusConflict, cells.ErrConflict.Error())
		return
	}
	if create && len(req.LoopFiles) != 0 && !req.Spawn && u.deps.BuildCellAgentBundle == nil {
		writeErr(w, http.StatusServiceUnavailable, "multi-file agent import unavailable")
		return
	}
	if errors.Is(lookupErr, cells.ErrNotFound) {
		if existing, lerr := u.deps.Cells.ListAgents(r.Context(), cellID); lerr == nil && cell.MaxAgents > 0 && len(existing) >= cell.MaxAgents {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok":     false,
				"errors": []string{fmt.Sprintf("cell agent limit reached (%d)", cell.MaxAgents)},
			})
			return
		}
	}
	if req.Project != "" && a.Project == "" {
		a.Project = req.Project
	}
	// Clear loop path to inline marker inside cell storage.
	a.Loop = "./" + name + ".ts"
	if a.Instructions.Prompt == "" {
		a.Instructions = config.InstructionsRef{}
	}
	yamlText, err := studio.MarshalAgent(a)
	if err != nil {
		yamlText = req.AgentYAML
	}
	if errs := u.validateCellAgentBundle(r.Context(), cellID, name, a, req.Spawn, yamlText, req.Loop, req.LoopFiles, req.LoopEntry, req.Instructions); len(errs) > 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "errors": errs})
		return
	}

	apply := req.Apply == nil || *req.Apply
	qname := cells.Qualify(cellID, name)
	applied := false
	var activate func() error
	if apply && u.deps.Agents != nil {
		if req.Spawn {
			if u.deps.BuildCellSpawnProfile != nil {
				sp, cerr := studio.AgentToSpawnProfile(name, a)
				if cerr != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "errors": []string{cerr.Error()}})
					return
				}
				tmpl, berr := u.deps.BuildCellSpawnProfile(r.Context(), cellID, name, sp, req.Loop, req.LoopFiles, req.LoopEntry, req.Instructions)
				if berr != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "errors": []string{berr.Error()}})
					return
				}
				activate = func() error { return u.deps.Agents.UpsertSpawnTemplate(qname, tmpl) }
			}
		} else {
			var def *supervisor.AgentDef
			var berr error
			if u.deps.BuildCellAgentBundle != nil {
				def, berr = u.deps.BuildCellAgentBundle(r.Context(), cellID, name, a, req.Loop, req.LoopFiles, req.LoopEntry, req.Instructions)
			} else if u.deps.BuildCellAgent != nil {
				def, berr = u.deps.BuildCellAgent(r.Context(), cellID, name, a, req.Loop, req.Instructions)
			}
			if berr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "errors": []string{berr.Error()}})
				return
			}
			if def != nil {
				activate = func() error { return u.deps.Agents.UpsertAgent(qname, def) }
			}
		}
	}
	write := u.deps.Cells.PutAgent
	if create {
		if activate == nil {
			writeErr(w, http.StatusServiceUnavailable, "agent registry unavailable")
			return
		}
		write = u.deps.Cells.CreateAgent
	} else if activate != nil {
		if err := activate(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "errors": []string{err.Error()}})
			return
		}
		applied = true
	}
	rec, err := write(r.Context(), cells.AgentRecord{
		CellID:         cellID,
		Name:           name,
		AgentYAML:      yamlText,
		LoopSrc:        req.Loop,
		LoopFiles:      req.LoopFiles,
		LoopEntry:      req.LoopEntry,
		InstructionsMD: req.Instructions,
		Spawn:          req.Spawn,
		Project:        a.Project,
	})
	if errors.Is(err, cells.ErrConflict) || errors.Is(err, cells.ErrQuota) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if create {
		if err := activate(); err != nil {
			writeErr(w, http.StatusInternalServerError, "definition saved but activation failed: "+err.Error())
			return
		}
		applied = true
	}
	loopMode := "file"
	if len(rec.LoopFiles) > 0 {
		loopMode = "dir"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"applied":   applied,
		"persisted": true,
		"files": studio.AgentFiles{
			Mode:      "cell",
			Managed:   true,
			Mtime:     rec.UpdatedAt,
			LoopMode:  loopMode,
			LoopEntry: rec.LoopEntry,
			Spawn:     rec.Spawn,
			Project:   rec.Project,
		},
		"note": "saved and active in this virtual cell",
	})
}

func (u *UI) handleCellStudioAgentDelete(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	name := r.PathValue("name")
	force := r.URL.Query().Get("force") == "true"
	isSpawn := r.URL.Query().Get("spawn") == "true" || r.URL.Query().Get("spawn") == "1"
	if !isSpawn {
		if existing, gerr := u.deps.Cells.GetAgent(r.Context(), cellID, name); gerr == nil && existing.Spawn {
			isSpawn = true
		}
	}
	qname := cells.Qualify(cellID, name)
	stopped := 0
	removedRuntime := false
	if u.deps.Agents != nil {
		var n int
		var err error
		if isSpawn {
			n, err = u.deps.Agents.RemoveSpawnTemplate(qname, force)
		} else {
			n, err = u.deps.Agents.RemoveAgent(qname, force)
		}
		var live *supervisor.LiveSessionsError
		var unknown *supervisor.UnknownAgentError
		switch {
		case err == nil:
			stopped, removedRuntime = n, true
		case errors.As(err, &live):
			writeErr(w, http.StatusConflict, live.Error())
			return
		case errors.As(err, &unknown):
		default:
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := u.deps.Cells.DeleteAgent(r.Context(), cellID, name); err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "no such agent")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"removed_runtime": removedRuntime,
		"persisted":       true,
		"stopped":         stopped,
	})
}

// ---- Models (cell mode) ----------------------------------------------------

func (u *UI) cellModelView(ctx context.Context, cellID string, rec cells.ModelRecord) modelView {
	var m config.Model
	_ = cells.DecodeJSONConfig(rec.ConfigJSON, &m)
	hasKey := false
	fp := ""
	if u.deps.Creds != nil && rec.SecretService != "" {
		if sec, found, err := u.deps.Creds.Get(ctx, cells.SystemCredBucket(cellID), rec.SecretService); err == nil && found && sec.Value != "" {
			hasKey = true
			if len(sec.Value) >= 4 {
				fp = "…" + sec.Value[len(sec.Value)-4:]
			}
		}
	}
	return modelView{
		Name:           rec.Name,
		Provider:       m.Provider,
		Model:          m.Model,
		BaseURL:        m.BaseURL,
		Timeout:        m.Timeout,
		Retry:          m.Retry,
		MaxTokens:      m.MaxTokens,
		Stream:         m.Stream,
		Thinking:       m.Thinking,
		ServerTools:    m.ServerTools,
		KeySource:      m.KeySource,
		Credential:     m.Credential,
		HasKey:         hasKey,
		KeyFingerprint: fp,
		InRuntime:      true,
		InFile:         true,
		Drift:          false,
	}
}

type cellModelView struct {
	modelView
	Shared bool `json:"shared,omitempty"`
}

func (u *UI) handleCellModelsList(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	recs, err := u.deps.Cells.ListModels(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]cellModelView, 0, len(recs)+len(u.deps.CellsCfg.SharedModels))
	seen := map[string]bool{}
	for _, rec := range recs {
		seen[rec.Name] = true
		out = append(out, cellModelView{modelView: u.cellModelView(r.Context(), cellID, rec)})
	}
	for _, sm := range u.deps.CellsCfg.SharedModels {
		if seen[sm] {
			continue
		}
		mv := modelView{Name: sm, Provider: "sandclave", Model: sm}
		mv.InRuntime, mv.InFile, mv.Drift = true, true, false
		out = append(out, cellModelView{modelView: mv, Shared: true})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "models": out})
}

func (u *UI) handleCellModelUpsert(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	name := r.PathValue("name")
	if !cells.ValidResourceName(name) {
		writeErr(w, http.StatusBadRequest, "invalid model name (1-64 of [A-Za-z0-9_.-])")
		return
	}
	if u.isSharedCellModel(name) {
		writeErr(w, http.StatusForbidden, "shared platform models cannot be overwritten by a virtual cell")
		return
	}
	var b modelBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&b); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !validProvider(b.Provider) {
		writeErr(w, http.StatusBadRequest, "provider must be sandclave|anthropic|openai|openai-responses|openai-decisions|gemini|gemini-decisions|systemone|rerank")
		return
	}
	if b.Model == "" {
		writeErr(w, http.StatusBadRequest, "model is required")
		return
	}
	if cells.HasEnvRef(b.APIKey) || cells.HasEnvRef(b.BaseURL) {
		writeErr(w, http.StatusBadRequest, "${ENV_VAR} references are not allowed in virtual cell models")
		return
	}
	if strings.TrimSpace(b.BaseURL) != "" {
		if pu, perr := url.Parse(strings.TrimSpace(b.BaseURL)); perr != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Host == "" {
			writeErr(w, http.StatusBadRequest, "base_url must be a valid http(s) URL")
			return
		}
	}
	if b.Timeout != "" {
		if _, err := time.ParseDuration(b.Timeout); err != nil {
			writeErr(w, http.StatusBadRequest, "timeout must be a Go duration (e.g. 60s)")
			return
		}
	}
	if _, err := llm.ParseThinking(b.Thinking); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	b.KeySource = strings.TrimSpace(b.KeySource)
	if b.KeySource == "engine" {
		b.KeySource = "config"
	}
	switch b.KeySource {
	case "", "config":
	default:
		writeErr(w, http.StatusBadRequest, "virtual cell models must use key_source=config (key_source=user is not supported in cells)")
		return
	}

	m := b.toConfig()
	if err := config.ValidateModelOptions(name, m, "models"); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rawKey := strings.TrimSpace(m.APIKey)
	if rawKey == "" {
		if prev, e := u.deps.Cells.GetModel(r.Context(), cellID, name); e == nil {
			var old config.Model
			if cells.DecodeJSONConfig(prev.ConfigJSON, &old) != nil || old.BaseURL != m.BaseURL || old.Provider != m.Provider {
				writeErr(w, 400, "re-enter the API key when changing provider or endpoint")
				return
			}
		} else if !errors.Is(e, cells.ErrNotFound) {
			writeErr(w, 500, "model lookup failed")
			return
		}
	}
	m.APIKey = "" // never store plaintext key in cell_models.config_json
	secretSvc := "model:" + name
	if u.deps.Creds != nil {
		if rawKey != "" {
			if err := u.deps.Creds.Put(r.Context(), cells.SystemCredBucket(cellID), secretSvc, "api_key", rawKey, "Authorization", "Bearer"); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		} else if existing, found, err := u.deps.Creds.Get(r.Context(), cells.SystemCredBucket(cellID), secretSvc); err == nil && found {
			rawKey = existing.Value
		}
	}
	cfgJSON, err := cells.MarshalJSONConfig(m)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if _, err := u.deps.Cells.PutModel(r.Context(), cells.ModelRecord{
		CellID:        cellID,
		Name:          name,
		ConfigJSON:    cfgJSON,
		SecretService: secretSvc,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if u.deps.Models != nil {
		liveCfg := m
		liveCfg.APIKey = rawKey
		u.deps.Models.Upsert(cells.Qualify(cellID, name), liveCfg)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "applied": "cell", "scope": "cell",
		"note": "saved and active in this virtual cell",
	})
}

func (u *UI) handleCellModelRemove(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	name := r.PathValue("name")
	if u.isSharedCellModel(name) {
		writeErr(w, http.StatusForbidden, "shared platform models cannot be removed")
		return
	}
	if ags, err := u.deps.Cells.ListAgents(r.Context(), cellID); err == nil {
		for _, rec := range ags {
			var a config.Agent
			_ = yaml.Unmarshal([]byte(rec.AgentYAML), &a)
			if a.Model == name || (a.Memory.IsInline && (a.Memory.Inline.EmbedModel == name || a.Memory.Inline.RerankModel == name)) {
				writeErr(w, http.StatusConflict, fmt.Sprintf("model %q is still referenced by agent %q", name, rec.Name))
				return
			}
		}
	}
	if mps, err := u.deps.Cells.ListMemoryProfiles(r.Context(), cellID); err == nil {
		for _, rec := range mps {
			var mp studio.MemoryProfileDraft
			_ = cells.DecodeJSONConfig(rec.ConfigJSON, &mp)
			if mp.EmbedModel == name || mp.RerankModel == name {
				writeErr(w, http.StatusConflict, fmt.Sprintf("model %q is still referenced by memory profile %q", name, rec.Name))
				return
			}
		}
	}
	if sfs, err := u.deps.Cells.ListSafety(r.Context(), cellID); err == nil {
		for _, rec := range sfs {
			if rec.Kind != "classifier" {
				continue
			}
			var d studio.ClassifierDraft
			_ = cells.DecodeJSONConfig(rec.ConfigJSON, &d)
			if d.Model == name {
				writeErr(w, http.StatusConflict, fmt.Sprintf("model %q is still referenced by safety classifier %q", name, rec.Name))
				return
			}
		}
	}
	if err := u.deps.Cells.DeleteModel(r.Context(), cellID, name); err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "unknown model "+name)
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if u.deps.Creds != nil {
		_ = u.deps.Creds.Delete(r.Context(), cells.SystemCredBucket(cellID), "model:"+name)
	}
	if u.deps.Models != nil {
		u.deps.Models.Remove(cells.Qualify(cellID, name))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "applied": "cell", "scope": "cell",
		"note": "removed from virtual cell",
	})
}

func (u *UI) handleCellModelTest(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	mgr, ok := u.modelsOrUnavailable(w)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if u.isSharedCellModel(name) {
		writeErr(w, 403, "shared model tests are unavailable")
		return
	}
	targetName := name
	if !u.isSharedCellModel(name) {
		rec, err := u.deps.Cells.GetModel(r.Context(), cellID, name)
		if err != nil {
			writeErr(w, http.StatusNotFound, fmt.Sprintf("unknown model %q", name))
			return
		}
		targetName = cells.Qualify(cellID, name)
		var m config.Model
		_ = cells.DecodeJSONConfig(rec.ConfigJSON, &m)
		if u.deps.Creds != nil && rec.SecretService != "" {
			if sec, found, err := u.deps.Creds.Get(r.Context(), cells.SystemCredBucket(cellID), rec.SecretService); err == nil && found {
				m.APIKey = sec.Value
			}
		}
		mgr.Upsert(targetName, m)
	}
	cfg, err := mgr.Get(targetName)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	start := time.Now()
	var callErr error
	if cfg.Provider == "rerank" {
		_, callErr = mgr.Rerank(ctx, targetName, "ping", []string{"pong"}, 1)
	} else if llm.IsDecisionModel(cfg) {
		_, callErr = mgr.Decide(ctx, targetName, llm.DecisionRequest{
			Input: "ping",
			Questions: []llm.DecisionQuestion{{
				Name:         "ok",
				Type:         "boolean",
				Instructions: "Is this a ping?",
			}},
		})
	} else {
		_, callErr = mgr.Chat(ctx, targetName, []llm.Message{{Role: "user", Content: "ping"}}, llm.Opts{MaxTokens: 1})
	}
	latency := time.Since(start).Milliseconds()
	if callErr != nil {
		safeErr := netguard.SanitizeError(callErr)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false, "latency_ms": latency,
			"class": classifyModelError(safeErr), "error": safeErr.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "latency_ms": latency, "class": "ok"})
}

// ---- Credentials (cell mode) -----------------------------------------------

func (u *UI) handleCellStudioCredentials(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	store, ok := u.credentialStore(w)
	if !ok {
		return
	}
	refs, err := store.List(r.Context(), cells.CredBucket(cellID))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, credentialListResponse{
		OK:          true,
		Enabled:     true,
		Bucket:      "",
		Users:       []string{""},
		Credentials: refs,
	})
}

func (u *UI) handleCellStudioCredentialPut(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	store, ok := u.credentialStore(w)
	if !ok {
		return
	}
	var req credentialPutRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	req.Service = strings.TrimSpace(req.Service)
	req.Kind = strings.TrimSpace(req.Kind)
	req.Header = strings.TrimSpace(req.Header)
	scheme := ""
	if req.Scheme != nil {
		scheme = strings.TrimSpace(*req.Scheme)
	}
	if !validCredentialService(req.Service) {
		writeErr(w, http.StatusBadRequest, "service must be 1-128 characters with no spaces")
		return
	}
	if req.Kind == "" {
		req.Kind = "api_key"
	}
	bucket := cells.CredBucket(cellID)
	if req.Secret == "" {
		existing, found, err := store.Get(r.Context(), bucket, req.Service)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !found {
			writeErr(w, http.StatusBadRequest, "a secret is required for a new credential")
			return
		}
		req.Secret = existing.Value
		if req.Header == "" {
			req.Header = existing.Header
		}
		if req.Scheme == nil {
			scheme = existing.Scheme
		}
	}
	if err := store.Put(r.Context(), bucket, req.Service, req.Kind, req.Secret, req.Header, scheme); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	refs, err := store.List(r.Context(), bucket)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, credentialListResponse{
		OK: true, Enabled: true, Bucket: "", Users: []string{""}, Credentials: refs,
	})
}

func (u *UI) handleCellStudioCredentialDelete(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	store, ok := u.credentialStore(w)
	if !ok {
		return
	}
	service := strings.TrimSpace(r.URL.Query().Get("service"))
	if service == "" {
		writeErr(w, http.StatusBadRequest, "missing service")
		return
	}
	bucket := cells.CredBucket(cellID)
	if err := store.Delete(r.Context(), bucket, service); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	refs, err := store.List(r.Context(), bucket)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, credentialListResponse{
		OK: true, Enabled: true, Bucket: "", Users: []string{""}, Credentials: refs,
	})
}

// ---- Playground, Traces, Events, Usage (cell mode) -------------------------

func (u *UI) ensureCellAgentLoaded(ctx context.Context, cellID, agentName string) (string, error) {
	qname := cells.Qualify(cellID, agentName)
	if agentDef(u.deps.Agents, qname) != nil {
		return qname, nil
	}
	rec, err := u.deps.Cells.GetAgent(ctx, cellID, agentName)
	if err != nil {
		return "", err
	}
	if (u.deps.BuildCellAgentBundle != nil || u.deps.BuildCellAgent != nil) && u.deps.Agents != nil {
		var a config.Agent
		_ = yaml.Unmarshal([]byte(rec.AgentYAML), &a)
		var def *supervisor.AgentDef
		var berr error
		if u.deps.BuildCellAgentBundle != nil {
			def, berr = u.deps.BuildCellAgentBundle(ctx, cellID, agentName, a, rec.LoopSrc, rec.LoopFiles, rec.LoopEntry, rec.InstructionsMD)
		} else {
			def, berr = u.deps.BuildCellAgent(ctx, cellID, agentName, a, rec.LoopSrc, rec.InstructionsMD)
		}
		if berr != nil {
			return "", berr
		}
		if uerr := u.deps.Agents.UpsertAgent(qname, def); uerr != nil {
			return "", uerr
		}
	}
	return qname, nil
}

func (u *UI) handleCellStudioChat(w http.ResponseWriter, r *http.Request, cellID string) {
	cell, ok := u.requireActiveCell(w, r.Context(), cellID)
	if !ok {
		return
	}
	broker, ok := u.cellBrokerReady(w)
	if !ok {
		return
	}
	var req studioChatRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 24<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Agent == "" || (strings.TrimSpace(req.Text) == "" && len(req.Attachments) == 0) {
		writeErr(w, http.StatusBadRequest, "agent and text (or attachments) are required")
		return
	}
	if cell.DailyMicroUSDCap > 0 && u.deps.Users.Store != nil {
		day := runtime.DayKey(time.Now())
		if tot, uerr := u.deps.Users.Store.UsageForDay(cells.TenantID(cellID), day); uerr == nil && tot.CostMicroUSD >= cell.DailyMicroUSDCap {
			writeErr(w, http.StatusTooManyRequests, "cell daily spending cap reached")
			return
		}
	}
	if cell.DailyTokensCap > 0 && u.deps.Users.Store != nil {
		day := runtime.DayKey(time.Now())
		if tot, uerr := u.deps.Users.Store.UsageForDay(cells.TenantID(cellID), day); uerr == nil && tot.Billable() >= cell.DailyTokensCap {
			writeErr(w, http.StatusTooManyRequests, "cell daily token cap reached")
			return
		}
	}
	qname, err := u.ensureCellAgentLoaded(r.Context(), cellID, req.Agent)
	if err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "unknown agent "+req.Agent)
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	attachments := req.Attachments
	if len(attachments) > 0 && u.deps.Media != nil {
		norm, err := u.deps.Media.NormalizeBorder(r.Context(), cells.TenantID(cellID), attachments)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("attachments: %v", err))
			return
		}
		attachments = norm
	}
	chatReq := studio.ChatRequest{
		Agent:       qname,
		Thread:      req.Thread,
		Text:        req.Text,
		Attachments: attachments,
		ActAs:       cells.TenantID(cellID),
	}
	if req.TimeoutMS > 0 {
		chatReq.Timeout = time.Duration(req.TimeoutMS) * time.Millisecond
	}
	if err := broker.Check(chatReq); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	stream := req.Stream == nil || *req.Stream
	if !stream {
		var events []studio.ChatEvent
		res, err := broker.Chat(r.Context(), chatReq, func(ev studio.ChatEvent) { events = append(events, ev) })
		var loopErr *studio.LoopError
		if errors.As(err, &loopErr) {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "result": res, "events": events})
			return
		}
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res, "events": events})
		return
	}
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	fl.Flush()

	said := false
	_, err = broker.Chat(r.Context(), chatReq, func(ev studio.ChatEvent) {
		if ev.Type == "error" {
			said = true
		}
		writeSSE(w, fl, ev.Type, ev)
	})
	if err != nil && !said && r.Context().Err() == nil {
		writeSSE(w, fl, "error", studio.ChatEvent{Type: "error", Err: err.Error()})
	}
}

func (u *UI) handleCellStudioThreads(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	broker, ok := u.cellBrokerReady(w)
	if !ok {
		return
	}
	filterAgent := r.URL.Query().Get("agent")
	all := broker.Threads()
	filtered := make([]studio.Thread, 0, len(all))
	for _, t := range all {
		if !cells.IsCellQualified(t.Agent, cellID) {
			continue
		}
		t.Agent = cells.StripPrefix(t.Agent, cellID)
		if filterAgent != "" && t.Agent != filterAgent {
			continue
		}
		filtered = append(filtered, t)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "threads": filtered})
}

func (u *UI) handleCellStudioStopThread(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	broker, ok := u.cellBrokerReady(w)
	if !ok {
		return
	}
	agent := r.URL.Query().Get("agent")
	if agent == "" {
		writeErr(w, http.StatusBadRequest, "agent is required")
		return
	}
	broker.StopThread(cells.Qualify(cellID, agent), r.PathValue("thread"))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (u *UI) handleCellStudioTrace(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	broker, ok := u.cellBrokerReady(w)
	if !ok {
		return
	}
	agent := cells.Qualify(cellID, r.PathValue("agent"))
	thread := r.PathValue("thread")
	if r.URL.Query().Get("stream") == "true" {
		u.streamTrace(w, r, broker, agent, thread)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "events": broker.TraceSnapshot(agent, thread)})
}

func (u *UI) handleCellStudioTraceStream(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	broker, ok := u.cellBrokerReady(w)
	if !ok {
		return
	}
	agentSet := map[string]bool{}
	if raw := strings.TrimSpace(r.URL.Query().Get("agents")); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			if name := strings.TrimSpace(part); name != "" {
				agentSet[cells.Qualify(cellID, name)] = true
			}
		}
	}
	recentLimit := parseRecentLimit(r.URL.Query().Get("recent"), 200)
	cellPrefix := "cell:" + cellID + "/"
	filter := func(ev session.TraceEvent) bool {
		if !strings.HasPrefix(ev.SessionID, cellPrefix) && !cells.IsCellQualified(ev.Agent, cellID) {
			return false
		}
		if len(agentSet) > 0 && !agentSet[ev.Agent] {
			return false
		}
		return true
	}
	transform := func(ev session.TraceEvent) session.TraceEvent {
		if cells.IsCellQualified(ev.Agent, cellID) {
			ev.Agent = cells.StripPrefix(ev.Agent, cellID)
		}
		if ev.Target != "" {
			if rest, ok := strings.CutPrefix(ev.Target, "agent:"); ok && cells.IsCellQualified(rest, cellID) {
				ev.Target = "agent:" + cells.StripPrefix(rest, cellID)
			} else if cells.IsCellQualified(ev.Target, cellID) {
				ev.Target = cells.StripPrefix(ev.Target, cellID)
			}
		}
		return ev
	}
	u.streamFilteredTrace(w, r, broker, filter, transform, recentLimit)
}

func (u *UI) handleCellStudioSessionTrace(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	if u.deps.Studio == nil {
		writeErr(w, http.StatusServiceUnavailable, "studio broker is not enabled on this instance")
		return
	}
	sessionKey := strings.TrimSpace(r.URL.Query().Get("session"))
	if sessionKey == "" {
		writeErr(w, http.StatusBadRequest, "session query parameter is required")
		return
	}
	if !strings.HasPrefix(sessionKey, "cell:"+cellID+"/") {
		writeErr(w, http.StatusForbidden, "session belongs to another cell or host")
		return
	}
	turn := strings.TrimSpace(r.URL.Query().Get("turn"))
	var events []session.TraceEvent
	if turn != "" {
		events = u.deps.Studio.SessionTraceForTurn(sessionKey, turn)
	} else {
		events = u.deps.Studio.SessionTraceSnapshot(sessionKey)
	}
	if events == nil {
		events = []session.TraceEvent{}
	}
	resp := map[string]any{
		"ok":      true,
		"session": sessionKey,
		"events":  events,
	}
	if turn != "" {
		resp["turn"] = turn
	}
	writeJSON(w, http.StatusOK, resp)
}

func (u *UI) handleCellStudioEvents(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	if u.deps.Journal == nil {
		writeErr(w, http.StatusServiceUnavailable, "message journal is not enabled on this instance")
		return
	}
	q := r.URL.Query()
	limit := 100
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			writeErr(w, http.StatusBadRequest, "invalid limit")
			return
		}
		if n > 500 {
			n = 500
		}
		limit = n
	}
	var since, until int64
	if raw := strings.TrimSpace(q.Get("since")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid since timestamp")
			return
		}
		since = n
	}
	if raw := strings.TrimSpace(q.Get("until")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid until timestamp")
			return
		}
		until = n
	}
	agentParam := strings.TrimSpace(q.Get("agent"))
	if agentParam != "" {
		agentParam = cells.Qualify(cellID, agentParam)
	}
	statusParam := strings.TrimSpace(q.Get("status"))
	f := runtime.JournalFilter{
		CellID:    cellID,
		Channel:   strings.TrimSpace(q.Get("channel")),
		Agent:     agentParam,
		Chat:      strings.TrimSpace(q.Get("chat")),
		SessionID: strings.TrimSpace(q.Get("session")),
		Direction: strings.TrimSpace(q.Get("direction")),
		Since:     since,
		Until:     until,
		Limit:     limit,
	}
	postFilterOutcome := ""
	switch statusParam {
	case "dropped", "answered", "failed", "received":
		postFilterOutcome = statusParam
		if fetchLimit := limit * 4; fetchLimit > f.Limit {
			if fetchLimit > 1000 {
				fetchLimit = 1000
			}
			f.Limit = fetchLimit
		}
	case "":
	default:
		f.Status = statusParam
	}
	entries, err := u.deps.Journal.ListMessages(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cellPrefix := "cell:" + cellID + "/"
	out := make([]studioEventView, 0, len(entries))
	for _, e := range entries {
		outcome := studioEventOutcome(e)
		if postFilterOutcome != "" && outcome != postFilterOutcome {
			continue
		}
		hasTrace := false
		if u.deps.Studio != nil {
			if e.SessionID != "" && strings.HasPrefix(e.SessionID, cellPrefix) && u.deps.Studio.HasTurnTrace(e.SessionID, e.ID) {
				hasTrace = true
			} else if e.ID != "" {
				if resolved := u.deps.Studio.SessionForTurn(e.ID, cellPrefix); resolved != "" {
					e.SessionID = resolved
					hasTrace = true
				}
			}
		}
		e.Agent = cells.StripPrefix(e.Agent, cellID)
		out = append(out, studioEventView{
			JournalEntry: e,
			HasTrace:     hasTrace,
			Outcome:      outcome,
		})
		if len(out) >= limit {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "events": out})
}

func (u *UI) handleCellStudioApprovals(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	if u.deps.Guard == nil {
		writeErr(w, http.StatusServiceUnavailable, "execution approval store is not enabled on this instance")
		return
	}
	sessionKey := strings.TrimSpace(r.URL.Query().Get("session_key"))
	if sessionKey != "" && !strings.HasPrefix(sessionKey, "cell:"+cellID+"/") {
		writeErr(w, http.StatusForbidden, "session belongs to another cell")
		return
	}
	items, err := u.deps.Guard.ListPending(r.Context(), sessionKey)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	filtered := make([]execguard.ApprovalRecord, 0, len(items))
	for _, it := range items {
		if strings.HasPrefix(it.SessionKey, "cell:"+cellID+"/") {
			filtered = append(filtered, it)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "approvals": filtered})
}

func (u *UI) handleCellStudioApprovalDecision(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	if u.deps.Guard == nil {
		writeErr(w, http.StatusServiceUnavailable, "execution approval store is not enabled on this instance")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	pending, err := u.deps.Guard.ListPending(r.Context(), "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	owned := false
	for _, it := range pending {
		if it.ID == id && strings.HasPrefix(it.SessionKey, "cell:"+cellID+"/") {
			owned = true
			break
		}
	}
	if !owned {
		writeErr(w, http.StatusNotFound, "approval not found")
		return
	}
	// Delegate decision logic with cell operator label.
	var body struct {
		Approve  *bool  `json:"approve"`
		Decision string `json:"decision"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	var approve bool
	if body.Approve != nil {
		approve = *body.Approve
	} else {
		switch strings.ToLower(strings.TrimSpace(body.Decision)) {
		case "approve", "approved", "yes":
			approve = true
		case "deny", "denied", "no", "reject":
			approve = false
		default:
			writeErr(w, http.StatusBadRequest, "decision must be approve or deny")
			return
		}
	}
	rec, err := u.deps.Guard.Decide(r.Context(), id, approve, "studio:operator", studio.ChannelName)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "approval": rec})
}

func (u *UI) handleCellStudioLoopTest(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	var req studioLoopTestRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(req.YAML) == "" {
		writeErr(w, http.StatusBadRequest, "yaml is required")
		return
	}
	sc, err := looptest.Load([]byte(req.YAML))
	if err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("invalid scenario YAML: %v", err))
		return
	}
	if sc.Packages != nil {
		writeErr(w, 400, "host packages are unavailable in cells")
		return
	}
	sc.Isolated = true
	if sc.Loop != "" && strings.TrimSpace(req.LoopSource) == "" && strings.TrimSpace(sc.LoopSource) == "" && len(req.LoopFiles) == 0 {
		writeErr(w, http.StatusForbidden, "filesystem loop paths are not allowed in virtual cell mode")
		return
	}
	if strings.TrimSpace(sc.Agent) == "" {
		if agent := strings.TrimSpace(req.Agent); agent != "" {
			sc.Agent = agent
		}
	}
	if len(req.LoopFiles) > 0 {
		resolved, rerr := scriptpkg.ResolveVirtualBundle(req.LoopFiles, req.LoopEntry, nil, u.cellPluginMap(r.Context(), cellID))
		if rerr != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("loop bundle: %v", rerr))
			return
		}
		sc.LoopSource = resolved
	} else if strings.TrimSpace(req.LoopSource) != "" {
		sc.LoopSource = req.LoopSource
	}
	if strings.TrimSpace(req.Instructions) != "" {
		sc.Instructions = req.Instructions
	}
	if strings.TrimSpace(req.Model) != "" {
		sc.Model = req.Model
	}
	if strings.TrimSpace(sc.Agent) != "" {
		rec, gerr := u.deps.Cells.GetAgent(r.Context(), cellID, sc.Agent)
		if gerr != nil {
			if strings.TrimSpace(sc.LoopSource) == "" {
				writeErr(w, http.StatusNotFound, "unknown agent "+sc.Agent)
				return
			}
		} else {
			if strings.TrimSpace(sc.LoopSource) == "" {
				if len(rec.LoopFiles) > 0 {
					resolved, rerr := scriptpkg.ResolveVirtualBundle(rec.LoopFiles, rec.LoopEntry, nil, u.cellPluginMap(r.Context(), cellID))
					if rerr != nil {
						writeErr(w, http.StatusBadRequest, fmt.Sprintf("loop bundle: %v", rerr))
						return
					}
					sc.LoopSource = resolved
				} else {
					sc.LoopSource = rec.LoopSrc
				}
				sc.Loop = sc.Agent + ".ts"
			}
			if strings.TrimSpace(sc.Instructions) == "" {
				sc.Instructions = rec.InstructionsMD
			}
			if a, derr := decodeStudioAgent(rec.AgentYAML); derr == nil {
				if strings.TrimSpace(sc.Model) == "" {
					sc.Model = a.Model
				}
				if strings.TrimSpace(sc.Safety) == "" && (a.Safety == "default" || a.Safety == "none") {
					sc.Safety = a.Safety
				}
				if len(sc.Extras) == 0 && len(a.Extras) > 0 {
					sc.Extras = a.Extras
				}
			}
		}
	}
	if strings.TrimSpace(sc.LoopSource) != "" {
		label := sc.Agent
		if label == "" {
			label = "looptest"
		}
		expanded, rerr := scriptpkg.ResolveVirtualSource(label+".ts", sc.LoopSource, u.cellPluginMap(r.Context(), cellID))
		if rerr != nil {
			writeErr(w, http.StatusBadRequest, rerr.Error())
			return
		}
		sc.LoopSource = expanded
	}
	if sc.Timeout != "" {
		if d, err := time.ParseDuration(sc.Timeout); err == nil && d > 30*time.Second {
			sc.Timeout = "30s"
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, err := looptest.RunWithResult(ctx, sc)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

func (u *UI) handleCellUsage(w http.ResponseWriter, r *http.Request, cellID string) {
	cell, ok := u.requireActiveCell(w, r.Context(), cellID)
	if !ok {
		return
	}
	if u.deps.Users.Store == nil {
		writeErr(w, http.StatusServiceUnavailable, "the usage ledger is not wired on this instance")
		return
	}
	day := r.URL.Query().Get("day")
	if day == "" {
		day = runtime.DayKey(time.Now())
	}
	rows, err := u.deps.Users.Store.UsageDaily(day)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var filtered []runtime.UsageRow
	var input, output, calls, failed, costMicro, workerCPUMS, cpuTimeMS, wallTimeMS, memMBMS, ingressBytes, egressBytes int64
	for _, row := range rows {
		if !cells.IsCellQualified(row.Agent, cellID) && row.UserID != cells.TenantID(cellID) {
			continue
		}
		if cells.IsCellQualified(row.Agent, cellID) {
			row.Agent = cells.StripPrefix(row.Agent, cellID)
		}
		filtered = append(filtered, row)
		input += row.Input
		output += row.Output
		calls += row.Calls
		failed += row.Failed
		costMicro += row.CostMicroUSD
		workerCPUMS += row.WorkerCPUMS
		cpuTimeMS += row.CPUTimeMS
		wallTimeMS += row.WallTimeMS
		memMBMS += row.MemoryMBMS
		ingressBytes += row.SandboxIngressBytes
		egressBytes += row.SandboxEgressBytes
	}
	if filtered == nil {
		filtered = []runtime.UsageRow{}
	}
	storageBytes := u.tenantStorageBytes(r.Context(), cells.TenantID(cellID))
	tenants := map[string]bool{}
	for _, row := range filtered {
		if row.UserID != "" {
			tenants[row.UserID] = true
		}
	}
	tenantCount := len(tenants)
	if tenantCount == 0 && storageBytes > 0 {
		tenantCount = 1
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"day":  day,
		"rows": filtered,
		"totals": map[string]any{
			"input":                 input,
			"output":                output,
			"billable":              input + output,
			"calls":                 calls,
			"failed":                failed,
			"cost_micro_usd":        costMicro,
			"worker_cpu_ms":         workerCPUMS,
			"cpu_time_ms":           cpuTimeMS,
			"wall_time_ms":          wallTimeMS,
			"memory_mb_ms":          memMBMS,
			"memory_mb_min":         runtime.MemoryMBMinFromMBMS(memMBMS),
			"sandbox_ingress_bytes": ingressBytes,
			"sandbox_egress_bytes":  egressBytes,
			"sandbox_total_bytes":   ingressBytes + egressBytes,
			"storage_bytes":         storageBytes,
			"storage_max_bytes":     u.effectiveCellStorageCap(cell),
		},
		"tenant_storage": map[string]int64{
			cells.TenantID(cellID): storageBytes,
		},
		"tenants": tenantCount,
	})
}
