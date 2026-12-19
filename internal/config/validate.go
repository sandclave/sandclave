package config

import (
	"fmt"
	"net/url"
	"os"
	posixpath "path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/core/memory/locality"
	"github.com/sandclave/sandclave/internal/core/safety"
	"github.com/sandclave/sandclave/internal/core/storedb"
)

func validateCellsConfig(path string, c *Config) error {
	cellsCfg := c.Runtime.Cells
	switch cellsCfg.Workload {
	case "", "production", "demo":
	default:
		return fmt.Errorf("%s: runtime.cells.workload must be production, demo or empty", path)
	}
	if cellsCfg.Workload == "production" {
		if browserLabels(cellsCfg.DefaultWorkerLabels) {
			return fmt.Errorf("%s: production default_worker_labels cannot target browser workers", path)
		}
		for _, labels := range cellsCfg.PlanWorkerLabels {
			if browserLabels(labels) {
				return fmt.Errorf("%s: production plan_worker_labels cannot target browser workers", path)
			}
		}
		for _, profile := range cellsCfg.SharedShellProfiles {
			if browserLabels(c.Profiles.Shell[strings.TrimSpace(profile)].Labels) {
				return fmt.Errorf("%s: production shell profile cannot target browser workers", path)
			}
		}
	}
	if cellsCfg.DefaultMaxAgents < 0 {
		return fmt.Errorf("%s: runtime.cells.default_max_agents must be >= 0", path)
	}
	if cellsCfg.DefaultMaxChannels < 0 {
		return fmt.Errorf("%s: runtime.cells.default_max_channels must be >= 0", path)
	}
	if cellsCfg.DefaultMaxSessions < 0 {
		return fmt.Errorf("%s: runtime.cells.default_max_sessions must be >= 0", path)
	}
	if cellsCfg.MaxDemoCells < 0 {
		return fmt.Errorf("%s: runtime.cells.max_demo_cells must be >= 0", path)
	}
	if s := strings.TrimSpace(cellsCfg.DemoCellTTL); s != "" {
		switch strings.ToLower(s) {
		case "0", "off", "disabled":
		default:
			if d, err := time.ParseDuration(s); err != nil || d <= 0 {
				return fmt.Errorf("%s: runtime.cells.demo_cell_ttl %q must be a positive duration (or \"off\")", path, cellsCfg.DemoCellTTL)
			}
		}
	}
	if cellsCfg.DefaultDailyCPUTimeMS < 0 {
		return fmt.Errorf("%s: runtime.cells.default_daily_cpu_time_ms must be >= 0", path)
	}
	if cellsCfg.DefaultDailyMemoryMBMin < 0 {
		return fmt.Errorf("%s: runtime.cells.default_daily_memory_mb_min must be >= 0", path)
	}
	if cellsCfg.DefaultInboxMaxDepth < 0 || cellsCfg.DefaultCellInboxDepth < 0 || cellsCfg.DefaultMaxMessageBytes < 0 ||
		cellsCfg.DefaultMaxJobTimeoutS < 0 || cellsCfg.DefaultMaxBgJobTimeoutS < 0 ||
		cellsCfg.DefaultSyncQueueWaitS < 0 || cellsCfg.DefaultBgQueueWaitS < 0 ||
		cellsCfg.DefaultMaxConcurrentJob < 0 || cellsCfg.DefaultMaxQueuedJobs < 0 ||
		cellsCfg.DefaultMaxJobCPUs < 0 || cellsCfg.DefaultMaxJobPIDs < 0 ||
		cellsCfg.DefaultWriteBackFiles < 0 || cellsCfg.DefaultVMSliceTimeoutMS < 0 ||
		cellsCfg.DefaultVMMaxOpsPerTurn < 0 || cellsCfg.DefaultVMTurnTimeoutS < 0 {
		return fmt.Errorf("%s: runtime.cells guardrail defaults must be >= 0", path)
	}
	for field, raw := range map[string]string{
		"default_max_memory":           cellsCfg.DefaultMaxMemory,
		"default_max_task_memory":      cellsCfg.DefaultMaxTaskMemory,
		"default_max_storage":          cellsCfg.DefaultMaxStorage,
		"default_daily_bandwidth":      cellsCfg.DefaultDailyBandwidth,
		"default_max_job_tmp_bytes":    cellsCfg.DefaultMaxJobTmpBytes,
		"default_max_job_output_bytes": cellsCfg.DefaultMaxJobOutputByte,
		"default_max_write_back_bytes": cellsCfg.DefaultWriteBackBytes,
		"default_vm_memory_bytes":      cellsCfg.DefaultVMMemoryBytes,
	} {
		if s := strings.TrimSpace(raw); s != "" {
			if n, err := ParseByteSize(s); err != nil || n < 0 {
				return fmt.Errorf("%s: runtime.cells.%s: %q is not a non-negative size", path, field, raw)
			}
		}
	}
	if _, err := NormalizeWorkerLabels(cellsCfg.DefaultWorkerLabels); err != nil {
		return fmt.Errorf("%s: runtime.cells.default_worker_labels: %w", path, err)
	}
	for planName, lbls := range cellsCfg.PlanWorkerLabels {
		if strings.TrimSpace(planName) == "" {
			return fmt.Errorf("%s: runtime.cells.plan_worker_labels: plan key cannot be empty", path)
		}
		if _, err := NormalizeWorkerLabels(lbls); err != nil {
			return fmt.Errorf("%s: runtime.cells.plan_worker_labels[%q]: %w", path, planName, err)
		}
	}
	if defEP := strings.TrimSpace(cellsCfg.DefaultEgressProfile); defEP != "" {
		if _, ok := c.Profiles.Egress[defEP]; !ok {
			return fmt.Errorf("%s: runtime.cells.default_egress_profile references unknown profiles.egress %q", path, defEP)
		}
	}
	for planName, rawEP := range cellsCfg.PlanEgressProfiles {
		if strings.TrimSpace(planName) == "" {
			return fmt.Errorf("%s: runtime.cells.plan_egress_profiles: plan key cannot be empty", path)
		}
		if ep := strings.TrimSpace(rawEP); ep != "" {
			if _, ok := c.Profiles.Egress[ep]; !ok {
				return fmt.Errorf("%s: runtime.cells.plan_egress_profiles[%q] references unknown profiles.egress %q", path, planName, ep)
			}
		}
	}
	if len(cellsCfg.SharedShellProfiles) > 0 {
		if !IsIsolatedSandboxProvider(c.Runtime.Sandbox.ProviderName()) {
			return fmt.Errorf("%s: runtime.cells.shared_shell_profiles requires an isolated runtime.sandbox.provider (remote, gvisor, or microsandbox)", path)
		}
		for _, rawName := range cellsCfg.SharedShellProfiles {
			name := strings.TrimSpace(rawName)
			if name == "" {
				return fmt.Errorf("%s: runtime.cells.shared_shell_profiles entries cannot be empty", path)
			}
			sp, ok := c.Profiles.Shell[name]
			if !ok {
				return fmt.Errorf("%s: runtime.cells.shared_shell_profiles references unknown shell profile %q", path, name)
			}
			if err := validateShellProfile(path, "runtime.cells.shared_shell_profiles", name, sp, c); err != nil {
				return err
			}
		}
	}
	if defShell := strings.TrimSpace(cellsCfg.DefaultShellProfile); defShell != "" {
		if !cellsCfg.HasSharedShellProfile(defShell) {
			return fmt.Errorf("%s: runtime.cells.default_shell_profile %q must be listed in runtime.cells.shared_shell_profiles", path, defShell)
		}
	}
	if !cellsCfg.Enabled {
		return nil
	}
	if !c.Runtime.Credentials.Enabled {
		return fmt.Errorf("%s: runtime.cells.enabled requires runtime.credentials.enabled", path)
	}
	if reservedChannelPath(cellsCfg.WebhookPrefix()) {
		return fmt.Errorf("%s: runtime.cells.telegram_webhook_prefix %q conflicts with reserved system paths", path, cellsCfg.WebhookPrefix())
	}
	if reservedChannelPath(cellsCfg.ChannelPrefix()) {
		return fmt.Errorf("%s: runtime.cells.channel_webhook_prefix %q conflicts with reserved system paths", path, cellsCfg.ChannelPrefix())
	}
	if patternsOverlap(cellsCfg.WebhookPrefix(), true, cellsCfg.ChannelPrefix(), true) {
		return fmt.Errorf("%s: runtime.cells.channel_webhook_prefix (%s) overlaps runtime.cells.telegram_webhook_prefix (%s)", path, cellsCfg.ChannelPrefix(), cellsCfg.WebhookPrefix())
	}
	if cellsCfg.TelegramManager.Enabled {
		m := strings.TrimSpace(cellsCfg.TelegramManager.Mode)
		if m != "" && m != "webhook" && m != "polling" {
			return fmt.Errorf("%s: runtime.cells.telegram_manager.mode %q must be \"webhook\" or \"polling\"", path, cellsCfg.TelegramManager.Mode)
		}
		if strings.TrimSpace(cellsCfg.TelegramManager.BotToken) == "" {
			return fmt.Errorf("%s: runtime.cells.telegram_manager.bot_token is required when telegram_manager is enabled", path)
		}
		if base := strings.TrimSpace(cellsCfg.TelegramManager.APIBase); base != "" {
			u, err := url.Parse(base)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("%s: runtime.cells.telegram_manager.api_base must be an absolute http(s) URL", path)
			}
		}
		if cellsCfg.TelegramManager.EffectiveMode() == "webhook" {
			if strings.TrimSpace(c.Gateway.PublicURL) == "" {
				return fmt.Errorf("%s: runtime.cells.telegram_manager webhook mode requires gateway.public_url", path)
			}
			mgrPath := cellsCfg.TelegramManager.EffectivePath()
			if reservedChannelPath(mgrPath) {
				return fmt.Errorf("%s: runtime.cells.telegram_manager.webhook_path %q conflicts with reserved system paths", path, mgrPath)
			}
			if patternsOverlap(cellsCfg.WebhookPrefix(), true, mgrPath, true) {
				return fmt.Errorf("%s: runtime.cells.telegram_manager.webhook_path (%s) overlaps runtime.cells.telegram_webhook_prefix (%s)", path, mgrPath, cellsCfg.WebhookPrefix())
			}
			if patternsOverlap(cellsCfg.ChannelPrefix(), true, mgrPath, true) {
				return fmt.Errorf("%s: runtime.cells.telegram_manager.webhook_path (%s) overlaps runtime.cells.channel_webhook_prefix (%s)", path, mgrPath, cellsCfg.ChannelPrefix())
			}
			if c.IsRegional() && strings.TrimSpace(cellsCfg.TelegramManager.WebhookSecret) == "" {
				return fmt.Errorf("%s: regional topology: runtime.cells.telegram_manager.webhook_secret is required in webhook mode so webhooks validate across instances", path)
			}
		}
	}
	return nil
}

// AdminConfig configures the admin plane: health, readiness, metrics, the admin
// API and the console. Its HTTP routes are served on gateway.listen, the
// engine's one HTTP port, under /admin/ plus /healthz, /readyz and /metrics.
func ValidateModelOptions(name string, m Model, path string) error {
	switch m.Provider {
	case "anthropic", "openai", "openai-responses", "openai-decisions", "gemini", "gemini-decisions", "systemone", "rerank", "sandclave":
	default:
		return fmt.Errorf("%s: model %q has unsupported provider %q", path, name, m.Provider)
	}
	if m.Timeout != "" {
		if d, err := ParseEvery(m.Timeout); err != nil || d <= 0 {
			return fmt.Errorf("%s: model %q timeout %q must be a positive duration", path, name, m.Timeout)
		}
	}
	if m.Retry < 0 {
		return fmt.Errorf("%s: model %q retry must be >= 0", path, name)
	}
	if m.MaxTokens < 0 {
		return fmt.Errorf("%s: model %q max_tokens must be >= 0", path, name)
	}
	if m.MaxTokensCap < 0 {
		return fmt.Errorf("%s: model %q max_tokens_cap must be >= 0", path, name)
	}
	switch strings.ToLower(strings.TrimSpace(m.Thinking)) {
	case "", "off", "low", "medium", "high", "xhigh", "max":
	default:
		return fmt.Errorf("%s: model %q has unsupported thinking level %q (want off|low|medium|high|xhigh|max)", path, name, m.Thinking)
	}
	if m.Provider == "rerank" || IsDecisionProvider(m.Provider) {
		if m.Stream != nil {
			return fmt.Errorf("%s: model %q uses provider %q, which does not support stream", path, name, m.Provider)
		}
		if len(m.ServerTools) > 0 {
			return fmt.Errorf("%s: model %q uses provider %q, which does not support server_tools", path, name, m.Provider)
		}
		if m.Thinking != "" {
			return fmt.Errorf("%s: model %q uses provider %q, which does not support thinking", path, name, m.Provider)
		}
		if m.MaxTokens > 0 || m.MaxTokensCap > 0 {
			return fmt.Errorf("%s: model %q uses provider %q, which does not support max_tokens", path, name, m.Provider)
		}
	}
	if m.Stream != nil {
		switch m.Provider {
		case "anthropic", "openai-responses":
			if !*m.Stream {
				return fmt.Errorf("%s: model %q sets stream: false, which provider %q does not support", path, name, m.Provider)
			}
		case "gemini":
			if *m.Stream {
				return fmt.Errorf("%s: model %q sets stream: true, which provider \"gemini\" does not support (gemini interactions are non-streaming)", path, name)
			}
		}
	}
	if len(m.ServerTools) > 0 && m.Provider == "anthropic" {
		return fmt.Errorf("%s: model %q sets server_tools, which provider \"anthropic\" does not support", path, name)
	}
	return nil
}

// validateMemoryProviders refuses a backend whose provider the engine cannot open.
func validateMemoryProviders(path string, c *Config) error {
	for bname, b := range c.Memory.Backends {
		if memoryProviderKnown(b.Provider) {
			continue
		}
		// The prefix used to be required. Saying so beats "unsupported
		// provider", which reads as if the backend were unknown when it is
		// only misspelled.
		if name, ok := strings.CutPrefix(b.Provider, "builtin:"); ok && memoryProviderKnown(name) {
			return fmt.Errorf("%s: memory backend %q has provider %q — providers are unprefixed now, write %q",
				path, bname, b.Provider, name)
		}
		return fmt.Errorf("%s: memory backend %q has unsupported provider %q", path, bname, b.Provider)
	}
	return nil
}

// validateMemoryScoping runs the store isolation rules over every declared
// profile and the built-in preset.
func validateMemoryScoping(path string, c *Config) error {
	check := func(label string, stores map[string]Store) error {
		for sname, s := range stores {
			if err := validateStoreScoping(path, label, sname, s); err != nil {
				return err
			}
		}
		return nil
	}
	if err := check("built-in memory profile", DefaultMemoryProfile().Stores); err != nil {
		return err
	}
	for pname, p := range c.Profiles.Memory {
		if err := check(fmt.Sprintf("memory profile %q", pname), p.Stores); err != nil {
			return err
		}
	}
	for aname, a := range c.Agents {
		if a.Memory.IsInline {
			if err := check(fmt.Sprintf("agent %q inline memory", aname), a.Memory.Inline.Stores); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateMemorySections checks a replacement memory.backends and
// profiles.memory against an otherwise loaded config, with the checks a
// restart would run on them: providers, retention, store isolation, locality,
// the reserved profile name, and every agent's memory reference. It is how
// Studio dry-runs a memory edit without writing the file.
func ValidateMemorySections(path string, base *Config, backends map[string]Backend, profiles map[string]MemoryProfile) error {
	if base == nil {
		return fmt.Errorf("%s: no configuration to validate against", path)
	}
	clone := *base
	clone.Memory.Backends = make(map[string]Backend, len(backends))
	for k, v := range backends {
		clone.Memory.Backends[k] = v
	}
	if len(clone.Memory.Backends) == 0 {
		clone.Memory.Backends["main_db"] = base.ImplicitMainDB()
	}
	clone.Profiles.Memory = profiles
	for _, check := range []func(string, *Config) error{
		validateMemoryRetention, validateMemoryScoping, validateMemoryProviders, validateMemoryLocality,
	} {
		if err := check(path, &clone); err != nil {
			return err
		}
	}
	if _, clash := profiles["conversational"]; clash {
		return fmt.Errorf("%s: profiles.memory defines %q, which is reserved for the built-in profile", path, "conversational")
	}
	for _, name := range sortedAgentNames(clone.Agents) {
		if err := clone.ValidateAgent(name, clone.Agents[name], path); err != nil {
			return err
		}
	}
	return nil
}

func sortedAgentNames(m map[string]Agent) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// validateMemoryRetention rejects a store retention that would silently become
// zero — the failure mode the field shipped with. It walks every declared
// profile and the built-in preset, neither of which is otherwise checked here;
// the built-in one matters because it ships the two spellings ("30d",
// "forever") a deployment inherits without writing anything at all.
func validateMemoryRetention(path string, c *Config) error {
	check := func(label string, stores map[string]Store) error {
		for sname, s := range stores {
			if s.Retention == "" {
				continue
			}
			if _, err := ParseRetention(s.Retention); err != nil {
				return fmt.Errorf("%s: %s store %q: invalid retention %q (use ms, s, m, h, d, or \"forever\"): %w",
					path, label, sname, s.Retention, err)
			}
		}
		return nil
	}
	if err := check("built-in memory profile", DefaultMemoryProfile().Stores); err != nil {
		return err
	}
	for pname, p := range c.Profiles.Memory {
		if err := check(fmt.Sprintf("memory profile %q", pname), p.Stores); err != nil {
			return err
		}
	}
	for aname, a := range c.Agents {
		if a.Memory.IsInline {
			if err := check(fmt.Sprintf("agent %q inline memory", aname), a.Memory.Inline.Stores); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateMemoryLocality enforces the two rules locality makes true.
//
// In a regional cell, a store that carries durable conversation data must not
// live on an instance-local backend: the session can move to another instance,
// and its history would disappear. The stores that carry it are the ones the
// recall plugins read — `dialogue` and `facts`, plus `semantic` when
// plugin:semantic is selected — and a profile may opt out with locality_ok.
//
// Every tier bounds volatile memory: the backend either sets max_entries or
// every store bound to it sets a retention. Volatile is process-wide memory
// shared by every session, and without one of the two it grows until the
// process dies.
func validateMemoryLocality(path string, c *Config) error {
	type profileCheck struct {
		label string
		p     MemoryProfile
	}
	profiles := []profileCheck{{"built-in memory profile", DefaultMemoryProfile()}}
	for name, p := range c.Profiles.Memory {
		profiles = append(profiles, profileCheck{fmt.Sprintf("memory profile %q", name), p})
	}
	for name, a := range c.Agents {
		if a.Memory.IsInline {
			profiles = append(profiles, profileCheck{fmt.Sprintf("agent %q inline memory profile", name), a.Memory.Inline})
		}
	}

	for _, prof := range profiles {
		if c.IsRegional() {
			durable := map[string]bool{"dialogue": true, "facts": true}
			if prof.p.Recall == "plugin:semantic" {
				durable["semantic"] = true
			}
			for sname, s := range prof.p.Stores {
				if !durable[sname] || s.LocalityOK {
					continue
				}
				b, ok := c.Memory.Backends[s.Backend]
				if !ok {
					continue // unresolved backend: another check or boot reports it
				}
				if locality.For(b.Provider, "regional") == locality.Instance {
					return fmt.Errorf("%s: regional topology: %s store %q is on backend %q (provider %s), which is instance-local; a session that moves to another instance would lose its conversation. Move it to a shared backend or set locality_ok: true on the store", path, prof.label, sname, s.Backend, b.Provider)
				}
			}
		}
		for sname, s := range prof.p.Stores {
			b, ok := c.Memory.Backends[s.Backend]
			if !ok || b.Provider != "volatile" {
				continue
			}
			if retentionBounded(s.Retention) || backendMaxEntries(b.Config) > 0 {
				continue
			}
			return fmt.Errorf("%s: %s store %q is bound to volatile backend %q, which sets no max_entries and carries no TTL; volatile memory is shared by every session in the process and grows without bound. Set max_entries on the backend or retention on the store", path, prof.label, sname, s.Backend)
		}
	}
	return nil
}

// retentionBounded reports whether a store's retention actually expires rows.
// "forever", empty and zero all mean no TTL.
func retentionBounded(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	d, err := ParseRetention(raw)
	return err == nil && d > 0
}

// backendMaxEntries reads an optional max_entries from a backend's config map.
// YAML decodes integers as int; the wider forms are accepted so a config built
// by a program is not refused over a type.
func backendMaxEntries(cfg map[string]any) int {
	switch v := cfg["max_entries"].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case uint64:
		return int(v)
	case float64:
		return int(v)
	default:
		return 0
	}
}

// poolNameRe keeps pool names key-safe: the name lives in tenancy row keys
// and in grant rows, whose separator is "|".
var poolNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// validateStoreScoping checks one store's isolation config: a pool binding
// takes no scope of its own, and pool names must be key-safe.
func validateStoreScoping(path, owner, sname string, s Store) error {
	if s.Pool != "" {
		if s.Scope != "" {
			return fmt.Errorf("%s: %s store %q sets both pool and scope — a pool-bound store does not take a scope; the pool is the isolation boundary", path, owner, sname)
		}
		if !poolNameRe.MatchString(s.Pool) {
			return fmt.Errorf("%s: %s store %q: pool name %q must be 1-64 chars of letters, digits or . _ -", path, owner, sname, s.Pool)
		}
		return nil
	}
	switch s.Scope {
	case "", "user", "agent":
	default:
		return fmt.Errorf("%s: %s store %q: unsupported scope %q (want user or agent)", path, owner, sname, s.Scope)
	}
	return nil
}

// validateSafetyProfiles rejects a safety reference the engine cannot resolve.
// Every branch of resolveSafety that is not "", "none" or "default" needs a
// profiles.safety entry, and every filter named inside one needs to be a filter
// the baseline actually has — an unknown filter would otherwise be dropped from
// the chain without a word.
func validateSafetyProfiles(path string, c *Config) error {
	known := map[string]bool{}
	for _, n := range safety.FilterNames() {
		known[n] = true
	}
	var customRefs []string
	for name := range c.Safety.Classifiers {
		ref := "classifier:" + name
		known[ref] = true
		customRefs = append(customRefs, ref)
	}
	for name := range c.Safety.ScriptFilters {
		ref := "script:" + name
		known[ref] = true
		customRefs = append(customRefs, ref)
	}
	sort.Strings(customRefs)
	knownList := append(append([]string{}, safety.FilterNames()...), customRefs...)
	for pname, p := range c.Profiles.Safety {
		for _, f := range p.Filters {
			if !known[f] {
				return fmt.Errorf("%s: profiles.safety %q names unknown filter %q (known: %s)",
					path, pname, f, strings.Join(knownList, ", "))
			}
		}
	}
	for name, a := range c.Agents {
		switch a.Safety {
		case "", "none", "default":
		default:
			if _, ok := c.Profiles.Safety[a.Safety]; !ok {
				return fmt.Errorf("%s: agent %q references unknown safety profile %q (use \"default\", \"none\", or a profiles.safety entry)",
					path, name, a.Safety)
			}
		}
	}
	for name, p := range c.Profiles.Agent {
		switch p.Safety {
		case "", "none", "default":
		default:
			if _, ok := c.Profiles.Safety[p.Safety]; !ok {
				return fmt.Errorf("%s: spawn profile %q references unknown safety profile %q (use \"default\", \"none\", or a profiles.safety entry)",
					path, name, p.Safety)
			}
		}
	}
	return nil
}

// ValidateSafetySections checks a proposed replacement for the deployment's
// safety profiles, model-backed classifiers, and custom script filters against the
// rest of the config. It runs the same checks boot runs, so a Studio edit is
// refused for the reasons a restart would fail.
func ValidateSafetySections(path string, base *Config, profiles map[string]SafetyProfile, classifiers map[string]ClassifierProfile, scriptFilters map[string]ScriptFilterProfile) error {
	if base == nil {
		return fmt.Errorf("%s: no configuration to validate against", path)
	}
	clone := *base
	clone.Profiles.Safety = profiles
	clone.Safety.Classifiers = classifiers
	clone.Safety.ScriptFilters = scriptFilters
	if err := validateClassifiers(path, &clone); err != nil {
		return err
	}
	if err := validateScriptFilters(path, &clone); err != nil {
		return err
	}
	return validateSafetyProfiles(path, &clone)
}

// validateClassifiers checks the model-backed safety classifiers. The model
// must exist and be engine-keyed: a user-keyed moderation model would let a
// user without a key disable the classifier. Labels with no allow action are
// rejected because the model would then have no way to say "benign".
func validateClassifiers(path string, c *Config) error {
	validSource := map[string]bool{
		"channel": true, "agent": true, "scheduler": true, "system": true,
	}
	for name, p := range c.Safety.Classifiers {
		if name == "" || strings.ContainsAny(name, " \t/:|") {
			return fmt.Errorf("%s: safety.classifiers: %q is not a valid classifier name", path, name)
		}
		if p.Model == "" {
			return fmt.Errorf("%s: safety.classifiers.%s: model is required", path, name)
		}
		m, ok := c.Models[p.Model]
		if !ok {
			return fmt.Errorf("%s: safety.classifiers.%s references unknown model %q", path, name, p.Model)
		}
		switch m.Provider {
		case "anthropic", "openai", "openai-responses", "gemini", "sandclave":
		default:
			return fmt.Errorf("%s: safety.classifiers.%s model %q uses provider %q, which cannot answer a classification call", path, name, p.Model, m.Provider)
		}
		if m.UserKeyed() {
			return fmt.Errorf("%s: safety.classifiers.%s model %q has key_source: user; a classifier must use an engine-owned key so a missing user key cannot disable moderation", path, name, p.Model)
		}
		if p.Prompt != "" {
			if _, ok := c.Prompts[p.Prompt]; !ok {
				return fmt.Errorf("%s: safety.classifiers.%s references unknown prompt %q", path, name, p.Prompt)
			}
		}
		switch p.Mode {
		case "", "enforce", "shadow":
		default:
			return fmt.Errorf("%s: safety.classifiers.%s: mode %q is not enforce or shadow", path, name, p.Mode)
		}
		for _, d := range p.Directions {
			switch d {
			case "ingress", "egress":
			default:
				return fmt.Errorf("%s: safety.classifiers.%s: direction %q is not ingress or egress", path, name, d)
			}
		}
		for _, s := range p.Sources {
			if !validSource[s] {
				return fmt.Errorf("%s: safety.classifiers.%s: source %q is not channel, agent, scheduler, or system", path, name, s)
			}
		}
		if p.Threshold != nil && (*p.Threshold < 0 || *p.Threshold > 1) {
			return fmt.Errorf("%s: safety.classifiers.%s: threshold must be between 0 and 1", path, name)
		}
		if p.Timeout != "" {
			if d, err := time.ParseDuration(p.Timeout); err != nil || d <= 0 {
				return fmt.Errorf("%s: safety.classifiers.%s: timeout %q must be a positive duration", path, name, p.Timeout)
			}
		}
		for _, field := range []struct {
			name  string
			value string
		}{
			{"on_error", p.OnError},
			{"on_saturated", p.OnSaturated},
			{"on_budget_exhausted", p.OnBudget},
		} {
			switch field.value {
			case "", "block", "pass":
			default:
				return fmt.Errorf("%s: safety.classifiers.%s: %s %q is not block or pass", path, name, field.name, field.value)
			}
		}
		if len(p.Categories) == 0 {
			return fmt.Errorf("%s: safety.classifiers.%s: categories must name at least one label", path, name)
		}
		allow := false
		for label, rawAction := range p.Categories {
			action, target := safety.ParseCategoryAction(rawAction)
			switch action {
			case "allow":
				allow = true
			case "review", "block":
			case "redirect":
				if _, ok := c.Models[target]; !ok {
					return fmt.Errorf("%s: safety.classifiers.%s.categories.%s: redirect targets unknown model %q", path, name, label, target)
				}
			default:
				return fmt.Errorf("%s: safety.classifiers.%s: category %q action %q is not allow, review, block, or redirect:<model>", path, name, label, rawAction)
			}
		}
		if !allow {
			return fmt.Errorf("%s: safety.classifiers.%s: categories need at least one allow label (for example safe: allow), or the model has no way to report benign text", path, name)
		}
		if p.MaxTokens < 0 {
			return fmt.Errorf("%s: safety.classifiers.%s: max_tokens must not be negative", path, name)
		}
		if p.MaxInputChars < 0 {
			return fmt.Errorf("%s: safety.classifiers.%s: max_input_chars must not be negative", path, name)
		}
		if p.MaxConcurrency < 0 {
			return fmt.Errorf("%s: safety.classifiers.%s: max_concurrency must not be negative", path, name)
		}
		if p.Cache.Size < 0 {
			return fmt.Errorf("%s: safety.classifiers.%s: cache.size must not be negative", path, name)
		}
		if p.Cache.TTL != "" {
			if d, err := time.ParseDuration(p.Cache.TTL); err != nil || d <= 0 {
				return fmt.Errorf("%s: safety.classifiers.%s: cache.ttl %q must be a positive duration", path, name, p.Cache.TTL)
			}
		}
		if p.Budget.TokensPerDay < 0 {
			return fmt.Errorf("%s: safety.classifiers.%s: budget.tokens_per_day must not be negative", path, name)
		}
	}
	return nil
}

func validateScriptFilters(path string, c *Config) error {
	validSource := map[string]bool{
		"channel": true, "agent": true, "scheduler": true, "system": true,
	}
	baseDir := ""
	if path != "" && path != "config" && path != "test" {
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			baseDir = path
		} else {
			baseDir = filepath.Dir(path)
		}
	}
	for name, p := range c.Safety.ScriptFilters {
		if name == "" || strings.ContainsAny(name, " \t/:|") || len(name) > 64 {
			return fmt.Errorf("%s: safety.script_filters: %q is not a valid script filter name", path, name)
		}
		hasSrc := strings.TrimSpace(p.Source) != ""
		hasFile := strings.TrimSpace(p.File) != ""
		if hasSrc && hasFile {
			return fmt.Errorf("%s: safety.script_filters.%s: cannot set both source and file", path, name)
		}
		if !hasSrc && !hasFile {
			return fmt.Errorf("%s: safety.script_filters.%s: source or file is required", path, name)
		}
		resolved := p.Source
		if hasFile {
			filePath := strings.TrimSpace(p.File)
			if !filepath.IsAbs(filePath) && baseDir != "" {
				filePath = filepath.Join(baseDir, filePath)
			}
			raw, err := os.ReadFile(filePath)
			if err != nil {
				return fmt.Errorf("%s: safety.script_filters.%s: read file %q: %w", path, name, p.File, err)
			}
			resolved = string(raw)
		}
		if err := safety.ValidateScriptSource(resolved); err != nil {
			return fmt.Errorf("%s: safety.script_filters.%s: %w", path, name, err)
		}
		p.Resolved = resolved
		c.Safety.ScriptFilters[name] = p

		for _, d := range p.Directions {
			switch d {
			case "ingress", "egress":
			default:
				return fmt.Errorf("%s: safety.script_filters.%s: direction %q is not ingress or egress", path, name, d)
			}
		}
		for _, s := range p.Sources {
			if !validSource[s] {
				return fmt.Errorf("%s: safety.script_filters.%s: source %q is not channel, agent, scheduler, or system", path, name, s)
			}
		}
		if p.Timeout != "" {
			d, err := time.ParseDuration(p.Timeout)
			if err != nil || d <= 0 {
				return fmt.Errorf("%s: safety.script_filters.%s: timeout %q must be a positive duration", path, name, p.Timeout)
			}
			if d > 10*time.Second {
				return fmt.Errorf("%s: safety.script_filters.%s: timeout %q must be at most 10s", path, name, p.Timeout)
			}
		}
		if p.InstrBudget < 0 {
			return fmt.Errorf("%s: safety.script_filters.%s: instr_budget must not be negative", path, name)
		}
		switch p.OnError {
		case "", "pass", "block":
		default:
			return fmt.Errorf("%s: safety.script_filters.%s: on_error %q is not pass or block", path, name, p.OnError)
		}
	}
	return nil
}

// validateHTTPTools checks the declarative tools.http block. These tools are
// model-visible and reach the network, so names, URLs, timeouts and response
// caps are all validated at boot rather than failing on a turn.
func validateHTTPTools(path string, c *Config) error {
	seen := map[string]bool{}
	for i, t := range c.Tools.HTTP {
		label := fmt.Sprintf("tools.http[%d]", i)
		if t.Name == "" {
			return fmt.Errorf("%s: %s: name is required", path, label)
		}
		for _, r := range t.Name {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
				return fmt.Errorf("%s: %s: name %q may contain only letters, digits and . _ -", path, label, t.Name)
			}
		}
		if seen[t.Name] {
			return fmt.Errorf("%s: %s: duplicate tool name %q", path, label, t.Name)
		}
		seen[t.Name] = true
		if t.URL == "" {
			return fmt.Errorf("%s: %s: url is required", path, label)
		}
		u, err := url.Parse(t.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%s: %s: url must be an absolute http(s) URL (got %q)", path, label, t.URL)
		}
		method := strings.ToUpper(strings.TrimSpace(t.Method))
		switch method {
		case "", "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		default:
			return fmt.Errorf("%s: %s: unsupported method %q", path, label, t.Method)
		}
		if t.Params != nil {
			if typ, _ := t.Params["type"].(string); typ != "" && typ != "object" {
				return fmt.Errorf("%s: %s: params must be a JSON object schema (got type %q)", path, label, typ)
			}
		}
		if t.Timeout != "" {
			d, err := time.ParseDuration(t.Timeout)
			if err != nil || d <= 0 || d > 120*time.Second {
				return fmt.Errorf("%s: %s: timeout must be a positive duration up to 120s (got %q)", path, label, t.Timeout)
			}
		}
		if t.MaxBytes < 0 || t.MaxBytes > 10<<20 {
			return fmt.Errorf("%s: %s: max_bytes must be between 0 and 10485760", path, label)
		}
		if t.Auth != nil && t.Auth.Service == "" {
			return fmt.Errorf("%s: %s: auth.service is required when auth is set", path, label)
		}
		if err := validateEgressConfig(t.Egress, false, c.EgressOptOutAllowed(), true); err != nil {
			return fmt.Errorf("%s: %s: %w", path, label, err)
		}
		for _, h := range t.Hosts {
			if strings.TrimSpace(h) == "" || strings.Contains(h, "/") || strings.Contains(h, "://") {
				return fmt.Errorf("%s: %s: hosts entries must be bare hostnames (got %q)", path, label, h)
			}
		}
	}
	return nil
}

// validateRuntimeLabel checks one of the runtime labels (region, zone) that
// ends up in a metric label and a log line. It is a token, not free text, and
// empty is always allowed.
func validateRuntimeLabel(path, key, value string) error {
	if value == "" {
		return nil
	}
	if len(value) > 32 {
		return fmt.Errorf("%s: %s %q is longer than 32 characters", path, key, value)
	}
	for i := 0; i < len(value); i++ {
		ch := value[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
		case ch == '-' || ch == '_' || ch == '.':
		default:
			return fmt.Errorf("%s: %s %q may contain only letters, digits and . _ -", path, key, value)
		}
	}
	return nil
}

func validate(path string, c *Config) error {
	applyStudioDefaults(c)
	// An empty deployment is legal: the engine comes up as an admin/Studio
	// control plane and the first agent can be created there. Channels and
	// triggers that name an agent still fail below, so "no agents" cannot hide
	// a reference to one that does not exist.
	// runtime.scheduler.workers is not defaulted here: main treats unset as
	// "use 8", so writing 8 here would make the default
	// look like an explicit config choice.
	if c.Runtime.Persistence == "" {
		c.Runtime.Persistence = "sqlite://./data/sandclave.db"
	}
	// The built-in conversational profile names backend main_db. A deployment
	// that declares no memory backends at all gets it on the runtime store: one
	// file or one server, no extra setting, which is what a minimal config
	// promises. An explicit backend named main_db wins.
	if len(c.Memory.Backends) == 0 {
		c.Memory.Backends = map[string]Backend{"main_db": c.ImplicitMainDB()}
	}
	if off := c.Runtime.TimezoneOffsetHours; off < -12 || off > 14 {
		return fmt.Errorf("%s: runtime.timezone_offset_hours %g is outside the real-world range -12..14", path, off)
	}
	// A region ends up in a metric label and a log line, so it is a token
	// rather than free text. Empty is the default and means the deployment has
	// no regions at all. A zone is the same kind of label; it is optional even
	// in a regional cell.
	if err := validateRuntimeLabel(path, "runtime.region", c.Runtime.Region); err != nil {
		return err
	}
	if err := validateRuntimeLabel(path, "runtime.zone", c.Runtime.Zone); err != nil {
		return err
	}
	// The tier is the one setting the rest of the file is judged against, so an
	// unknown value fails here rather than falling through to single.
	switch t := strings.ToLower(strings.TrimSpace(c.Runtime.Topology)); t {
	case "", "single", "regional":
	default:
		return fmt.Errorf("%s: runtime.topology %q is not a tier (want \"single\" or \"regional\")", path, c.Runtime.Topology)
	}
	switch cs := strings.ToLower(strings.TrimSpace(c.Runtime.ConfigStore)); cs {
	case "", "file", "database":
	default:
		return fmt.Errorf("%s: runtime.config_store %q is not a mode (want \"file\" or \"database\")", path, c.Runtime.ConfigStore)
	}
	// Limits are counts and rates: a negative value is meaningless, and the
	// difference between "unset" (the default) and 0 (disabled) is carried by
	// the pointer on ephemeral_per_tenant.
	if n := c.Runtime.Limits.SessionsPerTenant; n < 0 {
		return fmt.Errorf("%s: runtime.limits.sessions_per_tenant must be >= 0 (0 disables the bound)", path)
	}
	if n := c.Runtime.Limits.EgressPerMinute; n < 0 {
		return fmt.Errorf("%s: runtime.limits.egress_per_minute must be >= 0 (0 disables the bound)", path)
	}
	if err := validateCellsConfig(path, c); err != nil {
		return err
	}
	if c.Runtime.Scheduler.Workers != nil && *c.Runtime.Scheduler.Workers <= 0 {
		return fmt.Errorf("%s: runtime.scheduler.workers must be > 0 (got %d)", path, *c.Runtime.Scheduler.Workers)
	}
	if p := c.Runtime.Limits.EphemeralPerTenant; p != nil && *p < 0 {
		return fmt.Errorf("%s: runtime.limits.ephemeral_per_tenant must be >= 0 (0 disables the bound; unset means 16)", path)
	}
	for key, raw := range map[string]string{
		"runtime.cluster.session_ttl":   c.Runtime.Cluster.SessionTTL,
		"runtime.cluster.poll_interval": c.Runtime.Cluster.PollInterval,
		"runtime.studio.chat_timeout":   c.Runtime.Studio.ChatTimeout,
	} {
		if raw == "" {
			continue
		}
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("%s: %s: %v", path, key, err)
		}
		if d <= 0 {
			return fmt.Errorf("%s: %s must be positive", path, key)
		}
	}
	// Studio trace bounds size in-memory rings. Negative is meaningless, and
	// an unbounded value is a memory hazard; zero means the built-in default.
	if n := c.Runtime.Studio.TraceEvents; n < 0 || n > 100_000 {
		return fmt.Errorf("%s: runtime.studio.trace_events must be between 0 and 100000", path)
	}
	if n := c.Runtime.Studio.TraceSessions; n < 0 || n > 10_000 {
		return fmt.Errorf("%s: runtime.studio.trace_sessions must be between 0 and 10000", path)
	}
	// Grace 0 is meaningful (shut down immediately), so this cannot join the
	// positive-duration loop above.
	if raw := strings.TrimSpace(c.Runtime.ShutdownGrace); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("%s: runtime.shutdown_grace: %v", path, err)
		}
		if d < 0 {
			return fmt.Errorf("%s: runtime.shutdown_grace must be >= 0", path)
		}
	}
	// idle_unload 0 is meaningful (disabled), so this cannot join the
	// positive-only duration loop either.
	if raw := strings.TrimSpace(c.Runtime.Sessions.IdleUnload); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("%s: runtime.sessions.idle_unload: %v", path, err)
		}
		if d < 0 {
			return fmt.Errorf("%s: runtime.sessions.idle_unload must be >= 0 (0 disables unloading)", path)
		}
	}
	if _, err := c.Runtime.VMMemoryBytes(); err != nil {
		return fmt.Errorf("%s: runtime.vm.memory_limit: %w", path, err)
	}
	if c.Runtime.VM.InstrBudget != nil && *c.Runtime.VM.InstrBudget < 0 {
		return fmt.Errorf("%s: runtime.vm.instr_budget must be >= 0", path)
	}
	if raw := strings.TrimSpace(c.Files.MaxTenantBytes); raw != "" {
		if n, err := ParseByteSize(raw); err != nil || n < 0 {
			return fmt.Errorf("%s: files.max_tenant_bytes: %q is not a non-negative size", path, c.Files.MaxTenantBytes)
		}
	}
	if raw := strings.TrimSpace(c.Files.MaxTotalBytes); raw != "" {
		if n, err := ParseByteSize(raw); err != nil || n < 0 {
			return fmt.Errorf("%s: files.max_total_bytes: %q is not a non-negative size", path, c.Files.MaxTotalBytes)
		}
	}
	if !c.Runtime.Admin.TCPEnabled() && strings.TrimSpace(c.Runtime.Admin.Socket) == "" {
		return fmt.Errorf("%s: runtime.admin.tcp is false but no runtime.admin.socket is configured", path)
	}
	if sock := strings.TrimSpace(c.Runtime.Admin.Socket); sock != "" {
		if runtime.GOOS == "windows" {
			if !strings.HasPrefix(sock, namedPipePrefix) {
				return fmt.Errorf("%s: runtime.admin.socket on Windows must be a named pipe like %ssandclave-admin (got %q)", path, namedPipePrefix, sock)
			}
		} else if strings.HasPrefix(sock, namedPipePrefix) {
			return fmt.Errorf("%s: runtime.admin.socket %q is a Windows named pipe; use a filesystem socket path on this platform", path, sock)
		}
	}
	// CORS origins are exact origins, never a wildcard: the admin API carries
	// the bearer token, and "*" here would let any page on the machine read it
	// back out of a response.
	for _, origin := range c.Runtime.Admin.CORSOrigins {
		if origin == "*" {
			return fmt.Errorf("%s: runtime.admin.cors_origins: \"*\" is refused; name the exact origin (e.g. http://127.0.0.1:5173)", path)
		}
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
			(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return fmt.Errorf("%s: runtime.admin.cors_origins: %q is not an origin like http://127.0.0.1:5173", path, origin)
		}
	}
	for name, token := range c.Runtime.Admin.Operators {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("%s: runtime.admin.operators: an operator name is empty", path)
		}
		if strings.TrimSpace(token) == "" {
			return fmt.Errorf("%s: runtime.admin.operators.%s: token is empty", path, name)
		}
	}
	// Every store target is parsed here, once, so that a scheme this build has
	// no backend for is a boot error naming the schemes that exist — rather than
	// a directory named after the scheme nothing could open.
	for _, t := range []struct {
		key     string
		target  string
		allowed []string
	}{
		{"runtime.persistence", c.Runtime.Persistence, []string{storedb.BackendSQLite, storedb.BackendPostgres}},
		{"runtime.identity.persistence", c.Runtime.Identity.Persistence, []string{storedb.BackendSQLite, storedb.BackendPostgres}},
		{"runtime.credentials.persistence", c.Runtime.Credentials.Persistence, []string{storedb.BackendSQLite, storedb.BackendPostgres}},
		{"runtime.cells.persistence", c.Runtime.Cells.Persistence, []string{storedb.BackendSQLite, storedb.BackendPostgres}},
		{"runtime.log_plane.persistence", c.Runtime.LogPlane.Persistence, []string{storedb.BackendFile}},
	} {
		if strings.TrimSpace(t.target) == "" {
			continue
		}
		if _, err := storedb.ParseTarget(t.target, t.allowed...); err != nil {
			// The parser's own "storedb:" prefix reads oddly inside a config error.
			return fmt.Errorf("%s: %s: %s", path, t.key, strings.TrimPrefix(err.Error(), "storedb: "))
		}
	}
	if c.Runtime.Credentials.Enabled && c.CredentialsMasterKeyEnv() == "" {
		return fmt.Errorf("%s: runtime.credentials.enabled requires master_key_env to name the env var holding the master key", path)
	}
	switch strings.ToLower(strings.TrimSpace(c.Runtime.Credentials.EngineWide)) {
	case "", "allow", "maintenance":
	default:
		return fmt.Errorf("%s: runtime.credentials.engine_wide %q is not a mode (want \"allow\", \"maintenance\", or unset)", path, c.Runtime.Credentials.EngineWide)
	}

	// Prompt registry: each entry names exactly one source, and every reference
	// to a prompt key (instructions, tool description overrides) must resolve.
	for name, p := range c.Prompts {
		n := 0
		if p.File != "" {
			n++
		}
		if p.Inline != "" {
			n++
		}
		if p.Text != "" {
			n++
		}
		if n == 0 {
			return fmt.Errorf("%s: prompt %q has no file, inline, or text", path, name)
		}
		if n > 1 {
			return fmt.Errorf("%s: prompt %q sets more than one of file/inline/text; pick one", path, name)
		}
	}
	if err := validatePromptRefs(path, c); err != nil {
		return err
	}

	// tools.policy.default. ToolVisibility reads this as "anything that is not
	// exactly none allows everything", so a typo like "non" exposed every tool
	// in the registry. The permissive default stays — an omitted key means every
	// tool, and that is what the docs and every existing config assume — so what
	// closes the hole is rejecting the value that is neither, not inverting the
	// comparison (which would deny every tool to every config that omits it).
	switch strings.ToLower(c.Tools.Policy.Default) {
	case "", "all", "none":
	default:
		return fmt.Errorf("%s: tools.policy.default %q is not a policy (want \"all\", \"none\", or unset)", path, c.Tools.Policy.Default)
	}
	if err := validateSandbox(path, c); err != nil {
		return err
	}
	if err := validateHTTPTools(path, c); err != nil {
		return err
	}
	for name, dir := range c.Packages {
		if name == "" || strings.ContainsAny(name, " \t/:|") {
			return fmt.Errorf("%s: packages: %q is not a valid package name", path, name)
		}
		if dir == "" {
			return fmt.Errorf("%s: packages.%s: dir is required", path, name)
		}
		// Existence is checked when a loop resolves its imports, after a
		// configdir has rebased the path onto its own directory. Checking here
		// would test a relative path against the process CWD instead.
	}

	// Memory store retention. This runs over every declared profile AND the
	// built-in preset, because a retention that does not parse is silently
	// zero — which is how the shipped `retention: "30d"` came to mean "never
	// expires" while looking configured.
	if err := validateMemoryRetention(path, c); err != nil {
		return err
	}

	// Store isolation: the shared: refusal and the pool-binding rules, over
	// every declared profile and the built-in preset — a store a profile
	// declares but no agent references is still refused, because a boot that
	// tolerates it would silently reinterpret it if an agent picked it up.
	if err := validateMemoryScoping(path, c); err != nil {
		return err
	}

	// Model-backed classifiers and custom script filters must resolve before profiles reference them.
	if err := validateClassifiers(path, c); err != nil {
		return err
	}
	if err := validateScriptFilters(path, c); err != nil {
		return err
	}

	// Safety profile names. An unknown one used to resolve to safety.None with
	// no warning, so a typo in an agent's safety: field turned the core-owned
	// chain off silently — the opposite of failing closed.
	if err := validateSafetyProfiles(path, c); err != nil {
		return err
	}

	for name, a := range c.Agents {
		if a.Loop == "" {
			return fmt.Errorf("%s: agent %q has no loop", path, name)
		}
		if a.Model != "" {
			if _, ok := c.Models[a.Model]; !ok {
				return fmt.Errorf("%s: agent %q references unknown model %q", path, name, a.Model)
			}
		}
		if err := c.ValidateAgent(name, a, path); err != nil {
			return err
		}
	}

	// Validate spawn profiles: capabilities must sit under the global ceiling,
	// and references to models, shell, and memory profiles must resolve.
	for pname, p := range c.Profiles.Agent {
		if err := c.ValidateSpawnProfile(pname, p, path); err != nil {
			return err
		}
	}

	// The shared HTTP listener: one port for every HTTP channel now. Default
	// to :8080 when unset; operators typically bind loopback behind a proxy.
	if c.Gateway.Listen == "" {
		c.Gateway.Listen = ":8080"
	}
	if c.Gateway.PublicURL != "" {
		if !strings.HasPrefix(c.Gateway.PublicURL, "http://") && !strings.HasPrefix(c.Gateway.PublicURL, "https://") {
			return fmt.Errorf("%s: gateway.public_url must start with http:// or https:// (got %q)", path, c.Gateway.PublicURL)
		}
	}
	if _, err := c.Gateway.ParseTrustedProxies(); err != nil {
		return fmt.Errorf("%s: gateway.trusted_proxies: %w", path, err)
	}
	if c.Gateway.RouterMailboxSize < 0 {
		return fmt.Errorf("%s: gateway.router_mailbox_size must be >= 0 (got %d)", path, c.Gateway.RouterMailboxSize)
	}
	if c.Gateway.RouterWorkers < 0 {
		return fmt.Errorf("%s: gateway.router_workers must be >= 0 (got %d)", path, c.Gateway.RouterWorkers)
	}
	if _, err := c.Gateway.EffectiveRouteStateCacheTTL(); err != nil {
		return fmt.Errorf("%s: gateway.route_state_cache_ttl: %w", path, err)
	}

	if err := validateChannelList(path, c, c.Gateway.Channels); err != nil {
		return err
	}

	for name, m := range c.Models {
		if err := ValidateModelOptions(name, m, path); err != nil {
			return err
		}
		switch m.KeySource {
		case "", "config":
		case "user":
			// Per-user keys live in the credential store; without it every call
			// would fail at request time, so refuse the configuration at boot.
			if !c.Runtime.Credentials.Enabled {
				return fmt.Errorf("%s: model %q has key_source: user, which requires runtime.credentials.enabled", path, name)
			}
			if m.APIKey != "" {
				return fmt.Errorf("%s: model %q has key_source: user and an api_key; remove api_key (a user-keyed model never sends an operator key)", path, name)
			}
		default:
			return fmt.Errorf("%s: model %q has unsupported key_source %q (want config or user)", path, name, m.KeySource)
		}
	}

	// Search engines are optional; none configured leaves web_search in
	// honest-unavailable mode. Engine names are the provider selectors. A key
	// is NOT required at validation: it may be a lazy secret reference and an
	// unresolvable credential skips the engine at construction with a warning
	// (uniform honest-degradation), never a boot failure.
	for ename, ecfg := range c.Search.Engines {
		switch ename {
		case "doubao", "ollama", "youtube", "google_search", "x_search", "stackoverflow", "github":
		default:
			return fmt.Errorf("%s: unsupported search engine %q (want doubao, ollama, google_search, x_search, stackoverflow, github, or youtube)", path, ename)
		}
		if strings.TrimSpace(ecfg.Timeout) != "" {
			if d, err := ParseEvery(ecfg.Timeout); err != nil || d <= 0 {
				return fmt.Errorf("%s: search.engines.%s.timeout %q must be a positive duration", path, ename, ecfg.Timeout)
			}
		}
		if strings.TrimSpace(ecfg.Site) != "" && ename != "stackoverflow" {
			return fmt.Errorf("%s: search.engines.%s sets site, which only stackoverflow uses", path, ename)
		}
		if strings.TrimSpace(ecfg.Model) != "" && ename != "google_search" && ename != "x_search" {
			return fmt.Errorf("%s: search.engines.%s sets model, which only google_search and x_search use", path, ename)
		}
		if strings.TrimSpace(ecfg.Reasoning) != "" {
			if ename != "x_search" {
				return fmt.Errorf("%s: search.engines.%s sets reasoning, which only x_search uses", path, ename)
			}
			switch strings.ToLower(strings.TrimSpace(ecfg.Reasoning)) {
			case "none", "low", "medium", "high":
			default:
				return fmt.Errorf("%s: search.engines.x_search.reasoning %q must be none, low, medium, or high", path, ecfg.Reasoning)
			}
		}
		if err := validateEgressConfig(ecfg.Egress, false, c.EgressOptOutAllowed(), true); err != nil {
			return fmt.Errorf("%s: search.engines.%s: %w", path, ename, err)
		}
	}
	if n := len(c.Search.Engines); n > 0 {
		if c.Search.Default == "" {
			if n > 1 {
				return fmt.Errorf("%s: search has %d engines; set search.default to the one used when a call omits `engine`", path, n)
			}
			for ename := range c.Search.Engines {
				c.Search.Default = ename
			}
		} else if _, ok := c.Search.Engines[c.Search.Default]; !ok {
			return fmt.Errorf("%s: search.default %q is not a configured engine", path, c.Search.Default)
		}
	}

	if err := validateNetConfig(path, c); err != nil {
		return err
	}

	if eng := strings.ToLower(strings.TrimSpace(c.Browser.Engine)); eng != "" && eng != "chromium" && eng != "firefox" && eng != "webkit" {
		return fmt.Errorf("%s: browser.engine must be chromium, firefox, or webkit (got %q)", path, c.Browser.Engine)
	}
	if strings.TrimSpace(c.Browser.WSEndpoint) != "" && strings.TrimSpace(c.Browser.CDPURL) != "" {
		return fmt.Errorf("%s: browser.ws_endpoint and browser.cdp_url are mutually exclusive", path)
	}
	if strings.TrimSpace(c.Browser.CDPURL) != "" && c.Browser.EngineName() != "chromium" {
		return fmt.Errorf("%s: browser.cdp_url requires chromium browser.engine (got %q)", path, c.Browser.EngineName())
	}
	if c.Browser.MaxSessions < 0 {
		return fmt.Errorf("%s: browser.max_sessions must be >= 0", path)
	}
	if strings.TrimSpace(c.Browser.Timeout) != "" {
		if d, err := ParseEvery(c.Browser.Timeout); err != nil || d <= 0 {
			return fmt.Errorf("%s: browser.timeout %q must be a positive duration", path, c.Browser.Timeout)
		}
	}
	if strings.TrimSpace(c.Browser.IdleTimeout) != "" {
		if d, err := ParseEvery(c.Browser.IdleTimeout); err != nil || d <= 0 {
			return fmt.Errorf("%s: browser.idle_timeout %q must be a positive duration", path, c.Browser.IdleTimeout)
		}
	}

	if err := validateMemoryProviders(path, c); err != nil {
		return err
	}
	if err := validateMemoryLocality(path, c); err != nil {
		return err
	}

	// "conversational" is the one built-in memory profile, and it is resolved
	// before profiles.memory is consulted — so a user profile of that name
	// would never run. Refusing the name is better than silently ignoring it.
	if _, clash := c.Profiles.Memory["conversational"]; clash {
		return fmt.Errorf("%s: profiles.memory defines %q, which is reserved for the built-in profile", path, "conversational")
	}

	// Media blob store: fs (default) or s3. S3 requires bucket and region;
	// credentials may be lazy references and an unresolvable one skips the
	// store at boot with a warning, never a boot failure.
	switch c.Media.Backend {
	case "", "fs":
		if !c.IsRegional() && (c.Media.S3.Bucket != "" || c.Media.S3.Endpoint != "" || c.Media.S3.Region != "") {
			return fmt.Errorf("%s: media.s3 requires media.backend: s3", path)
		}
	case "s3":
		if c.Media.S3.Bucket == "" || c.Media.S3.Region == "" {
			return fmt.Errorf("%s: media backend s3 requires s3.bucket and s3.region", path)
		}
	default:
		return fmt.Errorf("%s: unsupported media backend %q (want fs or s3)", path, c.Media.Backend)
	}
	if c.Media.PresignTTL != "" {
		d, err := ParseEvery(c.Media.PresignTTL)
		if err != nil || d <= 0 {
			return fmt.Errorf("%s: media.presign_ttl must be a positive duration (got %q)", path, c.Media.PresignTTL)
		}
		if c.Media.Backend == "s3" && d > 7*24*time.Hour {
			return fmt.Errorf("%s: media.presign_ttl %q exceeds S3 maximum 168h (7d)", path, c.Media.PresignTTL)
		}
	}
	if c.Media.TempURL.TTL != "" {
		d, err := ParseEvery(c.Media.TempURL.TTL)
		if err != nil || d <= 0 {
			return fmt.Errorf("%s: media.temp_url.ttl must be a positive duration (got %q)", path, c.Media.TempURL.TTL)
		}
		if c.Media.Backend == "s3" && c.Media.PresignTTL == "" && d > 7*24*time.Hour {
			return fmt.Errorf("%s: media.temp_url.ttl %q exceeds S3 maximum 168h (7d)", path, c.Media.TempURL.TTL)
		}
	}
	if c.Media.Retention != "" {
		d, err := time.ParseDuration(c.Media.Retention)
		if err != nil || d < 0 {
			return fmt.Errorf("%s: media.retention must be a non-negative duration (got %q)", path, c.Media.Retention)
		}
	}
	if c.Media.DerivedTTL != "" {
		d, err := time.ParseDuration(c.Media.DerivedTTL)
		if err != nil || d < 0 {
			return fmt.Errorf("%s: media.derived_ttl must be a non-negative duration (got %q)", path, c.Media.DerivedTTL)
		}
	}
	if c.Media.GCGrace != "" {
		d, err := time.ParseDuration(c.Media.GCGrace)
		if err != nil || d < 0 {
			return fmt.Errorf("%s: media.gc_grace must be a non-negative duration (got %q)", path, c.Media.GCGrace)
		}
	}
	if c.Media.TempURL.Enabled {
		pub := strings.TrimSpace(c.Gateway.PublicURL)
		if !strings.HasPrefix(pub, "http://") && !strings.HasPrefix(pub, "https://") {
			return fmt.Errorf("%s: media.temp_url.enabled requires gateway.public_url to be an http(s) URL", path)
		}
		p := c.Media.TempURL.MediaTempURLPath()
		if !strings.HasPrefix(p, "/") || !strings.HasSuffix(p, "/") {
			return fmt.Errorf("%s: media.temp_url.path must start and end with / (got %q)", path, p)
		}
		if reservedChannelPath(p) {
			return fmt.Errorf("%s: media.temp_url.path %q conflicts with reserved system paths", path, p)
		}
		if c.Runtime.Cells.Enabled && patternsOverlap(p, true, c.Runtime.Cells.WebhookPrefix(), true) {
			return fmt.Errorf("%s: media.temp_url.path (%s) overlaps runtime.cells.telegram_webhook_prefix (%s)", path, p, c.Runtime.Cells.WebhookPrefix())
		}
		if c.Runtime.Cells.Enabled && patternsOverlap(p, true, c.Runtime.Cells.ChannelPrefix(), true) {
			return fmt.Errorf("%s: media.temp_url.path (%s) overlaps runtime.cells.channel_webhook_prefix (%s)", path, p, c.Runtime.Cells.ChannelPrefix())
		}
		if c.Runtime.Cells.Enabled && c.Runtime.Cells.TelegramManager.Enabled && c.Runtime.Cells.TelegramManager.EffectiveMode() == "webhook" &&
			patternsOverlap(p, true, c.Runtime.Cells.TelegramManager.EffectivePath(), true) {
			return fmt.Errorf("%s: media.temp_url.path (%s) overlaps runtime.cells.telegram_manager.webhook_path (%s)", path, p, c.Runtime.Cells.TelegramManager.EffectivePath())
		}
		if c.IsRegional() && strings.TrimSpace(c.Media.TempURL.Secret) == "" {
			return fmt.Errorf("%s: regional topology: media.temp_url.secret is required when media.temp_url.enabled is true", path)
		}
	}

	// File store: same backend shape as media. S3 requires bucket and region;
	// credentials may be lazy references and an unresolvable one skips the
	// file store at boot with a warning, never a boot failure (agents without
	// the files capability never touch it).
	switch c.Files.Backend {
	case "", "fs":
		if !c.IsRegional() && (c.Files.S3.Bucket != "" || c.Files.S3.Endpoint != "" || c.Files.S3.Region != "") {
			return fmt.Errorf("%s: files.s3 requires files.backend: s3", path)
		}
	case "s3":
		if c.Files.S3.Bucket == "" || c.Files.S3.Region == "" {
			return fmt.Errorf("%s: files backend s3 requires s3.bucket and s3.region", path)
		}
	default:
		return fmt.Errorf("%s: unsupported files backend %q (want fs or s3)", path, c.Files.Backend)
	}
	if c.Files.MaxFileBytes < 0 {
		return fmt.Errorf("%s: files.max_file_bytes must be >= 0", path)
	}
	if c.Files.ScratchTTL != "" {
		if _, err := time.ParseDuration(c.Files.ScratchTTL); err != nil {
			return fmt.Errorf("%s: files.scratch_ttl: %v", path, err)
		}
	}
	if c.Files.GCGrace != "" {
		if _, err := time.ParseDuration(c.Files.GCGrace); err != nil {
			return fmt.Errorf("%s: files.gc_grace: %v", path, err)
		}
	}

	if c.Audit.RetentionDays != nil && *c.Audit.RetentionDays < 0 {
		return fmt.Errorf("%s: audit.retention_days must be >= 0 (0 = keep forever)", path)
	}
	if c.Usage.RetentionDays != nil && *c.Usage.RetentionDays < 0 {
		return fmt.Errorf("%s: usage.retention_days must be >= 0 (0 = keep forever)", path)
	}
	if c.Usage.DefaultTokensPerDay < 0 {
		return fmt.Errorf("%s: usage.default_tokens_per_day must be >= 0 (0 = unlimited)", path)
	}
	if err := validateObservability(path, c.Observability); err != nil {
		return err
	}

	// The users API needs the identity layer: profiles, channel links and
	// unregistered-handle policy all live in the identity store, so enabling
	// one without the other is a boot error with the corrective spelling
	// rather than an endpoint that silently answers nothing.
	if c.Runtime.Users.Enabled && !c.Runtime.Identity.Enabled {
		return fmt.Errorf("%s: runtime.users.enabled requires runtime.identity.enabled (the profile store lives there)", path)
	}
	switch c.Runtime.Users.RegistrationMode() {
	case "open", "invite":
	default:
		return fmt.Errorf("%s: runtime.users.registration must be open or invite (got %q)", path, c.Runtime.Users.Registration)
	}
	switch strings.ToLower(strings.TrimSpace(c.Runtime.Identity.Unregistered)) {
	case "", "allow", "reject":
	default:
		return fmt.Errorf("%s: runtime.identity.unregistered must be allow or reject (got %q)", path, c.Runtime.Identity.Unregistered)
	}
	if c.Runtime.Users.LinkTTL != "" {
		if _, err := time.ParseDuration(c.Runtime.Users.LinkTTL); err != nil {
			return fmt.Errorf("%s: runtime.users.link_ttl: %v", path, err)
		}
	}

	// The identity provider, when configured, must be describable: an issuer is
	// required (it is both the discovery base and the expected `iss`), and a
	// jwks_url is only needed when discovery is not available.
	if c.Runtime.Users.OIDC != nil && c.Runtime.Users.OIDC.Issuer == "" {
		return fmt.Errorf("%s: runtime.users.oidc.issuer is required (set it or remove the block)", path)
	}
	for _, o := range c.Runtime.Users.CORSOrigins {
		// An origin is scheme://host[:port] and nothing else: a trailing slash
		// or a path would never match the browser's Origin header, so a typo
		// here would fail silently at request time.
		if !strings.HasPrefix(o, "http://") && !strings.HasPrefix(o, "https://") {
			return fmt.Errorf("%s: runtime.users.cors_origins entry %q must start with http:// or https://", path, o)
		}
		if strings.HasSuffix(o, "/") || strings.Contains(strings.TrimPrefix(strings.TrimPrefix(o, "https://"), "http://"), "/") {
			return fmt.Errorf("%s: runtime.users.cors_origins entry %q must be a bare origin (no trailing slash, no path)", path, o)
		}
	}

	switch strings.ToLower(strings.TrimSpace(c.Runtime.Mode)) {
	case "", "self_hosted", "hosted":
	default:
		return fmt.Errorf("%s: runtime.mode must be self_hosted or hosted (got %q)", path, c.Runtime.Mode)
	}
	if c.HostedMode() && c.Plugins.EnforceCapabilities != nil && !*c.Plugins.EnforceCapabilities {
		return fmt.Errorf("%s: runtime.mode=hosted requires plugins.enforce_capabilities=true", path)
	}

	for sname, s := range c.MCP.Servers {
		if s.Command == "" && s.URL == "" {
			return fmt.Errorf("%s: mcp server %q has neither command nor url", path, sname)
		}
		if strings.TrimSpace(s.Command) != "" && strings.TrimSpace(s.URL) == "" {
			if c.HostedMode() {
				return fmt.Errorf("%s: mcp.servers.%s: host-launched stdio MCP (command) is disabled when runtime.mode is hosted; use a Streamable HTTP endpoint (url)", path, sname)
			}
			if s.Sandbox != nil && s.UnsafeHost {
				return fmt.Errorf("%s: mcp.servers.%s: cannot set both sandbox and unsafe_host", path, sname)
			}
			if s.Sandbox == nil && !s.UnsafeHost {
				return fmt.Errorf("%s: mcp.servers.%s: stdio MCP server must configure sandbox (env, image, or rootfs) to run inside gVisor/Microsandbox, or set unsafe_host: true to explicitly allow raw host execution (local mode only)", path, sname)
			}
			if s.Sandbox != nil {
				if err := c.validateMCPSandbox(path, "mcp.servers."+sname+".sandbox", s.Sandbox); err != nil {
					return err
				}
			}
		} else if s.Sandbox != nil || s.UnsafeHost {
			return fmt.Errorf("%s: mcp.servers.%s: sandbox and unsafe_host apply only to command-based stdio servers", path, sname)
		}
		if s.Egress != nil && !s.Egress.IsZero() {
			if strings.TrimSpace(s.URL) == "" {
				return fmt.Errorf("%s: mcp.servers.%s: egress applies only to url-based HTTP servers (use sandbox.net for stdio MCP)", path, sname)
			}
			if err := validateEgressConfig(s.Egress, false, c.EgressOptOutAllowed(), true); err != nil {
				return fmt.Errorf("%s: mcp.servers.%s: %w", path, sname, err)
			}
		}
	}

	// A regional cell's promises are only true if every instance shares the
	// state they claim to share. Each refusal names the setting and the fix,
	// because silently accepting one is how a "fleet" ends up with per-instance
	// copies of data: local blobs, a local memory store, a local log plane.
	// Rules that need the environment (ADMIN_TOKEN) are checked at boot in
	// main, where the environment is resolvable.
	if c.IsRegional() {
		if storedb.BackendFor(c.Runtime.Persistence) != storedb.BackendPostgres {
			return fmt.Errorf("%s: regional topology: runtime.persistence is not a PostgreSQL target; every instance would keep its own database. Set runtime.persistence to the shared postgres:// DSN", path)
		}
		for _, t := range []struct {
			key    string
			target string
		}{
			{"runtime.identity.persistence", c.Runtime.Identity.Persistence},
			{"runtime.credentials.persistence", c.Runtime.Credentials.Persistence},
			{"runtime.cells.persistence", c.Runtime.Cells.Persistence},
		} {
			if strings.TrimSpace(t.target) == "" {
				continue
			}
			parsed, err := storedb.ParseTarget(t.target, storedb.BackendSQLite, storedb.BackendPostgres)
			if err == nil && parsed.Backend != storedb.BackendPostgres {
				return fmt.Errorf("%s: regional topology: %s is a SQLite target; each instance would keep its own copy. Unset it to follow runtime.persistence, or point it at the shared PostgreSQL server", path, t.key)
			}
		}
		for name, b := range c.Memory.Backends {
			if b.Provider == "sqlite" {
				return fmt.Errorf("%s: regional topology: memory backend %q uses provider sqlite; every instance would keep its own memory. Use postgres, pgvector, qdrant or redisvector", path, name)
			}
		}
		if c.Media.Backend != "s3" {
			return fmt.Errorf("%s: regional topology: media.backend is %q; every instance would keep its own blobs. Set media.backend: s3", path, backendOrDefault(c.Media.Backend, "fs"))
		}
		if c.Files.HasExplicitStore() && c.Files.Backend != "s3" {
			return fmt.Errorf("%s: regional topology: files.backend is %q; every instance would keep its own files. Set files.backend: s3 or omit files.backend/dir to share media's S3 store", path, backendOrDefault(c.Files.Backend, "fs"))
		}
		if strings.TrimSpace(c.Runtime.LogPlane.Persistence) != "" {
			return fmt.Errorf("%s: regional topology: runtime.log_plane.persistence is set; a local log-plane directory would be per-instance. Unset it to keep the log in the runtime store", path)
		}
	}

	seenTriggerNames := map[string]bool{}
	for idx, tr := range c.Triggers {
		name := strings.TrimSpace(tr.Name)
		if name == "" {
			return fmt.Errorf("%s: triggers[%d]: name is required", path, idx)
		}
		if seenTriggerNames[name] {
			return fmt.Errorf("%s: duplicate trigger name %q", path, name)
		}
		seenTriggerNames[name] = true
		every := strings.TrimSpace(tr.Every)
		cron := strings.TrimSpace(tr.Cron)
		if every != "" && cron != "" {
			return fmt.Errorf("%s: trigger %q sets both every and cron; pick one", path, name)
		}
		if every != "" {
			d, err := ParseEvery(every)
			if err != nil {
				return fmt.Errorf("%s: trigger %q every: %w", path, name, err)
			}
			if d < 100*time.Millisecond {
				return fmt.Errorf("%s: trigger %q every %q is shorter than 100ms", path, name, every)
			}
		}
		if cron != "" {
			if err := ValidateCron(cron); err != nil {
				return fmt.Errorf("%s: trigger %q: %w", path, name, err)
			}
		}
		if every != "" || cron != "" || tr.Target.Profile != "" {
			prof := strings.TrimSpace(tr.Target.Profile)
			if prof == "" {
				return fmt.Errorf("%s: trigger %q target.profile is required", path, name)
			}
			_, inAgents := c.Agents[prof]
			_, inProfiles := c.Profiles.Agent[prof]
			if !inAgents && !inProfiles {
				return fmt.Errorf("%s: trigger %q target.profile %q is neither a configured agent nor a spawn profile", path, name, prof)
			}
		}
	}

	return nil
}

// backendOrDefault renders an optional backend setting for an error message,
// naming the default when the key is absent.
func backendOrDefault(value, def string) string {
	if value == "" {
		return def
	}
	return value
}

// AllowedCapabilitySet is the global capability ceiling: the configured
// plugins.allow_capabilities, or the permissive backward-compatible default
// set when the ceiling is empty.
func (c *Config) AllowedCapabilitySet() map[string]bool {
	allowedCaps := map[string]bool{}
	for _, cap := range c.Plugins.AllowCapabilities {
		allowedCaps[cap] = true
	}
	// If the global ceiling is empty, be permissive for backward compat.
	if len(allowedCaps) == 0 {
		for _, cap := range DefaultCapabilities {
			allowedCaps[cap] = true
		}
		allowedCaps["shell.exec"] = true
		allowedCaps["net.ssh"] = true
		allowedCaps["agent.spawn"] = true
		allowedCaps["agent.request"] = true
		allowedCaps["channel.push"] = true
		allowedCaps["net.mail"] = true
		allowedCaps["scheduler"] = true
		allowedCaps["files"] = true
		allowedCaps["users"] = true
		allowedCaps["session.state"] = true
		allowedCaps["os.env"] = true
	}
	return allowedCaps
}

// ValidateAgent checks one agent definition against this config — the same
// rules the boot-time validate applies to every entry of agents:. The
// runtime agent registry (PUT /admin/api/agents/{name}) runs it before
// building the definition, so an agent installed live is held to exactly the
// standard a boot one is. Model existence is the caller's check: boot
// validates against the file's models:, the registry against the live model
// manager, which a runtime model upsert may have extended. `a` is taken by
// value and defaults applied to it are not written back — mirroring the
// range-loop copy in validate.
func (c *Config) ValidateAgent(name string, a Agent, path string) error {
	allowedCaps := c.AllowedCapabilitySet()

	if a.HistoryBudget <= 0 {
		a.HistoryBudget = 6000
	}
	caps := a.Capabilities
	if len(caps) == 0 {
		caps = DefaultCapabilities
	}
	for _, cap := range caps {
		if !allowedCaps[cap] {
			return fmt.Errorf("%s: agent %q capability %q not in plugins.allow_capabilities", path, name, cap)
		}
	}
	if a.Shell != "" {
		if !allowedCaps["shell.exec"] {
			return fmt.Errorf("%s: agent %q uses shell but lacks shell.exec capability", path, name)
		}
		if c.Profiles.Shell != nil {
			if _, ok := c.Profiles.Shell[a.Shell]; !ok {
				return fmt.Errorf("%s: agent %q references unknown shell profile %q", path, name, a.Shell)
			}
			if err := validateShellProfile(path, name, a.Shell, c.Profiles.Shell[a.Shell], c); err != nil {
				return err
			}
		} else {
			return fmt.Errorf("%s: agent %q references unknown shell profile %q", path, name, a.Shell)
		}
	}
	if a.SSH != "" {
		if !allowedCaps["net.ssh"] {
			return fmt.Errorf("%s: agent %q uses ssh but lacks net.ssh capability", path, name)
		}
		if c.Profiles.SSH == nil {
			return fmt.Errorf("%s: agent %q references unknown ssh profile %q", path, name, a.SSH)
		}
		sp, ok := c.Profiles.SSH[a.SSH]
		if !ok {
			return fmt.Errorf("%s: agent %q references unknown ssh profile %q", path, name, a.SSH)
		}
		if err := validateSSHProfile(path, name, a.SSH, sp); err != nil {
			return err
		}
	}
	if err := c.validateNetRef(path, "agent "+name, a.Net); err != nil {
		return err
	}
	if a.Memory.IsInline || a.Memory.Profile != "" {
		if !allowedCaps["memory"] {
			return fmt.Errorf("%s: agent %q uses memory but lacks memory capability", path, name)
		}
		if a.Memory.Profile != "conversational" {
			// Resolve the store set: a named profiles.memory reference or an
			// inline profile. Either way, every store's backend must exist.
			stores := a.Memory.Inline.Stores
			if !a.Memory.IsInline {
				mp, ok := c.Profiles.Memory[a.Memory.Profile]
				if !ok {
					return fmt.Errorf("%s: agent %q references unknown memory profile %q", path, name, a.Memory.Profile)
				}
				stores = mp.Stores
			}
			for sname, store := range stores {
				if _, ok := c.Memory.Backends[store.Backend]; !ok {
					return fmt.Errorf("%s: agent %q store %q references unknown backend %q", path, name, sname, store.Backend)
				}
				if err := validateStoreScoping(path, name, sname, store); err != nil {
					return err
				}
			}
		}
	}
	if a.Budget.TokensPerDay < 0 {
		return fmt.Errorf("%s: agent %q budget.tokens_per_day must be >= 0", path, name)
	}
	if strings.TrimSpace(a.Budget.Window) != "" {
		if d, err := ParseEvery(a.Budget.Window); err != nil || d <= 0 {
			return fmt.Errorf("%s: agent %q budget.window %q must be a positive duration", path, name, a.Budget.Window)
		}
	}
	if len(a.Skills) > 0 {
		if !allowedCaps["tools"] {
			return fmt.Errorf("%s: agent %q has skills but lacks tools capability", path, name)
		}
	}
	// can_contact targets must resolve to a configured agent or a spawn
	// profile. Default-deny ACLs are enforced at runtime; this only rejects
	// broken references at install time.
	for _, target := range a.CanContact {
		if _, ok := c.Agents[target]; ok {
			continue
		}
		if c.Profiles.Agent != nil {
			if _, ok := c.Profiles.Agent[target]; ok {
				continue
			}
		}
		return fmt.Errorf("%s: agent %q can_contact target %q is neither a configured agent nor a spawn profile", path, name, target)
	}
	return nil
}

// validatePromptRefs checks every reference into the prompts registry: agent
// and spawn-profile instructions, and tool description overrides. A reference
// to a key that is not defined is a boot error, never a silent empty prompt.
func validatePromptRefs(path string, c *Config) error {
	has := func(key string) bool {
		_, ok := c.Prompts[key]
		return ok
	}
	for name, a := range c.Agents {
		if a.Instructions.Prompt != "" && !has(a.Instructions.Prompt) {
			return fmt.Errorf("%s: agent %q instructions references unknown prompt %q", path, name, a.Instructions.Prompt)
		}
	}
	for pname, p := range c.Profiles.Agent {
		if p.Instructions.Prompt != "" && !has(p.Instructions.Prompt) {
			return fmt.Errorf("%s: spawn profile %q instructions references unknown prompt %q", path, pname, p.Instructions.Prompt)
		}
	}
	for tname, o := range c.Tools.Policy.Overrides {
		if o.Kind != nil {
			switch strings.ToLower(strings.TrimSpace(*o.Kind)) {
			case "", "read", "write", "destructive":
			default:
				return fmt.Errorf("%s: tool override %q kind must be read, write or destructive (got %q)", path, tname, *o.Kind)
			}
		}
		if o.Description != nil && o.Description.IsRef && !has(o.Description.Value) {
			return fmt.Errorf("%s: tool override %q description references unknown prompt %q", path, tname, o.Description.Value)
		}
		for pname, po := range o.Params {
			if po.Description.IsRef && !has(po.Description.Value) {
				return fmt.Errorf("%s: tool override %q param %q description references unknown prompt %q", path, tname, pname, po.Description.Value)
			}
		}
	}
	return nil
}

// ResolveMemoryProfile returns the concrete memory profile for an agent.
// It expands `conversational`, then named profiles.memory entries,
// then inline profiles.
func (c *Config) ResolveMemoryProfile(a Agent) MemoryProfile {
	if a.Memory.Profile == "conversational" {
		// Ensure the default backend is present if not already defined.
		mp := DefaultMemoryProfile()
		if c.Memory.Backends == nil {
			c.Memory.Backends = map[string]Backend{}
		}
		if _, ok := c.Memory.Backends["main_db"]; !ok {
			c.Memory.Backends["main_db"] = Backend{
				Provider: "sqlite",
				Config: map[string]any{
					"path": "./data/sandclave.db",
				},
			}
		}
		return mp
	}
	if a.Memory.Profile != "" {
		if mp, ok := c.Profiles.Memory[a.Memory.Profile]; ok {
			return mp
		}
	}
	if a.Memory.IsInline {
		return a.Memory.Inline
	}
	return MemoryProfile{}
}

// defaultPersistence is the runtime store a configuration that names none gets:
func validateObservability(path string, obs ObservabilityConfig) error {
	tr := obs.Tracing
	if !tr.Enabled {
		return nil
	}
	provider := strings.ToLower(strings.TrimSpace(tr.Provider))
	switch provider {
	case "", "otlp":
		if strings.TrimSpace(tr.Endpoint) == "" {
			return fmt.Errorf("%s: observability.tracing.endpoint is required when enabled with provider otlp", path)
		}
	case "langfuse":
		hasAuth := false
		for k, v := range tr.Headers {
			if strings.EqualFold(strings.TrimSpace(k), "authorization") && strings.TrimSpace(v) != "" {
				hasAuth = true
				break
			}
		}
		if !hasAuth && (strings.TrimSpace(tr.PublicKey) == "" || strings.TrimSpace(tr.SecretKey) == "") {
			return fmt.Errorf("%s: observability.tracing with provider langfuse requires public_key and secret_key (or Authorization header)", path)
		}
	default:
		return fmt.Errorf("%s: observability.tracing.provider must be otlp or langfuse (got %q)", path, tr.Provider)
	}
	if ep := strings.TrimSpace(tr.Endpoint); ep != "" {
		u, err := url.Parse(ep)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%s: observability.tracing.endpoint must be an http(s) URL (got %q)", path, tr.Endpoint)
		}
	}
	if tr.SampleRate != nil && (*tr.SampleRate < 0 || *tr.SampleRate > 1) {
		return fmt.Errorf("%s: observability.tracing.sample_rate must be between 0 and 1", path)
	}
	if tr.BatchSize < 0 {
		return fmt.Errorf("%s: observability.tracing.batch_size must be >= 0", path)
	}
	if strings.TrimSpace(tr.FlushInterval) != "" {
		if _, err := ParseEvery(tr.FlushInterval); err != nil {
			return fmt.Errorf("%s: observability.tracing.flush_interval: %w", path, err)
		}
	}
	if strings.TrimSpace(tr.Timeout) != "" {
		if _, err := ParseEvery(tr.Timeout); err != nil {
			return fmt.Errorf("%s: observability.tracing.timeout: %w", path, err)
		}
	}
	return nil
}

func (c *Config) validateMCPSandbox(path, prefix string, s *MCPSandboxConfig) error {
	hasEnv := strings.TrimSpace(s.Env) != ""
	hasImage := strings.TrimSpace(s.Image) != ""
	hasRootfs := strings.TrimSpace(s.Rootfs) != ""
	count := 0
	for _, b := range []bool{hasEnv, hasImage, hasRootfs} {
		if b {
			count++
		}
	}
	if count != 1 {
		return fmt.Errorf("%s: %s requires exactly one of env, image, or rootfs", path, prefix)
	}
	if hasEnv {
		if _, ok := c.Environments[strings.TrimSpace(s.Env)]; !ok {
			return fmt.Errorf("%s: %s references unknown environment %q", path, prefix, s.Env)
		}
	}
	switch strings.ToLower(strings.TrimSpace(s.Network)) {
	case "", "none", "public":
	default:
		return fmt.Errorf("%s: %s network %q is invalid (use none or public)", path, prefix, s.Network)
	}
	if !s.Net.IsZero() {
		if err := c.validateNetRef(path, prefix, s.Net); err != nil {
			return err
		}
	}
	for i, m := range s.Mounts {
		if strings.TrimSpace(m.Source) == "" {
			return fmt.Errorf("%s: %s.mounts[%d].source is required", path, prefix, i)
		}
		dest := posixpath.Clean(strings.TrimSpace(m.Dest))
		if !posixpath.IsAbs(dest) || dest == "/" || dest != strings.TrimSpace(m.Dest) {
			return fmt.Errorf("%s: %s.mounts[%d].dest %q must be a clean absolute path other than /", path, prefix, i, m.Dest)
		}
	}
	return nil
}

// ValidateSpawnProfile validates a single spawn profile against c's capability ceiling,
// model/shell/ssh/net/safety/memory references, budget, and can_contact targets.
func (c *Config) ValidateSpawnProfile(pname string, p SpawnProfile, path string) error {
	allowedCaps := c.AllowedCapabilitySet()
	if p.Loop == "" {
		return fmt.Errorf("%s: spawn profile %q has no loop", path, pname)
	}
	for _, cap := range p.Capabilities {
		if !allowedCaps[cap] {
			return fmt.Errorf("%s: spawn profile %q capability %q not in plugins.allow_capabilities", path, pname, cap)
		}
	}
	if p.Model != "" {
		if _, ok := c.Models[p.Model]; !ok {
			return fmt.Errorf("%s: spawn profile %q references unknown model %q", path, pname, p.Model)
		}
	}
	if p.Shell != "" {
		if c.Profiles.Shell == nil {
			return fmt.Errorf("%s: spawn profile %q references unknown shell profile %q", path, pname, p.Shell)
		}
		if _, ok := c.Profiles.Shell[p.Shell]; !ok {
			return fmt.Errorf("%s: spawn profile %q references unknown shell profile %q", path, pname, p.Shell)
		}
		if err := validateShellProfile(path, "spawn:"+pname, p.Shell, c.Profiles.Shell[p.Shell], c); err != nil {
			return err
		}
	}
	if p.SSH != "" {
		if c.Profiles.SSH == nil {
			return fmt.Errorf("%s: spawn profile %q references unknown ssh profile %q", path, pname, p.SSH)
		}
		sp, ok := c.Profiles.SSH[p.SSH]
		if !ok {
			return fmt.Errorf("%s: spawn profile %q references unknown ssh profile %q", path, pname, p.SSH)
		}
		if err := validateSSHProfile(path, "spawn:"+pname, p.SSH, sp); err != nil {
			return err
		}
	}
	if p.Safety != "" {
		if c.Profiles.Safety == nil {
			return fmt.Errorf("%s: spawn profile %q references unknown safety profile %q", path, pname, p.Safety)
		}
		if _, ok := c.Profiles.Safety[p.Safety]; !ok {
			return fmt.Errorf("%s: spawn profile %q references unknown safety profile %q", path, pname, p.Safety)
		}
	}
	if p.Memory != "" {
		if c.Profiles.Memory == nil {
			return fmt.Errorf("%s: spawn profile %q references unknown memory profile %q", path, pname, p.Memory)
		}
		if _, ok := c.Profiles.Memory[p.Memory]; !ok {
			return fmt.Errorf("%s: spawn profile %q references unknown memory profile %q", path, pname, p.Memory)
		}
	}
	if err := c.validateNetRef(path, "spawn profile "+pname, p.Net); err != nil {
		return err
	}
	if p.Budget.TokensPerDay < 0 {
		return fmt.Errorf("%s: spawn profile %q budget.tokens_per_day must be >= 0", path, pname)
	}
	if strings.TrimSpace(p.Budget.Window) != "" {
		if d, err := ParseEvery(p.Budget.Window); err != nil || d <= 0 {
			return fmt.Errorf("%s: spawn profile %q budget.window %q must be a positive duration", path, pname, p.Budget.Window)
		}
	}
	for _, target := range p.CanContact {
		if _, ok := c.Agents[target]; ok {
			continue
		}
		if c.Profiles.Agent != nil {
			if _, ok := c.Profiles.Agent[target]; ok {
				continue
			}
		}
		return fmt.Errorf("%s: spawn profile %q can_contact target %q is neither a configured agent nor a spawn profile", path, pname, target)
	}
	return nil
}
