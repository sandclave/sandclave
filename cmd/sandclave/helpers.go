package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/caps"
	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/core/identity"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/memory"
	"github.com/sandclave/sandclave/internal/core/moderation"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/safety"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/storedb"
	"github.com/sandclave/sandclave/internal/core/telemetry"
	"github.com/sandclave/sandclave/internal/drivers/llm"
	"github.com/sandclave/sandclave/internal/drivers/s3media"
	"github.com/sandclave/sandclave/internal/worker"
)

const (
	channelLeaseTTL         = 30 * time.Second
	channelLeaseRenewEvery  = 10 * time.Second
	channelLeaseStandbyPoll = 3 * time.Second
)

type channelLeaseManager interface {
	AcquireFor(ctx context.Context, name string, ttl time.Duration) (bool, error)
	Release(ctx context.Context, name string) error
}

// runLeasedChannel runs start only while this instance holds the cluster lease
// "channel:<name>". It renews on renewEvery, cancels the running context
// immediately if the lease is lost or renewal errors, polls on standbyPoll
// while another pod holds it, and releases the lease on parent ctx cancel.
func runLeasedChannel(ctx context.Context, mgr channelLeaseManager, name string, ttl, renewEvery, standbyPoll time.Duration, start func(context.Context) error, log *slog.Logger) error {
	if mgr == nil || start == nil {
		return fmt.Errorf("channel lease %q requires lease manager and start function", name)
	}
	if ttl <= 0 {
		ttl = channelLeaseTTL
	}
	if renewEvery <= 0 {
		renewEvery = channelLeaseRenewEvery
	}
	if standbyPoll <= 0 {
		standbyPoll = channelLeaseStandbyPoll
	}
	if log == nil {
		log = slog.Default()
	}
	leaseKey := "channel:" + name
	var runCancel context.CancelFunc
	held := false

	stopOwned := func(release bool) {
		if runCancel != nil {
			runCancel()
			runCancel = nil
		}
		if held && release {
			rctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := mgr.Release(rctx, leaseKey); err != nil {
				log.Warn("channel lease release failed", "channel", name, "lease", leaseKey, "err", err)
			}
			cancel()
		}
		held = false
	}
	defer stopOwned(true)

	waitInterval := standbyPoll
	for {
		ok, err := mgr.AcquireFor(ctx, leaseKey, ttl)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if held {
				log.Warn("channel lease renewal error; fencing channel", "channel", name, "lease", leaseKey, "err", err)
				stopOwned(false)
			} else {
				log.Warn("channel lease acquire failed", "channel", name, "lease", leaseKey, "err", err)
			}
			waitInterval = standbyPoll
		} else if ok {
			if !held {
				runCtx, cancel := context.WithCancel(ctx)
				if err := start(runCtx); err != nil {
					cancel()
					log.Error("leased channel start failed", "channel", name, "err", err)
					rctx, rc := context.WithTimeout(context.Background(), 5*time.Second)
					_ = mgr.Release(rctx, leaseKey)
					rc()
					waitInterval = standbyPoll
				} else {
					runCancel = cancel
					held = true
					waitInterval = renewEvery
					log.Info("channel lease acquired", "channel", name, "lease", leaseKey)
				}
			} else {
				waitInterval = renewEvery
			}
		} else {
			if held {
				log.Warn("channel lease lost; fencing channel", "channel", name, "lease", leaseKey)
				stopOwned(false)
			}
			waitInterval = standbyPoll
		}

		timer := time.NewTimer(waitInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// warnTopologyConfig reports the topology mistakes that validation cannot see.
//
// The first is a fleet that never declared itself: a PostgreSQL runtime store
// with no runtime.topology is what every multi-instance deployment looked like
// before the tier existed, and it is exactly the configuration whose tier rules
// are not checked. The second is a regional cell whose identity or credential
// store is on a different PostgreSQL server from the runtime store: still
// shared by every instance, so not refused, but a different failure domain from
// the one the cell is designed around.
func startTelemetryExporter(ctx context.Context, tc config.TracingConfig, resolver *config.Resolver, log *slog.Logger) *telemetry.Exporter {
	pk := tc.PublicKey
	if pk != "" && resolver != nil {
		if v, ok := resolver.Resolve(ctx, pk); ok {
			pk = v
		} else {
			log.Warn("telemetry exporter public_key unresolved; exporter disabled", "credential", config.CredentialName(pk))
			return nil
		}
	}
	sk := tc.SecretKey
	if sk != "" && resolver != nil {
		if v, ok := resolver.Resolve(ctx, sk); ok {
			sk = v
		} else {
			log.Warn("telemetry exporter secret_key unresolved; exporter disabled", "credential", config.CredentialName(sk))
			return nil
		}
	}
	headers := make(map[string]string, len(tc.Headers))
	for k, raw := range tc.Headers {
		val := raw
		if val != "" && resolver != nil {
			if v, ok := resolver.Resolve(ctx, raw); ok {
				val = v
			} else {
				log.Warn("telemetry exporter header unresolved; exporter disabled", "header", k, "credential", config.CredentialName(raw))
				return nil
			}
		}
		headers[k] = val
	}
	var flushInterval, timeout time.Duration
	if strings.TrimSpace(tc.FlushInterval) != "" {
		flushInterval, _ = config.ParseEvery(tc.FlushInterval)
	}
	if strings.TrimSpace(tc.Timeout) != "" {
		timeout, _ = config.ParseEvery(tc.Timeout)
	}
	exp, err := telemetry.New(telemetry.Options{
		Provider:        tc.Provider,
		Endpoint:        tc.Endpoint,
		ServiceName:     tc.ServiceName,
		Headers:         headers,
		PublicKey:       pk,
		SecretKey:       sk,
		SampleRate:      tc.Sample(),
		IncludePayloads: tc.IncludePayloads,
		BatchSize:       tc.BatchSize,
		FlushInterval:   flushInterval,
		Timeout:         timeout,
	}, log)
	if err != nil {
		log.Warn("telemetry exporter disabled", "err", err)
		return nil
	}
	log.Info("telemetry tracing enabled", "provider", tc.Provider, "endpoint", tc.Endpoint, "payloads", tc.IncludePayloads)
	return exp
}

func warnTopologyConfig(cfg *config.Config, log *slog.Logger) {
	if strings.TrimSpace(cfg.Runtime.Topology) == "" && storedb.BackendFor(cfg.Runtime.Persistence) == storedb.BackendPostgres {
		log.Warn("runtime.persistence is PostgreSQL but runtime.topology is unset: this looks like a fleet; set runtime.topology: regional so the tier's requirements are checked")
	}
	if !cfg.IsRegional() {
		return
	}
	for _, t := range []struct {
		key    string
		target string
	}{
		{"runtime.identity.persistence", cfg.Runtime.Identity.Persistence},
		{"runtime.credentials.persistence", cfg.Runtime.Credentials.Persistence},
		{"runtime.cells.persistence", cfg.Runtime.Cells.Persistence},
	} {
		if strings.TrimSpace(t.target) == "" {
			continue
		}
		if !config.SamePostgresServer(t.target, cfg.PersistencePath()) {
			log.Warn(t.key+" is on a different PostgreSQL server from runtime.persistence: every instance can still reach it, but it is a separate failure domain from the one this cell is built around",
				"setting", t.key, "target", storedb.Display(t.target))
		}
	}
}

// gcNoOpProviders are the memory providers whose GC does not trim anything:
// each returns nil without deleting. A store that declares a window or a
// retention on one of them grows without bound while its config says otherwise
// — the same shape of untruth as a retention string that never parsed, which is
// why it is worth saying at boot.
//
// Named here rather than discovered, because the provider interface has no way
// to say "my GC is a no-op". Implementing the trimming means deleting the entry.
var gcNoOpProviders = map[string]bool{}

// warnUnenforceableGC reports stores whose backend cannot enforce the bound
// they declare. It is a warning and not a boot error on purpose: the setting is
// inert rather than harmful, and refusing to start would strand a deployment
// that has one — the same call the deprecated runtime: keys get.
func warnUnenforceableGC(cfg *config.Config, log *slog.Logger) {
	report := func(label string, stores map[string]config.Store) {
		for sname, s := range stores {
			if s.Window == 0 && s.Retention == "" {
				continue
			}
			b, ok := cfg.Memory.Backends[s.Backend]
			if !ok || !gcNoOpProviders[b.Provider] {
				continue
			}
			log.Warn("memory store declares a bound its backend does not enforce: this provider's GC deletes nothing, so the table grows without limit",
				"profile", label, "store", sname, "backend", s.Backend, "provider", b.Provider,
				"window", s.Window, "retention", s.Retention)
		}
	}
	report("built-in", config.DefaultMemoryProfile().Stores)
	for name, p := range cfg.Profiles.Memory {
		report(name, p.Stores)
	}
	for name, a := range cfg.Agents {
		if a.Memory.IsInline {
			report("agent:"+name, a.Memory.Inline.Stores)
		}
	}
}

// localURL is the URL a client on this host dials for a listen address: an
// unspecified host (":8080", "0.0.0.0:8080") is reached on loopback.
func localURL(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "http://" + listen
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

// loopbackListen reports whether an admin listen address is reachable only
// from this host, which is what makes a per-boot token a secret worth having.
//
// It is deliberately strict, and answers from the address text alone rather
// than resolving anything: an empty host (":8080") binds every interface, a
// bare port or an unparseable address is not vouched for, and a name other
// than "localhost" is not assumed to resolve to a loopback address. Anything
// this cannot vouch for is treated as reachable and requires a real token.
// hostIsLoopback reports whether a URL host is a loopback address. It is used
// only to keep operator-configured local MCP sidecars working under the
// outbound address guard; it is not an input from a model or a channel.
func hostIsLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func loopbackListen(addr string) bool {
	return config.LoopbackListen(addr)
}

// resolveAdminToken decides how the admin plane authenticates. It returns the
// break-glass bearer token ("" when named operators are the only credentials)
// and whether that token was minted for this boot.
//
// A token is always required: one is minted whenever none is configured. That
// used to depend on the console being on, and `-no-webui` with no ADMIN_TOKEN
// left an empty token, which metrics.AdminServer.auth reads as "no auth": the
// admin routes were served to anything that could reach them.
//
// A minted token is written to the log, so it is not a secret from anyone who
// can read the log; the caller serves the admin plane local-only while minted
// is true. A configured credential (ADMIN_TOKEN, or named operators) is what
// opens the admin plane to remote clients. With operators and no ADMIN_TOKEN,
// nothing is minted: a logged break-glass token beside them would be the
// weakest credential on a reachable port.
//
// A regional cell shares one admin credential. A per-boot token is unknown to
// every peer, so regional refuses to mint: ADMIN_TOKEN or operators it is.
// envToken is a parameter rather than read here so every branch is testable.
func resolveAdminToken(envToken string, hasOperators, regional bool, log *slog.Logger) (token string, minted bool, err error) {
	if log == nil {
		log = slog.Default()
	}
	if envToken != "" {
		return envToken, false, nil
	}
	if hasOperators {
		log.Info("admin authentication uses runtime.admin.operators; no break-glass token minted")
		return "", false, nil
	}
	if regional {
		return "", false, fmt.Errorf("regional topology: ADMIN_TOKEN is unset and no runtime.admin.operators resolved; every instance would mint its own per-boot token and reject the others'. Set ADMIN_TOKEN or name runtime.admin.operators")
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", false, fmt.Errorf("admin token generation: %w", err)
	}
	token = hex.EncodeToString(b)
	log.Info("admin token (set ADMIN_TOKEN to pin it)", "token", token)
	log.Warn("the admin API answers only local clients while its token is minted per boot; set ADMIN_TOKEN or runtime.admin.operators to reach it remotely")
	return token, true, nil
}

func capabilitySet(caps []string) map[string]bool {
	if len(caps) == 0 {
		caps = config.DefaultCapabilities
	}
	return stringSet(caps)
}

// gateOps restricts one op group to the capabilities the agent actually holds,
// appending what it withheld to *withheld so the boot notice reports what
// really happened rather than a hand-kept list that can drift from the wiring.
//
// enforce is plugins.enforce_capabilities; setting it false returns the map
// untouched, which is the migration escape for a configuration that relied on
// every agent having every op.
// loopViewOf projects a profile into what a loop may see: a display name and
// the handles, never an email address or a credential.
func loopViewOf(p identity.Profile) caps.LoopProfile {
	v := caps.LoopProfile{UserID: p.UserID, DisplayName: p.DisplayName}
	v.Identities = make([]caps.LoopIdentity, 0, len(p.Identities))
	for _, id := range p.Identities {
		v.Identities = append(v.Identities, caps.LoopIdentity{
			Channel: id.Channel, Username: id.Username, Name: id.Name,
		})
	}
	return v
}

func gateOps(enforce bool, agent string, granted map[string]bool, capability string,
	hs map[string]session.OpHandler, withheld *[]string) map[string]session.OpHandler {
	if !enforce || granted[capability] {
		return hs
	}
	names := make([]string, 0, len(hs))
	for n := range hs {
		names = append(names, n)
	}
	sort.Strings(names)
	*withheld = append(*withheld, fmt.Sprintf("%s (needs %s)", strings.Join(names, ", "), capability))
	return caps.Gate(hs, capability, agent, granted)
}

// loopHint explains a loop: value that names something else, or "" when there
// is nothing to say.
//
// Two mistakes land here. A tool name produces "unknown plugin", which is true
// but says nothing about what to write instead. And a loop name in its
// pre-rename spelling ("builtin:per_chat") now names nothing at all, because
// that prefix was exactly the ambiguity the rename removed: it used to be
// spelled by loops, tools and memory providers alike, and nothing in the string
// said which one a name belonged to.
func loopHint(value string, toolNames, loopNames []string) string {
	if slices.Contains(toolNames, value) {
		return value + " is a tool name, not a loop — tools are listed under skills:, while loop: takes a plugin:<name> reference or a .ts/.js path"
	}
	if name, ok := strings.CutPrefix(value, "builtin:"); ok && slices.Contains(loopNames, "plugin:"+name) {
		return "loops are spelled plugin: now, not builtin: — write plugin:" + name
	}
	return ""
}

// skillHint explains a skills: entry that names a loop or plugin instead of a
// tool, or "" when there is nothing to say.
//
// This one is worth catching because it fails silently: a loop name matches no
// registered tool, the entry is simply ignored, and the agent ends up with an
// empty tool list that looks like the tools being unavailable rather than
// misspelled.
//
// The reverse — a skills entry matching no registered tool — is deliberately
// not warned about, because a loop may legitimately list tools it declares
// itself with tool.def, which do not exist at boot.
func skillHint(value string, loopNames []string) string {
	if slices.Contains(loopNames, value) {
		return value + " is a loop/plugin name, not a tool — loops go in loop:, tools in skills:"
	}
	if name, ok := strings.CutPrefix(value, "builtin:"); ok && slices.Contains(loopNames, "plugin:"+name) {
		return "loops are spelled plugin: now, and never belong in skills: — did you mean plugin:" + name + " under loop:?"
	}
	return ""
}

// resolveInstructions sources an agent's or spawn profile's system prompt from
// either a file path or a prompts: registry key. It returns the text and the
// registry key ("" for a file source), which agent.config() surfaces as
// instructions_path vs instructions_prompt. An unreadable file or an unknown
// key is a boot error — a prompt never silently degrades to empty.
func resolveInstructions(ref config.InstructionsRef, prompts map[string]config.Prompt) (text, promptKey string, err error) {
	if ref.Prompt != "" {
		p, ok := prompts[ref.Prompt]
		if !ok {
			return "", "", fmt.Errorf("instructions references unknown prompt %q", ref.Prompt)
		}
		return p.Content, ref.Prompt, nil
	}
	if ref.File == "" {
		return "", "", nil
	}
	b, err := os.ReadFile(ref.File)
	if err != nil {
		return "", "", fmt.Errorf("read %s: %w", ref.File, err)
	}
	return string(b), "", nil
}

// triggerTarget resolves a trigger's target.profile to the supervisor address
// that owns it: a configured agent keeps its name, a spawn profile becomes
// "spawn:<name>" (a top-level session running that profile's loop and grants).
// An unknown profile is not fatal — the trigger scheduler logs it and skips
// that trigger.
func triggerTarget(cfg *config.Config, profile string) (string, bool) {
	if profile == "" {
		return "", false
	}
	if _, ok := cfg.Agents[profile]; ok {
		return profile, true
	}
	if _, ok := cfg.Profiles.Agent[profile]; ok {
		return "spawn:" + profile, true
	}
	return "", false
}

// toolPolicyFor returns the tools policy for one agent or spawn profile.
func toolPolicyFor(policy config.ToolsPolicy, _ map[string]bool) config.ToolsPolicy {
	return policy
}

// sandboxInUse reports whether any agent or spawn profile is bound to a
// sandbox shell profile, which is when it is worth finding out at boot
// whether the sandbox works here.
func sandboxInUse(cfg *config.Config) bool {
	for _, a := range cfg.Agents {
		if a.Shell != "" {
			return true
		}
	}
	for _, p := range cfg.Profiles.Agent {
		if p.Shell != "" {
			return true
		}
	}
	if cfg.Runtime.Cells.Enabled && len(cfg.Runtime.Cells.SharedShellProfiles) > 0 {
		return true
	}
	return false
}

func stringSet(values []string) map[string]bool {
	out := make(map[string]bool, len(values))
	for _, value := range values {
		if value != "" {
			out[value] = true
		}
	}
	return out
}

// resolveSafety turns a safety profile reference into a dispatcher. "" or
// "none" opts out entirely; "default" is the built-in baseline; any other name
// is a profiles.safety entry. That entry may mix baseline filters with
// classifier:<name> references, which resolve against the process's classifier
// registry.
//
// An unresolvable reference is an error, not a silent downgrade. A previous
// version fell through to safety.None, so a typo turned the chain off; the
// agent build (and Studio Apply) now fails closed instead.
func resolveSafety(cfg *config.Config, ref string, classifiers map[string]*moderation.Client, agent string) (*safety.Dispatcher, error) {
	switch ref {
	case "", "none":
		return safety.New(safety.None), nil
	case "default":
		return safety.New(safety.DefaultProfile()), nil
	}
	sp, ok := cfg.Profiles.Safety[ref]
	if !ok {
		return nil, fmt.Errorf("safety profile %q is not configured", ref)
	}
	filters := make([]safety.Filter, 0, len(sp.Filters))
	for _, name := range sp.Filters {
		if cname, ok := strings.CutPrefix(name, "classifier:"); ok {
			client := classifiers[cname]
			profile, exists := cfg.Safety.Classifiers[cname]
			if !exists || client == nil {
				return nil, fmt.Errorf("safety profile %q references classifier %q, which is not available in this process", ref, cname)
			}
			filters = append(filters, safety.NewClassifierFilter(classifierOptions(cname, profile, client, agent)))
			continue
		}
		if sname, ok := strings.CutPrefix(name, "script:"); ok {
			profile, exists := cfg.Safety.ScriptFilters[sname]
			if !exists {
				return nil, fmt.Errorf("safety profile %q references script filter %q, which is not configured", ref, sname)
			}
			sf, err := safety.NewScriptFilter(scriptFilterOptions(sname, profile))
			if err != nil {
				return nil, fmt.Errorf("safety profile %q script filter %q: %w", ref, sname, err)
			}
			filters = append(filters, sf)
			continue
		}
		f, ok := safety.Builtin(name)
		if !ok {
			return nil, fmt.Errorf("safety profile %q references unknown filter %q", ref, name)
		}
		filters = append(filters, f)
	}
	return safety.New(&safety.Profile{Name: ref, Filters: filters}), nil
}

// classifierOptions translates a config definition into the safety filter's
// policy. Defaults that are not applied during validation live here so a
// hand-built config (tests) behaves like a loaded one.
func classifierOptions(name string, p config.ClassifierProfile, client *moderation.Client, agent string) safety.ClassifierOptions {
	ingress, egress := true, true
	if len(p.Directions) > 0 {
		ingress, egress = false, false
		for _, d := range p.Directions {
			switch d {
			case "ingress":
				ingress = true
			case "egress":
				egress = true
			}
		}
	}
	maxInput := p.MaxInputChars
	if maxInput == 0 {
		maxInput = 8000
	}
	return safety.ClassifierOptions{
		Name:          name,
		Agent:         agent,
		Classifier:    client,
		Ingress:       ingress,
		Egress:        egress,
		Sources:       p.Sources,
		Threshold:     p.ThresholdValue(),
		Categories:    p.Categories,
		Mode:          p.Mode,
		Timeout:       p.TimeoutD(),
		OnError:       p.OnError,
		OnSaturated:   p.OnSaturated,
		OnBudget:      p.OnBudget,
		MaxInputChars: maxInput,
		Refusal:       p.Refusal,
		Fallback:      p.Fallback,
	}
}

func scriptFilterOptions(name string, p config.ScriptFilterProfile) safety.ScriptFilterOptions {
	ingress, egress := true, true
	if len(p.Directions) > 0 {
		ingress, egress = false, false
		for _, d := range p.Directions {
			switch d {
			case "ingress":
				ingress = true
			case "egress":
				egress = true
			}
		}
	}
	return safety.ScriptFilterOptions{
		Name:        name,
		Source:      p.EffectiveSource(),
		Ingress:     ingress,
		Egress:      egress,
		Sources:     p.Sources,
		Timeout:     p.TimeoutD(),
		InstrBudget: p.InstrBudget,
		OnError:     p.OnError,
		Refusal:     p.Refusal,
		Fallback:    p.Fallback,
	}
}

// budgetTokens returns the agent's configured token budget.
func budgetTokens(a config.Agent) int64 {
	return a.Budget.TokensPerDay
}

// budgetWindow parses the optional rolling-window duration from the agent's
// budget config (e.g. budget: { tokens_per_day: N, window: "168h" }). Returns 0
// when unset, which selects the daily-reset accounting mode.
func budgetWindow(a config.Agent) time.Duration {
	if a.Budget.Window == "" {
		return 0
	}
	d, err := config.ParseEvery(a.Budget.Window)
	if err != nil {
		return 0
	}
	return d
}

func memoryFromConfig(s config.Store) memory.Store {
	ret := memory.Store{
		Backend:  s.Backend,
		Table:    s.Table,
		Window:   s.Window,
		Requires: s.Requires,
		Scope:    s.Scope,
		Pool:     s.Pool,
	}
	if s.Retention != "" {
		// Validated at config load, so this cannot fail here. It used to be
		// time.ParseDuration with the error discarded, and Go has no day unit —
		// so the shipped `retention: "30d"` silently became zero, which reads as
		// "never expires": the field looked configured and did nothing.
		d, _ := config.ParseRetention(s.Retention)
		ret.Retention = d
	}
	return ret
}

// resolveBackendSecrets resolves the secret-bearing entries (url, password)
// of one memory backend config. An unresolvable credential logs a warning
// naming it and reports ok=false — the backend is skipped, never a boot
// failure. The input map is cloned; the config struct is not mutated.
func resolveBackendSecrets(ctx context.Context, res *config.Resolver, name string, b config.Backend, log *slog.Logger) (map[string]any, bool) {
	if b.Config == nil {
		return nil, true
	}
	out := make(map[string]any, len(b.Config))
	for k, v := range b.Config {
		out[k] = v
	}
	for _, key := range []string{"url", "password", "sentinel_password", "api_key"} {
		raw, ok := out[key].(string)
		if !ok || raw == "" {
			continue
		}
		v, ok := res.Resolve(ctx, raw)
		if !ok {
			log.Warn("memory backend skipped: unresolved credential",
				"backend", name, "field", key, "credential", config.CredentialName(raw))
			return nil, false
		}
		out[key] = v
	}
	return out, true
}

// resolveMediaS3 resolves the S3 credential pair for a blob-store backend
// (media or files — `what` labels the warning). Unresolvable logs a warning
// naming the credential and reports ok=false — the store is skipped.
func resolveMediaS3(ctx context.Context, res *config.Resolver, s3 config.MediaS3, what string, log *slog.Logger) (config.MediaS3, bool) {
	out := s3
	for _, key := range []struct {
		field string
		dst   *string
	}{
		{"access_key", &out.AccessKey},
		{"secret_key", &out.SecretKey},
	} {
		if *key.dst == "" {
			continue
		}
		v, ok := res.Resolve(ctx, *key.dst)
		if !ok {
			log.Warn(what+" store skipped: unresolved credential",
				"field", key.field, "credential", config.CredentialName(*key.dst))
			return config.MediaS3{}, false
		}
		*key.dst = v
	}
	return out, true
}

func wrapWithScopedS3(
	ctx context.Context,
	base media.Store,
	rules []config.ScopedS3Rule,
	res *config.Resolver,
	log *slog.Logger,
) media.Store {
	if base == nil || len(rules) == 0 {
		return base
	}
	resolved := make([]config.ScopedS3Rule, 0, len(rules))
	for _, rule := range rules {
		if rule.CellID == "" && rule.CellPrefix == "" {
			log.Warn("scoped_s3 rule skipped: cell_id or cell_prefix is required")
			continue
		}
		s3cfg, ok := resolveMediaS3(ctx, res, rule.S3, "scoped_s3", log)
		if !ok {
			continue
		}
		rule.S3 = s3cfg
		resolved = append(resolved, rule)
	}
	if len(resolved) == 0 {
		return base
	}
	return media.NewScopedStoreRouter(base, func(cellID string) (media.Store, bool) {
		for _, rule := range resolved {
			if !rule.MatchesCell(cellID) {
				continue
			}
			s3cfg := rule.S3
			s3cfg.Prefix = rule.ExpandPrefix(cellID)
			raw, err := s3media.NewWithOptions(s3cfg, s3media.Options{
				Timeout: rule.TimeoutDuration(),
			})
			if err != nil {
				log.Warn("scoped_s3 store init failed", "cell", cellID, "err", err)
				return nil, false
			}
			var st media.Store = raw
			if rule.VerifySHA256 || rule.DisablePresign {
				st = media.NewVerifyingStore(st)
			}
			st = media.NewLimitedStore(st, rule.EffectiveMaxConcurrent())
			return st, true
		}
		return nil, false
	}, 512)
}

// splitUsage writes the ledger's two halves to the two places they belong: the
// rollup — which every quota check and budget refresh reads before a call — to
// the transactional store where its sums are exact and immediate, and the
// per-call detail to the log plane. It is what the metering path holds when a
// deployment configures one.
type splitUsage struct {
	rollups runtime.Ledger
	events  runtime.EventLog
}

func (w splitUsage) RecordUsage(rec runtime.UsageRecord, withEvent bool) error {
	if err := w.rollups.RecordUsage(rec, false); err != nil {
		return err
	}
	if !withEvent {
		return nil
	}
	// EventFrom applies the same normalisation the rollup just did, so the
	// detail agrees with the rollup it sums into.
	return w.events.AppendEvent(rec.UserID, runtime.EventFrom(rec))
}

type localJobNetAdapter struct {
	h worker.JobNetworkHandle
}

func (a localJobNetAdapter) RootlessControl() *os.File {
	if h, ok := a.h.(interface{ RootlessControl() *os.File }); ok {
		return h.RootlessControl()
	}
	return nil
}
func (a localJobNetAdapter) NetNSPath() string  { return a.h.NetNSPath() }
func (a localJobNetAdapter) ResolvConf() string { return a.h.ResolvConf() }
func (a localJobNetAdapter) Close() error       { return a.h.Close() }
func (a localJobNetAdapter) NetworkStats() (int64, int64) {
	st := a.h.Stats()
	return st.IngressBytes, st.EgressBytes
}

func shellProfileMap(cfg *config.Config, name string) map[string]any {
	if name == "" || cfg.Profiles.Shell == nil {
		return nil
	}
	p, ok := cfg.Profiles.Shell[name]
	if !ok {
		return nil
	}
	// Both were validated at load, so neither parse can fail here.
	timeout, _ := time.ParseDuration(p.Timeout)
	maxTimeout := cfg.Runtime.Sandbox.JobMaxTimeout()
	bgMaxTimeout := cfg.Runtime.Sandbox.BackgroundTimeout()
	var memory int64
	if p.MemLimit != "" {
		memory, _ = config.ParseByteSize(p.MemLimit)
	}
	pids := cfg.Runtime.Sandbox.PIDs
	if pids <= 0 {
		pids = 512
	}
	return map[string]any{
		"provider":               p.Provider,
		"environment":            p.Environment,
		"project":                p.Project,
		"workdir":                p.WorkDir,
		"network":                p.Network,
		"timeout":                timeout,
		"default_timeout":        cfg.Runtime.Sandbox.JobTimeout(),
		"max_timeout":            maxTimeout,
		"background_max_timeout": bgMaxTimeout,
		"ignore":                 p.Ignore,
		"memory_bytes":           memory,
		"cpu_limit":              p.CPULimit,
		"pids":                   pids,
		"tmp_bytes":              cfg.Runtime.Sandbox.TmpBytes(),
		"output_bytes":           cfg.Runtime.Sandbox.OutputBytes(),
		"labels":                 p.Labels,
		"packages":               p.Packages,
		"env":                    p.Env,
	}
}

func sshProfileMap(cfg *config.Config, name string) map[string]any {
	if name == "" || cfg.Profiles.SSH == nil {
		return nil
	}
	p, ok := cfg.Profiles.SSH[name]
	if !ok {
		return nil
	}
	return map[string]any{
		"host":                p.Host,
		"user":                p.User,
		"password":            p.Password,
		"key_file":            p.KeyFile,
		"workdir":             p.WorkDir,
		"env":                 p.Env,
		"allow_host_override": p.AllowHostOverride,
	}
}

// useSessionHub reports whether this process installs the session hub. A
// regional cell always does: the hub is how a message that lands on the wrong
// instance reaches the one that owns the session. A single instance does not,
// because there is no other owner to hand it to and the lease would be a row
// per conversation bought for nothing. -force-single is the exception: an
// operator using it is saying two processes share the store, and then the lease
// is the only thing keeping one conversation from running twice.
func useSessionHub(cfg *config.Config, forceSingle bool) bool {
	return cfg.IsRegional() || forceSingle
}

type userCredentialKeySource struct {
	creds *credentials.Store
}

func (s userCredentialKeySource) Key(ctx context.Context, service string, refresh bool) (string, error) {
	uuid := session.CredentialUUIDFromCtx(ctx)
	if uuid == "" {
		return "", llm.ErrNoUser
	}
	sec, found, err := s.creds.Get(ctx, uuid, service)
	if err != nil {
		return "", err
	}
	if !found || strings.TrimSpace(sec.Value) == "" {
		return "", fmt.Errorf("missing user credential %q", service)
	}
	return sec.Value, nil
}
