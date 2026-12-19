package config

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ShellProfile configures one-off sandbox jobs on the agent's project.
type ShellProfile struct {
	Provider string `yaml:"provider"` // sandbox (default); "ssh" triggers migration error
	// Environment names an entry of environments (sandbox).
	Environment string `yaml:"environment"`
	// Project is the files-store project jobs run in when a call names none
	// (sandbox; default "workspace").
	Project string `yaml:"project"`
	// Timeout is a job's time limit, capped by runtime.sandbox.max_timeout.
	Timeout string `yaml:"timeout"`
	// Ignore lists paths a job may create that are not written back.
	Ignore   []string          `yaml:"ignore"`
	WorkDir  string            `yaml:"workdir"`
	Network  string            `yaml:"network"`
	MemLimit string            `yaml:"mem_limit"`
	CPULimit float64           `yaml:"cpu_limit"`
	Labels   []string          `yaml:"labels"` // required worker labels when sandbox.provider: remote
	Packages []string          `yaml:"packages,omitempty"`
	Env      map[string]string `yaml:"env"`
}

// SSHProfile configures a connection to a remote machine (capability net.ssh).
type SSHProfile struct {
	Host              string            `yaml:"host"`
	User              string            `yaml:"user"`
	Password          string            `yaml:"password"`
	KeyFile           string            `yaml:"key_file"`
	WorkDir           string            `yaml:"workdir"`
	Env               map[string]string `yaml:"env"`
	AllowHostOverride bool              `yaml:"allow_host_override,omitempty"`
}

// SpawnProfile is a reusable template for an ephemeral child. It contains
// references rather than raw memory/shell credentials, and its grants are
// always intersected with the spawning actor's effective grants.
type SpawnProfile struct {
	Project       string          `yaml:"project,omitempty"`
	Model         string          `yaml:"model"`
	Loop          string          `yaml:"loop"`
	Instructions  InstructionsRef `yaml:"instructions"`
	HistoryBudget int             `yaml:"history_budget"`
	Memory        string          `yaml:"memory"`
	Shell         string          `yaml:"shell"`
	SSH           string          `yaml:"ssh"`
	Net           NetAgentConfig  `yaml:"net,omitempty"`
	Safety        string          `yaml:"safety"`
	Skills        []string        `yaml:"skills"`
	Capabilities  []string        `yaml:"capabilities"`
	CanContact    []string        `yaml:"can_contact"`
	Credentials   []string        `yaml:"credentials"` // credential.get allow-list for spawned children
	// InheritUser mirrors agents.<name>.inherit_user for a spawned child: false
	// runs the child in the service stratum whatever tenant delegated to it.
	// Absent means inherit.
	InheritUser *bool `yaml:"inherit_user"`
	// Extras is the spawn profile's deployment-specific data (a pm options
	// block, a workflow name, a goal{...}), surfaced read-only to a spawned
	// child's loop by agent.config() with secret references rendered opaque.
	Extras map[string]any `yaml:"extras"`
	Budget BudgetConfig   `yaml:"budget"`
}

type BudgetConfig struct {
	TokensPerDay int64 `yaml:"tokens_per_day"`
	// Window is an optional rolling-window duration (e.g. "168h") for spawn
	// profile budgets. When set, usage drains continuously as commits age out
	// instead of resetting daily.
	Window string `yaml:"window"`
}

// AgentConfig can be a string profile reference or an inline profile.
// YAML: `memory: conversational` or `memory: { stores: ... }`.
type MCP struct {
	Servers map[string]MCPServer `yaml:"servers"`
}

type MCPServer struct {
	Command    string            `yaml:"command"`
	Args       []string          `yaml:"args"`
	URL        string            `yaml:"url"`
	Token      string            `yaml:"token"`
	Egress     *NetEgressConfig  `yaml:"egress,omitempty"`
	Sandbox    *MCPSandboxConfig `yaml:"sandbox,omitempty"`
	UnsafeHost bool              `yaml:"unsafe_host,omitempty"`
}

// MCPSandboxConfig runs a local/self-hosted stdio MCP server inside a gVisor or
// Microsandbox container/microVM instead of spawning a raw process on the host.
type MCPSandboxConfig struct {
	Env     string            `yaml:"env,omitempty"`
	Image   string            `yaml:"image,omitempty"`
	Rootfs  string            `yaml:"rootfs,omitempty"`
	Network string            `yaml:"network,omitempty"` // "" | "none" | "public"
	Net     NetAgentConfig    `yaml:"net,omitempty"`
	EnvVars map[string]string `yaml:"env_vars,omitempty"`
	Mounts  []MCPSandboxMount `yaml:"mounts,omitempty"`
}

// MCPSandboxMount bind-mounts a host path into an MCP server sandbox.
// ReadOnly defaults to true when omitted.
type MCPSandboxMount struct {
	Source   string `yaml:"source"`
	Dest     string `yaml:"dest"`
	ReadOnly *bool  `yaml:"read_only,omitempty"`
}

// IsReadOnly reports whether the mount is read-only (default true).
func (m MCPSandboxMount) IsReadOnly() bool {
	return m.ReadOnly == nil || *m.ReadOnly
}

// Tools policy and overrides.
type Tools struct {
	Policy ToolsPolicy `yaml:"policy"`
	// HTTP declares model-visible tools backed by an external HTTP API. They
	// are registered as http:<name>; no Go code is needed per integration.
	HTTP []HTTPTool `yaml:"http"`
}

// HTTPTool is one declarative REST tool. It is the YAML/script-free counterpart of
// a tool.def wrapper: the runtime owns request construction, credential
// resolution, address guarding, response caps and the model schema.
type HTTPTool struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description,omitempty"`
	Method      string `yaml:"method"`
	URL         string `yaml:"url"`
	// Query maps a query parameter name to a template. A template is either
	// "{arg}" (the argument value, URL-escaped) or literal text with embedded
	// {arg} placeholders.
	Query map[string]string `yaml:"query,omitempty"`
	// Headers are static request headers. Secrets belong in auth:, not here:
	// header values are compiled into the tool definition and visible to the
	// operator.
	Headers map[string]string `yaml:"headers,omitempty"`
	// Body maps JSON body keys to templates. With no body mapping, a non-GET
	// request sends the model's arguments as the JSON body.
	Body map[string]any `yaml:"body,omitempty"`
	// Params is the JSON Schema the model sees. It defaults to a permissive
	// object so a tool without a declared schema is still callable.
	Params map[string]any `yaml:"params,omitempty"`
	// Response optionally selects a value from a JSON response using a dotted
	// path (e.g. "customer.id" or "items[0].name"). Empty returns the raw body
	// with status and truncation metadata.
	Response string `yaml:"response,omitempty"`
	// Auth names a per-tenant credential service to inject as a header. The
	// value is resolved at call time and never appears in the model context.
	Auth *HTTPAuth `yaml:"auth,omitempty"`
	// Timeout is a Go duration (default 30s, capped at 120s).
	Timeout string `yaml:"timeout,omitempty"`
	// MaxBytes caps the response body (default 1 MiB, capped at 10 MiB).
	MaxBytes int64 `yaml:"max_bytes,omitempty"`
	// Hosts, when set, is an allow-list of hostnames (exact or *.suffix) the
	// tool may call, in addition to the engine-wide address guard.
	Hosts []string `yaml:"hosts,omitempty"`
	// NeedsConfirm asks the user before the tool runs.
	NeedsConfirm *bool `yaml:"needs_confirm,omitempty"`
	// Egress optionally opts out ("direct") or overrides host net.egress.
	Egress *NetEgressConfig `yaml:"egress,omitempty"`
}

// HTTPAuth is a credential reference for a declarative HTTP tool.
type HTTPAuth struct {
	Service string `yaml:"service"`
}

type ToolsPolicy struct {
	Default   string                      `yaml:"default"`
	Forbidden []string                    `yaml:"forbidden"`
	Overrides map[string]ToolSpecOverride `yaml:"overrides"`
}

// ToolSpecOverride uses pointers so "not set" is distinct from explicit false/0.
type ToolSpecOverride struct {
	// Description replaces the tool's registered description verbatim, either
	// as a literal string or as a reference to a prompts: registry key.
	Description *PromptString `yaml:"description"`
	// Params shallow-merges into the schema's parameters.properties: refine one
	// param's description without re-declaring the whole schema. A param the
	// schema does not declare is skipped with a boot warning, never an error.
	Params map[string]ToolParamOverride `yaml:"params"`

	NeedsConfirm *bool   `yaml:"needs_confirm"`
	Permission   *string `yaml:"permission"`
	// Kind classifies the action's side-effect profile: read | write | destructive.
	Kind *string `yaml:"kind"`
}

// ToolParamOverride overrides the presentation of one parameter. Only the
// description is overridable — types and constraints stay owned by the tool's
// registered Go schema.
type ToolParamOverride struct {
	Description PromptString `yaml:"description"`
}

// PromptString is a string that may instead name a prompts: registry key.
// YAML: "literal text" or {prompt: <key>}. The zero value is "unset" for
// value-typed fields (an empty literal and an absent field are the same, as
// they were for a plain string).
type PromptString struct {
	Value string
	IsRef bool // decoded from the {prompt: <key>} form
}

// UnmarshalYAML accepts a scalar string or a mapping with exactly the key
// "prompt".
func (p *PromptString) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		p.Value = node.Value
		return nil
	case yaml.MappingNode:
		var m map[string]string
		if err := node.Decode(&m); err != nil {
			return err
		}
		key, ok := m["prompt"]
		if !ok || len(m) != 1 {
			return fmt.Errorf("description: expected a string or {prompt: <key>}")
		}
		p.Value = key
		p.IsRef = true
		return nil
	default:
		return fmt.Errorf("description: must be a string or {prompt: <key>}")
	}
}

// Resolve returns the text this value stands for given the resolved prompt
// registry: the literal value, or the registry text when it is a reference.
// ok is false when a reference names a key the registry does not define.
func (p PromptString) Resolve(prompts map[string]string) (string, bool) {
	if !p.IsRef {
		return p.Value, true
	}
	v, ok := prompts[p.Value]
	return v, ok
}

// PromptTexts returns the resolved prompt content keyed by prompt name — the
// map agent.config() surfaces and tool overrides resolve against.
func (c *Config) PromptTexts() map[string]string {
	if len(c.Prompts) == 0 {
		return nil
	}
	out := make(map[string]string, len(c.Prompts))
	for name, p := range c.Prompts {
		out[name] = p.Content
	}
	return out
}

// PromptFiles returns the file backing each `file:`-sourced prompt, keyed by
// prompt name — what the reload watcher polls. inline:/text: entries have no
// file and are absent; the key set of the prompts: block itself is not live,
// so adding or re-pointing a key still needs a restart.
func (c *Config) PromptFiles() map[string]string {
	out := map[string]string{}
	for name, p := range c.Prompts {
		if p.File != "" {
			out[name] = p.File
		}
	}
	return out
}

// Search configures the native search.* ops: a set of named engines and
// the default used when a call omits `engine`. With no engines configured
// search.web reports an explicit error rather than failing at boot. Engine names
// double as providers (doubao, ollama, google_search, x_search, stackoverflow,
// github, youtube); keys are env-interpolated (${VAR}) like model keys so
// secrets never sit in the file as literals.
type Search struct {
	Default string                  `yaml:"default"` // engine used when a call omits `engine`
	Engines map[string]SearchEngine `yaml:"engines"`
}

// SearchEngine is one backend's connection config. BaseURL overrides the
// driver's default endpoint (testing / proxy); Timeout bounds each request.
type SearchEngine struct {
	APIKey    string           `yaml:"api_key"`   // doubao, ollama, google_search, x_search: required; stackoverflow, github: optional (lifts the anonymous quota)
	BaseURL   string           `yaml:"base_url"`  // optional endpoint override
	Timeout   string           `yaml:"timeout"`   // per-request bound; default 30s
	Site      string           `yaml:"site"`      // stackoverflow engine: any StackExchange site (default "stackoverflow")
	Model     string           `yaml:"model"`     // google_search (default gemini-3.8-flash), x_search (default grok-4.6): grounding model
	Reasoning string           `yaml:"reasoning"` // x_search (default low; supports none, low, medium, high)
	Egress    *NetEgressConfig `yaml:"egress,omitempty"`
}

// TimeoutD parses Timeout with a sane default.
func (e SearchEngine) TimeoutD() time.Duration {
	if e.Timeout == "" {
		return 30 * time.Second
	}
	d, err := ParseEvery(e.Timeout)
	if err != nil || d <= 0 {
		return 30 * time.Second
	}
	return d
}

// Browser configures the Playwright headless browser engine exposed to scripts
// via the native browser.* ops (open, goto, click, fill, type, press, wait_for,
// content, screenshot, eval, close).
type Browser struct {
	Enabled        bool   `yaml:"enabled,omitempty"`
	Engine         string `yaml:"engine,omitempty"`          // chromium (default) | firefox | webkit
	WSEndpoint     string `yaml:"ws_endpoint,omitempty"`     // remote Playwright server ws://...
	CDPURL         string `yaml:"cdp_url,omitempty"`         // remote Chromium CDP http://... or ws://...
	ExecutablePath string `yaml:"executable_path,omitempty"` // optional local browser binary
	DriverDir      string `yaml:"driver_dir,omitempty"`      // optional Playwright driver directory
	Headless       *bool  `yaml:"headless,omitempty"`        // default true
	Timeout        string `yaml:"timeout,omitempty"`         // per-action/navigation timeout; default 30s
	IdleTimeout    string `yaml:"idle_timeout,omitempty"`    // idle session reaper timeout; default 5m
	MaxSessions    int    `yaml:"max_sessions,omitempty"`    // max concurrent open browser contexts; default 4
}

// Configured reports whether browser ops are enabled or configured with an
// explicit endpoint/executable/engine.
func (b Browser) Configured() bool {
	return b.Enabled ||
		strings.TrimSpace(b.WSEndpoint) != "" ||
		strings.TrimSpace(b.CDPURL) != "" ||
		strings.TrimSpace(b.ExecutablePath) != "" ||
		strings.TrimSpace(b.Engine) != ""
}

// EngineName returns the Playwright browser engine ("chromium" by default).
func (b Browser) EngineName() string {
	e := strings.ToLower(strings.TrimSpace(b.Engine))
	if e == "" {
		return "chromium"
	}
	return e
}

// IsHeadless reports whether browsers launch headless (true by default).
func (b Browser) IsHeadless() bool {
	return b.Headless == nil || *b.Headless
}

// TimeoutD parses Timeout with a 30s default.
func (b Browser) TimeoutD() time.Duration {
	if b.Timeout == "" {
		return 30 * time.Second
	}
	d, err := ParseEvery(b.Timeout)
	if err != nil || d <= 0 {
		return 30 * time.Second
	}
	return d
}

// IdleTimeoutD parses IdleTimeout with a 5m default.
func (b Browser) IdleTimeoutD() time.Duration {
	if b.IdleTimeout == "" {
		return 5 * time.Minute
	}
	d, err := ParseEvery(b.IdleTimeout)
	if err != nil || d <= 0 {
		return 5 * time.Minute
	}
	return d
}

// MaxSessionsN returns MaxSessions with a default of 4.
func (b Browser) MaxSessionsN() int {
	if b.MaxSessions <= 0 {
		return 4
	}
	return b.MaxSessions
}

// NetConfig is the engine's unified outbound-connection ACL policy. It governs
// HTTP, browser, sandbox shell, and SSH paths from one place, with optional
// per-channel and per-agent monotonic narrowing.
type NetConfig struct {
	Default         string            `yaml:"default,omitempty"`
	AllowHosts      []string          `yaml:"allow_hosts,omitempty"`
	DenyHosts       []string          `yaml:"deny_hosts,omitempty"`
	AllowCIDRs      []string          `yaml:"allow_cidrs,omitempty"`
	DenyCIDRs       []string          `yaml:"deny_cidrs,omitempty"`
	AllowPorts      []uint16          `yaml:"allow_ports,omitempty"`
	DenyPorts       []uint16          `yaml:"deny_ports,omitempty"`
	AllowUDP        *bool             `yaml:"allow_udp,omitempty"`
	AllowPrivate    *bool             `yaml:"allow_private,omitempty"`
	AllowRawIP      *bool             `yaml:"allow_raw_ip,omitempty"`
	MaxConns        int               `yaml:"max_conns,omitempty"`
	MaxEgressBytes  string            `yaml:"max_egress_bytes,omitempty"`
	MaxIngressBytes string            `yaml:"max_ingress_bytes,omitempty"`
	MaxTotalBytes   string            `yaml:"max_total_bytes,omitempty"`
	Egress          *NetEgressConfig  `yaml:"egress,omitempty"`
	Channels        NetChannelsConfig `yaml:"channels,omitempty"`
	HTTP            NetHTTP           `yaml:"http,omitempty"`
}

// NetHTTP is the policy for HTTP(S) connections.
//
// AllowPrivate disables the private-address guard. With it on, these paths may
// reach loopback (including the engine's own admin server), RFC1918, CGNAT,
// link-local — which includes the cloud metadata endpoint at 169.254.169.254 —
// unique-local, and the reserved/special-purpose ranges.
//
// It is false by default because the guard is the only thing between a
// prompt-injected agent and the host's own network. It exists so a deployment
// that legitimately calls an internal service can keep working, and enabling
// it logs a WARN at boot so it cannot be turned on silently.
type NetHTTP struct {
	AllowPrivate bool `yaml:"allow_private"`
}

// Plugins controls the global capability ceiling.
type Plugins struct {
	Dir               string   `yaml:"dir"`
	AllowCapabilities []string `yaml:"allow_capabilities"`

	// EnforceCapabilities makes the declared capability lists binding at
	// runtime, defaulting to true when unset.
	//
	// Before this existed the lists were validated at boot and then ignored:
	// every agent was handed llm.chat, store.*, tools.*, shell.*, http.* and
	// mail.* whatever it declared, so omitting net.http or net.mail changed
	// nothing. Set this false only to keep a configuration running that relied
	// on that — an agent then regains the ops its capabilities do not mention,
	// and the boot warning stops. Prefer declaring the capability.
	EnforceCapabilities *bool `yaml:"enforce_capabilities"`
}

// EnforceCaps reports whether declared capabilities gate ops at runtime
// (default true).
func (p Plugins) EnforceCaps() bool {
	return p.EnforceCapabilities == nil || *p.EnforceCapabilities
}

// Agent is a configured agent.
type Agent struct {
	Project       string            `yaml:"project,omitempty"`
	Loop          string            `yaml:"loop"`
	Model         string            `yaml:"model"`
	Instructions  InstructionsRef   `yaml:"instructions"`
	HistoryBudget int               `yaml:"history_budget"`
	Memory        MemoryAgentConfig `yaml:"memory"`
	Safety        string            `yaml:"safety"`
	Shell         string            `yaml:"shell"`
	SSH           string            `yaml:"ssh"`
	Net           NetAgentConfig    `yaml:"net,omitempty"`
	Skills        []string          `yaml:"skills"`
	Capabilities  []string          `yaml:"capabilities"`
	CanContact    []string          `yaml:"can_contact"`
	Persistent    bool              `yaml:"persistent"`
	Budget        BudgetConfig      `yaml:"budget"`
	// Credentials is the allow-list of engine-wide credential names this
	// agent may fetch with credential.get(). Empty or missing = no access.
	Credentials []string `yaml:"credentials"`
	// InheritUser decides whether this agent takes the tenant of a message that
	// arrived over a delegation hop (another agent's agent.send/agent.request).
	// nil (absent) means inherit, which is what keeps a fleet working for one
	// tenant on that tenant's own scope instead of the fleet-wide service
	// stratum. Inherit is the default because the alternative — an agent that
	// silently runs tenant-less — is the isolation bug, not the opt-out.
	// `inherit_user: false` runs the agent in the service stratum regardless of
	// who delegated to it; the person talking to it directly still reaches it.
	InheritUser *bool `yaml:"inherit_user"`
	// Extras carries deployment-specific profile data (a pm options block, a
	// workflow name, a goal{type, success_signal, max_turns, on_goal_met}...)
	// surfaced read-only to the loop via agent.config(). Secret references
	// render as opaque markers there — resolved values never appear.
	Extras map[string]any `yaml:"extras"`
}

const (
	// DefaultRouterMailboxSize is the default total ingress queue capacity
	// across all router worker shards when gateway.router_mailbox_size is unset.
	DefaultRouterMailboxSize = 2048
	// DefaultRouterWorkers is the default number of parallel router VM shards
	// when gateway.router_workers is unset.
	DefaultRouterWorkers = 4
	// DefaultRouteStateCacheTTL is the default in-memory TTL for
	// router.state.get when gateway.route_state_cache_ttl is unset.
	DefaultRouteStateCacheTTL = 5 * time.Second
)

type Gateway struct {
	Route              string    `yaml:"route"`
	Listen             string    `yaml:"listen"`                // the single shared HTTP listener (default :8080)
	PublicURL          string    `yaml:"public_url"`            // external base, e.g. https://sandclave.example.com
	TrustedProxies     []string  `yaml:"trusted_proxies"`       // CIDR blocks or IPs allowed to supply X-Forwarded-For / X-Real-IP
	RouterMailboxSize  int       `yaml:"router_mailbox_size"`   // total ingress queue capacity across all router shards (default 2048)
	RouterWorkers      int       `yaml:"router_workers"`        // number of parallel router VM shards (default 4)
	RouteStateCacheTTL string    `yaml:"route_state_cache_ttl"` // Go duration for router.state.get cache, or "0"/"off"/"disabled" (default "5s")
	Channels           []Channel `yaml:"channels"`
}

// EffectiveRouterMailboxSize returns the configured router ingress queue depth
// or DefaultRouterMailboxSize when unset (<= 0).
func (g Gateway) EffectiveRouterMailboxSize() int {
	if g.RouterMailboxSize <= 0 {
		return DefaultRouterMailboxSize
	}
	return g.RouterMailboxSize
}

// EffectiveRouterWorkers returns the configured router worker shard count or
// DefaultRouterWorkers when unset (<= 0).
func (g Gateway) EffectiveRouterWorkers() int {
	if g.RouterWorkers <= 0 {
		return DefaultRouterWorkers
	}
	return g.RouterWorkers
}

// EffectiveRouteStateCacheTTL parses gateway.route_state_cache_ttl. Unset
// defaults to DefaultRouteStateCacheTTL (5s); "0", "off", or "disabled"
// disables the cache.
func (g Gateway) EffectiveRouteStateCacheTTL() (time.Duration, error) {
	raw := strings.TrimSpace(g.RouteStateCacheTTL)
	if raw == "" {
		return DefaultRouteStateCacheTTL, nil
	}
	switch strings.ToLower(raw) {
	case "0", "off", "disabled":
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", g.RouteStateCacheTTL, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("must be > 0 (or \"0\" / \"off\" to disable), got %q", g.RouteStateCacheTTL)
	}
	return d, nil
}

// ParseTrustedProxies parses gateway.trusted_proxies entries (IP addresses or
// CIDR ranges) into normalized netip prefixes.
func (g Gateway) ParseTrustedProxies() ([]netip.Prefix, error) {
	if len(g.TrustedProxies) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(g.TrustedProxies))
	for _, raw := range g.TrustedProxies {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, fmt.Errorf("empty entry")
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", raw, err)
			}
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid IP %q: %w", raw, err)
		}
		out = append(out, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
	}
	return out, nil
}

type Channel struct {
	Name      string   `yaml:"name"`
	Type      string   `yaml:"type"` // webhook | telegram | github | chat (alias openai) | qq | feishu | wecom | discord | slack | email | onebot11 | onebot12
	Mode      string   `yaml:"mode"` // telegram: polling (default) | webhook | auto; qq | feishu: websocket (default) | webhook; discord: gateway | interactions; slack: socket | events; onebot11 | onebot12: ws (default) | ws_reverse | webhook; wecom: webhook; email: idle (default) | polling
	Agent     string   `yaml:"agent"`
	Agents    []string `yaml:"agents"`              // chat: the agents exposed as model ids
	Protocols []string `yaml:"protocols,omitempty"` // chat: openai, anthropic, or both (default)
	Path      string   `yaml:"path"`                // route mounted on the shared server, e.g. /webhook/<chan>/<uuid>/
	Token     string   `yaml:"token"`
	Secret    string   `yaml:"secret"` // github/onebot11: webhook HMAC secret; qq/feishu: AppSecret; wecom: CorpSecret; slack: Signing Secret (env-interpolated)
	// AppID is the bot AppID for qq (q.qq.com) or feishu/lark (open.feishu.cn).
	AppID string `yaml:"app_id"`
	// CorpID is the wecom enterprise CorpID (ww...).
	CorpID string `yaml:"corp_id"`
	// AgentID is the wecom self-built application AgentID.
	AgentID int64 `yaml:"agent_id"`
	// EncryptKey is the feishu webhook Encrypt Key (optional unless encrypting
	// callbacks) or the wecom 43-character EncodingAESKey.
	EncryptKey string `yaml:"encrypt_key"`
	// AppToken is the Slack Socket Mode app-level token (xapp-..., resolved via ${VAR} or cred:).
	AppToken string `yaml:"app_token"`
	// PublicKey is the Discord application Ed25519 public key hex string for HTTP interactions mode.
	PublicKey string `yaml:"public_key"`
	// Email (IMAP + SMTP) channel settings.
	IMAPHost     string   `yaml:"imap_host"`
	IMAPPort     int      `yaml:"imap_port"` // default 993 (implicit TLS); 143 uses STARTTLS
	SMTPHost     string   `yaml:"smtp_host"`
	SMTPPort     int      `yaml:"smtp_port"` // default 465 (implicit TLS); 587/25 uses STARTTLS
	Username     string   `yaml:"username"`
	Password     string   `yaml:"password"`      // supports ${VAR} and cred:<service>
	SMTPUsername string   `yaml:"smtp_username"` // optional override; defaults to username
	SMTPPassword string   `yaml:"smtp_password"` // optional override; supports ${VAR} and cred:<service>
	FromAddress  string   `yaml:"from_address"`  // optional From: header; defaults to smtp_username or username
	Mailbox      string   `yaml:"mailbox"`       // IMAP folder to watch (default "INBOX")
	PollInterval string   `yaml:"poll_interval"` // polling cadence / IDLE recycle interval (default "30s")
	MarkSeen     *bool    `yaml:"mark_seen"`     // mark processed inbound messages \Seen (default true)
	AllowFrom    []string `yaml:"allow_from"`    // exact sender email allowlist
	AllowDomains []string `yaml:"allow_domains"` // sender domain allowlist
	// Scenes filters where a channel accepts messages from (qq, feishu, discord, slack, onebot11, onebot12).
	Scenes []string `yaml:"scenes"`
	// APIBase overrides the channel's API or WebSocket endpoint URL.
	APIBase string `yaml:"api_base"`
	// Markdown sends a qq channel's text replies in private chats and groups
	// as markdown messages, a capability the platform grants per bot. A
	// refused markdown message is resent as plain text.
	Markdown bool `yaml:"markdown"`
	// Auth is the chat channel's credential mode: user_token (a per-user
	// bearer token, requires runtime.identity.enabled), key (a shared key from
	// keys:), or none (loopback listeners only).
	Auth string `yaml:"auth"`
	// Keys are the accepted shared keys for auth: key. Like every secret field
	// they may be ${VAR} or cred:<service> references, resolved at construction.
	Keys []string `yaml:"keys"`
	// MaxRequestBytes bounds a chat request body (default 32 MiB).
	MaxRequestBytes int `yaml:"max_request_bytes"`
	// ExposeReasoning sends model reasoning as reasoning_content. Off by
	// default: it leaks the model's thinking to the caller.
	ExposeReasoning bool `yaml:"expose_reasoning"`
	// Journal is the audit mode for this channel: full | metadata | off.
	// Empty means full, except for chat channels, whose default is metadata
	// because coding contexts are large and private.
	Journal string `yaml:"journal"`
	// SecretToken is the telegram webhook secret (env-interpolated or cred:
	// reference, resolved like Token). Telegram presents it as the
	// X-Telegram-Bot-Api-Secret-Token header on every delivery. Empty with
	// webhook/auto mode generates a random per-boot one.
	SecretToken string       `yaml:"secret_token"`
	AllowUsers  []int64      `yaml:"allow_users"`
	Media       ChannelMedia `yaml:"media"` // inbound media policy; absent = media disabled
	// Timeout is the webhook sync reply wait (default "55s"). Multi-agent
	// pipelines that outrun it should raise this or use async mode.
	Timeout string `yaml:"timeout"`
	// Async switches a webhook channel to fire-and-poll: the POST returns
	// 202 + a job id immediately; the reply is collected via
	// GET <path>result/<id> or POSTed to a caller-supplied callback_url.
	Async bool `yaml:"async"`
}

// EmailMarkSeen reports whether processed inbound emails should be marked \Seen
// on the IMAP server (default true when mark_seen is omitted).
func (ch Channel) EmailMarkSeen() bool {
	if ch.MarkSeen == nil {
		return true
	}
	return *ch.MarkSeen
}

// ChannelMedia gates inbound media on a channel. Media is opt-in: with no
// media block (or an empty allow list) attachments are dropped and only the
// text/caption flows. max_bytes defaults to 8 MiB when allow is set.
type ChannelMedia struct {
	MaxBytes int      `yaml:"max_bytes"`
	Allow    []string `yaml:"allow"` // MIME patterns: image/*, application/pdf, audio/mpeg, ...
}

// DefaultCapabilities is what an agent gets if capabilities are omitted.
// "users" is in the default set because the surface is read-only and scoped to
// the caller's own turn; the profile directory behind it is gated on
// maintenance provenance in the handler, not on the capability.
var DefaultCapabilities = []string{"llm.chat", "memory", "tools", "agent.send", "net.http", "users"}

// CellCapabilityAllowed is the virtual cell ceiling, shared by the picker,
// validation and wiring. It never grants a capability on its own.
func CellCapabilityAllowed(name string, sharedShell bool) bool {
	switch name {
	case "shell.exec":
		return sharedShell
	case "llm.chat", "memory", "tools", "agent.send", "agent.request", "agent.spawn",
		"net.http", "files", "session.state", "scheduler":
		return true
	default:
		return false
	}
}
