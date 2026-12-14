package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// TestToolOverrideSpecFieldsParse: the tools.policy.overrides schema carries
// description and per-param description overrides alongside the policy fields,
// decoded under KnownFields strictness.
func TestToolOverrideSpecFieldsParse(t *testing.T) {
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(`
version: "1"
agents:
  bot: { loop: plugin:per_chat }
tools:
  policy:
    overrides:
      "builtin:web_search":
        description: "Search the deployment's runbooks."
        params:
          query: { description: "What to look up" }
        needs_confirm: true
`))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		t.Fatal(err)
	}
	o, ok := c.Tools.Policy.Overrides["builtin:web_search"]
	if !ok {
		t.Fatal("override not decoded")
	}
	if o.Description == nil || o.Description.Value != "Search the deployment's runbooks." {
		t.Fatalf("description override not decoded: %+v", o.Description)
	}
	if o.Params["query"].Description.Value != "What to look up" {
		t.Fatalf("param override not decoded: %+v", o.Params)
	}
	if o.NeedsConfirm == nil || !*o.NeedsConfirm {
		t.Fatalf("needs_confirm not decoded: %+v", o.NeedsConfirm)
	}
}

// TestToolOverrideUnknownFieldFails: under KnownFields a misspelled override
// key is a boot error, not a silent no-op.
func TestToolOverrideUnknownFieldFails(t *testing.T) {
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(`
version: "1"
agents:
  bot: { loop: plugin:per_chat }
tools:
  policy:
    overrides:
      "builtin:web_search": { needs_confrm: true }
`))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err == nil {
		t.Fatal("misspelled override key should fail strict decode")
	}
}

// TestValidateWebhookTimeout exercises the webhook channel timeout rule:
// unset (driver default) and a valid duration pass; garbage and non-positive
// durations are boot errors.
func TestValidateWebhookTimeout(t *testing.T) {
	base := func() *Config {
		return &Config{
			Agents: map[string]Agent{"bot": {Loop: "plugin:per_chat"}},
			Gateway: Gateway{
				Channels: []Channel{{Name: "wh", Type: "webhook", Agent: "bot", Token: "tok"}},
			},
		}
	}
	c := base()
	if err := validate("cfg.yaml", c); err != nil {
		t.Fatalf("unset timeout should validate: %v", err)
	}
	c = base()
	c.Gateway.Channels[0].Timeout = "120s"
	if err := validate("cfg.yaml", c); err != nil {
		t.Fatalf("120s should validate: %v", err)
	}
	c = base()
	c.Gateway.Channels[0].Timeout = "soon"
	if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "invalid timeout") {
		t.Fatalf("garbage timeout should fail, got %v", err)
	}
	c = base()
	c.Gateway.Channels[0].Timeout = "-5s"
	if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "invalid timeout") {
		t.Fatalf("negative timeout should fail, got %v", err)
	}
}

// TestValidateGhhookRequiresSecret: a GitHub webhook's signature is the only
// thing distinguishing a real delivery from anyone who found the path, and the
// driver used to skip the check entirely when no secret was configured. A
// channel without one is now refused at boot. A lazy reference (${VAR} /
// cred:<service>) is allowed, because an unresolvable one skips the channel at
// construction rather than running it unauthenticated.
func TestValidateGitHubRequiresSecret(t *testing.T) {
	base := func(secret string) *Config {
		return &Config{
			Agents: map[string]Agent{"bot": {Loop: "plugin:per_chat"}},
			Gateway: Gateway{
				Channels: []Channel{{Name: "gh", Type: "github", Agent: "bot", Secret: secret}},
			},
		}
	}
	if err := validate("cfg.yaml", base("s3cret")); err != nil {
		t.Fatalf("a literal secret should validate: %v", err)
	}
	if err := validate("cfg.yaml", base("${GH_WEBHOOK_SECRET}")); err != nil {
		t.Fatalf("a lazy reference should validate: %v", err)
	}
	err := validate("cfg.yaml", base(""))
	if err == nil || !strings.Contains(err.Error(), "no secret") {
		t.Fatalf("a github channel without a secret must fail boot, got %v", err)
	}
	for _, old := range []string{"bridge", "ghhook"} {
		bad := &Config{
			Agents:  map[string]Agent{"bot": {Loop: "plugin:per_chat"}},
			Gateway: Gateway{Channels: []Channel{{Name: "old", Type: old, Agent: "bot", Path: "/old/", Secret: "s"}}},
		}
		if err := validate("cfg.yaml", bad); err == nil || !strings.Contains(err.Error(), "unsupported channel type") {
			t.Fatalf("removed channel type %q must be rejected, got %v", old, err)
		}
	}
}

// TestValidateShellProfile exercises the sandbox-only shell profile validation rules
// and the migration error for legacy provider: ssh.
func TestValidateShellProfile(t *testing.T) {
	tests := []struct {
		name    string
		profile ShellProfile
		wantErr string
	}{
		{
			name:    "legacy ssh provider gets migration hint",
			profile: ShellProfile{Provider: "ssh"},
			wantErr: `profiles.ssh`,
		},
		{
			name:    "sandbox by default",
			profile: ShellProfile{Environment: "python"},
		},
		{
			name:    "sandbox explicit, with its settings",
			profile: ShellProfile{Provider: "sandbox", Environment: "python", Network: "none", Timeout: "90s", MemLimit: "512m", Project: "site"},
		},
		{
			name:    "sandbox needs an environment",
			profile: ShellProfile{},
			wantErr: "names no environment (declared: python)",
		},
		{
			name:    "sandbox environment must be declared",
			profile: ShellProfile{Environment: "rust"},
			wantErr: `names environment "rust", which is not declared (declared: python)`,
		},
		{
			name:    "sandbox public network",
			profile: ShellProfile{Provider: "sandbox", Environment: "python", Network: "public"},
		},
		{
			name:    "sandbox unsupported network",
			profile: ShellProfile{Environment: "python", Network: "bridge"},
			wantErr: "supported values are none and public",
		},
		{
			name:    "sandbox timeout must parse",
			profile: ShellProfile{Environment: "python", Timeout: "soon"},
			wantErr: "not a positive duration",
		},
		{
			name:    "sandbox memory must parse",
			profile: ShellProfile{Environment: "python", MemLimit: "lots"},
			wantErr: "not a positive size",
		},
		{
			name:    "unknown provider",
			profile: ShellProfile{Provider: "mesos"},
			wantErr: "unknown provider",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{Environments: map[string]Environment{"python": {Rootfs: "/srv/envs/python"}}}
			err := validateShellProfile("cfg.yaml", "test-owner", "p", tt.profile, cfg)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestValidateSSHProfile(t *testing.T) {
	if err := validateSSHProfile("cfg.yaml", "test-owner", "box", SSHProfile{User: "root"}); err == nil || !strings.Contains(err.Error(), "missing required host") {
		t.Fatalf("expected missing host error, got %v", err)
	}
	if err := validateSSHProfile("cfg.yaml", "test-owner", "box", SSHProfile{Host: "1.2.3.4:22", User: "root"}); err != nil {
		t.Fatalf("valid ssh profile refused: %v", err)
	}
}

// TestCredentialsMasterKeyEnvDefault verifies the env-var name resolution.
func TestCredentialsMasterKeyEnvDefault(t *testing.T) {
	c := &Config{}
	if got := c.CredentialsMasterKeyEnv(); got != "CREDENTIALS_MASTER_KEY" {
		t.Fatalf("default env = %q, want CREDENTIALS_MASTER_KEY", got)
	}
	c2 := &Config{}
	c2.Runtime.Credentials.MasterKeyEnv = "MY_KEY_ENV"
	if got := c2.CredentialsMasterKeyEnv(); got != "MY_KEY_ENV" {
		t.Fatalf("override env = %q, want MY_KEY_ENV", got)
	}
}

// TestValidateSearch exercises the search-engine validation rules: known
// engines and default resolution. A missing api_key is NOT a boot error —
// engines with unresolvable credentials are skipped with a warning at
// construction (drivers/search.Build), keeping degradation honest and
// uniform across both config paths.
func TestValidateSearch(t *testing.T) {
	tests := []struct {
		name    string
		search  Search
		wantErr string
		wantDef string
	}{
		{name: "none configured ok", search: Search{}},
		{
			name:   "doubao without key boots (skipped at build)",
			search: Search{Engines: map[string]SearchEngine{"doubao": {}}},
		},
		{
			name:   "ollama without key boots (skipped at build)",
			search: Search{Engines: map[string]SearchEngine{"ollama": {}}},
		},
		{
			name:   "youtube without key boots (skipped at build)",
			search: Search{Engines: map[string]SearchEngine{"youtube": {}}},
		},
		{
			name:    "youtube with key defaults to itself",
			search:  Search{Engines: map[string]SearchEngine{"youtube": {APIKey: "k"}}},
			wantDef: "youtube",
		},
		{
			name:    "unknown engine",
			search:  Search{Engines: map[string]SearchEngine{"brave": {APIKey: "k"}}},
			wantErr: "unsupported search engine",
		},
		{
			name:    "multiple engines without default",
			search:  Search{Engines: map[string]SearchEngine{"doubao": {APIKey: "k"}, "ollama": {APIKey: "k2"}}},
			wantErr: "set search.default",
		},
		{
			name:    "default names unconfigured engine",
			search:  Search{Default: "ollama", Engines: map[string]SearchEngine{"doubao": {APIKey: "k"}}},
			wantErr: "not a configured engine",
		},
		{
			name:    "single engine defaults to itself",
			search:  Search{Engines: map[string]SearchEngine{"ollama": {APIKey: "k"}}},
			wantDef: "ollama",
		},
		{
			name:    "explicit default ok",
			search:  Search{Default: "ollama", Engines: map[string]SearchEngine{"doubao": {APIKey: "k"}, "ollama": {APIKey: "k2"}}},
			wantDef: "ollama",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{Search: tt.search, Agents: map[string]Agent{"bot": {Loop: "./loop.lua"}}}
			err := validate("cfg.yaml", c)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got: %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if tt.wantDef != "" && c.Search.Default != tt.wantDef {
				t.Fatalf("default = %q, want %q", c.Search.Default, tt.wantDef)
			}
		})
	}
}

// TestValidateMediaAudit exercises the media backend and audit journal rules.
func TestValidateMediaAudit(t *testing.T) {
	zero := 0
	neg := -1
	tests := []struct {
		name    string
		media   MediaConfig
		audit   AuditConfig
		wantErr string
	}{
		{name: "defaults ok", media: MediaConfig{}, audit: AuditConfig{}},
		{name: "fs explicit ok", media: MediaConfig{Backend: "fs", Dir: "./data/media"}},
		{
			name:    "s3 missing fields",
			media:   MediaConfig{Backend: "s3"},
			wantErr: "requires s3.bucket and s3.region",
		},
		{
			name:  "s3 without keys boots (store skipped at boot)",
			media: MediaConfig{Backend: "s3", S3: MediaS3{Bucket: "b", Region: "r"}},
		},
		{
			name:  "s3 complete ok",
			media: MediaConfig{Backend: "s3", S3: MediaS3{Bucket: "b", Region: "r", AccessKey: "k", SecretKey: "s"}},
		},
		{
			name:    "unknown backend",
			media:   MediaConfig{Backend: "gcs"},
			wantErr: "unsupported media backend",
		},
		{
			name:    "negative retention",
			audit:   AuditConfig{RetentionDays: &neg},
			wantErr: "retention_days must be >= 0",
		},
		{name: "zero retention = forever", audit: AuditConfig{RetentionDays: &zero}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{Media: tt.media, Audit: tt.audit, Agents: map[string]Agent{"bot": {Loop: "./loop.lua"}}}
			err := validate("cfg.yaml", c)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got: %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		})
	}
	// Defaults: enabled, 90-day retention.
	d := AuditConfig{}
	if !d.AuditEnabled() || d.AuditRetention() != 90 {
		t.Fatalf("audit defaults: enabled=%v retention=%d", d.AuditEnabled(), d.AuditRetention())
	}
}

// TestValidateMemoryScope exercises the store scope vocabulary: user (default)
// or agent on private stores; anything else fails at boot.
func TestValidateMemoryScope(t *testing.T) {
	mk := func(scope string) *Config {
		return &Config{
			Agents: map[string]Agent{"bot": {Loop: "./loop.lua", Memory: MemoryAgentConfig{IsInline: true, Inline: MemoryProfile{Stores: map[string]Store{"d": {Backend: "b", Table: "d", Scope: scope}}}}}},
			Memory: Memory{Backends: map[string]Backend{"b": {Provider: "sqlite"}}},
		}
	}
	if err := validate("cfg.yaml", mk("")); err != nil {
		t.Fatalf("empty scope must pass: %v", err)
	}
	if err := validate("cfg.yaml", mk("user")); err != nil {
		t.Fatalf("user scope must pass: %v", err)
	}
	if err := validate("cfg.yaml", mk("agent")); err != nil {
		t.Fatalf("agent scope must pass: %v", err)
	}
	if err := validate("cfg.yaml", mk("fleet")); err == nil {
		t.Fatal("unknown scope must fail at boot")
	}
}

// TestValidateFiles exercises the file-store backend and scratch rules.
func TestValidateFiles(t *testing.T) {
	neg := int64(-1)
	tests := []struct {
		name    string
		files   FilesConfig
		wantErr string
	}{
		{name: "defaults ok", files: FilesConfig{}},
		{name: "fs explicit ok", files: FilesConfig{Backend: "fs", Dir: "./data/files"}},
		{
			name:    "s3 missing fields",
			files:   FilesConfig{Backend: "s3"},
			wantErr: "requires s3.bucket and s3.region",
		},
		{
			name:  "s3 without keys boots (store skipped at boot)",
			files: FilesConfig{Backend: "s3", S3: MediaS3{Bucket: "b", Region: "r"}},
		},
		{
			name:    "unknown backend",
			files:   FilesConfig{Backend: "gcs"},
			wantErr: "unsupported files backend",
		},
		{
			name:    "negative max bytes",
			files:   FilesConfig{MaxFileBytes: neg},
			wantErr: "files.max_file_bytes must be >= 0",
		},
		{
			name:    "malformed scratch ttl",
			files:   FilesConfig{ScratchTTL: "tomorrow"},
			wantErr: "files.scratch_ttl",
		},
		{name: "scratch ttl ok", files: FilesConfig{ScratchTTL: "24h"}},
		{
			name:    "malformed gc grace",
			files:   FilesConfig{GCGrace: "eventually"},
			wantErr: "files.gc_grace",
		},
		{name: "gc grace ok", files: FilesConfig{GCGrace: "24h"}},
		{name: "max total bytes ok", files: FilesConfig{MaxTotalBytes: "2GiB"}},
		{name: "max total bytes zero ok", files: FilesConfig{MaxTotalBytes: "0"}},
		{
			name:    "negative max total bytes",
			files:   FilesConfig{MaxTotalBytes: "-1"},
			wantErr: "files.max_total_bytes",
		},
		{
			name:    "malformed max total bytes",
			files:   FilesConfig{MaxTotalBytes: "not-a-size"},
			wantErr: "files.max_total_bytes",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{Files: tt.files, Agents: map[string]Agent{"bot": {Loop: "./loop.lua"}}}
			err := validate("cfg.yaml", c)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got: %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		})
	}
	// Defaults: 32 MiB ceiling, 24h scratch TTL, 24h GC grace.
	f := FilesConfig{}
	if f.FilesMaxBytes() != 32<<20 || f.FilesScratchTTL() != 24*time.Hour || f.FilesGCGrace() != 24*time.Hour || f.TotalMaxBytes() != 0 {
		t.Fatalf("files defaults: max=%d ttl=%v gc=%v total=%d", f.FilesMaxBytes(), f.FilesScratchTTL(), f.FilesGCGrace(), f.TotalMaxBytes())
	}
	if got := (FilesConfig{MaxTotalBytes: "2GiB"}).TotalMaxBytes(); got != 2<<30 {
		t.Fatalf("TotalMaxBytes(2GiB) = %d, want %d", got, int64(2<<30))
	}
	if got := (FilesConfig{MaxTotalBytes: "0"}).TotalMaxBytes(); got != 0 {
		t.Fatalf("TotalMaxBytes(0) = %d, want 0", got)
	}
}

// TestValidateUsers exercises the users-API rules: the profile store lives in
// the identity layer, registration mode is a closed vocabulary, and the link
// TTL must parse.
func TestValidateUsers(t *testing.T) {
	no := false
	tests := []struct {
		name    string
		users   UsersConfig
		ident   bool
		wantErr string
	}{
		{name: "defaults ok"},
		{
			name:    "enabled requires the identity layer",
			users:   UsersConfig{Enabled: true},
			wantErr: "requires runtime.identity.enabled",
		},
		{name: "enabled with identity ok", users: UsersConfig{Enabled: true}, ident: true},
		{name: "invite mode ok", users: UsersConfig{Enabled: true, Registration: "invite"}, ident: true},
		{
			name:    "unknown registration mode",
			users:   UsersConfig{Registration: "closed"},
			wantErr: "registration must be open or invite",
		},
		{
			name:    "malformed link ttl",
			users:   UsersConfig{LinkTTL: "soon"},
			wantErr: "runtime.users.link_ttl",
		},
		{name: "link ttl ok", users: UsersConfig{LinkTTL: "15m"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{Agents: map[string]Agent{"bot": {Loop: "./loop.lua"}}}
			c.Runtime.Users = tt.users
			c.Runtime.Identity.Enabled = tt.ident
			err := validate("cfg.yaml", c)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got: %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		})
	}
	// Defaults: registration required on identity, open mode, 10m challenge lifetime.
	id := IdentityConfig{}
	u := UsersConfig{}
	if !id.RegistrationRequired() || u.RegistrationMode() != "open" || u.LinkChallengeTTL() != 10*time.Minute {
		t.Fatalf("defaults: required=%v mode=%q ttl=%v",
			id.RegistrationRequired(), u.RegistrationMode(), u.LinkChallengeTTL())
	}
	id.RequireRegistration = &no
	if id.RegistrationRequired() {
		t.Fatal("explicit require_registration=false must disable requirement")
	}
}

// TestValidatePrompts: each prompt entry names exactly one source, and every
// reference into the registry (agent/spawn instructions, tool description
// overrides) must resolve — a missing key is a boot error, never a silently
// empty prompt.
func TestValidatePrompts(t *testing.T) {
	base := func() *Config {
		return &Config{
			Agents:  map[string]Agent{"bot": {Loop: "./loop.lua"}},
			Prompts: map[string]Prompt{"sys": {Inline: "you are helpful"}},
		}
	}
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{name: "inline ok", mutate: func(c *Config) {}},
		{name: "text alias ok", mutate: func(c *Config) { c.Prompts["t"] = Prompt{Text: "alias"} }},
		{name: "file ok", mutate: func(c *Config) { c.Prompts["f"] = Prompt{File: "./x.md"} }},
		{
			name:    "no source",
			mutate:  func(c *Config) { c.Prompts["empty"] = Prompt{} },
			wantErr: "has no file, inline, or text",
		},
		{
			name:    "two sources",
			mutate:  func(c *Config) { c.Prompts["both"] = Prompt{Inline: "a", File: "./x.md"} },
			wantErr: "more than one",
		},
		{
			name: "instructions prompt ok",
			mutate: func(c *Config) {
				c.Agents["bot"] = Agent{Loop: "./loop.lua", Instructions: InstructionsRef{Prompt: "sys"}}
			},
		},
		{
			name: "instructions unknown prompt",
			mutate: func(c *Config) {
				c.Agents["bot"] = Agent{Loop: "./loop.lua", Instructions: InstructionsRef{Prompt: "nope"}}
			},
			wantErr: "unknown prompt",
		},
		{
			name: "spawn instructions unknown prompt",
			mutate: func(c *Config) {
				c.Profiles.Agent = map[string]SpawnProfile{
					"w": {Loop: "./w.lua", Instructions: InstructionsRef{Prompt: "nope"}},
				}
			},
			wantErr: "unknown prompt",
		},
		{
			name: "tool description prompt ok",
			mutate: func(c *Config) {
				c.Tools.Policy.Overrides = map[string]ToolSpecOverride{
					"builtin:web_search": {Description: &PromptString{Value: "sys", IsRef: true}},
				}
			},
		},
		{
			name: "tool description unknown prompt",
			mutate: func(c *Config) {
				c.Tools.Policy.Overrides = map[string]ToolSpecOverride{
					"builtin:web_search": {Description: &PromptString{Value: "nope", IsRef: true}},
				}
			},
			wantErr: "unknown prompt",
		},
		{
			name: "tool param description unknown prompt",
			mutate: func(c *Config) {
				c.Tools.Policy.Overrides = map[string]ToolSpecOverride{
					"builtin:web_search": {Params: map[string]ToolParamOverride{
						"query": {Description: PromptString{Value: "nope", IsRef: true}},
					}},
				}
			},
			wantErr: "unknown prompt",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := base()
			tt.mutate(c)
			err := validate("cfg.yaml", c)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got: %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		})
	}
}

// TestInstructionsRefDecode: instructions accepts a scalar file path (the
// existing shape) or {prompt: <key>}; tool descriptions accept a literal or a
// prompt reference. Anything else is a decode error under KnownFields.
func TestInstructionsRefDecode(t *testing.T) {
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(`
version: "1"
agents:
  promptbot:
    loop: plugin:per_chat
    instructions: {prompt: assistant_system}
  filebot:
    loop: plugin:per_chat
    instructions: ./prompts/filebot.md
prompts:
  assistant_system: { inline: "You are the assistant." }
  from_file: { file: ./prompts/sys.md }
tools:
  policy:
    overrides:
      "builtin:web_search":
        description: {prompt: assistant_system}
        params:
          query: { description: "literal query help" }
`))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		t.Fatal(err)
	}
	if got := c.Agents["promptbot"].Instructions; got.Prompt != "assistant_system" || got.File != "" {
		t.Fatalf("prompt ref not decoded: %+v", got)
	}
	if got := c.Agents["filebot"].Instructions; got.File != "./prompts/filebot.md" || got.Prompt != "" {
		t.Fatalf("file path not decoded: %+v", got)
	}
	o := c.Tools.Policy.Overrides["builtin:web_search"]
	if o.Description == nil || !o.Description.IsRef || o.Description.Value != "assistant_system" {
		t.Fatalf("description prompt ref not decoded: %+v", o.Description)
	}
	if q := o.Params["query"].Description; q.IsRef || q.Value != "literal query help" {
		t.Fatalf("literal param description not decoded: %+v", q)
	}

	// A malformed instructions reference is a decode error, not a silent path.
	bad := yaml.NewDecoder(strings.NewReader(`
agents:
  bot: { loop: plugin:per_chat, instructions: {nope: 1} }
`))
	bad.KnownFields(true)
	if err := bad.Decode(&Config{}); err == nil {
		t.Fatal("instructions with an unknown key must fail to decode")
	}
}

// TestValidateMemoryBackendProviders: every provider the engine registers is
// accepted, and an unknown name is still a boot error. The two lists — this
// switch and the RegisterProvider calls in main.go — have to stay in step, or
// a config naming a real provider fails validation before it can be opened.
func TestValidateMemoryBackendProviders(t *testing.T) {
	supported := []string{
		"sqlite", "redis", "postgres",
		"pgvector", "qdrant", "redisvector", "volatile",
	}
	for _, provider := range supported {
		t.Run(provider, func(t *testing.T) {
			c := &Config{
				Agents: map[string]Agent{"bot": {Loop: "./loop.lua"}},
				Memory: Memory{Backends: map[string]Backend{"b": {Provider: provider}}},
			}
			if err := validate("cfg.yaml", c); err != nil {
				t.Fatalf("provider %q must validate: %v", provider, err)
			}
		})
	}

	c := &Config{
		Agents: map[string]Agent{"bot": {Loop: "./loop.lua"}},
		Memory: Memory{Backends: map[string]Backend{"b": {Provider: "builtin:pinecone"}}},
	}
	if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "unsupported provider") {
		t.Fatalf("an unknown provider must fail the boot, got %v", err)
	}

	// The retired "builtin:" spelling is recognized by name, so the message
	// says what to write instead of implying the backend does not exist.
	c = &Config{
		Agents: map[string]Agent{"bot": {Loop: "./loop.lua"}},
		Memory: Memory{Backends: map[string]Backend{"b": {Provider: "builtin:sqlite"}}},
	}
	if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "providers are unprefixed") {
		t.Fatalf("the pre-rename spelling must be called out, got %v", err)
	}
}

// TestValidateModelThinking: the thinking level is a closed vocabulary, and a
// config typo is a boot error — not a silently-dropped value at first call.
func TestValidateModelThinking(t *testing.T) {
	for _, level := range []string{"", "off", "low", "medium", "high", "xhigh", "max", "HIGH"} {
		c := &Config{
			Agents: map[string]Agent{"bot": {Loop: "./loop.lua"}},
			Models: map[string]Model{"default": {Provider: "openai", Model: "m", Thinking: level}},
		}
		if err := validate("cfg.yaml", c); err != nil {
			t.Fatalf("thinking %q must validate: %v", level, err)
		}
	}

	c := &Config{
		Agents: map[string]Agent{"bot": {Loop: "./loop.lua"}},
		Models: map[string]Model{"default": {Provider: "openai", Model: "m", Thinking: "banana"}},
	}
	if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "unsupported thinking level") {
		t.Fatalf("an unknown level must fail the boot, got %v", err)
	}
}

// TestValidateReservedMemoryProfileName: "conversational" is the one built-in
// memory profile and is resolved before profiles.memory is consulted, so a
// user profile of that name would never run. Refusing the name beats silently
// ignoring it.
func TestValidateReservedMemoryProfileName(t *testing.T) {
	c := &Config{
		Agents:   map[string]Agent{"bot": {Loop: "./loop.lua"}},
		Profiles: Profiles{Memory: map[string]MemoryProfile{"conversational": {}}},
	}
	if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "reserved for the built-in profile") {
		t.Fatalf("the built-in profile name must be reserved, got %v", err)
	}

	// Any other name is fine.
	c = &Config{
		Agents:   map[string]Agent{"bot": {Loop: "./loop.lua"}},
		Profiles: Profiles{Memory: map[string]MemoryProfile{"chatty": {}}},
	}
	if err := validate("cfg.yaml", c); err != nil {
		t.Fatalf("an unrelated profile name must validate: %v", err)
	}
}

// TestValidateBrowser checks Playwright browser configuration validation.
func TestValidateBrowser(t *testing.T) {
	cfgWith := func(b Browser) *Config {
		return &Config{
			Agents:  map[string]Agent{"bot": {Loop: "./loop.ts"}},
			Browser: b,
		}
	}

	valid := map[string]Browser{
		"unset":           {},
		"enabled default": {Enabled: true},
		"firefox":         {Enabled: true, Engine: "firefox"},
		"ws_endpoint":     {WSEndpoint: "ws://127.0.0.1:9222/pw"},
		"cdp_url":         {CDPURL: "http://127.0.0.1:9222"},
		"timeouts":        {Enabled: true, Timeout: "45s", IdleTimeout: "2m", MaxSessions: 8},
	}
	for name, b := range valid {
		t.Run(name, func(t *testing.T) {
			if err := validate("cfg.yaml", cfgWith(b)); err != nil {
				t.Fatalf("must validate: %v", err)
			}
		})
	}

	if err := validate("cfg.yaml", cfgWith(Browser{Engine: "safari"})); err == nil ||
		!strings.Contains(err.Error(), "browser.engine") {
		t.Fatalf("invalid engine must fail validation, got %v", err)
	}
	if err := validate("cfg.yaml", cfgWith(Browser{WSEndpoint: "ws://a", CDPURL: "http://b"})); err == nil ||
		!strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("ws_endpoint + cdp_url must fail validation, got %v", err)
	}
	if err := validate("cfg.yaml", cfgWith(Browser{Engine: "firefox", CDPURL: "http://b"})); err == nil ||
		!strings.Contains(err.Error(), "cdp_url") {
		t.Fatalf("cdp_url with non-chromium must fail validation, got %v", err)
	}
	if err := validate("cfg.yaml", cfgWith(Browser{MaxSessions: -1})); err == nil ||
		!strings.Contains(err.Error(), "max_sessions") {
		t.Fatalf("negative max_sessions must fail validation, got %v", err)
	}
}

// TestBrowserTimeoutD checks TimeoutD, IdleTimeoutD, and MaxSessionsN defaults.
func TestBrowserTimeoutD(t *testing.T) {
	if got := (Browser{}).TimeoutD(); got != 30*time.Second {
		t.Fatalf("default timeout = %v; want 30s", got)
	}
	if got := (Browser{Timeout: "45s"}).TimeoutD(); got != 45*time.Second {
		t.Fatalf("explicit timeout = %v; want 45s", got)
	}
	if got := (Browser{Timeout: "nonsense"}).TimeoutD(); got != 30*time.Second {
		t.Fatalf("unparseable timeout = %v; want 30s", got)
	}
	if got := (Browser{}).IdleTimeoutD(); got != 5*time.Minute {
		t.Fatalf("default idle_timeout = %v; want 5m", got)
	}
	if got := (Browser{}).MaxSessionsN(); got != 4 {
		t.Fatalf("default max_sessions = %d; want 4", got)
	}
}

// TestLoadNetBlock: the outbound-HTTP policy parses under KnownFields
// strictness and round-trips, and the guard is on unless asked otherwise.
//
// Validation has nothing to add here — a bool cannot be malformed — so the
// boot warning the NetHTTP doc promises is emitted where the policy is built,
// in main.go, rather than at load.
func TestLoadNetBlock(t *testing.T) {
	const base = `
version: "1"
models:
  default:
    provider: openai
    model: m
    api_key: k
gateway:
  listen: ":0"
`
	const profile = `
name: bot
loop: plugin:per_chat
`

	on := writeDir(t, map[string]string{
		"system.yaml":       base + "net:\n  http:\n    allow_private: true\n",
		"profiles/bot.yaml": profile,
	})
	cfg, err := LoadDir(on, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Net.HTTP.AllowPrivate {
		t.Fatal("net.http.allow_private must round-trip")
	}

	// Unset means guard. This is the default that matters: the zero value has
	// to be the safe one.
	off := writeDir(t, map[string]string{
		"system.yaml":       base,
		"profiles/bot.yaml": profile,
	})
	cfg, err = LoadDir(off, discardLog())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Net.HTTP.AllowPrivate {
		t.Fatal("the address guard must be on by default")
	}

	// An unknown key is still a boot error, like every other block.
	bad := writeDir(t, map[string]string{
		"system.yaml":       base + "net:\n  http:\n    allow_private: true\n    allow_everything: true\n",
		"profiles/bot.yaml": profile,
	})
	if _, err := LoadDir(bad, discardLog()); err == nil {
		t.Fatal("an unknown key under net.http must fail the boot")
	}
}

// TestValidateTimezoneOffset: the cron matching offset is a fixed UTC offset
// in the real-world range, and TimezoneOffset converts it to a duration.
func TestValidateRegionAndClusterPeriods(t *testing.T) {
	base := func() *Config {
		return &Config{Agents: map[string]Agent{"bot": {Loop: "./loop.lua"}}}
	}
	for _, tt := range []struct {
		name    string
		region  string
		ttl     string
		poll    string
		wantErr string
	}{
		{name: "no region"},
		{name: "a token", region: "eu-west-1"},
		{name: "dots and underscores", region: "eu.west_1"},
		{name: "too long", region: strings.Repeat("r", 33), wantErr: "longer than 32 characters"},
		{name: "not a token", region: "eu west", wantErr: "may contain only letters, digits"},
		{name: "periods", ttl: "45s", poll: "1s"},
		{name: "a malformed period", ttl: "45", wantErr: "session_ttl"},
		{name: "a zero period", poll: "0s", wantErr: "must be positive"},
		{name: "a negative period", ttl: "-1s", wantErr: "must be positive"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := base()
			c.Runtime.Region = tt.region
			c.Runtime.Cluster.SessionTTL = tt.ttl
			c.Runtime.Cluster.PollInterval = tt.poll
			err := validate("cfg.yaml", c)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected an error containing %q, got: %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		})
	}

	// Unset periods are 0, which the hub reads as "use my own default" — the
	// engine's defaults live in one place rather than being restated here.
	if got := (&ClusterConfig{}).ClusterSessionTTL(); got != 0 {
		t.Fatalf("unset session_ttl = %v, want 0", got)
	}
	if got := (&ClusterConfig{PollInterval: "2s"}).ClusterPollInterval(); got != 2*time.Second {
		t.Fatalf("poll_interval = %v", got)
	}
}

// The cluster store always follows runtime.persistence.
func TestClusterStoreTarget(t *testing.T) {
	local := &Config{Runtime: Runtime{Persistence: "sqlite://./data/sandclave.db"}}
	if got := local.ClusterStore(); got != "./data/sandclave.db" {
		t.Fatalf("cluster store follows persistence: %q", got)
	}
	sibling := &Config{Runtime: Runtime{
		Persistence: "sqlite://./data/sandclave.db",
		Identity:    IdentityConfig{Persistence: "sqlite://./data/ids.db"},
		Credentials: CredentialsConfig{Persistence: "sqlite://./data/creds.db"},
	}}
	if got := sibling.IdentityStore(); got != "./data/ids.db" {
		t.Fatalf("identity store: %q", got)
	}
	if got := sibling.CredentialsStore(); got != "./data/creds.db" {
		t.Fatalf("credential store: %q", got)
	}
}

// The log plane is a directory or nothing. A value naming a backend this build
// does not have is a boot error rather than a directory named after it.
func TestLogPlaneTarget(t *testing.T) {
	for _, tt := range []struct {
		name    string
		value   string
		wantDir string
		wantErr string
	}{
		{name: "unset keeps the log in the runtime store"},
		{name: "a directory", value: "./data/log", wantDir: "./data/log"},
		{name: "an explicit file scheme", value: "file://./data/log", wantDir: "./data/log"},
		{name: "an unknown backend", value: "mysql://host:3306", wantErr: "does not have (mysql)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{Agents: map[string]Agent{"bot": {Loop: "./loop.lua"}}}
			c.Runtime.LogPlane.Persistence = tt.value
			err := validate("cfg.yaml", c)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected an error containing %q, got: %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if got := c.LogPlaneDir(); got != tt.wantDir {
				t.Fatalf("LogPlaneDir = %q, want %q", got, tt.wantDir)
			}
		})
	}
}

// Every store target is parsed at validation, so a scheme the engine has no
// backend for is a boot error naming the setting — not a directory named after
// the scheme, which is what "anything that is not postgres is a file path" used
// to do to it.
func TestStoreTargetsRejectUnknownSchemes(t *testing.T) {
	for _, tt := range []struct {
		name   string
		set    func(c *Config)
		wantIn string
	}{
		{name: "the runtime store", set: func(c *Config) { c.Runtime.Persistence = "mongodb://host/sandclave" },
			wantIn: "runtime.persistence"},
		{name: "the identity store", set: func(c *Config) { c.Runtime.Identity.Persistence = "mysql://host/db" },
			wantIn: "runtime.identity.persistence"},
		{name: "the credential store", set: func(c *Config) { c.Runtime.Credentials.Persistence = "redis://host/0" },
			wantIn: "runtime.credentials.persistence"},
		// A store target cannot be the log plane's directory backend, and the
		// log plane cannot be a store's.
		{name: "a file target for a store", set: func(c *Config) { c.Runtime.Persistence = "file://./data/log" },
			wantIn: "this setting takes sqlite, postgres"},
		{name: "a store target for the log plane", set: func(c *Config) { c.Runtime.LogPlane.Persistence = "sqlite://./data/log" },
			wantIn: "this setting takes file"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{Agents: map[string]Agent{"bot": {Loop: "./loop.lua"}}}
			tt.set(c)
			err := validate("cfg.yaml", c)
			if err == nil {
				t.Fatal("expected a boot error")
			}
			if !strings.Contains(err.Error(), tt.wantIn) {
				t.Fatalf("error %q does not name the setting (%q)", err, tt.wantIn)
			}
		})
	}

	// The shapes that must keep working.
	for _, target := range []string{"./data/sandclave.db", "sqlite://./data/sandclave.db", "postgres://h/db"} {
		c := &Config{Agents: map[string]Agent{"bot": {Loop: "./loop.lua"}}}
		c.Runtime.Persistence = target
		if err := validate("cfg.yaml", c); err != nil {
			t.Fatalf("validate(%q): %v", target, err)
		}
	}
	// And the resolved addresses: a path for the path backends, the DSN as
	// written for PostgreSQL.
	c := &Config{Runtime: Runtime{Persistence: "sqlite://./data/sandclave.db"}}
	if got := c.PersistencePath(); got != "./data/sandclave.db" {
		t.Fatalf("PersistencePath = %q", got)
	}
	if got := c.DataDir(); got != "data" { // filepath.Dir cleans the leading "./"
		t.Fatalf("DataDir = %q", got)
	}
	c = &Config{Runtime: Runtime{
		Persistence: "postgres://u:p@h:5432/sandclave",
	}}
	if got := c.PersistencePath(); got != "postgres://u:p@h:5432/sandclave" {
		t.Fatalf("PersistencePath dropped the scheme: %q", got)
	}
	if got := c.ClusterStore(); got != "postgres://u:p@h:5432/sandclave" {
		t.Fatalf("ClusterStore must follow runtime.persistence: %q", got)
	}
	if got := c.DataDir(); got != "./data" {
		t.Fatalf("DataDir for a server store = %q", got)
	}
	if got := c.storeBesideRuntime("identity.db"); got != "postgres://u:p@h:5432/sandclave" {
		t.Fatalf("a per-store target must follow a server runtime store: %q", got)
	}
}

func TestValidateTimezoneOffset(t *testing.T) {
	tests := []struct {
		name    string
		hours   float64
		wantErr string
	}{
		{name: "unset is UTC", hours: 0},
		{name: "UTC+8", hours: 8},
		{name: "half-hour offset", hours: -5.5},
		{name: "far east", hours: 14},
		{name: "far west", hours: -12},
		{name: "past the date line", hours: 14.5, wantErr: "outside the real-world range"},
		{name: "nonsense", hours: -30, wantErr: "outside the real-world range"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{
				Runtime: Runtime{TimezoneOffsetHours: tt.hours},
				Agents:  map[string]Agent{"bot": {Loop: "./loop.lua"}},
			}
			err := validate("cfg.yaml", c)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got: %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
		})
	}

	if got := (&Config{Runtime: Runtime{TimezoneOffsetHours: 5.5}}).Runtime.TimezoneOffset(); got != 5*time.Hour+30*time.Minute {
		t.Fatalf("TimezoneOffset = %v", got)
	}
	if got := (&Config{}).Runtime.TimezoneOffset(); got != 0 {
		t.Fatalf("unset offset = %v; want 0", got)
	}
}

func TestValidateHostedModeAndActionKind(t *testing.T) {
	validKind := "read"
	badKind := "admin"
	enforceFalse := false
	tests := []struct {
		name    string
		cfg     *Config
		wantErr string
	}{
		{
			name: "hosted rejects stdio mcp",
			cfg: &Config{
				Runtime: Runtime{Mode: "hosted"},
				MCP:     MCP{Servers: map[string]MCPServer{"local": {Command: "npx", Args: []string{"foo"}}}},
			},
			wantErr: "disabled when runtime.mode is hosted",
		},
		{
			name: "hosted rejects sandboxed stdio mcp too",
			cfg: &Config{
				Runtime: Runtime{Mode: "hosted"},
				MCP: MCP{Servers: map[string]MCPServer{"local": {
					Command: "npx",
					Args:    []string{"foo"},
					Sandbox: &MCPSandboxConfig{Image: "node:22-alpine"},
				}}},
			},
			wantErr: "disabled when runtime.mode is hosted",
		},
		{
			name: "local rejects raw stdio mcp without sandbox or unsafe_host",
			cfg: &Config{
				MCP: MCP{Servers: map[string]MCPServer{"local": {Command: "npx", Args: []string{"foo"}}}},
			},
			wantErr: "must configure sandbox",
		},
		{
			name: "local allows sandboxed stdio mcp with image and net acl",
			cfg: &Config{
				Profiles: Profiles{Net: map[string]NetACLConfig{"github-only": {Default: "deny", AllowHosts: []string{"api.github.com"}}}},
				MCP: MCP{Servers: map[string]MCPServer{"github": {
					Command: "npx",
					Args:    []string{"-y", "@modelcontextprotocol/server-github"},
					Sandbox: &MCPSandboxConfig{
						Image:   "node:22-alpine",
						Network: "public",
						Net:     NetAgentConfig{Profile: "github-only"},
						Mounts:  []MCPSandboxMount{{Source: "./docs", Dest: "/docs"}},
					},
				}}},
			},
		},
		{
			name: "local allows sandboxed stdio mcp with named env",
			cfg: &Config{
				Environments: map[string]Environment{"node": {Image: "node:22-alpine@sha256:0000000000000000000000000000000000000000000000000000000000000000"}},
				MCP: MCP{Servers: map[string]MCPServer{"github": {
					Command: "npx",
					Sandbox: &MCPSandboxConfig{Env: "node"},
				}}},
			},
		},
		{
			name: "local rejects sandboxed stdio mcp with unknown env",
			cfg: &Config{
				MCP: MCP{Servers: map[string]MCPServer{"github": {
					Command: "npx",
					Sandbox: &MCPSandboxConfig{Env: "missing"},
				}}},
			},
			wantErr: "unknown environment",
		},
		{
			name: "local rejects sandboxed stdio mcp with invalid network",
			cfg: &Config{
				MCP: MCP{Servers: map[string]MCPServer{"github": {
					Command: "npx",
					Sandbox: &MCPSandboxConfig{Image: "node:22-alpine", Network: "host"},
				}}},
			},
			wantErr: "network \"host\" is invalid",
		},
		{
			name: "local allows explicit unsafe_host stdio mcp",
			cfg: &Config{
				MCP: MCP{Servers: map[string]MCPServer{"local": {Command: "npx", UnsafeHost: true}}},
			},
		},
		{
			name: "hosted allows http mcp",
			cfg: &Config{
				Runtime: Runtime{Mode: "hosted"},
				MCP:     MCP{Servers: map[string]MCPServer{"remote": {URL: "https://mcp.example.com"}}},
			},
		},
		{
			name: "hosted rejects enforce_capabilities=false",
			cfg: &Config{
				Runtime: Runtime{Mode: "hosted"},
				Plugins: Plugins{EnforceCapabilities: &enforceFalse},
			},
			wantErr: "requires plugins.enforce_capabilities=true",
		},
		{
			name:    "invalid runtime.mode",
			cfg:     &Config{Runtime: Runtime{Mode: "cloud"}},
			wantErr: "runtime.mode must be self_hosted or hosted",
		},
		{
			name: "invalid tool override kind",
			cfg: &Config{
				Tools: Tools{Policy: ToolsPolicy{Overrides: map[string]ToolSpecOverride{
					"builtin:web_search": {Kind: &badKind},
				}}},
			},
			wantErr: "kind must be read, write or destructive",
		},
		{
			name: "valid tool override kind",
			cfg: &Config{
				Runtime: Runtime{Mode: "self_hosted"},
				Tools: Tools{Policy: ToolsPolicy{Overrides: map[string]ToolSpecOverride{
					"builtin:web_search": {Kind: &validKind},
				}}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validate("cfg.yaml", tt.cfg)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestCellsTelegramManagerConfigValidation(t *testing.T) {
	base := func() *Config {
		return &Config{
			Agents:  map[string]Agent{"bot": {Loop: "./loop.ts"}},
			Gateway: Gateway{PublicURL: "https://example.com"},
			Runtime: Runtime{
				Credentials: CredentialsConfig{Enabled: true},
				Cells: CellsConfig{
					Enabled: true,
					TelegramManager: TelegramManagerConfig{
						Enabled:  true,
						BotToken: "${TG_MANAGER_TOKEN}",
					},
				},
			},
		}
	}
	if err := validate("cfg.yaml", base()); err != nil {
		t.Fatalf("valid manager config rejected: %v", err)
	}
	noCreds := base()
	noCreds.Runtime.Credentials.Enabled = false
	if err := validate("cfg.yaml", noCreds); err == nil || !strings.Contains(err.Error(), "runtime.credentials.enabled") {
		t.Fatalf("expected credentials required error, got %v", err)
	}
	noPub := base()
	noPub.Gateway.PublicURL = ""
	if err := validate("cfg.yaml", noPub); err == nil || !strings.Contains(err.Error(), "gateway.public_url") {
		t.Fatalf("expected public_url required error, got %v", err)
	}
	noTok := base()
	noTok.Runtime.Cells.TelegramManager.BotToken = ""
	if err := validate("cfg.yaml", noTok); err == nil || !strings.Contains(err.Error(), "bot_token") {
		t.Fatalf("expected missing bot_token error, got %v", err)
	}
	badMode := base()
	badMode.Runtime.Cells.TelegramManager.Mode = "ws"
	if err := validate("cfg.yaml", badMode); err == nil || !strings.Contains(err.Error(), "mode") {
		t.Fatalf("expected invalid mode error, got %v", err)
	}
	overlapPrefix := base()
	overlapPrefix.Runtime.Cells.TelegramManager.WebhookPath = "/webhook/tg/mgr/"
	if err := validate("cfg.yaml", overlapPrefix); err == nil || !strings.Contains(err.Error(), "overlaps runtime.cells.telegram_webhook_prefix") {
		t.Fatalf("expected overlap with webhook prefix, got %v", err)
	}
	overlapChan := base()
	overlapChan.Gateway.Channels = []Channel{{
		Name:  "hook",
		Type:  "webhook",
		Agent: "bot",
		Path:  "/webhook/tg-manager/",
		Token: "tok",
	}}
	if err := validate("cfg.yaml", overlapChan); err == nil || !strings.Contains(err.Error(), "overlaps runtime.cells.telegram_manager.webhook_path") {
		t.Fatalf("expected channel route overlap error, got %v", err)
	}
}

// ---- merged from audit_fixes_test.go ----
func TestAuditDuplicateDefaultWebhookRoutesAndTempURLOverlap(t *testing.T) {
	base := func() *Config {
		return &Config{
			Version: "1",
			Agents: map[string]Agent{
				"bot": {Loop: "plugin:per_chat"},
			},
		}
	}

	t.Run("duplicate default webhook path", func(t *testing.T) {
		c := base()
		c.Gateway.Channels = []Channel{
			{Name: "w1", Type: "webhook", Agent: "bot", Token: "tok"},
			{Name: "w2", Type: "webhook", Agent: "bot", Token: "tok"},
		}
		if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "/webhook/") {
			t.Fatalf("expected duplicate /webhook/ error, got %v", err)
		}
	})

	t.Run("duplicate default github path", func(t *testing.T) {
		c := base()
		c.Gateway.Channels = []Channel{
			{Name: "g1", Type: "github", Agent: "bot", Secret: "s1"},
			{Name: "g2", Type: "github", Agent: "bot", Secret: "s2"},
		}
		if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "/hooks/github/") {
			t.Fatalf("expected duplicate /hooks/github/ error, got %v", err)
		}
	})

	t.Run("duplicate default telegram webhook path", func(t *testing.T) {
		c := base()
		c.Gateway.PublicURL = "https://edge.example.com"
		c.Gateway.Channels = []Channel{
			{Name: "t1", Type: "telegram", Mode: "webhook", Agent: "bot", Token: "tok1"},
			{Name: "t2", Type: "telegram", Mode: "webhook", Agent: "bot", Token: "tok2"},
		}
		if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "/webhook/telegram/") {
			t.Fatalf("expected duplicate /webhook/telegram/ error, got %v", err)
		}
	})

	t.Run("temp_url overlaps channel route", func(t *testing.T) {
		c := base()
		c.Media.TempURL.Enabled = true
		c.Media.TempURL.Path = "/media/t/"
		c.Gateway.Channels = []Channel{
			{Name: "w1", Type: "webhook", Path: "/media/t/hook/", Agent: "bot", Token: "tok"},
		}
		if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "media.temp_url.path") {
			t.Fatalf("expected media.temp_url.path overlap error, got %v", err)
		}
	})
}

func TestAuditRegionalSigningKeyCellsPersistenceAndTriggers(t *testing.T) {
	regional := func() *Config {
		return &Config{
			Version: "1",
			Media: MediaConfig{
				Backend: "s3",
				S3:      MediaS3{Bucket: "media-bucket", Region: "auto"},
			},
			Runtime: Runtime{
				Cluster:     ClusterConfig{},
				Persistence: "postgres://u:p@db.internal:5432/af",
				Topology:    "regional",
				Admin:       AdminConfig{Operators: map[string]string{"ops": "${ADMIN_TOKEN}"}},
			},
			Agents: map[string]Agent{
				"bot": {Loop: "plugin:per_chat"},
			},
		}
	}

	t.Run("regional remote sandbox requires signing_key", func(t *testing.T) {
		c := regional()
		c.Runtime.Sandbox.Provider = "remote"
		if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "signing_key") {
			t.Fatalf("expected signing_key error, got %v", err)
		}
		c.Runtime.Sandbox.SigningKey = "${WORKER_SIGNING_KEY}"
		if err := validate("cfg.yaml", c); err != nil {
			t.Fatalf("unexpected error with signing_key: %v", err)
		}
	})

	t.Run("regional cells.persistence refuses sqlite and detects separate postgres server", func(t *testing.T) {
		c := regional()
		c.Runtime.Credentials.Enabled = true
		c.Runtime.Cells.Enabled = true
		c.Runtime.Cells.Persistence = "sqlite://./cells.db"
		if err := validate("cfg.yaml", c); err == nil || !strings.Contains(err.Error(), "runtime.cells.persistence") {
			t.Fatalf("expected regional sqlite refusal, got %v", err)
		}
		c.Runtime.Cells.Persistence = "postgres://u:p@other-db:5432/af"
		if err := validate("cfg.yaml", c); err != nil {
			t.Fatalf("unexpected error for separate postgres cells.persistence: %v", err)
		}
		if SamePostgresServer(c.PersistencePath(), c.Runtime.Cells.Persistence) {
			t.Fatal("expected SamePostgresServer=false for other-db vs db.internal")
		}
	})

	t.Run("configdir refuses triggers inside system.yaml", func(t *testing.T) {
		dir := t.TempDir()
		sys := `version: "1"
triggers:
  - name: tick
    every: 5m
    target: { profile: bot }
`
		if err := os.WriteFile(filepath.Join(dir, "system.yaml"), []byte(sys), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadDir(dir, nil); err == nil || !strings.Contains(err.Error(), "triggers") {
			t.Fatalf("expected triggers refusal in system.yaml, got %v", err)
		}
	})
}

func TestAuditValidateModelOptions(t *testing.T) {
	f := false
	tr := true
	if err := ValidateModelOptions("a", Model{Provider: "anthropic", Model: "claude", Stream: &f}, "models"); err == nil {
		t.Fatal("expected anthropic stream=false rejection")
	}
	if err := ValidateModelOptions("g", Model{Provider: "gemini", Model: "gemini-2", Stream: &tr}, "models"); err == nil {
		t.Fatal("expected gemini stream=true rejection")
	}
	if err := ValidateModelOptions("a", Model{Provider: "anthropic", Model: "claude", ServerTools: []string{"web_search"}}, "models"); err == nil {
		t.Fatal("expected anthropic server_tools rejection")
	}
	if err := ValidateModelOptions("r", Model{Provider: "rerank", Model: "bge-reranker", Timeout: "-5s"}, "models"); err == nil {
		t.Fatal("expected negative timeout rejection")
	}
	if err := ValidateModelOptions("o", Model{Provider: "openai", Model: "gpt-4o", Timeout: "30s"}, "models"); err != nil {
		t.Fatalf("valid model rejected: %v", err)
	}
	for _, p := range []string{"openai-decisions", "gemini-decisions", "systemone"} {
		if err := ValidateModelOptions("d", Model{Provider: p, Model: "test-decision"}, "models"); err != nil {
			t.Fatalf("valid decision provider %q rejected: %v", p, err)
		}
		if err := ValidateModelOptions("d", Model{Provider: p, Model: "test-decision", Stream: &tr}, "models"); err == nil {
			t.Fatalf("expected %q stream rejection", p)
		}
		if err := ValidateModelOptions("d", Model{Provider: p, Model: "test-decision", Thinking: "low"}, "models"); err == nil {
			t.Fatalf("expected %q thinking rejection", p)
		}
		if err := ValidateModelOptions("d", Model{Provider: p, Model: "test-decision", MaxTokens: 128}, "models"); err == nil {
			t.Fatalf("expected %q max_tokens rejection", p)
		}
	}
}

// ---- merged from coherence_phase_a_test.go ----
func TestResolveSourceAutoDetectsConfigDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "system.yaml"), []byte("version: \"1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(orig) }()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	src, err := ResolveSource("")
	if err != nil {
		t.Fatalf("ResolveSource(\"\") failed in configdir: %v", err)
	}
	if !src.IsDir {
		t.Fatalf("expected IsDir=true, got %+v", src)
	}
}

func TestValidateAgentConversationalStillChecksCanContactAndSkills(t *testing.T) {
	cfg := &Config{
		Agents: map[string]Agent{
			"a": {
				Loop:         "./a.lua",
				Memory:       MemoryAgentConfig{Profile: "conversational"},
				Capabilities: []string{"llm.chat", "memory"},
				CanContact:   []string{"nonexistent"},
			},
		},
	}
	err := cfg.ValidateAgent("a", cfg.Agents["a"], "test.yaml")
	if err == nil || !strings.Contains(err.Error(), "can_contact") {
		t.Fatalf("expected can_contact error for conversational agent, got: %v", err)
	}
}

func TestVMMemoryLimitValidatedAndSupportsMiB(t *testing.T) {
	if _, err := loadTestConfigYAML(t, `
version: "1"
runtime:
  vm:
    memory_limit: 64MiB
`); err != nil {
		t.Fatalf("expected 64MiB memory_limit to be accepted, got: %v", err)
	}
	if _, err := loadTestConfigYAML(t, `
version: "1"
runtime:
  vm:
    memory_limit: not-a-size
`); err == nil || !strings.Contains(err.Error(), "runtime.vm.memory_limit") {
		t.Fatalf("expected memory_limit validation error, got: %v", err)
	}

	defCfg, err := loadTestConfigYAML(t, `version: "1"`)
	if err != nil {
		t.Fatalf("default config failed: %v", err)
	}
	if mem, err := defCfg.Runtime.VMMemoryBytes(); err != nil || mem != DefaultVMMemoryBytes {
		t.Fatalf("default VMMemoryBytes = %d, err=%v, want %d", mem, err, DefaultVMMemoryBytes)
	}
	if budget := defCfg.Runtime.VMInstrBudget(); budget != DefaultVMInstrBudget {
		t.Fatalf("default VMInstrBudget = %d, want %d", budget, DefaultVMInstrBudget)
	}

	zeroCfg, err := loadTestConfigYAML(t, `
version: "1"
runtime:
  vm:
    memory_limit: "0"
    instr_budget: 0
`)
	if err != nil {
		t.Fatalf("zero vm limits failed: %v", err)
	}
	if mem, err := zeroCfg.Runtime.VMMemoryBytes(); err != nil || mem != 0 {
		t.Fatalf("explicit zero VMMemoryBytes = %d, err=%v, want 0", mem, err)
	}
	if budget := zeroCfg.Runtime.VMInstrBudget(); budget != 0 {
		t.Fatalf("explicit zero VMInstrBudget = %d, want 0", budget)
	}
}

func TestRegionalSharedMediaFilesAllowed(t *testing.T) {
	_, err := loadTestConfigYAML(t, `
version: "1"
runtime:
  topology: regional
  region: us-east
  persistence: postgres://u:p@db.internal:5432/sandclave
media:
  backend: s3
  s3:
    bucket: shared-blobs
    region: us-east-1
    access_key: ak
    secret_key: sk
`)
	if err != nil {
		t.Fatalf("expected regional config with shared media/files S3 store to validate, got: %v", err)
	}
}

func TestConfigDirRebasesAllRelativePathsAndPreservesSpawnFields(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "profiles"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "system.yaml"), []byte(`
version: "1"
runtime:
  studio:
    workspace: ./studio-ws
  sandbox:
    data_dir: ./sbx
files:
  dir: ./my-files
environments:
  py:
    rootfs: ./rootfs/py
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "profiles", "worker.yaml"), []byte(`
name: worker
spawn: true
loop: ./loops/worker.lua
history_budget: 12000
inherit_user: false
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadDir(dir, nil)
	if err != nil {
		t.Fatalf("LoadDir failed: %v", err)
	}
	if !filepath.IsAbs(cfg.Files.Dir) || !strings.HasSuffix(filepath.ToSlash(cfg.Files.Dir), "/my-files") {
		t.Fatalf("files.dir not rebased: %q", cfg.Files.Dir)
	}
	if !filepath.IsAbs(cfg.Runtime.Studio.Workspace) {
		t.Fatalf("runtime.studio.workspace not rebased: %q", cfg.Runtime.Studio.Workspace)
	}
	if !filepath.IsAbs(cfg.Runtime.Sandbox.DataDir) {
		t.Fatalf("runtime.sandbox.data_dir not rebased: %q", cfg.Runtime.Sandbox.DataDir)
	}
	if !filepath.IsAbs(cfg.Environments["py"].Rootfs) {
		t.Fatalf("environments.py.rootfs not rebased: %q", cfg.Environments["py"].Rootfs)
	}
	sp, ok := cfg.Profiles.Agent["worker"]
	if !ok {
		t.Fatal("missing spawn profile worker")
	}
	if sp.HistoryBudget != 12000 {
		t.Fatalf("spawn profile HistoryBudget = %d, want 12000", sp.HistoryBudget)
	}
	if sp.InheritUser == nil || *sp.InheritUser != false {
		t.Fatalf("spawn profile InheritUser = %v, want false", sp.InheritUser)
	}
}

// ---- merged from trusted_proxies_test.go ----
func TestParseTrustedProxiesAndValidation(t *testing.T) {
	g := Gateway{TrustedProxies: []string{"127.0.0.1", "10.0.0.0/8", "fd00::/8"}}
	got, err := g.ParseTrustedProxies()
	if err != nil {
		t.Fatalf("ParseTrustedProxies failed: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d prefixes, want 3", len(got))
	}
	if got[0].String() != "127.0.0.1/32" {
		t.Fatalf("got[0] = %s, want 127.0.0.1/32", got[0].String())
	}

	if _, err := (Gateway{TrustedProxies: []string{"not-an-ip"}}).ParseTrustedProxies(); err == nil {
		t.Fatal("expected error for invalid trusted proxy")
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sandclave.yaml")
	if err := os.WriteFile(cfgPath, []byte("version: \"1\"\ngateway:\n  trusted_proxies:\n    - bad-cidr/99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(cfgPath); err == nil {
		t.Fatal("expected Load to reject invalid gateway.trusted_proxies")
	}
}

// ---- merged from tools_http_test.go ----
func TestValidateHTTPTools(t *testing.T) {
	base := func() *Config {
		return &Config{Tools: Tools{HTTP: []HTTPTool{{
			Name: "ok", Method: "GET", URL: "https://api.example.com/x",
		}}}}
	}
	if err := validateHTTPTools("test", base()); err != nil {
		t.Fatalf("valid tool refused: %v", err)
	}

	cases := []struct {
		name string
		mut  func(*HTTPTool)
	}{
		{"missing name", func(t *HTTPTool) { t.Name = "" }},
		{"bad url", func(t *HTTPTool) { t.URL = "ftp://x" }},
		{"bad method", func(t *HTTPTool) { t.Method = "TRACE" }},
		{"bad timeout", func(t *HTTPTool) { t.Timeout = "nope" }},
		{"bad auth", func(t *HTTPTool) { t.Auth = &HTTPAuth{} }},
		{"bad host", func(t *HTTPTool) { t.Hosts = []string{"https://x"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			tc.mut(&c.Tools.HTTP[0])
			if err := validateHTTPTools("test", c); err == nil {
				t.Fatal("expected refusal")
			}
		})
	}

	c := base()
	c.Tools.HTTP = append(c.Tools.HTTP, c.Tools.HTTP[0])
	if err := validateHTTPTools("test", c); err == nil {
		t.Fatal("duplicate names must be refused")
	}
}

// ---- merged from telemetry_test.go ----
func TestValidateObservabilityTracing(t *testing.T) {
	baseYAML := `
runtime:
  persistence: "./data/af.db"
gateway:
  listen: 127.0.0.1:8080
models:
  default:
    provider: openai
    model: gpt-test
    api_key: test-key
`

	t.Run("valid otlp", func(t *testing.T) {
		cfg, err := loadTestConfigYAML(t, baseYAML+`
observability:
  tracing:
    enabled: true
    provider: otlp
    endpoint: https://otel.example.com
    sample_rate: 0.5
    flush_interval: 2s
    timeout: 5s
`)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Observability.Tracing.Sample() != 0.5 {
			t.Fatalf("sample rate = %v, want 0.5", cfg.Observability.Tracing.Sample())
		}
	})

	t.Run("langfuse requires credentials or auth header", func(t *testing.T) {
		_, err := loadTestConfigYAML(t, baseYAML+`
observability:
  tracing:
    enabled: true
    provider: langfuse
`)
		if err == nil || !strings.Contains(err.Error(), "public_key") {
			t.Fatalf("expected langfuse credential validation error, got %v", err)
		}
	})

	t.Run("otlp requires endpoint", func(t *testing.T) {
		_, err := loadTestConfigYAML(t, baseYAML+`
observability:
  tracing:
    enabled: true
    provider: otlp
`)
		if err == nil || !strings.Contains(err.Error(), "endpoint") {
			t.Fatalf("expected endpoint error, got %v", err)
		}
	})
}

func TestCellsSandboxAndWorkerLabelsValidation(t *testing.T) {
	base := `
models:
  default:
    provider: openai
    model: gpt-4o-mini
    api_key: k
environments:
  py:
    image: python@sha256:0000000000000000000000000000000000000000000000000000000000000000
profiles:
  shell:
    sandbox:
      environment: py
      network: none
runtime:
  credentials:
    enabled: true
  sandbox:
    provider: remote
`
	t.Run("valid shared_shell_profiles and plan_worker_labels", func(t *testing.T) {
		cfg, err := loadTestConfigYAML(t, base+`
  cells:
    enabled: true
    shared_shell_profiles: [sandbox]
    default_shell_profile: sandbox
    default_worker_labels: [tier:low]
    plan_worker_labels:
      Free: [tier:low]
      pro: [tier:high, kvm]
      dedicated: []
`)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !cfg.Runtime.Cells.CellSandboxEnabled(cfg.Runtime.Sandbox.ProviderName()) {
			t.Fatal("expected CellSandboxEnabled=true")
		}
		if got := cfg.Runtime.Cells.WorkerLabelsForPlan("FREE"); len(got) != 1 || got[0] != "tier:low" {
			t.Fatalf("WorkerLabelsForPlan(FREE) = %v", got)
		}
		if got := cfg.Runtime.Cells.WorkerLabelsForPlan("pro"); len(got) != 2 || got[0] != "tier:high" || got[1] != "kvm" {
			t.Fatalf("WorkerLabelsForPlan(pro) = %v", got)
		}
		if got := cfg.Runtime.Cells.WorkerLabelsForPlan("dedicated"); len(got) != 0 {
			t.Fatalf("expected explicit empty slice for dedicated plan, got %v", got)
		}
		if got := cfg.Runtime.Cells.WorkerLabelsForPlan("unknown"); len(got) != 1 || got[0] != "tier:low" {
			t.Fatalf("WorkerLabelsForPlan(unknown) fallback = %v", got)
		}
	})

	t.Run("unknown shared_shell_profile rejected", func(t *testing.T) {
		_, err := loadTestConfigYAML(t, base+`
  cells:
    enabled: true
    shared_shell_profiles: [missing]
`)
		if err == nil || !strings.Contains(err.Error(), "unknown shell profile") {
			t.Fatalf("expected unknown shell profile error, got %v", err)
		}
	})

	t.Run("default_shell_profile must be in shared_shell_profiles", func(t *testing.T) {
		_, err := loadTestConfigYAML(t, base+`
  cells:
    enabled: true
    shared_shell_profiles: [sandbox]
    default_shell_profile: other
`)
		if err == nil || !strings.Contains(err.Error(), "default_shell_profile") {
			t.Fatalf("expected default_shell_profile error, got %v", err)
		}
	})

	t.Run("invalid worker label rejected", func(t *testing.T) {
		_, err := loadTestConfigYAML(t, base+`
  cells:
    enabled: true
    plan_worker_labels:
      pro: ["bad,label"]
`)
		if err == nil || !strings.Contains(err.Error(), "plan_worker_labels") {
			t.Fatalf("expected invalid label error, got %v", err)
		}
	})
}

func TestGatewayRouterConfig(t *testing.T) {
	var def Gateway
	if def.EffectiveRouterMailboxSize() != DefaultRouterMailboxSize {
		t.Fatalf("default mailbox = %d, want %d", def.EffectiveRouterMailboxSize(), DefaultRouterMailboxSize)
	}
	if def.EffectiveRouterWorkers() != DefaultRouterWorkers {
		t.Fatalf("default workers = %d, want %d", def.EffectiveRouterWorkers(), DefaultRouterWorkers)
	}
	if d, err := def.EffectiveRouteStateCacheTTL(); err != nil || d != DefaultRouteStateCacheTTL {
		t.Fatalf("default state cache ttl = (%v, %v), want (%v, nil)", d, err, DefaultRouteStateCacheTTL)
	}

	cfg, err := loadTestConfigYAML(t, `
version: "1"
gateway:
  router_mailbox_size: 4096
  router_workers: 8
  route_state_cache_ttl: 12s
agents:
  bot: { loop: plugin:per_chat }
`)
	if err != nil {
		t.Fatalf("load valid router config: %v", err)
	}
	if cfg.Gateway.EffectiveRouterMailboxSize() != 4096 || cfg.Gateway.EffectiveRouterWorkers() != 8 {
		t.Fatalf("got (%d, %d), want (4096, 8)", cfg.Gateway.EffectiveRouterMailboxSize(), cfg.Gateway.EffectiveRouterWorkers())
	}
	if d, err := cfg.Gateway.EffectiveRouteStateCacheTTL(); err != nil || d != 12*time.Second {
		t.Fatalf("got ttl (%v, %v), want (12s, nil)", d, err)
	}

	for _, off := range []string{"0", "off", "disabled"} {
		g := Gateway{RouteStateCacheTTL: off}
		if d, err := g.EffectiveRouteStateCacheTTL(); err != nil || d != 0 {
			t.Fatalf("route_state_cache_ttl=%q -> (%v, %v), want (0, nil)", off, d, err)
		}
	}

	for _, bad := range []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "negative mailbox",
			yaml: "gateway:\n  router_mailbox_size: -1\n",
			want: "gateway.router_mailbox_size",
		},
		{
			name: "negative workers",
			yaml: "gateway:\n  router_workers: -2\n",
			want: "gateway.router_workers",
		},
		{
			name: "invalid ttl",
			yaml: "gateway:\n  route_state_cache_ttl: soon\n",
			want: "gateway.route_state_cache_ttl",
		},
		{
			name: "negative ttl",
			yaml: "gateway:\n  route_state_cache_ttl: -5s\n",
			want: "gateway.route_state_cache_ttl",
		},
	} {
		t.Run(bad.name, func(t *testing.T) {
			_, err := loadTestConfigYAML(t, "version: \"1\"\n"+bad.yaml+"agents:\n  bot: { loop: plugin:per_chat }\n")
			if err == nil || !strings.Contains(err.Error(), bad.want) {
				t.Fatalf("expected error containing %q, got %v", bad.want, err)
			}
		})
	}
}
