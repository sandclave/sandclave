package config

import (
	"time"

	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/core/storedb"
)

// Memory holds instance-wide backend definitions.
type Memory struct {
	Backends map[string]Backend `yaml:"backends"`
}

type Backend struct {
	Provider string         `yaml:"provider"`
	Config   map[string]any `yaml:"config"`
}

// Profiles holds reusable named profiles. Memory and shell profiles are shared
// wiring; agent profiles are spawn templates whose grants can only be narrowed.
// Safety profiles select the core-owned safety filter chain.
type Profiles struct {
	Memory map[string]MemoryProfile   `yaml:"memory"`
	Shell  map[string]ShellProfile    `yaml:"shell"`
	SSH    map[string]SSHProfile      `yaml:"ssh"`
	Net    map[string]NetACLConfig    `yaml:"net,omitempty"`
	Egress map[string]NetEgressConfig `yaml:"egress,omitempty"`
	Agent  map[string]SpawnProfile    `yaml:"agent"`
	Safety map[string]SafetyProfile   `yaml:"safety"`
}

// SafetyProfile configures the core-owned safety chain. An empty profile
// ("none") explicitly opts out; agents must name a safety profile.
type SafetyProfile struct {
	Filters []string `yaml:"filters"`
}

// SafetyConfig holds deployment-wide model classifiers and custom script filters.
// Profiles reference them by name as "classifier:<name>" or "script:<name>" in
// profiles.safety.<name>.filters.
type SafetyConfig struct {
	Classifiers   map[string]ClassifierProfile   `yaml:"classifiers,omitempty"`
	ScriptFilters map[string]ScriptFilterProfile `yaml:"script_filters,omitempty"`
}

// ScriptFilterProfile defines one sandboxed TypeScript/JS ingress/egress safety filter.
type ScriptFilterProfile struct {
	Source      string   `yaml:"source,omitempty" json:"source,omitempty"`
	File        string   `yaml:"file,omitempty" json:"file,omitempty"`
	Resolved    string   `yaml:"-" json:"-"`
	Directions  []string `yaml:"directions,omitempty" json:"directions,omitempty"`
	Sources     []string `yaml:"sources,omitempty" json:"sources,omitempty"`
	Timeout     string   `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	InstrBudget int64    `yaml:"instr_budget,omitempty" json:"instr_budget,omitempty"`
	OnError     string   `yaml:"on_error,omitempty" json:"on_error,omitempty"` // pass | block
	Refusal     string   `yaml:"refusal,omitempty" json:"refusal,omitempty"`
	Fallback    string   `yaml:"fallback,omitempty" json:"fallback,omitempty"`
}

// TimeoutD returns the script filter timeout, defaulting to 200ms.
func (p ScriptFilterProfile) TimeoutD() time.Duration {
	if p.Timeout == "" {
		return 200 * time.Millisecond
	}
	d, err := time.ParseDuration(p.Timeout)
	if err != nil || d <= 0 {
		return 200 * time.Millisecond
	}
	return d
}

// EffectiveSource returns the resolved script source (inline or loaded from file).
func (p ScriptFilterProfile) EffectiveSource() string {
	if p.Resolved != "" {
		return p.Resolved
	}
	return p.Source
}

// ClassifierProfile is one model-backed moderation/classification policy.
// The model returns a label and a score; this policy maps labels to actions.
type ClassifierProfile struct {
	Model  string `yaml:"model"`
	Prompt string `yaml:"prompt"`
	Mode   string `yaml:"mode"` // enforce | shadow
	// Directions selects where the classifier runs. Empty means both.
	Directions []string `yaml:"directions"`
	// Sources selects message sources. Empty means channel and agent.
	Sources []string `yaml:"sources"`
	// Threshold is the minimum score for a label's action to apply. Nil
	// means 0.7; an explicit 0 is a valid "block everything" policy.
	Threshold   *float64          `yaml:"threshold"`
	Categories  map[string]string `yaml:"categories"` // label -> allow | review | block
	Timeout     string            `yaml:"timeout"`
	OnError     string            `yaml:"on_error"`            // block | pass
	OnSaturated string            `yaml:"on_saturated"`        // block | pass
	OnBudget    string            `yaml:"on_budget_exhausted"` // block | pass
	// MaxTokens caps the classifier's answer; empty/zero means 64. Keep it
	// small: the model returns one label, a score and a short reason.
	MaxTokens      int              `yaml:"max_tokens"`
	MaxInputChars  int              `yaml:"max_input_chars"`
	MaxConcurrency int              `yaml:"max_concurrency"`
	Cache          ClassifierCache  `yaml:"cache"`
	Budget         ClassifierBudget `yaml:"budget"`
	Refusal        string           `yaml:"refusal"`
	Fallback       string           `yaml:"fallback"`
}

type ClassifierCache struct {
	Size int    `yaml:"size"`
	TTL  string `yaml:"ttl"`
}

type ClassifierBudget struct {
	TokensPerDay int64 `yaml:"tokens_per_day"`
}

// ThresholdValue returns the configured score threshold or the default.
func (p ClassifierProfile) ThresholdValue() float64 {
	if p.Threshold == nil {
		return 0.7
	}
	return *p.Threshold
}

// TimeoutD returns the classifier timeout, defaulting to two seconds.
func (p ClassifierProfile) TimeoutD() time.Duration {
	if p.Timeout == "" {
		return 2 * time.Second
	}
	d, err := time.ParseDuration(p.Timeout)
	if err != nil || d <= 0 {
		return 2 * time.Second
	}
	return d
}

// CacheTTLD returns the cache TTL, defaulting to five minutes.
func (p ClassifierProfile) CacheTTLD() time.Duration {
	if p.Cache.TTL == "" {
		return 5 * time.Minute
	}
	d, err := time.ParseDuration(p.Cache.TTL)
	if err != nil || d <= 0 {
		return 5 * time.Minute
	}
	return d
}

// MemoryProfile defines logical stores and the filter chain.
type MemoryProfile struct {
	Stores map[string]Store `yaml:"stores"`
	Write  []string         `yaml:"write"`
	Recall string           `yaml:"recall"`
	// EmbedModel names a models: entry used to embed record text on write
	// (memory.write attaches the vector) and queries under
	// recall: plugin:semantic. RerankModel names a provider:"rerank"
	// entry; when set, semantic recall oversamples vector hits by
	// Oversample (default 4) and reranks down to k.
	EmbedModel  string `yaml:"embed_model"`
	RerankModel string `yaml:"rerank_model"`
	Oversample  int    `yaml:"oversample"`
}

type Store struct {
	Backend   string   `yaml:"backend"`
	Table     string   `yaml:"table"`
	Retention string   `yaml:"retention"`
	Window    int      `yaml:"window"`
	Requires  []string `yaml:"requires"`
	// Scope selects the isolation granularity of a private store: "user"
	// (default) scopes rows per user at the key level; "agent" keeps one pool
	// for the whole agent across users. A bound Pool supersedes it.
	Scope string `yaml:"scope"`
	// Pool binds the store to a named shared pool (created through the
	// tenancy admin API before the engine boots agents against it): rows live
	// under the pool's carve, and every access needs a grant — r/w or
	// r-only, per (pool, agent, tenant). The name must resolve at boot.
	Pool string `yaml:"pool"`
	// LocalityOK acknowledges that a durable store on an instance-local
	// backend is intentional (a cache the deployment can afford to lose, or a
	// single instance whose process lifetime is the deployment's). In a
	// regional cell it is the only way past the refusal that keeps a
	// conversation from disappearing when its session moves.
	LocalityOK bool `yaml:"locality_ok"`
}

type MemoryAgentConfig struct {
	Profile  string
	IsInline bool
	Inline   MemoryProfile
}

// MarshalYAML writes the setting the way it is read: a profile name, an inline
// profile, or nothing. Without it the struct's own fields would be written,
// which the strict loader then refuses.
func (m MemoryAgentConfig) MarshalYAML() (any, error) {
	switch {
	case m.IsInline:
		return m.Inline, nil
	case m.Profile != "":
		return m.Profile, nil
	default:
		return nil, nil
	}
}

func (m *MemoryAgentConfig) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		return node.Decode(&m.Profile)
	}
	m.IsInline = true
	return node.Decode(&m.Inline)
}

// MCP servers (stdio only for Phase 2).
// memoryProviderKnown reports whether name is a supported memory backend
// provider, for the hint that catches the retired "builtin:" spelling.
func memoryProviderKnown(name string) bool {
	for _, p := range memoryProviders {
		if p == name {
			return true
		}
	}
	return false
}

// memoryProviders is every memory backend provider the engine can open.
var memoryProviders = []string{"sqlite", "postgres", "pgvector", "qdrant", "redis", "redisvector", "volatile"}

// MemoryProviders returns the memory backend providers, in the order an editor
// offers them.
func MemoryProviders() []string { return append([]string(nil), memoryProviders...) }

// ImplicitMainDB is the main_db backend a deployment that declares no memory
// backends gets: the runtime store, so a minimal config needs no extra setting.
func (c *Config) ImplicitMainDB() Backend {
	if storedb.BackendFor(c.PersistencePath()) == storedb.BackendPostgres {
		return Backend{Provider: "postgres", Config: map[string]any{"url": c.PersistencePath()}}
	}
	return Backend{Provider: "sqlite", Config: map[string]any{"path": c.PersistencePath()}}
}

// DefaultMemoryProfile is the expansion of `memory: conversational`.
func DefaultMemoryProfile() MemoryProfile {
	return MemoryProfile{
		Stores: map[string]Store{
			"dialogue": {
				Backend:   "main_db",
				Table:     "dialogue",
				Retention: "30d",
				Window:    1000,
				Requires:  []string{"kv"},
			},
			"facts": {
				Backend:   "main_db",
				Table:     "facts",
				Retention: "forever",
				Requires:  []string{"kv", "text_search"},
			},
		},
		Write:  []string{"plugin:routing_table"},
		Recall: "plugin:recency",
	}
}
