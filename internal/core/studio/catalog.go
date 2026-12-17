package studio

import (
	"reflect"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/standardloops"
	"github.com/sandclave/sandclave/internal/standardtools"
	"github.com/sandclave/sandclave/internal/vm"
)

// Catalog is the builder's menu: what this deployment can offer an agent. It
// is assembled by main from the live registries (models, tools, config
// profiles), so the app never guesses at a name the runtime would refuse.
type Catalog struct {
	RuntimeLimits       map[string]config.Setting `json:"runtime_limits,omitempty"`
	StandardToolsDigest string                    `json:"standard_tools_digest,omitempty"`
	StandardLoopsDigest string                    `json:"standard_loops_digest,omitempty"`
	Models              []string                  `json:"models"`
	Tools               []string                  `json:"tools"`
	Capabilities        []string                  `json:"capabilities"`
	DefaultCaps         []string                  `json:"default_capabilities"`
	SafetyProfiles      []string                  `json:"safety_profiles"`
	MemoryProfiles      []string                  `json:"memory_profiles"`
	ShellProfiles       []string                  `json:"shell_profiles,omitempty"`
	SSHProfiles         []string                  `json:"ssh_profiles,omitempty"`
	NetProfiles         []string                  `json:"net_profiles,omitempty"`
	Environments        []string                  `json:"environments,omitempty"`
	Packages            []string                  `json:"packages,omitempty"`
	PromptKeys          []string                  `json:"prompt_keys"`
	PreludeVersion      int                       `json:"prelude_version"`
	Templates           []Template                `json:"templates"`
	// LuaOps names the ops this core exposes that the editor's static API
	// table may not know about yet (the OpenAI channel's reply/stream set).
	// Additive: the app can ignore it and keep using its own table.
	LuaOps []string `json:"lua_ops,omitempty"`
}

// NewLuaOps is every op this core added after the editor's original table, in
// the order docs should present them.
var NewLuaOps = []string{
	"session.reply", "session.send_delta", "llm.forward", "openai.request",
	"search.web", "search.engines",
	"browser.open", "browser.goto", "browser.click", "browser.fill",
	"browser.type", "browser.press", "browser.wait_for", "browser.content",
	"browser.screenshot", "browser.eval", "browser.close",
}

// CapabilityNames is every capability the gate families understand. The
// builder offers these as checkboxes; a deployment's plugins.allow_capabilities
// ceiling still decides which are accepted.
var CapabilityNames = []string{
	"llm.chat", "memory", "tools", "agent.send", "agent.request", "agent.spawn",
	"net.http", "net.search", "net.browser", "net.mail", "net.ssh", "shell.exec", "files", "session.state", "users",
	"channel.push", "os.env", "scheduler",
}

// NewCatalog assembles the menu. Empty slices are normalized to [] so the app
// can render them without nil checks.
func NewCatalog(models, tools, safety, memory, prompts, defaultCaps []string) Catalog {
	c := Catalog{
		StandardToolsDigest: standardtools.Digest,
		StandardLoopsDigest: standardloops.Digest,
		Models:              sorted(models),
		Tools:               sorted(tools),
		Capabilities:        CapabilityNames,
		DefaultCaps:         sorted(defaultCaps),
		SafetyProfiles:      sorted(safety),
		MemoryProfiles:      sorted(memory),
		PromptKeys:          sorted(prompts),
		PreludeVersion:      vm.PreludeVersion,
		Templates:           Templates(),
		LuaOps:              append([]string(nil), NewLuaOps...),
	}
	return c
}

// UseStarterMemory selects the editable profile from sandclave init. A profile
// named default in an existing deployment may have unrelated or shared stores.
// Keep the private built-in profile in that case, even when the name matches.
func (c *Catalog) UseStarterMemory(live, saved map[string]config.MemoryProfile) {
	p, ok := saved["default"]
	if !ok || !reflect.DeepEqual(live["default"], p) {
		return // Profile changes take effect after a restart.
	}
	// Respect custom retention and window sizes while keeping the starter's
	// private scope, backends, tables and non-vector routing.
	want := config.DefaultMemoryProfile()
	for name, store := range want.Stores {
		actual := p.Stores[name]
		store.Retention, store.Window = actual.Retention, actual.Window
		if actual.Scope == "user" {
			store.Scope = "user"
		}
		want.Stores[name] = store
	}
	if !reflect.DeepEqual(p, want) {
		return
	}
	for i := range c.Templates {
		if c.Templates[i].Name == personalAssistantID {
			c.Templates[i].Memory = "default"
		}
	}
}

func sorted(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sortStrings(out)
	return out
}

// sortStrings is a tiny insertion sort: these lists are short and this keeps
// the package free of a sort import in the catalog path.
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
