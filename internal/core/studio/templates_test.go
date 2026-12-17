package studio

import (
	"slices"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/scriptpkg"
	"github.com/sandclave/sandclave/internal/vm"
)

func TestPersonalAssistantMemoryChoice(t *testing.T) {
	choice := func(p config.MemoryProfile) string {
		cat := NewCatalog(nil, nil, nil, []string{"default", "conversational"}, nil, nil)
		profiles := map[string]config.MemoryProfile{"default": p}
		cat.UseStarterMemory(profiles, profiles)
		return cat.Templates[0].Memory
	}
	p := config.DefaultMemoryProfile()
	facts := p.Stores["facts"]
	facts.Retention = "90d"
	p.Stores["facts"] = facts
	if choice(p) != "default" {
		t.Fatal("custom private retention should be respected")
	}
	cat := NewCatalog(nil, nil, nil, []string{"default"}, nil, nil)
	cat.UseStarterMemory(nil, map[string]config.MemoryProfile{"default": p})
	if cat.Templates[0].Memory != "conversational" {
		t.Fatal("must wait for a pending profile to go live")
	}
	shared, pooled := facts, facts
	shared.Scope, pooled.Pool = "agent", "team"
	for _, store := range []config.Store{{}, shared, pooled} {
		p.Stores["facts"] = store
		if choice(p) != "conversational" {
			t.Fatal("must not select unrelated or shared memory for a personal assistant")
		}
	}
}

// Every starter template must load as written: the current prelude version and
// a chunk that resolves and compiles, so an agent created from one runs without an edit.
func TestTemplatesCompile(t *testing.T) {
	tpls := Templates()
	wantOrder := []string{
		"personal-assistant-v1",
		"standard-chat-v1",
		"standard-assistant-v1",
		"standard-agent-v1",
		"standard-researcher-v1", "standard-reviewer-v1", "standard-workflow-v1",
		"standard-router-v1", "standard-worker-v1", "standard-supervisor-v1",
		"standard-schedule-v1", "standard-monitor-v1", "standard-onText-v1", "standard-events-v1",
		"standard-file-reader-v1",
		"qq-group-bot-fts",
		"qq-group-bot-vec",
		"telegram-group-bot-fts",
		"telegram-group-bot-vec",
	}
	if len(tpls) != len(wantOrder) {
		t.Fatalf("expected exactly %d templates, got %d", len(wantOrder), len(tpls))
	}

	seen := map[string]bool{}
	for i, tpl := range tpls {
		if tpl.Name == "" || tpl.Title == "" || tpl.Description == "" {
			t.Fatalf("template %+v is missing a name, title or description", tpl)
		}
		if tpl.Name != wantOrder[i] {
			t.Fatalf("template[%d].Name = %q, want %q", i, tpl.Name, wantOrder[i])
		}
		if seen[tpl.Name] {
			t.Fatalf("template name %q is used twice", tpl.Name)
		}
		seen[tpl.Name] = true
		t.Run(tpl.Name, func(t *testing.T) {
			path := tpl.Name + ".ts"
			if err := vm.CheckChunkVersion(path, tpl.Loop); err != nil {
				t.Fatalf("prelude version: %v", err)
			}
			resolved, err := scriptpkg.ResolveSource(path, tpl.Loop)
			if err != nil {
				t.Fatalf("resolve: %v", err)
			}
			if err := vm.CompileCheck(path, resolved); err != nil {
				t.Fatalf("compile: %v", err)
			}
			switch tpl.Name {
			case "personal-assistant-v1":
				wantCaps := []string{"llm.chat", "tools", "memory", "files", "shell.exec", "net.http"}
				if !slices.Equal(tpl.Capabilities, wantCaps) || tpl.Memory != "conversational" || tpl.Instructions == "" {
					t.Fatal("incomplete personal assistant configuration")
				}
				if tpl.Scenario == "" || strings.Contains(tpl.Scenario, "agent:") {
					t.Fatal("expected a mock scenario independent of the agent name")
				}
				return
			case "standard-assistant-v1":
				if tpl.Memory != "conversational" {
					t.Fatal("missing dialogue profile")
				}
				if !slices.Equal(tpl.Capabilities, []string{"llm.chat", "memory"}) {
					t.Fatalf("unexpected capabilities: %v", tpl.Capabilities)
				}
				return
			case "standard-chat-v1", "standard-agent-v1":
				if len(tpl.Capabilities) != 1 || tpl.Capabilities[0] != "llm.chat" {
					t.Fatalf("unexpected capabilities on %s: %v", tpl.Name, tpl.Capabilities)
				}
				return
			case "standard-file-reader-v1":
				wantCaps := []string{"llm.chat", "tools", "files"}
				if !slices.Equal(tpl.Capabilities, wantCaps) || !slices.Equal(tpl.Skills, []string{"files_read"}) {
					t.Fatalf("unexpected caps/skills on %s: caps=%v skills=%v", tpl.Name, tpl.Capabilities, tpl.Skills)
				}
				return
			}
			if strings.HasPrefix(tpl.Name, "standard-") {
				grants := map[string]bool{}
				for _, cap := range tpl.Capabilities {
					grants[cap] = true
				}
				if missing := scriptpkg.MissingLoopGrants(resolved, grants); len(missing) > 0 {
					t.Fatal(missing)
				}
				return
			}
			if len(tpl.Settings) == 0 || len(tpl.Extras) == 0 || tpl.Instructions == "" {
				t.Fatalf("missing settings/extras/instructions on %s", tpl.Name)
			}
			if len(tpl.Capabilities) == 0 || len(tpl.Skills) == 0 {
				t.Fatalf("missing capabilities/skills on %s", tpl.Name)
			}
			if len(tpl.MemoryInline) == 0 {
				t.Fatalf("missing inline memory profile on %s", tpl.Name)
			}
			stores, ok := tpl.MemoryInline["stores"].(map[string]any)
			if !ok {
				t.Fatalf("memory_inline.stores missing on %s: %#v", tpl.Name, tpl.MemoryInline)
			}
			dialogue, ok := stores["dialogue"].(map[string]any)
			if !ok {
				t.Fatalf("memory_inline.stores.dialogue missing on %s", tpl.Name)
			}
			requires, _ := dialogue["requires"].([]string)
			switch tpl.Name {
			case "qq-group-bot-fts", "telegram-group-bot-fts":
				if tpl.MemoryInline["recall"] != "plugin:recency" {
					t.Fatalf("expected plugin:recency on %s, got %v", tpl.Name, tpl.MemoryInline["recall"])
				}
				if !slices.Contains(requires, "text_search") {
					t.Fatalf("expected text_search requirement on %s, got %v", tpl.Name, requires)
				}
			case "qq-group-bot-vec", "telegram-group-bot-vec":
				if tpl.MemoryInline["recall"] != "plugin:semantic" || tpl.MemoryInline["embed_model"] != "bge-m3" {
					t.Fatalf("expected plugin:semantic + bge-m3 on %s, got %#v", tpl.Name, tpl.MemoryInline)
				}
				if !slices.Contains(requires, "vector") {
					t.Fatalf("expected vector requirement on %s, got %v", tpl.Name, requires)
				}
			}
		})
	}
}
