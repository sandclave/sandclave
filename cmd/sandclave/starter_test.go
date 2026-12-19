package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/looptest"
)

func TestStarterMemoryProfileAndEditorFiles(t *testing.T) {
	for _, mode := range []string{"file", "dir", "desktop"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			args := []string{dir}
			if mode == "desktop" {
				args = append(args, "-studio-local")
			} else {
				args = append(args, "-layout", mode)
			}
			var out bytes.Buffer
			if cmdInit(args, &out, &out) != 0 {
				t.Fatal(out.String())
			}
			for _, name := range []string{"af.d.ts", "standard_loops.d.ts", "standard_tools.d.ts"} {
				expected, err := os.ReadFile(filepath.Join("..", "..", "api", "ts", name))
				if err != nil {
					t.Fatal(err)
				}
				actual, err := os.ReadFile(filepath.Join(dir, "types", "sandclave", name))
				if err != nil || !bytes.Equal(actual, expected) {
					t.Fatalf("starter declaration %s differs from the Runtime: %v", name, err)
				}
			}
			if cfg, err := os.ReadFile(filepath.Join(dir, "tsconfig.json")); err != nil || !json.Valid(cfg) {
				t.Fatalf("invalid starter TypeScript config: %v", err)
			}
			src, err := config.ResolveSource(dir)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := src.Load(nil)
			if err != nil {
				t.Fatal(err)
			}
			a := cfg.Agents["assistant"]
			if a.Memory.Profile != "default" || !reflect.DeepEqual(cfg.ResolveMemoryProfile(a), config.DefaultMemoryProfile()) {
				t.Fatal("starter needs the private, two-store default memory profile")
			}
			m := studio.NewMemory(cfg, src.ConfigDir(), src.ConfigPath(), nil)
			list, err := m.List()
			if err != nil || len(list.Profiles) != 1 || !list.Editable || !list.Profiles[0].Live || !reflect.DeepEqual(list.Profiles[0].Agents, []string{"assistant"}) {
				t.Fatalf("expected a live editable profile for assistant, got %+v, err %v", list.Profiles, err)
			}
			if _, err := m.DeleteProfile("default", list.MTime); err == nil {
				t.Fatal("deleted the starter agent's active memory profile")
			}
		})
	}
}

func TestAssistantTools(t *testing.T) {
	// Match only information the model could have received from the tools.
	// A different sender must not retrieve the first sender's fact.
	sc, err := looptest.LoadFile("test.yaml", []byte(`
messages:
  - {from: alice, text: Save my preference}
  - {from: bob, text: Look up my preference}
  - {from: alice, text: Look up my preference}
  - {from: alice, text: Inspect a URL and run a job}
llm:
  - {match: PRIVATE_HEADER, text: leaked}
  - {match: ONLY_IN_SHELL, text: done}
  - {match: PRIVATE_TAIL, text: unbounded}
  - match: HTTP_BODY
    tool_calls:
      - {name: shell_exec, args: {command: "jq --version", packages: [jq]}}
  - match: Inspect a URL
    tool_calls:
      - {name: http_get, args: {url: "https://example.org"}}
  - {match: violet, text: found}
  - {match: "[]", text: absent}
  - match: Look up my preference
    tool_calls:
      - {name: memory_recall, args: {text: color}}
  - {match: "true", text: stored}
  - tool_calls:
      - {name: memory_write, args: {key: color, text: "Favorite color is violet"}}
ops:
  http.request: '{"status":200,"headers":{"Set-Cookie":"PRIVATE_HEADER"},"body":"HTTP_BODY`+strings.Repeat("x", 3000)+`PRIVATE_TAIL"}'
  shell.run: '{"ok":true,"stdout":"ONLY_IN_SHELL","exit_code":0}'
expect: [stored, absent, found, done]
expect_ops: [store.put, store.put, http.request, shell.run]
`))
	if err != nil {
		t.Fatal(err)
	}
	sc.LoopSource = starterFiles(true, false)["loops/assistant.ts"]
	sc.Isolated = true
	result, err := looptest.RunWithResult(t.Context(), sc)
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK {
		t.Fatalf("sends=%q ops=%s assertions=%+v", result.Sends, strings.Join(result.Ops, ","), result.Assertions)
	}
}
