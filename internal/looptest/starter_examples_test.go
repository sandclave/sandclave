package looptest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/scriptpkg"
	"github.com/sandclave/sandclave/internal/vm"
)

func TestStarterExamples(t *testing.T) {
	root := filepath.Join("..", "..", "examples", "ts-loop-starter")

	scenarios := []string{
		"echo.yaml",
		"bundle.yaml",
		"chat.yaml",
		"researcher.yaml",
		"reviewer.yaml",
		"supervisor.yaml",
		"monitor.yaml",
		"file_reader.yaml",
		"tool_selection.yaml",
		"file_reader_expanded.yaml",
		"project_guide.yaml",
	}
	for _, name := range scenarios {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(root, "scenarios", name)
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			sc, err := LoadFile(p, b)
			if err != nil {
				t.Fatalf("LoadFile %s: %v", name, err)
			}
			res, err := RunWithResult(context.Background(), sc)
			if err != nil || !res.OK {
				t.Fatalf("%s failed: err=%v res=%+v", name, err, res)
			}
		})
	}

	// Verify guards.ts still compiles cleanly when included in a bundle.
	read := func(rel string) string {
		b, rerr := os.ReadFile(filepath.Join(root, rel))
		if rerr != nil {
			t.Fatalf("read %s: %v", rel, rerr)
		}
		return string(b)
	}
	bundle := map[string]string{
		"guards.ts":         read(filepath.Join("src", "guards.ts")),
		"bundle/helpers.ts": read(filepath.Join("src", "bundle", "helpers.ts")),
		"bundle/loop.ts":    read(filepath.Join("src", "bundle", "loop.ts")),
	}
	resolved, err := scriptpkg.ResolveBundle(bundle, "bundle/loop.ts", nil)
	if err != nil {
		t.Fatalf("ResolveBundle starter: %v", err)
	}
	if err := vm.CompileCheck("starter-bundle", resolved); err != nil {
		t.Fatalf("vm.CompileCheck starter: %v", err)
	}
}

func TestStandardTemplatesExecute(t *testing.T) {
	tpls := studio.Templates()
	byName := map[string]studio.Template{}
	for _, tpl := range tpls {
		byName[tpl.Name] = tpl
	}

	chatTpl, ok := byName["standard-chat-v1"]
	if !ok {
		t.Fatalf("missing standard-chat-v1 template")
	}
	chatRes := runInlineLoopTest(t, `timeout: 3s
loop_source: |
`+indentYAML(chatTpl.Loop, 2)+`
messages:
  - text: ONE
  - text: TWO
llm:
  - match: ONE
    text: First
  - match: TWO
    text: Second
expect: ["First", "Second"]
expect_ops: [llm.chat, llm.chat]
`)
	if !chatRes.OK {
		t.Fatalf("standard-chat-v1 execution failed: %+v", chatRes)
	}

	readerTpl, ok := byName["standard-file-reader-v1"]
	if !ok {
		t.Fatalf("missing standard-file-reader-v1 template")
	}
	readerRes := runInlineLoopTest(t, `timeout: 5s
loop_source: |
`+indentYAML(readerTpl.Loop, 2)+`
messages:
  - text: What is in README.md?
llm:
  - match: ONLY_IN_TOOL_7F3
    text: Project overview.
  - tool_calls:
      - id: read1
        name: files_read
        args: { workspace: app, path: README.md }
ops:
  files.read: '{"ok":true,"content":"ONLY_IN_TOOL_7F3","truncated":false,"entry":{"revision":1}}'
expect: ["Project overview."]
expect_ops: [tools.list, llm.chat, files.read, llm.chat]
`)
	if !readerRes.OK {
		t.Fatalf("standard-file-reader-v1 execution failed: %+v", readerRes)
	}
}

func indentYAML(s string, spaces int) string {
	pad := ""
	for i := 0; i < spaces; i++ {
		pad += " "
	}
	lines := []byte{}
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '\n' {
			lines = append(lines, pad...)
			lines = append(lines, s[start:i]...)
			if i < len(s) {
				lines = append(lines, '\n')
			}
			start = i + 1
		}
	}
	return string(lines)
}

func TestGroupBotsUseStandardTurnWithCustomHistory(t *testing.T) {
	for _, tpl := range studio.Templates() {
		if !strings.Contains(tpl.Name, "-group-bot-") {
			continue
		}
		t.Run(tpl.Name, func(t *testing.T) {
			sc := &Scenario{
				LoopSource: tpl.Loop,
				Messages: []Input{
					{Channel: "studio", Text: "Find the release."},
					{Channel: "studio", Text: "Which version was that?"},
				},
				LLM: []LLMReply{
					{Match: "Juniper", Text: "I remember."},
					{Match: "VERSION_FOUND", Text: "Juniper"},
					{ToolCalls: []map[string]any{{"id": "s1", "name": "web_search", "args": map[string]any{"query": "release"}}}},
				},
				Ops:       map[string]string{"search.web": `{"ok":true,"results":[{"title":"VERSION_FOUND"}]}`},
				Expect:    []string{"Juniper", "I remember."},
				ExpectOps: []string{"tools.list", "llm.chat", "search.web", "llm.chat", "store.put", "tools.list", "llm.chat", "store.put"},
			}
			res, err := RunWithResult(context.Background(), sc)
			if err != nil {
				t.Fatal(err)
			}
			if !res.OK {
				t.Fatalf("%s sends=%v ops=%v", res.Error, res.Sends, res.Ops)
			}
		})
	}
}
