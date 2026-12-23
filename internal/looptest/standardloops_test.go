package looptest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/scriptpkg"
	"github.com/sandclave/sandclave/internal/vm"
)

func runInlineLoopTest(t *testing.T, yamlSrc string) *Result {
	t.Helper()
	sc, err := Load([]byte(yamlSrc))
	if err != nil {
		t.Fatalf("Load scenario: %v\n%s", err, yamlSrc)
	}
	res, err := RunWithResult(context.Background(), sc)
	if err != nil {
		t.Fatalf("RunWithResult error: %v", err)
	}
	return res
}

func TestStandardLoopsPackageAndResolver(t *testing.T) {
	// 1. Unimported loops.chat() must fail clearly.
	_, err := scriptpkg.ResolveSource("unimported.ts", `// af-prelude-version: 2
function loop() { loops.chat(); }
`)
	if err != nil {
		t.Fatalf("ResolveSource unimported failed unexpectedly: %v", err)
	}
	res := runInlineLoopTest(t, `timeout: 2s
loop_source: |
  // af-prelude-version: 2
  function loop() { loops.chat(); }
messages:
  - text: hi
`)
	if res.OK {
		t.Fatalf("expected unimported loops.chat() to fail at runtime, got OK=true")
	}

	// 2. Unsupported version fails clearly.
	if _, err := scriptpkg.ResolveSource("v1.ts", "// af-prelude-version: 2\nimport { loops } from \"sandclave:loops/v1\"\nfunction loop() { loops.chat(); }\n"); err == nil || !strings.Contains(err.Error(), "unsupported standard loops package") {
		t.Fatalf("expected unsupported version error, got %v", err)
	}

	// 3. Unknown export / default / side-effect / af-import fail clearly.
	badImports := []string{
		"// af-prelude-version: 2\n// af-import: sandclave:loops/v2\nfunction loop() {}\n",
		"// af-prelude-version: 2\nimport \"sandclave:loops/v2\"\nfunction loop() {}\n",
		"// af-prelude-version: 2\nimport loops from \"sandclave:loops/v2\"\nfunction loop() {}\n",
		"// af-prelude-version: 2\nimport { nope } from \"sandclave:loops/v2\"\nfunction loop() {}\n",
		"// af-prelude-version: 2\nimport * as L from \"sandclave:loops/v2\"\nfunction loop() {}\n",
	}
	for _, src := range badImports {
		if _, err := scriptpkg.ResolveSource("bad.ts", src); err == nil {
			t.Fatalf("expected error for import: %s", src)
		}
	}

	// 4. Configured package conflict fails clearly (never shadows built-in).
	if _, err := scriptpkg.ResolveSourceWithPackages("conflict.ts", "// af-prelude-version: 2\nimport { run, chat } from \"sandclave:loops/v2\"\nfunction loop() { run(chat()); }\n", map[string]string{
		"sandclave:loops/v2": t.TempDir(),
	}); err == nil || !strings.Contains(err.Error(), "conflicts with built-in") {
		t.Fatalf("expected conflict error for configured package, got %v", err)
	}
	if _, err := scriptpkg.ResolveVirtualSource("conflict.ts", "// af-prelude-version: 2\nimport { run, chat } from \"sandclave:loops/v2\"\nfunction loop() { run(chat()); }\n", map[string]map[string]string{
		"sandclave:loops/v2": {"index.ts": "// af-prelude-version: 2\nexport const loops = {};\n"},
	}); err == nil || !strings.Contains(err.Error(), "conflicts with built-in") {
		t.Fatalf("expected virtual conflict error, got %v", err)
	}

	// 5. Type-only import does not inject implementation; alias + CRLF + comments + multi-file duplicate imports work.
	typeOnly, err := scriptpkg.ResolveSource("typeonly.ts", "// af-prelude-version: 2\r\nimport type { LoopOptions } from \"sandclave:loops/v2\" // trailing\r\nfunction loop() {}\r\n")
	if err != nil {
		t.Fatalf("type-only import failed: %v", err)
	}
	if strings.Contains(typeOnly, "__sandclave_loops_v2") {
		t.Fatalf("type-only import should not inject standardloops implementation")
	}

	bundleFiles := map[string]string{
		"helpers.ts": "// af-prelude-version: 2\r\nimport { /* inline */ turn as lp } from \"sandclave:loops/v2\"; // comment\r\nexport function runHelper(q: string) { return lp(q); }\r\n",
		"loop.ts":    "// af-prelude-version: 2\r\nimport { turn as lp } from \"sandclave:loops/v2\"\r\nimport { runHelper } from \"./helpers\"\r\nfunction loop() {\r\n  const msg = session.inbox();\r\n  if (msg.type !== \"user\" || !msg.text) { session.skip(\"expected_user_text\"); return; }\r\n  const r = runHelper(msg.text);\r\n  session.send(r.ok ? r.text : r.reason);\r\n}\r\n",
	}
	resolved, err := scriptpkg.ResolveBundleWithPackages(bundleFiles, "loop.ts", nil, nil)
	if err != nil {
		t.Fatalf("ResolveBundleWithPackages: %v", err)
	}
	if err := vm.CompileCheck("bundle-alias", resolved); err != nil {
		t.Fatalf("CompileCheck bundle-alias: %v", err)
	}
	if strings.Count(resolved, "const lp = __sandclave_loops_v2.turn;") != 1 {
		t.Fatalf("expected duplicate identical alias binding once, got:\n%s", resolved)
	}

	// 6. Real disk package + directory resolution via ResolveBundle / Resolve.
	tmpDir := t.TempDir()
	entryFile := filepath.Join(tmpDir, "loop.ts")
	if err := os.WriteFile(entryFile, []byte("// af-prelude-version: 2\nimport { run, chat } from \"sandclave:loops/v2\"\nfunction loop() { run(chat()); }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fromDisk, _, err := scriptpkg.Resolve(entryFile)
	if err != nil {
		t.Fatalf("Resolve disk file: %v", err)
	}
	if err := vm.CompileCheck("disk-chat", fromDisk); err != nil {
		t.Fatalf("CompileCheck disk-chat: %v", err)
	}
}

func TestStandardLoopsOptionValidationAndProtocol(t *testing.T) {
	// Invalid options fail BEFORE any host op (no agent.info, tools.list, or llm.chat).
	invalidCases := []string{
		`reviewer({criteria:"",iterations:2})`,
		`reviewer({criteria:"Revise",iterations:4})`,
		`researcher({count:11})`,
		`researcher({limit:5} as any)`,
		`monitor({query:"releases",channel:"channel"})`,
		`schedule("report",0,()=>{})`,
		`supervisor({workers:[]})`,
		`supervisor({workers:["agent:x","agent:x"]})`,
		`supervisor({workers:["user:1"]})`,
		`supervisor({workers:["agent:x"],timeoutSeconds:0})`,
		`turn("hi", "bad" as any)`,
		`turn("hi", { extra: true } as any)`,
		`turn("hi", { tools: ["a", "a"] })`,
		`turn("hi", { tools: ["a", {type:"function", function:{name:" a ", description:"", parameters:{}}}] })`,
		`turn("hi", { tools: [{type:"function", function:{name:" "}}] })`,
		`turn("hi", { tools: [{type:"function", function:{}}] })`,
		`turn("hi", { tools: [{type:"other", function:{name:"a"}}] })`,
		`turn("hi", { tools: [{name:"a", handler(){}}] })`,
		`turn("hi", { tools: [null] })`,
		`turn("hi", { tools: ["  "] })`,
		`assistant({ remember: "false" })`,
		`assistant({ transform: 1 })`,
		`assistant({ context: [] })`,
		`assistant({ model: "  " })`,
		`turn("hi", { modelAttempts: 0 })`,
		`turn("hi", { modelAttempts: 4 })`,
		`turn("hi", { maxToolRounds: 0 })`,
		`turn("hi", { maxToolRounds: 9 })`,
		`turn("hi", { maxToolCalls: 0 })`,
		`turn("hi", { maxToolCalls: 33 })`,
		`turn("hi", { maxToolRounds: 1.5 })`,
		`turn("   ")`,
	}
	for _, call := range invalidCases {
		res := runInlineLoopTest(t, `timeout: 2s
loop_source: |
  // af-prelude-version: 2
  import { reviewer, researcher, monitor, schedule, supervisor, assistant, turn } from "sandclave:loops/v2"
  function loop() {
    const msg = session.inbox();
    let threw = false;
    try { `+call+`; } catch (_e) { threw = true; }
    session.send(threw ? "threw" : "no_throw");
  }
messages:
  - text: test
expect: ["threw"]
`)
		if !res.OK {
			t.Fatalf("invalid option %q did not throw cleanly: %+v", call, res)
		}
		for _, op := range res.Ops {
			if op == "llm.chat" || op == "tools.list" {
				t.Fatalf("invalid option %q ran host op %s before failing", call, op)
			}
		}
	}

	// Text-only two-message scenario skips tools.list completely.
	textRes := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { run, chat } from "sandclave:loops/v2"
  tool.use("files.read")
  function loop() { run(chat()); }
messages:
  - text: SENTINEL_ONE
  - text: SENTINEL_TWO
llm:
  - match: SENTINEL_ONE
    text: Reply one
  - match: SENTINEL_TWO
    text: Reply two
expect: ["Reply one", "Reply two"]
expect_ops: [llm.chat, llm.chat]
`)
	if !textRes.OK {
		t.Fatalf("two-message text scenario failed: %+v", textRes)
	}
	for _, op := range textRes.Ops {
		if op == "tools.list" {
			t.Fatalf("tools-disabled chat should not call tools.list")
		}
	}

	// Tool unavailable returns tool_unavailable without calling llm.chat.
	unavailRes := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { turn } from "sandclave:loops/v2"
  function loop() {
    const msg = session.inbox();
    const r = turn(msg.text || "", { tools: ["missing_tool"] });
    session.send(r.ok ? r.text : r.reason + ":" + r.rounds + ":" + r.calls);
  }
messages:
  - text: go
expect: ["tool_unavailable:0:0"]
`)
	if !unavailRes.OK {
		t.Fatalf("tool_unavailable failed: %+v", unavailRes)
	}
	for _, op := range unavailRes.Ops {
		if op == "llm.chat" {
			t.Fatalf("tool_unavailable should not call llm.chat")
		}
	}

	// Malformed late call in batch rejects entire batch with ZERO dispatches.
	badBatchRes := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { turn } from "sandclave:loops/v2"
  tool.use("files.read")
  function loop() {
    const msg = session.inbox();
    const r = turn(msg.text || "", { tools: ["files_read"] });
    session.send(r.ok ? r.text : r.reason + ":" + r.rounds + ":" + r.calls);
  }
messages:
  - text: go
llm:
  - tool_calls:
      - id: c1
        name: files_read
        args: { workspace: app, path: a.txt }
      - id: c2
        name: files_read
        arguments: "{bad json"
ops:
  files.read: '{"ok":true,"content":"hi"}'
expect: ["invalid_call:0:0"]
`)
	if !badBatchRes.OK {
		t.Fatalf("malformed late batch failed: %+v", badBatchRes)
	}
	for _, op := range badBatchRes.Ops {
		if op == "files.read" {
			t.Fatalf("malformed late batch must not dispatch any call")
		}
	}

	// Bounds: maxToolRounds=1 allows 1 round then makes 1 final no-tools pass -> limit_reached if model still calls tools.
	limitRes := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { turn } from "sandclave:loops/v2"
  tool.use("files.read")
  function loop() {
    const msg = session.inbox();
    const r = turn(msg.text || "", { tools: ["files_read"], maxToolRounds: 1, maxToolCalls: 4 });
    session.send(r.ok ? r.text : r.reason + ":" + r.rounds + ":" + r.calls);
  }
messages:
  - text: go
llm:
  - tool_calls:
      - id: c1
        name: files_read
        args: { workspace: app, path: a.txt }
ops:
  files.read: '{"ok":true,"content":"hi"}'
expect: ["limit_reached:1:1"]
expect_ops: [tools.list, llm.chat, files.read, llm.chat]
`)
	if !limitRes.OK {
		t.Fatalf("limit_reached failed: %+v", limitRes)
	}

	// Oversized multibyte UTF-8 tool output fails cleanly with tool_failed without partial JSON.
	oversizeRes := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { turn } from "sandclave:loops/v2"
  tool.def({
    name: "big_utf8",
    description: "returns multibyte text",
    params: { type: "object", properties: {} },
    handler() {
      return { text: "你好".repeat(3000) }; // 6000 UTF-8 bytes x 3 = 18000 > 16384
    }
  });
  function loop() {
    const msg = session.inbox();
    const r = turn(msg.text || "", { tools: ["big_utf8"] });
    session.send(r.ok ? r.text : r.reason + ":" + r.rounds + ":" + r.calls);
  }
messages:
  - text: go
llm:
  - tool_calls:
      - id: c1
        name: big_utf8
        args: {}
expect: ["tool_failed:1:1"]
`)
	if !oversizeRes.OK {
		t.Fatalf("oversize UTF-8 output test failed: %+v", oversizeRes)
	}

	// Empty model response returns empty_response.
	emptyRes := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { turn } from "sandclave:loops/v2"
  function loop() {
    const msg = session.inbox();
    const r = turn(msg.text || "");
    session.send(r.ok ? r.text : r.reason);
  }
messages:
  - text: go
llm:
  - text: "   "
expect: ["empty_response"]
`)
	if !emptyRes.OK {
		t.Fatalf("empty_response test failed: %+v", emptyRes)
	}

	// Non-user message is skipped with expected_user_text, followed by normal user turn.
	skipRes := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { run, chat } from "sandclave:loops/v2"
  function loop() { run(chat()); }
messages:
  - type: shell.result
    payload: { id: "job1", ok: true, exit_code: 0 }
  - text: hello
llm:
  - match: hello
    text: world
expect: ["world"]
expect_ops: [session.skip, llm.chat]
`)
	if !skipRes.OK {
		t.Fatalf("non-user skip test failed: %+v", skipRes)
	}

	// Missing call ID gets deterministic generated ID ("call_1"), and JSON-string arguments are parsed cleanly.
	genIDRes := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { turn } from "sandclave:loops/v2"
  tool.def({
    name: "echo_arg",
    description: "echoes val",
    params: { type: "object", properties: { val: { type: "string" } }, required: ["val"] },
    handler(args) { return { echoed: args.val }; }
  });
  function loop() {
    const msg = session.inbox();
    const r = turn(msg.text || "", { tools: ["echo_arg"] });
    session.send(r.ok ? r.text + ":" + r.rounds + ":" + r.calls : r.reason);
  }
messages:
  - text: run
llm:
  - match: SENTINEL_ECHO
    text: ok
  - tool_calls:
      - name: echo_arg
        arguments: '{"val":"SENTINEL_ECHO"}'
expect: ["ok:1:1"]
`)
	if !genIDRes.OK {
		t.Fatalf("generated ID + string arguments failed: %+v", genIDRes)
	}

	// Duplicate IDs in a batch fail with invalid_call and zero dispatches.
	dupIDRes := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { turn } from "sandclave:loops/v2"
  tool.use("files.read")
  function loop() {
    const msg = session.inbox();
    const r = turn(msg.text || "", { tools: ["files_read"] });
    session.send(r.ok ? r.text : r.reason + ":" + r.rounds + ":" + r.calls);
  }
messages:
  - text: run
llm:
  - tool_calls:
      - id: same
        name: files_read
        args: { workspace: app, path: a }
      - id: same
        name: files_read
        args: { workspace: app, path: b }
ops:
  files.read: '{"ok":true,"content":"hi"}'
expect: ["invalid_call:0:0"]
`)
	if !dupIDRes.OK {
		t.Fatalf("duplicate ID batch failed: %+v", dupIDRes)
	}

	// Conflicting args vs arguments fails with invalid_call and zero dispatches.
	conflictArgsRes := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { turn } from "sandclave:loops/v2"
  tool.use("files.read")
  function loop() {
    const msg = session.inbox();
    const r = turn(msg.text || "", { tools: ["files_read"] });
    session.send(r.ok ? r.text : r.reason + ":" + r.rounds + ":" + r.calls);
  }
messages:
  - text: run
llm:
  - tool_calls:
      - id: c1
        name: files_read
        args: { workspace: app, path: a }
        arguments: '{"workspace":"app","path":"b"}'
ops:
  files.read: '{"ok":true,"content":"hi"}'
expect: ["invalid_call:0:0"]
`)
	if !conflictArgsRes.OK {
		t.Fatalf("conflicting args/arguments failed: %+v", conflictArgsRes)
	}

	// Multi-call batch where second call fails does NOT replay first call; returns tool_failed(rounds=1, calls=2).
	partialBatchRes := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { turn } from "sandclave:loops/v2"
  let runs = 0;
  tool.def({
    name: "step_tool",
    description: "steps",
    params: { type: "object", properties: { fail: { type: "boolean" } } },
    handler(args) {
      runs += 1;
      if (args.fail) return { ok: false, error: "boom" };
      return { ok: true, count: runs };
    }
  });
  function loop() {
    const msg = session.inbox();
    const r = turn(msg.text || "", { tools: ["step_tool"] });
    session.send((r.ok ? r.text : r.reason) + ":" + r.rounds + ":" + r.calls + ":runs=" + runs);
  }
messages:
  - text: run
llm:
  - tool_calls:
      - id: c1
        name: step_tool
        args: { fail: false }
      - id: c2
        name: step_tool
        args: { fail: true }
expect: ["tool_failed:1:2:runs=2"]
`)
	if !partialBatchRes.OK {
		t.Fatalf("partial batch failure test failed: %+v", partialBatchRes)
	}

	// TurnResult never leaks thinking or thinking_blocks.
	noThinkingLeakRes := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { turn } from "sandclave:loops/v2"
  function loop() {
    const msg = session.inbox();
    const r = turn(msg.text || "");
    const keys = Object.keys(r).sort().join(",");
    session.send(keys);
  }
messages:
  - text: run
llm:
  - text: Answer
expect: ["calls,ok,rounds,text"]
`)
	if !noThinkingLeakRes.OK {
		t.Fatalf("noThinkingLeakRes failed: %+v", noThinkingLeakRes)
	}
}
