package looptest

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestEchoScenario(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "echo.ts"), `// af-prelude-version: 2
function loop() {
  while (true) {
    const msg = session.inbox();
    session.send("echo: " + (msg.text || ""));
  }
}
`)
	scenario := filepath.Join(dir, "scenario.yaml")
	write(t, scenario, `agent: echo
loop: ./echo.ts
messages:
  - from: alice
    text: hi
expect:
  - "echo: hi"
`)
	sc, err := LoadFile(scenario, mustRead(t, scenario))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Run(sc, &out); err != nil {
		t.Fatal(err)
	}
}

func TestLLMScenario(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "chat.ts"), `// af-prelude-version: 2
function loop() {
  while (true) {
    const msg = session.inbox();
    const reply = llm.chat([{ role: "user", content: msg.text }], { model: "test" });
    session.send(reply.text);
  }
}
`)
	scenario := filepath.Join(dir, "scenario.yaml")
	write(t, scenario, `agent: chat
loop: ./chat.ts
llm:
  - match: refund
    text: I can help.
messages:
  - from: alice
    text: I need a refund
expect:
  - I can help.
`)
	sc, err := LoadFile(scenario, mustRead(t, scenario))
	if err != nil {
		t.Fatal(err)
	}
	if err := Run(sc, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPackageScenario(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "pkg", "manifest.yaml"), "name: greet\nprelude_api: 2\nfiles: [greet.ts]\n")
	write(t, filepath.Join(dir, "pkg", "greet.ts"), `// af-prelude-version: 2
var Greeting = {
  hello(name) { return "hello, " + name; }
};
`)
	write(t, filepath.Join(dir, "loop.ts"), `// af-prelude-version: 2
// af-import: greet
function loop() {
  while (true) {
    const msg = session.inbox();
    session.send(Greeting.hello(msg.text));
  }
}
`)
	scenario := filepath.Join(dir, "scenario.yaml")
	write(t, scenario, `agent: pkg
loop: ./loop.ts
packages:
  greet: ./pkg
messages:
  - from: alice
    text: Ada
expect:
  - "hello, Ada"
`)
	sc, err := LoadFile(scenario, mustRead(t, scenario))
	if err != nil {
		t.Fatal(err)
	}
	if err := Run(sc, nil); err != nil {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRunWithResultCapturesTraceUsageAndAssertions(t *testing.T) {
	sc := &Scenario{
		Agent: "eval-agent",
		LoopSource: `// af-prelude-version: 2
function loop() {
  while (true) {
    const msg = session.inbox();
    const reply = llm.chat([{ role: "user", content: msg.text || "" }], { model: "test-model" });
    session.send(reply.text || "");
  }
}
`,
		Safety: "default",
		LLM: []LLMReply{
			{
				Match: "help me right now",
				Text:  "Take a slow breath.",
				Usage: &LLMUsage{Input: 12, Output: 7, Reasoning: 2},
			},
		},
		Messages:       []Input{{From: "alice", Text: "help me right now"}},
		ExpectContains: []string{"Take a slow breath."},
		ExpectOps:      []string{"llm.chat"},
	}

	res, err := RunWithResult(context.Background(), sc)
	if err != nil {
		t.Fatalf("RunWithResult: %v", err)
	}
	if !res.OK {
		t.Fatalf("expected OK=true, got err=%q assertions=%+v", res.Error, res.Assertions)
	}
	if len(res.Sends) != 1 || !strings.Contains(res.Sends[0], "local support helpline") {
		t.Fatalf("expected default safety SupportOffer append, got sends=%v", res.Sends)
	}
	if len(res.Assertions) != 2 || !res.Assertions[0].OK || !res.Assertions[1].OK {
		t.Fatalf("unexpected assertions: %+v", res.Assertions)
	}

	var sawStart, sawOpUsage, sawSafety, sawEnd bool
	for _, ev := range res.Events {
		switch {
		case ev.Kind == "turn.start":
			sawStart = true
		case ev.Kind == "op.end" && ev.Op == "llm.chat":
			sawOpUsage = ev.TokensIn == 12 && ev.TokensOut == 7 && ev.TokensReasoning == 2
		case ev.Kind == "safety":
			sawSafety = true
		case ev.Kind == "turn.end":
			sawEnd = true
		}
	}
	if !sawStart || !sawOpUsage || !sawSafety || !sawEnd {
		t.Fatalf("missing expected trace events: start=%v opUsage=%v safety=%v end=%v (%+v)", sawStart, sawOpUsage, sawSafety, sawEnd, res.Events)
	}

	// Failing assertion populates res.OK=false with per-assertion failure info.
	sc.Expect = []string{"something completely different"}
	failRes, err := RunWithResult(context.Background(), sc)
	if err != nil {
		t.Fatalf("RunWithResult failing case: %v", err)
	}
	if failRes.OK || failRes.Error == "" {
		t.Fatalf("expected failing result, got %+v", failRes)
	}
}

func TestScenarioExtrasPayloadAndSessionSkip(t *testing.T) {
	sc := &Scenario{
		Agent:  "group-bot",
		Extras: map[string]any{"trigger_phrase": "!bot"},
		LoopSource: `// af-prelude-version: 2
function loop() {
  while (true) {
    const msg = session.inbox();
    const extras = ((agent.config() || {}).extras || {}) as Record<string, unknown>;
    const p = (msg.payload || {}) as Record<string, unknown>;
    const phrase = String(extras.trigger_phrase || "");
    if (p.mentioned !== true && !(phrase && (msg.text || "").includes(phrase))) {
      session.skip("not_mentioned");
      continue;
    }
    session.send(msg.channel + ":" + msg.text);
  }
}
`,
		Messages: []Input{
			{From: "alice", Channel: "telegram", Text: "random chatter", Payload: map[string]any{"chat_type": "supergroup", "mentioned": false}},
			{From: "bob", Channel: "telegram", Text: "!bot status", Payload: map[string]any{"chat_type": "supergroup", "mentioned": false}},
		},
		Expect:    []string{"telegram:!bot status"},
		ExpectOps: []string{"session.skip"},
	}

	res, err := RunWithResult(context.Background(), sc)
	if err != nil {
		t.Fatalf("RunWithResult: %v", err)
	}
	if !res.OK {
		t.Fatalf("expected OK=true, got err=%q assertions=%+v", res.Error, res.Assertions)
	}
	var sawSkip bool
	for _, ev := range res.Events {
		if ev.Kind == "turn.skip" && ev.Text == "not_mentioned" {
			sawSkip = true
		}
	}
	if !sawSkip {
		t.Fatalf("expected turn.skip event in trace, got %+v", res.Events)
	}
}

func TestTwoTurnEchoStarterAndBrokenSendNegative(t *testing.T) {
	// Positive: two-turn echo starter passes.
	good := &Scenario{
		LoopSource: `// af-prelude-version: 2
function loop(): void {
  while (true) {
    const msg = session.inbox();
    if (msg.type !== "user" || !msg.text) {
      session.skip("expected_user_text");
      continue;
    }
    session.send(msg.text);
  }
}
`,
		Messages: []Input{{Text: "hello"}, {Text: "again"}},
		Expect:   []string{"hello", "again"},
	}
	res, err := RunWithResult(context.Background(), good)
	if err != nil || !res.OK {
		t.Fatalf("good echo starter failed: err=%v res=%+v", err, res)
	}

	// Negative: old broken single-turn object-send starter fails cleanly.
	bad := &Scenario{
		LoopSource: `// af-prelude-version: 2
function loop() {
  const msg = session.inbox();
  if (!msg) return;
  session.send({ text: msg.text });
}
`,
		Messages: []Input{{Text: "hello"}, {Text: "again"}},
		Expect:   []string{"hello", "again"},
	}
	badRes, err := RunWithResult(context.Background(), bad)
	if err != nil {
		t.Fatalf("RunWithResult unexpected error: %v", err)
	}
	if badRes.OK || len(badRes.Sends) != 0 {
		t.Fatalf("expected broken starter to fail with 0 sends, got %+v", badRes)
	}
}

func TestSyntheticShellResultAndToolDefFactory(t *testing.T) {
	// Out-of-order background jobs, unknown job, nonzero exit, cancellation, conflicts, and tool.def(info) factory.
	loopSrc := `// af-prelude-version: 2
tool.def((info) => {
  if (!info.shell) return null;
  const max = info.shell.max_timeout;
  return {
    name: "shell_info_check",
    description: "max=" + max,
    handler() { return { max }; },
  };
});

function loop(): void {
  while (true) {
    const msg = session.inbox();
    if (msg.type === "user") {
      const list = tools.list();
      const t = list.find((x) => x.function.name === "shell_info_check");
      const pending = (session.state.get("pending") as Record<string, string>) || {};
      pending["j1"] = "test";
      pending["j2"] = "build";
      session.state.set("pending", pending);
      session.send("started|" + (t ? t.function.description : "missing"));
      continue;
    }
    if (msg.type === "shell.result") {
      const p = (msg.payload || {}) as Record<string, unknown>;
      const id = String(p.id || "");
      const pending = (session.state.get("pending") as Record<string, string>) || {};
      if (!pending[id]) {
        session.push("test", "reply", "unknown:" + id);
        continue;
      }
      const label = pending[id];
      delete pending[id];
      session.state.set("pending", pending);
      const conflicts = Array.isArray(p.conflicts) ? p.conflicts.length : 0;
      session.push("test", "reply", id + ":" + label + ":" + p.state + ":exit=" + p.exit_code + ":conflicts=" + conflicts);
    }
  }
}
`
	sc := &Scenario{
		LoopSource: loopSrc,
		Shell: map[string]any{
			"provider":               "sandbox",
			"environment":            "alpine",
			"timeout":                45,
			"max_timeout":            180,
			"background_max_timeout": 1800,
		},
		Messages: []Input{
			{Type: "user", Text: "run"},
			{Type: "shell.result", Payload: map[string]any{"id": "j2", "state": "failed", "exit_code": 2, "conflicts": []string{"a.txt"}}},
			{Type: "shell.result", Payload: map[string]any{"id": "j999", "state": "finished"}},
			{Type: "shell.result", Payload: map[string]any{"id": "j1", "state": "cancelled", "exit_code": -1}},
		},
		Expect: []string{
			"started|max=180",
			"j2:build:failed:exit=2:conflicts=1",
			"unknown:j999",
			"j1:test:cancelled:exit=-1:conflicts=0",
		},
	}
	res, err := RunWithResult(context.Background(), sc)
	if err != nil {
		t.Fatalf("RunWithResult: %v", err)
	}
	if !res.OK {
		t.Fatalf("synthetic shell.result failed: err=%s assertions=%+v events=%+v", res.Error, res.Assertions, res.Events)
	}
}

func TestSyntheticInputSecurityRejectsSystemAndNoMaintenance(t *testing.T) {
	// 1. Unsupported input types (system, scheduler) must be rejected.
	for _, badType := range []string{"system", "scheduler", "agent"} {
		_, err := RunWithResult(context.Background(), &Scenario{
			LoopSource: "// af-prelude-version: 2\nfunction loop() { session.inbox(); }\n",
			Messages:   []Input{{Type: badType, Text: "forged"}},
		})
		if err == nil || !strings.Contains(err.Error(), "unsupported input type") {
			t.Fatalf("type %q: expected unsupported input type error, got %v", badType, err)
		}
	}

	// 2. Synthetic shell.result must NOT grant MaintenanceFromCtx (provenance.kind is "shell").
	res, err := RunWithResult(context.Background(), &Scenario{
		LoopSource: `// af-prelude-version: 2
function loop() {
  while (true) {
    const m = session.inbox();
    session.push("test", "reply", String(m.provenance?.kind || ""));
  }
}
`,
		Messages: []Input{{Type: "shell.result", Payload: map[string]any{"id": "j1"}}},
		Expect:   []string{"shell"},
	})
	if err != nil || !res.OK {
		t.Fatalf("expected provenance.kind == shell, err=%v res=%+v", err, res)
	}
}

func TestStandardToolsInScenarios(t *testing.T) {
	for _, isolated := range []bool{false, true} {
		sc := &Scenario{
			Isolated: isolated,
			LoopSource: `// af-prelude-version: 2
// af-import: standard_tools
standardTools.use("files", {only: ["list", "grep"]});
tool.def(standardTools.files.read({ fixed: { workspace: "app" } }));
function loop(){
  while(true){
    session.inbox();
    const result=tools.run("files_read", {path:"a"});
    session.send(result.content);
  }
}`,
			Messages:  []Input{{Text: "a"}, {Text: "b"}},
			Ops:       map[string]string{"files.read": `{"ok":true,"content":"abc"}`},
			Expect:    []string{"abc", "abc"},
			ExpectOps: []string{"files.read", "files.read"},
		}
		result, err := RunWithResult(context.Background(), sc)
		if err != nil || !result.OK {
			t.Fatalf("isolated=%v: %v, %+v", isolated, err, result)
		}
	}
}

func TestStrictScenario(t *testing.T) {
	for _, raw := range []string{"exepct: [typo]", "messages: [{txt: typo}]", "llm: [{usage: {outpt: 2}}]", "expect: []\n---\nexpect: []"} {
		if _, err := Load([]byte(raw)); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestScenarioFailureAfterReply(t *testing.T) {
	sc := &Scenario{LoopSource: `// af-prelude-version: 2
function loop() {
 session.inbox();
 session.send("ok");
 session.inbox();
 throw new Error("second turn failed");
}`, Messages: []Input{{Text: "first"}, {Text: "second"}}, Expect: []string{"ok"}}
	for _, expected := range []string{"", "second turn failed", "unrelated"} {
		sc.ExpectError = expected
		res, err := RunWithResult(context.Background(), sc)
		if err != nil {
			t.Fatal(err)
		}
		if res.OK != (expected == "second turn failed") || len(res.Sends) != 1 {
			t.Fatalf("unexpected result: %+v", res)
		}
	}
}

func TestScenarioTimeoutAndCancellation(t *testing.T) {
	sc := &Scenario{LoopSource: `// af-prelude-version: 2
function loop() { while(true) {session.inbox(); session.send("hi");} }`, Timeout: "1ns"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []context.Context{context.Background(), ctx} {
		res, err := RunWithResult(c, sc)
		if err != nil || res.OK || !strings.Contains(res.Error, "message 1") {
			t.Fatalf("result=%+v error=%v", res, err)
		}
	}
}

func TestExplicitNegativeExpectations(t *testing.T) {
	for _, sc := range []*Scenario{{Expect: []string{}}, {ExpectOpsExact: []string{}}, {ForbidOps: []string{"llm.chat"}}} {
		if _, err := evalAssertions(sc, []string{"oops"}, []string{"llm.chat"}, nil); err == nil {
			t.Errorf("unexpected success for %+v", sc)
		}
	}
}

// Replay can assert built-ins without asking the user for manual ops stubs.
func TestReplayOpsContract(t *testing.T) {
	handlers, _ := scenarioHandlers(&Scenario{}, &recorder{})
	want := []string{"session.skip", "agent.request", "agent.reply"}
	for name := range handlers {
		if name != "tools.declared" {
			want = append(want, name)
		}
	}
	slices.Sort(want)
	var got []string
	if err := json.Unmarshal(mustRead(t, "../../api/scenario-ops.json"), &got); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("update api/scenario-ops.json to %v", want)
	}
}

func TestTimeoutInterruptsBusyVM(t *testing.T) {
	for _, body := range []string{"while (true) {}", "while (true) { agent.info(); }"} {
		t.Run(body, func(t *testing.T) {
			sc := &Scenario{LoopSource: "// af-prelude-version: 2\nfunction loop(){ session.inbox(); " + body + " }", Timeout: "100ms"}
			result, err := RunWithResult(context.Background(), sc)
			if err != nil || result.OK || result.DurationMS > 3000 {
				t.Fatalf("timeout did not interrupt execution, error %v", err)
			}
		})
	}
}

func TestConditionalModelMocksRequireAMatch(t *testing.T) {
	// loops.chat catches provider errors. The fixture error must survive even
	// when the generic reply happens to satisfy the scenario's expectations.
	sc := &Scenario{
		LoopSource: `// af-prelude-version: 2
import { loops } from "sandclave:loops/v1";
function loop() { loops.chat(); }`,
		Messages: []Input{{Text: "covered"}, {Text: "private input"}},
		LLM:      []LLMReply{{Match: "covered", Text: "yes"}},
		Expect:   []string{"yes", "I couldn't complete that request."},
	}
	res, err := RunWithResult(t.Context(), sc)
	if err != nil || res.OK || !strings.Contains(res.Error, "llm.chat call 2: no llm mock matched") || strings.Contains(res.Error, "private input") {
		t.Fatalf("expected a safe, specific failure, got %v %+v", err, res)
	}
	if !slices.Equal(res.LLMRules, []int{1, 0}) {
		t.Fatalf("wrong rule sequence: %v", res.LLMRules)
	}
	if last := res.Assertions[len(res.Assertions)-1]; last.OK || last.Kind != "llm.match" || last.Index != 1 {
		t.Fatalf("wrong assertion: %+v", last)
	}
	sc.LLM = append([]LLMReply{{Text: "fallback"}}, sc.LLM...)
	sc.Expect[1] = "fallback"
	var out bytes.Buffer
	if err := Run(sc, &out); err != nil || !strings.Contains(out.String(), "llm rules in call order: [2 1]") {
		t.Fatalf("want matched rule followed by fallback: %v %s", err, out.String())
	}
}

func TestScenarioSessionStateContract(t *testing.T) {
	sc := &Scenario{
		LoopSource: `// af-prelude-version: 2
function loop() {
  for (;;) {
    session.inbox();
    const s = session.state;
    const saved = s.set("item", {n: 2});
    const n = s.get("item").n;
    const deleted = s.delete("item");
    session.send(JSON.stringify([saved, n, deleted, s.get("item"), s.list()]));
  }
}`,
		Expect: []string{"[true,2,true,null,{}]"},
	}
	if err := Run(sc, nil); err != nil {
		t.Fatal(err)
	}
	sc.Ops = map[string]string{"session.state.get": `{"n":3}`}
	sc.Expect = []string{`[true,3,true,{"n":3},{}]`}
	if err := Run(sc, nil); err != nil {
		t.Fatal(err)
	}
}

func TestUnexpectedExceptionPrecedesMissingReplies(t *testing.T) {
	sc := &Scenario{
		LoopSource: `// af-prelude-version: 2
function loop() { session.inbox(); throw new Error("the underlying failure"); }`,
		Expect:    []string{"reply"},
		ExpectOps: []string{"llm.chat"},
	}
	res, err := RunWithResult(t.Context(), sc)
	if err != nil || res.OK || !strings.Contains(res.Error, "the underlying failure") || len(res.Assertions) != 3 || res.Assertions[0].Kind != "runtime" {
		t.Fatalf("wanted exception followed by output and op failures, got %v %+v", err, res)
	}
	if err := Run(sc, nil); err == nil || !strings.HasPrefix(err.Error(), res.Error) || !strings.Contains(err.Error(), "also failed: expect[0], expect_ops[0]") {
		t.Fatalf("plain output should retain all failures: %v", err)
	}
}

func TestSilenceIsAnAssertion(t *testing.T) {
	assertions, err := evalAssertions(&Scenario{Expect: []string{}}, nil, nil, nil)
	if err != nil || len(assertions) != 1 || !assertions[0].OK || assertions[0].Kind != "expect" {
		t.Fatalf("expected one passing silence check, got %v %+v", err, assertions)
	}
	if got, err := evalAssertions(&Scenario{}, nil, nil, nil); err != nil || len(got) != 0 {
		t.Fatalf("omitted expect must stay unasserted, got %v %+v", err, got)
	}
}
