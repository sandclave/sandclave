package looptest

import (
	"encoding/json"
	"strings"
	"testing"

	_ "github.com/sandclave/sandclave/internal/builtins" // Install production support chunks for memory.turns.messages.
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/scriptpkg"
	"github.com/sandclave/sandclave/internal/standardloops"
	"github.com/sandclave/sandclave/internal/vm"
)

// Drive the real package in an isolated VM so tests can assert every yield,
// including the exact model transcript, failed egress and the next inbox park.
func startProgressiveLoop(t *testing.T, body string) (*vm.State, vm.Status, string) {
	t.Helper()
	src, err := scriptpkg.ResolveVirtualSource("progressive.ts", `// af-prelude-version: 2
import { run, dispatch, turn, chat, assistant, schedule, retry, skip, isText, agent, researcher, isShellResult, isRequest } from "sandclave:loops/v2"
function loop() {
`+body+"\n}", nil)
	if err != nil {
		t.Fatal(err)
	}
	st := vm.New(2_000_000)
	t.Cleanup(st.Close)
	if err := st.LoadBase(); err != nil {
		t.Fatal(err)
	}
	support, err := scriptpkg.BuiltinSupportChunks()
	if err != nil {
		t.Fatal(err)
	}
	for _, chunk := range support {
		if err := st.Eval("@builtin:support", chunk); err != nil {
			t.Fatal(err)
		}
	}
	status, raw := st.Start("loop", "progressive.ts", src)
	return st, status, raw
}

func wantProgressiveOp(t *testing.T, status vm.Status, raw, kind string) session.Op {
	t.Helper()
	var op session.Op
	if status != vm.Yielded || json.Unmarshal([]byte(raw), &op) != nil || op.Type != kind {
		t.Fatalf("expected %s, got status=%d %s", kind, status, raw)
	}
	return op
}

func TestStandardLoopsTextDelivery(t *testing.T) {
	expanded := "const answer = chat({maxToolRounds: 1});" + strings.ReplaceAll(standardloops.ChatBody, "/*__HANDLER__*/", "answer")
	for name, body := range map[string]string{
		"chat":     `run(chat({ maxToolRounds: 1 }))`,
		"handler":  `run(msg => turn(msg.text, { maxToolRounds: 1 }))`,
		"expanded": expanded,
	} {
		t.Run(name, func(t *testing.T) {
			st, status, raw := startProgressiveLoop(t, body)
			for _, msg := range []string{`{"type":"shell.result"}`, `{"type":"user","text":"  "}`} {
				wantProgressiveOp(t, status, raw, "inbox")
				status, raw = st.Resume(msg, true)
				if wantProgressiveOp(t, status, raw, "session.skip").Text != "expected_user_text" {
					t.Fatalf("unexpected skip: %s", raw)
				}
				status, raw = st.Resume("true", true)
			}
			for _, response := range []struct {
				model, reply string
				ok           bool
			}{
				{`"private provider error"`, "I couldn't complete that request.", false},
				{`{"text":"second reply"}`, "second reply", true},
			} {
				wantProgressiveOp(t, status, raw, "inbox")
				status, raw = st.Resume(`{"type":"user","text":"question"}`, true)
				wantProgressiveOp(t, status, raw, "agent.info")
				status, raw = st.Resume(`{"instructions":"effective"}`, true)
				op := wantProgressiveOp(t, status, raw, "llm.chat")
				if len(op.Messages) != 2 || op.Messages[0].Role != "system" || op.Messages[0].Content != "effective" || op.Messages[1].Content != "question" {
					t.Fatalf("unexpected default context: %s", raw)
				}
				status, raw = st.Resume(response.model, response.ok)
				if reply := wantProgressiveOp(t, status, raw, "send"); reply.Text != response.reply {
					t.Fatalf("unexpected reply: %s", raw)
				}
				// Egress denial cannot trigger a fallback delivery or model retry.
				status, raw = st.Resume(`"blocked"`, false)
			}
			wantProgressiveOp(t, status, raw, "inbox")
		})
	}
}

func TestStandardLoopsExplicitContext(t *testing.T) {
	st, status, raw := startProgressiveLoop(t, `
const context = Object.freeze([
  { role: "system", content: "supplied" },
  { role: "assistant", tool_calls: [{id:" call_1 ", name:"past", arguments:'{"x":1}'}] },
  { role: "tool", tool_call_id: "call_1", content: "" },
  { role: "user", content: "next" },
]);
const before = json.encode(context);
const r = turn(context, { tools: ["current"] });
if (before !== json.encode(context)) throw new Error("mutated input");
if (!r.ok || r.calls !== 1 || r.rounds !== 1 || r.text !== "done") throw new Error("bad result");`)
	wantProgressiveOp(t, status, raw, "tools.list")
	status, raw = st.Resume(`[{"type":"function","function":{"name":"current","parameters":{}}}]`, true)
	first := wantProgressiveOp(t, status, raw, "llm.chat")
	if len(first.Messages) != 4 || first.Messages[0].Content != "supplied" || first.Messages[3].Content != "next" ||
		len(first.Messages[1].ToolCalls) != 1 || first.Messages[1].ToolCalls[0].ID != "call_1" ||
		first.Messages[1].ToolCalls[0].Args["x"] != float64(1) {
		t.Fatalf("unexpected explicit context: %s", raw)
	}
	status, raw = st.Resume(`{"tool_calls":[{"name":"current","args":{}}]}`, true)
	if wantProgressiveOp(t, status, raw, "tools.run").Tool != "current" {
		t.Fatalf("wrong tool: %s", raw)
	}
	status, raw = st.Resume(`{"ok":true}`, true)
	second := wantProgressiveOp(t, status, raw, "llm.chat")
	if len(second.Messages) != 6 || len(second.Messages[4].ToolCalls) != 1 ||
		second.Messages[4].ToolCalls[0].ID != "call_2" || second.Messages[5].ToolCallID != "call_2" {
		t.Fatalf("new tool call collided with history: %s", raw)
	}
	status, raw = st.Resume(`{"text":"done"}`, true)
	if status != vm.Finished {
		t.Fatalf("unexpected final status=%d %s", status, raw)
	}
}

func TestStandardLoopsContextFromMemory(t *testing.T) {
	res := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { run, turn } from "sandclave:loops/v2";
  function loop() {
    run(msg => {
      const history = memory.turns.messages({ thread: "test", limit: 1 });
      return turn([...history, { role: "user", content: msg.text }]);
    });
  }
messages:
  - text: Continue.
ops:
  store.query: |
    {"records":[{"value":{"type":"turn","id":"1","thread":"test","messages":[
      {"role":"user","content":"Summary?"},
      {"role":"assistant","tool_calls":[{"id":"a","name":"past","args":{}}]},
      {"role":"tool","tool_call_id":"a","content":"MEMORY_MARKER"},
      {"role":"assistant","content":"Ready."}
    ]}}]}
llm:
  - match: MEMORY_MARKER
    text: Continued.
  - text: Missing history.
expect: ["Continued."]
expect_ops: [store.query, llm.chat]
`)
	if !res.OK || strings.Join(res.Ops, ",") != "store.query,llm.chat" {
		t.Fatalf("expected explicit history only, got %v, %v, %+v", res.Ops, res.Error, res.Events)
	}
}

func TestStandardLoopsInvalidContextBeforeHostOps(t *testing.T) {
	_, status, raw := startProgressiveLoop(t, `
for (const context of [
  [], [null], [{role:"untrusted",content:"x"}], [{role:"user",content:12}],
  [{role:"tool",tool_call_id:"bad",content:"orphan"}],
  [{role:"assistant",tool_calls:[{id:"x",name:"unanswered"}]}],
  [{role:"user", parts:[1]}],
]) {
  try { turn(context, {tools:["unused"]}); }
  catch (err) { if (err instanceof TypeError) continue; throw err; }
  throw new Error("accepted malformed context");
}
run(null);`)
	if status != vm.Failed || !strings.Contains(raw, "Expected an options object") {
		t.Fatalf("expected validation before host operations, got status=%d %s", status, raw)
	}
}

func TestStandardLoopsTextHandlerErrors(t *testing.T) {
	for _, tc := range []struct{ handler, want string }{
		{`() => undefined`, "must return"},
		{`() => "   "`, "must return"},
		{`() => { throw new Error("custom failure"); }`, "custom failure"},
	} {
		st, status, raw := startProgressiveLoop(t, "run("+tc.handler+");")
		wantProgressiveOp(t, status, raw, "inbox")
		status, raw = st.Resume(`{"type":"user","text":"hi"}`, true)
		if status != vm.Failed || !strings.Contains(raw, tc.want) {
			t.Fatalf("handler %s: expected %s; got status=%d %s", tc.handler, tc.want, status, raw)
		}
	}
}

func TestLoopToolSpecsSelectCurrentDefinitions(t *testing.T) {
	st, status, raw := startProgressiveLoop(t, `
const visible = tools.list().filter(spec => spec.function.name === "read");
const selected = Object.freeze([...visible, "status"]);
const result = turn([{role:"user", content:"check"}], {tools:selected});
if (!result.ok || result.text !== "done" || visible[0].function.description !== "old") throw Error("bad selection");
`)
	wantProgressiveOp(t, status, raw, "tools.list")
	status, raw = st.Resume(`[{"type":"function","function":{"name":"read","description":"old","parameters":{"old":true}}},
		{"type":"function","function":{"name":"delete"}}]`, true)
	wantProgressiveOp(t, status, raw, "tools.list")
	status, raw = st.Resume(`[{"type":"function","function":{"name":"status"}},
		{"type":"function","function":{"name":"delete"}},
		{"type":"function","function":{"name":"read","description":"current","parameters":{"type":"object"}}}]`, true)
	op := wantProgressiveOp(t, status, raw, "llm.chat")
	if len(op.Tools) != 2 || op.Tools[0].Name != "read" || op.Tools[0].Description != "current" ||
		op.Tools[0].Parameters["type"] != "object" || op.Tools[1].Name != "status" {
		t.Fatalf("unexpected model tools: %+v", op.Tools)
	}
	if status, raw = st.Resume(`{"text":"done"}`, true); status != vm.Finished {
		t.Fatalf("unexpected final status=%d %s", status, raw)
	}
}

func TestLoopToolSpecsRequireOneVisibleMatch(t *testing.T) {
	for _, list := range []string{`[]`, `[{"type":"function","function":{"name":"read"}},{"type":"function","function":{"name":"read"}}]`} {
		st, status, raw := startProgressiveLoop(t, `
const request = {type:"function", function:{name:"read", description:"stale", parameters:{}}};
const result = turn([{role:"user",content:"check"}], {tools:[request]});
if (result.ok || result.reason !== "tool_unavailable" || result.calls || result.rounds) throw Error("unexpected result");
`)
		wantProgressiveOp(t, status, raw, "tools.list")
		if status, raw = st.Resume(list, true); status != vm.Finished {
			t.Fatalf("expected rejection before model or dispatch, got status=%d %s", status, raw)
		}
	}
}

// The exact same declaration can be used by run, by a custom branch or by a
// script which owns receipt and delivery. Compare the complete host op order.
func TestCallableAssistantEquivalence(t *testing.T) {
	for name, body := range map[string]string{
		"automatic": "run(answer)",
		"branch":    "run(msg => answer(msg))",
		"event":     "run({text: answer})",
		"dispatch":  "while (true) dispatch(session.inbox(), answer)",
		"manual": `while (true) {
      const msg = session.inbox();
      if (!isText(msg)) throw Error("expected text");
      const result = answer(msg);
      if (!result.ok) throw Error(result.reason);
      session.send(result.text);
    }`,
	} {
		t.Run(name, func(t *testing.T) {
			res := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { assistant, run, dispatch, isText, agent } from "sandclave:loops/v2";
  const answer = assistant({
    history: 3,
    context(msg, messages) {
      return [{role: "system", content: "HOOK_CONTEXT"}, ...messages];
    },
    transform(msg, text) { return text.toUpperCase(); }
  });
  function loop() {
    `+body+`
  }
messages: [{text: hello}, {text: again}]
llm:
  - {match: JUNIPER, text: remembered}
  - {match: HOOK_CONTEXT, text: Juniper}
expect: [JUNIPER, REMEMBERED]
expect_ops_exact: [store.query, llm.chat, store.put, store.query, llm.chat, store.put]
`)
			if !res.OK {
				t.Fatalf("unexpected result: %s, sends=%v ops=%v", res.Error, res.Sends, res.Ops)
			}
		})
	}
}

func TestComposeBehaviorsWithSkipAndManualMemory(t *testing.T) {
	res := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { run, skip, assistant, researcher, remember } from "sandclave:loops/v2";
  const answer = assistant({ remember: false });
  const search = researcher({ count: 1 });
  function loop() {
    run(msg => {
      if (msg.text === "ignore") return skip("silent");
      if (msg.text === "lookup") return search(msg);
      const result = answer(msg);
      if (msg.text === "save" && result.ok) remember(msg, result.text);
      return result;
    });
  }
messages: [{text: ignore}, {text: question}, {text: lookup}, {text: save}]
ops:
  search.web: '{"ok":true,"results":[{"url":"https://example.com","title":"Guide"}]}'
llm:
  - {match: Guide, text: "See https://example.com"}
  - {text: Done}
expect: [Done, "See https://example.com", Done]
expect_ops_exact: [session.skip, store.query, llm.chat, search.web, llm.chat, store.query, llm.chat, store.put]
`)
	if !res.OK {
		t.Fatalf("%s sends=%v ops=%v", res.Error, res.Sends, res.Ops)
	}
}

func TestBehaviorSelectorsAndModelRetry(t *testing.T) {
	st, status, raw := startProgressiveLoop(t, `
const answer = chat({
  tools: m => m.text === "read" ? ["reader"] : [],
  model: m => m.text === "read" ? "large" : "small",
  modelAttempts: 2,
});
run(answer);`)
	wantProgressiveOp(t, status, raw, "inbox")
	status, raw = st.Resume(`{"type":"user","text":"read"}`, true)
	wantProgressiveOp(t, status, raw, "agent.info")
	status, raw = st.Resume("{}", true)
	wantProgressiveOp(t, status, raw, "tools.list")
	status, raw = st.Resume(`[{"type":"function","function":{"name":"reader"}}]`, true)
	if op := wantProgressiveOp(t, status, raw, "llm.chat"); op.Model != "large" || len(op.Tools) != 1 {
		t.Fatal(raw)
	}
	status, raw = st.Resume(`{"tool_calls":[{"id":"x","name":"reader","args":{}}]}`, true)
	wantProgressiveOp(t, status, raw, "tools.run")
	status, raw = st.Resume(`{"ok":true}`, true)
	wantProgressiveOp(t, status, raw, "llm.chat")
	before := raw
	status, raw = st.Resume(`"transient"`, false)
	if raw != before {
		t.Fatalf("expected only the same model request again: %s", raw)
	}
	status, raw = st.Resume(`{"text":"done"}`, true)
	wantProgressiveOp(t, status, raw, "send")
	status, raw = st.Resume("true", true)
	wantProgressiveOp(t, status, raw, "inbox")
	status, raw = st.Resume(`{"type":"user","text":"other"}`, true)
	wantProgressiveOp(t, status, raw, "agent.info")
	status, raw = st.Resume("{}", true)
	if op := wantProgressiveOp(t, status, raw, "llm.chat"); op.Model != "small" || len(op.Tools) != 0 {
		t.Fatal(raw)
	}
	status, raw = st.Resume(`"first failure"`, false)
	wantProgressiveOp(t, status, raw, "llm.chat")
	status, raw = st.Resume(`"second failure"`, false)
	wantProgressiveOp(t, status, raw, "send")
}
