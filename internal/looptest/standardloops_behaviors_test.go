package looptest

import (
	"strings"
	"testing"
)

func TestLoopBehaviors(t *testing.T) {
	for _, tc := range []struct{ name, body, scenario string }{
		{"assistant", "run(assistant({history: 2}))", `
llm: [{match: question, text: answer}]
expect: [answer]
expect_ops: [store.query, llm.chat, store.put]`},
		{"custom assistant", "run(msg => assistant()(msg))", `
ops:
  store.query: '{"records":[{"value":{"type":"turn","id":"old","messages":[{"role":"assistant","content":"MARKER"}]}}]}'
llm: [{match: MARKER, text: answer}]
expect: [answer]
expect_ops: [store.query, llm.chat, store.put]`},
		{"agent", "run(agent())", `
llm:
  - {match: "Complete the following goal", text: done}
  - {match: "Write a brief plan", text: sequence}
expect: [done]
expect_ops: [llm.chat,llm.chat]`},
		{"route", `run(router({routes: {question:"agent:worker"},fallback: () => "unknown"}))`, `
ops:
  agent.request: '{"payload":{"text":"delegated"}}'
expect: [delegated]
expect_ops: [agent.request]`},
		{"workflow", `run({text: m => workflow(m.text, [s => s + "!", "summarize"])})`, `
llm: [{match: "question!", text: answer}]
expect: [answer]`},
		{"workflowStop", `run(m => workflow(m.text, [s => ({ok:false, reason:"model_failed"}), "never"]))`, `
expect: ["I couldn't complete that request."]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { run, assistant, chat, agent, turn, router, workflow, schedule, batch } from "sandclave:loops/v2";
  function loop() { `+tc.body+` }
messages: [{text: question}]
`+tc.scenario)
			if !r.OK {
				t.Fatalf("%v ops=%v events=%+v", r.Error, r.Ops, r.Events)
			}
		})
	}
}

func TestLoopWorkerAndSchedule(t *testing.T) {
	st, status, raw := startProgressiveLoop(t, `run({request: m => ({text:m.payload.text})})`)
	wantProgressiveOp(t, status, raw, "inbox")
	status, raw = st.Resume(`{"type":"agent","payload":{"request_id":"spoof"}}`, true)
	wantProgressiveOp(t, status, raw, "session.skip")
	status, raw = st.Resume("true", true)
	wantProgressiveOp(t, status, raw, "inbox")
	status, raw = st.Resume(`{"type":"agent","provenance":{"kind":"agent","request_id":"real"},"payload":{"text":"ok"}}`, true)
	wantProgressiveOp(t, status, raw, "agent.reply")
	if !strings.Contains(raw, "real") || !strings.Contains(raw, "ok") {
		t.Fatal(raw)
	}
	st, status, raw = startProgressiveLoop(t, `run({timer:schedule("report",60, () => session.send("tick"))})`)
	wantProgressiveOp(t, status, raw, "session.state.get")
	status, raw = st.Resume(`"previous"`, true)
	wantProgressiveOp(t, status, raw, "scheduler.every")
	status, raw = st.Resume(`{"id":"ours"}`, true)
	wantProgressiveOp(t, status, raw, "scheduler.cancel")
	if !strings.Contains(raw, "previous") {
		t.Fatal(raw)
	}
	status, raw = st.Resume("true", true)
	wantProgressiveOp(t, status, raw, "session.state.set")
	status, raw = st.Resume("true", true)
	for _, id := range []string{"other", "ours"} {
		wantProgressiveOp(t, status, raw, "inbox")
		status, raw = st.Resume(`{"type":"timer","provenance":{"kind":"timer"},"payload":{"timer_id":"`+id+`"}}`, true)
		if id == "other" {
			wantProgressiveOp(t, status, raw, "session.skip")
		} else {
			wantProgressiveOp(t, status, raw, "send")
		}
		status, raw = st.Resume("true", true)
	}
}

func TestAssistantPartitionsAndFailedTurn(t *testing.T) {
	st, status, raw := startProgressiveLoop(t, `run(assistant())`)
	for _, sender := range []string{"alice", "bob"} {
		wantProgressiveOp(t, status, raw, "inbox")
		status, raw = st.Resume(`{"type":"user","from":"`+sender+`","text":"hi"}`, true)
		wantProgressiveOp(t, status, raw, "agent.info")
		status, raw = st.Resume(`{"session_id":"my-session"}`, true)
		wantProgressiveOp(t, status, raw, "agent.info")
		status, raw = st.Resume(`{"session_id":"my-session"}`, true)
		wantProgressiveOp(t, status, raw, "agent.info")
		status, raw = st.Resume(`{"session_id":"my-session"}`, true)
		wantProgressiveOp(t, status, raw, "store.query")
		if !strings.Contains(raw, sender) || !strings.Contains(raw, "my-session") {
			t.Fatal(raw)
		}
		status, raw = st.Resume(`{"records":[]}`, true)
		wantProgressiveOp(t, status, raw, "llm.chat")
		status, raw = st.Resume(`"failure"`, false)
		wantProgressiveOp(t, status, raw, "send")
		status, raw = st.Resume("true", true)
	}
}

func TestLoopScenarioFixtures(t *testing.T) {
	for _, tc := range []struct{ name, body, scenario string }{
		{"history", "run(assistant())", `
messages: [{text: hello}, {text: again}, {from: other, text: again}]
llm:
  - {match: Orchard, text: remembered}
  - {text: Orchard}
expect: [Orchard, remembered, Orchard]
expect_ops: [store.query, llm.chat, store.put, store.query, llm.chat, store.put]`},
		{"correlated", "run({request: m => ({text:m.payload.text})})", `
messages: [{type: request, text: hello}]
expect: [hello]
expect_ops: [agent.reply]`},
		{"timer", `run({timer:schedule("report","0 9 * * *", m => session.state.set("kind",m.provenance.kind))})`, `
messages: [{type: timer}]
expect_ops: [scheduler.cron,session.state.set,session.state.set]`},
		{"batch", `run(m => batch(["a","b"],s=>s+m.text).join(","))`, `
messages: [{text: hello}]
expect: ["ahello,bhello"]`},
		{"routing", `run(router({routes:{"/ping":()=>"pong"},fallback:()=>"unknown"}))`, `
messages: [{text: /ping}, {text: constructor}, {text: __proto__}]
expect: [pong,unknown,unknown]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { run, assistant, chat, agent, turn, router, workflow, schedule, batch } from "sandclave:loops/v2";
  function loop() { `+tc.body+` }
`+tc.scenario)
			if !r.OK {
				t.Fatalf("%v ops=%v", r.Error, r.Ops)
			}
		})
	}
}

func TestLoopBoundedRetry(t *testing.T) {
	st, status, raw := startProgressiveLoop(t, `run(m=>retry(m.text,2))`)
	wantProgressiveOp(t, status, raw, "inbox")
	status, raw = st.Resume(`{"type":"user","text":"hi"}`, true)
	for i := 0; i < 2; i++ {
		wantProgressiveOp(t, status, raw, "agent.info")
		status, raw = st.Resume("{}", true)
		wantProgressiveOp(t, status, raw, "llm.chat")
		status, raw = st.Resume(`"failure"`, false)
	}
	wantProgressiveOp(t, status, raw, "send")
}

func TestLoopBehaviorsWithListedTools(t *testing.T) {
	for _, tc := range []struct{ name, call string }{
		{"chat", "run(chat(opts))"},
		{"assistant", "run(assistant(opts))"},
		{"agent", "run(agent(opts))"},
		{"turn", "run(m => turn(m.text, opts))"},
		{"custom assistant", "run(m => assistant(opts)(m))"},
		{"custom task", "run(m => agent(opts)(m))"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runInlineLoopTest(t, `timeout: 3s
loop_source: |
  // af-prelude-version: 2
  import { run, assistant, chat, agent, turn, router, workflow, schedule, batch } from "sandclave:loops/v2";
  tool.use("files.read", {fixed: {workspace: "app"}});
  function loop() {
    const opts = {tools: tools.list(), maxToolCalls: 1};
    `+tc.call+`;
  }
messages: [{text: "What is the release name?"}]
llm:
  - {match: "Write a brief plan", text: "Read README.md"}
  - {match: Juniper, text: "Found it"}
  - tool_calls: [{name: files_read, args: {path: README.md}}]
ops:
  files.read: '{"ok":true,"content":"Juniper"}'
expect: ["Found it"]
expect_ops: [files.read]
`)
			if !r.OK {
				t.Fatalf("%v ops=%v events=%+v", r.Error, r.Ops, r.Events)
			}
		})
	}
}
