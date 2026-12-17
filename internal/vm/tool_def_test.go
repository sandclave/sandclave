package vm

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestToolDefValidation(t *testing.T) {
	st := New(1_000_000)
	defer st.Close()
	if err := st.LoadBase(); err != nil {
		t.Fatal(err)
	}
	if err := st.Eval("@def", `tool.def({ name: "script:x", handler: (_args) => ({ ok: true }) });`); err != nil {
		t.Fatalf("valid spec rejected: %v", err)
	}
	cases := []struct {
		name, src, want string
	}{
		{"no spec", `tool.def();`, "spec must be"},
		{"no name", `tool.def({ handler: () => {} });`, "spec.name"},
		{"empty name", `tool.def({ name: "", handler: () => {} });`, "spec.name"},
		{"no handler", `tool.def({ name: "script:y" });`, "spec.handler"},
		{"bad params", `tool.def({ name: "script:z", handler: () => {}, params: 42 });`, "spec.params"},
	}
	for _, tc := range cases {
		err := st.Eval("@def", tc.src)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: expected %q error, got %v", tc.name, tc.want, err)
		}
	}
}

func runToolDefScript(t *testing.T, script string, onOp func(opType string, raw map[string]any) string) (Status, string, []string) {
	t.Helper()
	st := New(2_000_000)
	defer st.Close()
	if err := st.LoadBase(); err != nil {
		t.Fatal(err)
	}
	var ops []string
	status, msg := st.Start("loop", "@tool_def.ts", directive()+script)
	for status == Yielded {
		var raw map[string]any
		if err := json.Unmarshal([]byte(msg), &raw); err != nil {
			t.Fatalf("decode op %q: %v", msg, err)
		}
		opType, _ := raw["type"].(string)
		ops = append(ops, opType)
		resp := onOp(opType, raw)
		status, msg = st.Resume(resp, true)
	}
	return status, msg, ops
}

func TestToolDefFactoryDynamicPerTurnAndSingleInfoCall(t *testing.T) {
	turn := 0
	var sent []string
	script := `
tool.def((info) => {
  if (!info.shell) return null;
  const max = info.shell.max_timeout;
  return {
    name: "shell_exec",
    description: "max=" + max,
    params: { type: "object", properties: { timeout: { type: "number", maximum: max } } },
    handler(args) { return { cap: max, got: args.timeout }; },
  };
});

tool.def((info) => [
  { name: "pair_a", handler: () => ({ who: info.name, a: 1 }) },
  null,
  { name: "pair_b", handler: () => ({ who: info.name, b: 2 }) },
]);

tool.def((info) => (info.model === "free" ? null : { name: "pro_only", handler: () => ({ ok: true }) }));

function loop() {
  for (let i = 0; i < 2; i++) {
    const m = session.inbox();
    const list = tools.list();
    const names = list.map((t) => t.function.name).join(",");
    const shell = list.find((t) => t.function.name === "shell_exec");
    const res = tools.run("shell_exec", { timeout: 99 });
    session.send(names + "|" + shell.function.description + "|" + res.cap);
  }
}
`
	status, msg, ops := runToolDefScript(t, script, func(opType string, raw map[string]any) string {
		switch opType {
		case "inbox":
			turn++
			return `{"id":"m` + string(rune('0'+turn)) + `","type":"user","from":"user:u","text":"hi"}`
		case "agent.info":
			if turn == 1 {
				return `{"name":"coder","model":"free","shell":{"max_timeout":120}}`
			}
			return `{"name":"coder","model":"pro","shell":{"max_timeout":600}}`
		case "tools.declared":
			names, _ := raw["tool_names"].([]any)
			vis := map[string]bool{}
			for _, n := range names {
				if s, ok := n.(string); ok {
					vis[s] = true
				}
			}
			b, _ := json.Marshal(map[string]any{"visible": vis, "overrides": map[string]any{}})
			return string(b)
		case "tools.list":
			return `[]`
		case "send":
			s, _ := raw["text"].(string)
			sent = append(sent, s)
			return `{"ok":true}`
		default:
			t.Fatalf("unexpected op %q", opType)
			return `{}`
		}
	})
	if status != Finished {
		t.Fatalf("status=%v msg=%s", status, msg)
	}
	if len(sent) != 2 {
		t.Fatalf("sent=%v", sent)
	}
	if sent[0] != "shell_exec,pair_a,pair_b|max=120|120" {
		t.Fatalf("turn 1 sent = %q", sent[0])
	}
	if sent[1] != "shell_exec,pair_a,pair_b,pro_only|max=600|600" {
		t.Fatalf("turn 2 sent = %q", sent[1])
	}
	infoCount := 0
	for _, op := range ops {
		if op == "agent.info" {
			infoCount++
		}
	}
	if infoCount != 2 {
		t.Fatalf("expected exactly 1 agent.info op per tools.list() turn (2 total), got %d (%v)", infoCount, ops)
	}
}

func TestToolDefFactoryLazyRunAndStaticZeroInfo(t *testing.T) {
	// 1. tools.run() before tools.list() lazily resolves factories.
	var lazyOut string
	status, msg, _ := runToolDefScript(t, `
tool.def((info) => ({ name: "who", handler: () => ({ model: info.model }) }));
function loop() {
  session.inbox();
  const r = tools.run("who", {});
  session.send(String(r.model));
}
`, func(opType string, raw map[string]any) string {
		switch opType {
		case "inbox":
			return `{"id":"1","type":"user","from":"u","text":"hi"}`
		case "agent.info":
			return `{"name":"a","model":"lazy-model","shell":null}`
		case "tools.declared":
			return `{"visible":{"who":true},"overrides":{}}`
		case "send":
			lazyOut, _ = raw["text"].(string)
			return `{"ok":true}`
		default:
			t.Fatalf("unexpected op %q", opType)
			return `{}`
		}
	})
	if status != Finished || lazyOut != "lazy-model" {
		t.Fatalf("lazy run failed: status=%v msg=%s out=%q", status, msg, lazyOut)
	}

	// 2. Static-only tool.def emits zero agent.info ops.
	_, _, ops := runToolDefScript(t, `
tool.def({ name: "ping", handler: () => ({ ok: true }) });
function loop() {
  session.inbox();
  tools.list();
  tools.run("ping", {});
}
`, func(opType string, _ map[string]any) string {
		switch opType {
		case "inbox":
			return `{"id":"1","type":"user","from":"u","text":"hi"}`
		case "tools.declared":
			return `{"visible":{"ping":true},"overrides":{}}`
		case "tools.list":
			return `[]`
		default:
			t.Fatalf("unexpected op %q", opType)
			return `{}`
		}
	})
	for _, op := range ops {
		if op == "agent.info" {
			t.Fatalf("static-only tool.def should not call agent.info, ops=%v", ops)
		}
	}

	// 3. Invalid factory return throws TypeError("tool.def: ...").
	status, msg, _ = runToolDefScript(t, `
tool.def(() => ({ name: "" }));
function loop() {
  session.inbox();
  tools.list();
}
`, func(opType string, _ map[string]any) string {
		switch opType {
		case "inbox":
			return `{"id":"1","type":"user","from":"u","text":"hi"}`
		case "agent.info":
			return `{"name":"a","model":"m","shell":null}`
		default:
			return `{}`
		}
	})
	if status != Failed || !strings.Contains(msg, "tool.def") {
		t.Fatalf("expected tool.def error for invalid factory return, got status=%v msg=%s", status, msg)
	}
}

func TestStandardTools(t *testing.T) {
	status, msg, _ := runToolDefScript(t, `
tool.use("files",{only:["read","delete"]});
tool.use("files.read",{fixed:{workspace:"app"},defaults:{limit:3}});
tool.use("preset.coding",{exclude:["files.read"]});
tool.use("files.patch",{requireRevision:true});
tool.def(info => tool.builtin("search.web"));
function loop() {
 const list = tools.list();
 const read=list.filter(x=>x.function.name==="files_read");
 if(read.length!==1 || read[0].function.parameters.properties.workspace) throw Error("schema");
 if(!tools.run("files_read",{path:"x"}).ok) throw Error("read");
 if(tools.run("files_read",{workspace:"bad",path:"x"}).ok!==false) throw Error("fixed");
 if(tools.run("files_patch",{workspace:"app",path:"x",edits:[{old_text:"a",new_text:"b"}]}).ok!==false) throw Error("revision");
 if(!tools.run("files_delete",{workspace:"app",path:"x"},{idempotency_key:"d"}).ok) throw Error("delete");
 const spec=tool.builtin("files.read");
 spec.params.properties.path.type="bad";
 if(tool.builtin("files.read").params.properties.path.type!=="string") throw Error("leaked state");
}`, func(kind string, raw map[string]any) string {
		switch kind {
		case "agent.info":
			return "{}"
		case "tools.list":
			return "[]"
		case "tools.declared":
			return `{"visible":{"files_read":true,"files_patch":true,"files_delete":true,"search_web":true}}`
		case "files.read":
			if raw["project"] != "app" || raw["limit"] != float64(3) {
				t.Errorf("wrong read %v", raw)
			}
		case "tools.run":
			if raw["standard_tool"] != true || raw["idempotency_key"] != "d" {
				t.Errorf("wrong delete %v", raw)
			}
		default:
			t.Errorf("unexpected %v", raw)
		}
		return `{"ok":true}`
	})
	if status != Finished {
		t.Fatalf("%v: %s", status, msg)
	}
}

func TestStandardToolGroupsAndIsolation(t *testing.T) {
	st := New(2_000_000)
	defer st.Close()
	if err := st.LoadBase(); err != nil {
		t.Fatal(err)
	}
	if err := st.Eval("@ordinary.ts", `if (Object.keys(tool).join() !== "def") throw Error("unexpected library");`); err != nil {
		t.Fatal(err)
	}
	if err := st.Eval("@helper.ts", `tool.use("shell", {timeout:10, only:["exec"]});`); err != nil {
		t.Fatal(err)
	}
	status, msg := st.Start("loop", "@loop.ts", directive()+`
tool.use("files.scratch", {exclude:["put", "patch"]});
function loop(){
 if (!Object.isFrozen(tool)) throw Error("unsealed namespace");
 const names = tools.list().map(x=>x.function.name);
 if (names.length !== 5 || names.includes("files_scratch_put")) throw Error("bad members");
 const bad = tools.run("shell_exec", {command:"pwd",timeout:0});
 if (bad.ok !== false) throw Error("bad timeout accepted");
 tools.run("shell_exec",{command:"pwd"});
}`)
	calls := 0
	for status == Yielded {
		var op struct {
			Type    string
			Names   []string `json:"tool_names"`
			Timeout int
		}
		if err := json.Unmarshal([]byte(msg), &op); err != nil {
			t.Fatal(err)
		}
		response := "{}"
		switch op.Type {
		case "tools.declared":
			allowed := map[string]bool{}
			for _, name := range op.Names {
				allowed[name] = true
			}
			data, _ := json.Marshal(map[string]any{"visible": allowed})
			response = string(data)
		case "tools.list":
			response = "[]"
		case "shell.run":
			calls++
			if op.Timeout != 10 {
				t.Fatalf("unexpected timeout %s", msg)
			}
		default:
			t.Fatal(msg)
		}
		status, msg = st.Resume(response, true)
	}
	if status != Finished || calls != 1 {
		t.Fatalf("calls=%d %v: %s", calls, status, msg)
	}
}

func TestToolSetAtomicRegistration(t *testing.T) {
	status, msg, _ := runToolDefScript(t, `
tool.use("files.read");
const prior = tool.set([{ name: "prior", handler: () => 11 }]);
const invalid = [
  null, {}, "files.list",
  ["files.list", "bad.preset"],
  ["files.list", "files.list"],
  ["files.list", "files.read"],
  ["files.list", "preset.coding"],
  ["files.list", { name: "prior", handler: () => 42 }],
  ["files.list", { name: "files_list", handler: () => 42 }],
  ["files.list", { name: "partial" }],
  ["files.list", { name: "bad", handler: () => 42, params: [] }],
  ["files.list", { name: " bad ", handler: () => 42 }],
  ["files.list", () => { throw Error("factory executed"); }],
];
for (const items of invalid) {
  let rejected = false;
  try { tool.set(items); } catch (e) {
    if (e.message === "factory executed") throw e;
    rejected = true;
  }
  if (!rejected) throw Error("invalid set accepted");
}
let badDef = false;
try { tool.def([]); } catch (_) { badDef = true; }
if (!badDef) throw Error("tool.def array unexpectedly accepted");
const empty = tool.set([]);
if (empty.length || !Object.isFrozen(empty)) throw Error("bad empty set");
const set = tool.set(["preset.research", "files.list"]);
if (!Object.isFrozen(set) || set.join(",") !== "search_engines,search_web,browser_open,browser_goto,browser_content,browser_close,files_list") {
  throw Error("bad names or order " + set.join(","));
}
function loop() {
  const names = tools.list().map(x => x.function.name);
  if (names.join(",") !== ["files_read", ...prior, ...set].join(",")) throw Error("partial registration");
  if (tools.run(prior[0]) !== 11) throw Error("overwrote existing handler");
}`, func(kind string, raw map[string]any) string {
		switch kind {
		case "tools.list":
			return "[]"
		case "tools.declared":
			visible := map[string]bool{}
			for _, name := range raw["tool_names"].([]any) {
				visible[name.(string)] = true
			}
			b, _ := json.Marshal(map[string]any{"visible": visible})
			return string(b)
		default:
			t.Fatalf("unexpected op %q", kind)
			return ""
		}
	})
	if status != Finished {
		t.Fatalf("%v: %s", status, msg)
	}
}

func TestStandardShellPrompts(t *testing.T) {
	const script = `
tool.use("shell");
function loop() {
  const listed = () => Object.fromEntries(tools.list().map(t => [t.function.name, t.function]));
  const disabled = listed();
  const live = listed();
  for (const name of ["shell_exec", "shell_start"]) {
    const d = disabled[name];
    const f = live[name];
    if (!d.description.includes("offline") || !d.parameters.properties.packages.description.includes("Omit this field")) throw Error("disabled " + name);
    if (!f.description.includes("first call") || !f.description.includes("Alpine") || f.description.includes("offline")) throw Error("stale " + name);
    if (f.parameters.required.join() !== "command" || !f.parameters.properties.packages.description.includes('["curl","jq"]')) throw Error("bad packages " + name);
  }
  if (live.shell_packages.description.includes("Alpine")) throw Error("unrelated tool");
  tool.def({name:"shell_exec", description:"custom", handler: () => 0});
  const custom = listed();
  if (custom.shell_exec.description !== "custom" || custom.shell_start.description !== "override") throw Error("overwrote custom descriptions");
  tools.run("shell_start", {command:"curl -fsS URL | jq .", packages:["curl","jq"]});
}`
	declarations, started := 0, false
	status, msg, _ := runToolDefScript(t, script, func(op string, raw map[string]any) string {
		switch op {
		case "tools.declared":
			declarations++
			switch declarations {
			case 1:
				return `{"visible":{"shell_exec":true,"shell_start":true},"shell":{"summary":"offline","packages_disabled":true}}`
			case 2:
				return `{"visible":{"shell_exec":true,"shell_start":true,"shell_packages":true},"shell":{"summary":"Alpine"}}`
			default:
				return `{"visible":{"shell_exec":true,"shell_start":true},"shell":{"summary":"Alpine"},"overrides":{"shell_start":{"description":"override"}}}`
			}
		case "tools.list":
			return "[]"
		case "shell.start":
			packages, _ := json.Marshal(raw["packages"])
			if string(packages) != `["curl","jq"]` {
				t.Fatalf("lost job packages: %s", packages)
			}
			started = true
			return `{"id":"test"}`
		default:
			t.Fatalf("unexpected host call %s", op)
			return ""
		}
	})
	if status != Finished || !started {
		t.Fatalf("status=%v msg=%s", status, msg)
	}
}
