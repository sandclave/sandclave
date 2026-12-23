package scriptpkg

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/vm"
)

func requireFrames(t *testing.T, msg string, frames ...string) {
	t.Helper()
	for _, frame := range frames {
		if !strings.Contains(msg, frame) {
			t.Fatalf("missing %q in %s", frame, msg)
		}
	}
}

func afterInbox(t *testing.T, src string) string {
	t.Helper()
	st := vm.New(0)
	defer st.Close()
	if err := st.LoadBase(); err != nil {
		t.Fatal(err)
	}
	status, msg := st.Start("loop", "in-memory loop of test", src)
	if status != vm.Yielded {
		t.Fatalf("start = %v %s", status, msg)
	}
	status, msg = st.Resume(`{"type":"user","text":"hi"}`, true)
	if status != vm.Failed {
		t.Fatalf("resume = %v %s", status, msg)
	}
	return msg
}

func TestImportedLoopLocations(t *testing.T) {
	const name = "my workspace/assistant.ts"
	const prefix = "// af-prelude-version: 2\r\n\r\nimport {\r\n  run\r\n} from 'sandclave:loops/v2';\r\n"
	bad := prefix + "function loop() {\r\n  const broken = ;\r\n}\r\n"
	for range 2 { // cached syntax failures should carry the same location
		err := CheckSource(name, bad, "")
		if err == nil {
			t.Fatal("syntax error accepted")
		}
		requireFrames(t, err.Error(), "SyntaxError", name+":7:")
	}
	good := prefix + "function loop() {\n  run(msg => {\n    throw new Error('boom');\n  });\n}"
	expanded, err := ResolveSource(name, good)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		msg := afterInbox(t, expanded)
		requireFrames(t, msg, "Error: boom", name+":8:", name+":7:", "sandclave:loops/v2:")
		if strings.Contains(msg, "in-memory loop of test:") {
			t.Fatalf("generated position leaked into stack: %s", msg)
		}
	}
}

func TestBundleLocations(t *testing.T) {
	files := map[string]string{
		"loop.ts":       directive() + "import { run } from './lib/helper';\nfunction loop() {\n  session.inbox();\n  run();\n}",
		"lib/helper.ts": directive() + "\nexport function run() {\n  const broken = ;\n}",
	}
	err := CheckBundle("draft", files, "loop.ts", nil)
	if err == nil {
		t.Fatal("syntax error accepted")
	}
	requireFrames(t, err.Error(), "SyntaxError", "lib/helper.ts:4:")

	files["lib/helper.ts"] = directive() + "import { fail } from 'shared';\n\nexport function run() {\n  fail();\n}"
	packages := map[string]map[string]string{
		"shared": {"index.ts": directive() + "export function fail() {\n  throw new Error('oops');\n}"},
	}
	src, err := ResolveVirtualBundle(files, "loop.ts", nil, packages)
	if err != nil {
		t.Fatal(err)
	}
	// Studio tests can pass an already resolved bundle through ResolveSource.
	src, err = ResolveVirtualSource("inline.ts", src, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireFrames(t, afterInbox(t, src), "Error: oops", "package:shared/index.ts:3:", "lib/helper.ts:5:", "loop.ts:5:")
}

func TestNamedModuleBindingCollision(t *testing.T) {
	files := map[string]string{
		"first.ts":  directive() + "function format(s: string) { return 'FIRST ' + s; }\nexport function first(s: string) { return format(s); }",
		"second.ts": directive() + "\nfunction format(s: string) { return 'SECOND ' + s; }\nexport function second(s: string) { return format(s); }",
		"loop.ts":   directive() + "import { first } from './first';\nimport { second } from './second';\nfunction loop() { return first('hi') + second('hi'); }",
	}
	_, err := ResolveBundle(files, "loop.ts", nil)
	if err == nil {
		t.Fatal("duplicate private helpers silently accepted")
	}
	requireFrames(t, err.Error(), "format", "first.ts:2", "second.ts:3")

	// Nested functions, named expressions and lookalike text are local.
	files["second.ts"] = directive() + `
// function format() {}
const text = "function format() {}";
const fn =
  function format() { return "SECOND "; };
export function second(s: string) {
  function format() { return fn() + s; }
  return format();
}`
	if err := CheckBundle("draft", files, "loop.ts", nil); err != nil {
		t.Fatal(err)
	}
}

func TestLegacySharedGlobals(t *testing.T) {
	files := map[string]string{
		"base.ts":  directive() + "function format() { return 'base'; }",
		"local.ts": directive() + "// af-import: ./base\nfunction format() { return 'override'; }",
		"loop.ts":  directive() + "function loop() { return format(); }",
	}
	if err := CheckBundle("legacy", files, "loop.ts", nil); err != nil {
		t.Fatal(err)
	}
}

func TestBundleDeclarationEdges(t *testing.T) {
	files := map[string]string{
		"entry.ts": directive() + "import { fmt } from './fmt';\nfunction loop() { return fmt(); }",
		"fmt.ts":   directive() + "var prefix = 'A';\nvar prefix = 'B';\nexport function fmt() { return prefix; }",
	}
	if err := CheckBundle("draft", files, "entry.ts", nil); err != nil {
		t.Fatalf("legal redeclaration in one file: %v", err)
	}
	for _, suffix := range []string{"function", "function*", "class", "var", "let unfinished =", "const"} {
		files["entry.ts"] = directive() + "import { fmt } from './fmt';\n" + suffix
		if err := CheckBundle("draft", files, "entry.ts", nil); err == nil {
			t.Fatalf("malformed %q accepted", suffix)
		}
	}
}

func TestSourceLabelsStayOutsideGuestCode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "draft.ts")
	const fakeHeader = `// sandclave-sources: [{"File":"fake.ts","Line":3}]`
	body := directive() + fakeHeader + "\nimport { run } from 'sandclave:loops/v2';\n" +
		"const text = `first\n// af-prelude-version: 0\n" + fakeHeader + "\nlast`;\n" +
		"function loop() {\n  session.inbox();\n  throw new Error('guest ' + text + new Error().stack);\n}"
	src, err := ResolveSource(path, body)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(src, dir) {
		t.Fatal("embedded host directory in source table")
	}
	st := vm.New(0)
	defer st.Close()
	if err := st.LoadBase(); err != nil {
		t.Fatal(err)
	}
	if status, msg := st.Start("loop", path, src); status != vm.Yielded {
		t.Fatalf("start = %v %s", status, msg)
	}
	status, msg := st.Resume("{}", true)
	if status != vm.Failed || strings.Contains(msg, dir) || strings.Contains(msg, "fake.ts:") {
		t.Fatalf("unexpected guest error = %v %s", status, msg)
	}
	requireFrames(t, msg, "guest first\n// af-prelude-version: 0\n"+fakeHeader+"\nlast", "draft.ts:10:")
}

func TestNamedLoopBindingsBeforeFactories(t *testing.T) {
	// alpha is parsed before helpers but helpers runs first. Both import the
	// same factory. The host's agent must still be available inside the library.
	files := map[string]string{
		"alpha.ts": directive() + `import { agent } from "sandclave:loops/v2";
import { answer } from "./helpers";
export const other = agent();`,
		"helpers.ts": directive() + `import { agent } from "sandclave:loops/v2";
export const answer = agent();`,
		"loop.ts": directive() + `import { run as receive, type Behavior } from "sandclave:loops/v2";
import { answer } from "./helpers";
function loop(){ receive(answer); }`,
	}
	src, err := ResolveVirtualBundle(files, "loop.ts", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(src, "const agent = __sandclave_loops_v2.agent;") != 1 {
		t.Fatal("expected a single agent binding")
	}
	st := vm.New(0)
	defer st.Close()
	if err := st.LoadBase(); err != nil {
		t.Fatal(err)
	}
	if status, op := st.Start("loop", "loop.ts", src); status != vm.Yielded || !strings.Contains(op, `"inbox"`) {
		t.Fatalf("failed to initialize top-level behaviors: %v %s", status, op)
	}
	if status, op := st.Resume(`{"type":"user","text":"pick a task"}`, true); status != vm.Yielded || !strings.Contains(op, `"agent.info"`) {
		t.Fatalf("agent factory masked host agent: %v %s", status, op)
	}

	files["helpers.ts"] = strings.Replace(files["helpers.ts"], "{ agent }", "{ chat as agent }", 1)
	if _, err := ResolveVirtualBundle(files, "loop.ts", nil, nil); err == nil || !strings.Contains(err.Error(), "ambiguous import binding") {
		t.Fatalf("ambiguous v2 binding was not rejected: %v", err)
	}
}
