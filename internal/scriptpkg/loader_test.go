package scriptpkg

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/vm"
)

func directive() string { return fmt.Sprintf("// af-prelude-version: %d\n", vm.PreludeVersion) }

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func withTestBuiltins(t *testing.T) map[string]string {
	t.Helper()
	prevSources := builtinSources
	prevOrder := supportOrder
	srcs := map[string]string{
		"alpha": directive() + "var ALPHA = 1;\n",
		"beta":  directive() + "var BETA = 2;\n",
		"route": directive() + "function loop() {}\n",
	}
	SetBuiltins(srcs, []string{"alpha", "beta"})
	t.Cleanup(func() {
		SetBuiltins(prevSources, prevOrder)
		SetPluginDir("")
		SetPackages(nil)
	})
	return srcs
}

func TestPluginDirShadowsRegisteredBuiltin(t *testing.T) {
	srcs := withTestBuiltins(t)
	dir := t.TempDir()
	shadowSrc := directive() + "var BETA = 99;\n"
	writeFile(t, filepath.Join(dir, "beta.ts"), shadowSrc)
	SetPluginDir(dir)

	src, watch, err := Resolve("plugin:beta")
	if err != nil {
		t.Fatal(err)
	}
	if src != shadowSrc || watch != filepath.Join(dir, "beta.ts") {
		t.Fatalf("got (%q, %q), want shadow", src, watch)
	}

	chunks, err := SupportChunks()
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 2 || chunks[0] != srcs["alpha"] || chunks[1] != shadowSrc {
		t.Fatalf("unexpected support chunks: %#v", chunks)
	}

	paths := SupportChunkPaths()
	if len(paths) != 1 || paths["beta"] != filepath.Join(dir, "beta.ts") {
		t.Fatalf("unexpected shadow paths: %v", paths)
	}

	// Unshadowed builtin falls back to registered source, unwatched.
	src, watch, err = Resolve("plugin:alpha")
	if err != nil {
		t.Fatal(err)
	}
	if src != srcs["alpha"] || watch != "" {
		t.Fatalf("unshadowed builtin got (%q, %q)", src, watch)
	}
}

func TestPluginDirSupportsJSFallbackShadow(t *testing.T) {
	withTestBuiltins(t)
	dir := t.TempDir()
	shadowSrc := directive() + "var BETA = 77;\n"
	writeFile(t, filepath.Join(dir, "beta.js"), shadowSrc)
	SetPluginDir(dir)

	src, watch, err := Resolve("plugin:beta")
	if err != nil {
		t.Fatal(err)
	}
	if src != shadowSrc || watch != filepath.Join(dir, "beta.js") {
		t.Fatalf("got (%q, %q), want .js shadow", src, watch)
	}
}

func TestUnknownPluginRejected(t *testing.T) {
	withTestBuiltins(t)
	if _, _, err := Resolve("plugin:nope"); err == nil || !strings.Contains(err.Error(), "unknown plugin") {
		t.Fatalf("expected unknown plugin error, got %v", err)
	}
}

func TestVersionGateRefusesEveryRoute(t *testing.T) {
	withTestBuiltins(t)
	stale := "// af-prelude-version: 0\nfunction loop() {}\n"
	undeclared := "function loop() {}\n"

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "loop.ts"), stale)
	members := filepath.Join(dir, "members")
	writeFile(t, filepath.Join(members, "10-main.ts"), directive()+"function loop() {}\n")
	writeFile(t, filepath.Join(members, "20-tools.ts"), stale)
	writeFile(t, filepath.Join(dir, "undeclared.ts"), undeclared)

	shadows := t.TempDir()
	writeFile(t, filepath.Join(shadows, "beta.ts"), stale)
	SetPluginDir(shadows)

	for _, c := range []struct {
		name   string
		ref    string
		wantIn []string
	}{
		{"shadowed builtin", "plugin:beta", []string{filepath.Join(shadows, "beta.ts")}},
		{"single file", filepath.Join(dir, "loop.ts"), []string{filepath.Join(dir, "loop.ts")}},
		{"directory loop", members, []string{filepath.Join(members, "20-tools.ts")}},
		{"no declaration", filepath.Join(dir, "undeclared.ts"), []string{filepath.Join(dir, "undeclared.ts"), "af-prelude-version"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			src, _, err := Resolve(c.ref)
			if err == nil || !errors.Is(err, vm.ErrPreludeVersion) || src != "" {
				t.Fatalf("Resolve(%s) = (%q, %v); want ErrPreludeVersion", c.ref, src, err)
			}
			for _, want := range c.wantIn {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("err %v missing %q", err, want)
				}
			}
		})
	}

	if chunks, err := SupportChunks(); err == nil || !errors.Is(err, vm.ErrPreludeVersion) || chunks != nil {
		t.Fatalf("SupportChunks() = (%v, %v); want ErrPreludeVersion", chunks, err)
	}
}

func TestPackageImportAndCycleDetection(t *testing.T) {
	withTestBuiltins(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a", "a.ts"), directive()+"// af-import: b\nvar A = B + 1;\n")
	writeFile(t, filepath.Join(dir, "b", "b.ts"), directive()+"var B = 41;\n")
	writeFile(t, filepath.Join(dir, "main.ts"), directive()+"// af-import: a\nfunction loop() { return A; }\n")

	SetPackages(map[string]string{
		"a": filepath.Join(dir, "a"),
		"b": filepath.Join(dir, "b"),
	})
	src, watch, err := Resolve(filepath.Join(dir, "main.ts"))
	if err != nil {
		t.Fatal(err)
	}
	if watch != filepath.Join(dir, "main.ts") {
		t.Fatalf("watch = %q", watch)
	}
	if !strings.Contains(src, "var B = 41") || !strings.Contains(src, "var A = B + 1") {
		t.Fatalf("expanded source missing package bodies:\n%s", src)
	}
	if strings.Count(src, "af-prelude-version") != 1 {
		t.Fatalf("expected stripped duplicate directives, got:\n%s", src)
	}

	// Cycle detection.
	writeFile(t, filepath.Join(dir, "b", "b.ts"), directive()+"// af-import: a\nvar B = 1;\n")
	if _, _, err := Resolve(filepath.Join(dir, "main.ts")); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle error, got %v", err)
	}
}

func TestVirtualPackageImportsAndIsolation(t *testing.T) {
	withTestBuiltins(t)
	hostDir := t.TempDir()
	writeFile(t, filepath.Join(hostDir, "hostonly", "index.ts"), directive()+"var HOST = 1;\n")
	SetPackages(map[string]string{"hostonly": filepath.Join(hostDir, "hostonly")})

	pkgs := map[string]map[string]string{
		"b": {"helper.ts": directive() + "var B = 7;\n"},
		"a": {"index.ts": directive() + "// af-import: b\nvar A = B + 1;\n"},
	}

	// Valid virtual expansion strips inner prelude directive and compiles cleanly.
	loopSrc := directive() + "// af-import: a\nfunction loop() { return A; }\n"
	expanded, err := ResolveVirtualSource("bot.ts", loopSrc, pkgs)
	if err != nil {
		t.Fatalf("ResolveVirtualSource: %v", err)
	}
	if !strings.Contains(expanded, "var B = 7") || !strings.Contains(expanded, "var A = B + 1") {
		t.Fatalf("expanded virtual source missing bodies:\n%s", expanded)
	}
	if err := CheckVirtualSource("bot.ts", loopSrc, pkgs); err != nil {
		t.Fatalf("CheckVirtualSource: %v", err)
	}

	// Virtual cells must NOT import host disk packages.
	if _, err := ResolveVirtualSource("bot.ts", directive()+"// af-import: hostonly\n", pkgs); err == nil {
		t.Fatal("expected host package import inside virtual source to fail")
	}

	// Cycle detection during virtual package file edit.
	if err := CheckVirtualPackageFile("b", "helper.ts", directive()+"// af-import: a\nvar B = 1;\n", pkgs); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected virtual import cycle error, got %v", err)
	}
}

func TestMultiFileBundleSubdirsManifestAndRelativeImports(t *testing.T) {
	withTestBuiltins(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "manifest.yaml"), "entry: main.ts\nfiles:\n  - lib/math.ts\n")
	writeFile(t, filepath.Join(dir, "lib", "math.ts"), directive()+"export function add(a: number, b: number): number { return a + b; }\n")
	writeFile(t, filepath.Join(dir, "sub", "worker.ts"), directive()+"import { add as sum } from '../lib/math';\nexport function runWorker(): number { return sum(2, 3); }\n")
	writeFile(t, filepath.Join(dir, "main.ts"), directive()+"// af-import: ./sub/worker\nimport { add } from './lib/math';\nfunction loop() { return add(runWorker(), 1); }\n")

	files, entry, order, err := ReadLoopDir(dir)
	if err != nil {
		t.Fatalf("ReadLoopDir: %v", err)
	}
	if entry != "main.ts" || len(order) != 1 || order[0] != "lib/math.ts" || len(files) != 3 {
		t.Fatalf("unexpected ReadLoopDir result: entry=%q order=%v files=%d", entry, order, len(files))
	}

	src, watch, err := Resolve(dir)
	if err != nil {
		t.Fatalf("Resolve(dir): %v", err)
	}
	if watch != dir {
		t.Fatalf("watch = %q, want %q", watch, dir)
	}
	// Diamond import of lib/math.ts should only appear once.
	if strings.Count(src, "function add(") != 1 {
		t.Fatalf("expected diamond-deduped add(), got:\n%s", src)
	}
	if !strings.Contains(src, "const sum = add;") {
		t.Fatalf("expected alias rewrite `const sum = add;`, got:\n%s", src)
	}
	if strings.Index(src, "function add(") > strings.Index(src, "function runWorker(") ||
		strings.Index(src, "function runWorker(") > strings.Index(src, "function loop(") {
		t.Fatalf("unexpected topological order:\n%s", src)
	}
	if err := CheckBundle("bundle", files, entry, order); err != nil {
		t.Fatalf("CheckBundle: %v", err)
	}
}

func TestMultiFileBundleCycleAndVirtualBundle(t *testing.T) {
	withTestBuiltins(t)
	cycleFiles := map[string]string{
		"a.ts": directive() + "import { bVal } from './b';\nconst aVal = bVal + 1;\n",
		"b.ts": directive() + "// af-import: ./a\nconst bVal = 1;\n",
	}
	if _, err := ResolveBundle(cycleFiles, "a.ts", nil); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle error, got %v", err)
	}

	pkgs := map[string]map[string]string{
		"shared": {
			"README.md":     "# shared helpers\n",
			"manifest.yaml": fmt.Sprintf("prelude_api: %d\nfiles:\n  - a.ts\n  - b.ts\n", vm.PreludeVersion),
			"b.ts":          directive() + "export const ANSWER = BASE + 1;\n",
			"a.ts":          directive() + "export const BASE = 41;\n",
		},
	}
	vfiles := map[string]string{
		"lib/helper.ts": directive() + "// af-import: shared\nexport function getAns() { return ANSWER; }\n",
		"loop.ts":       directive() + "import { getAns } from './lib/helper';\nfunction loop() { return getAns(); }\n",
	}
	if err := CheckVirtualBundle("vbundle", vfiles, "loop.ts", nil, pkgs); err != nil {
		t.Fatalf("CheckVirtualBundle: %v", err)
	}
	if _, err := ValidateRelativeScriptPath("../escape.ts"); err == nil {
		t.Fatal("expected escape path error")
	}
}

func TestMultilineESImportsAndPackageBundleChecks(t *testing.T) {
	withTestBuiltins(t)
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "pkg", "base.ts"), directive()+"export function baseFn(x: number): number { return x + 1 }\n")
	writeFile(t, filepath.Join(dir, "pkg", "extra.ts"), directive()+"import { baseFn as b } from './base'\nexport function extraFn(x: number): number { return b(x) * 2 }\n")
	SetPackages(map[string]string{
		"pkg": filepath.Join(dir, "pkg"),
	})

	// 1. Multi-line ES import with type-only specifier, comment, and alias in bundle.
	bundle := map[string]string{
		"lib/helpers.ts": directive() + "export type Num = number\nexport function helper(n: number): number { return n + 10 }\n",
		"loop.ts": directive() + `import {
  type Num,
  // alias import
  helper as h,
} from './lib/helpers'
function loop(): Num { return h(1) }
`,
	}
	expanded, err := ResolveBundle(bundle, "loop.ts", nil)
	if err != nil {
		t.Fatalf("ResolveBundle multiline: %v", err)
	}
	if !strings.Contains(expanded, "const h = helper;") {
		t.Fatalf("expected multiline alias rewrite, got:\n%s", expanded)
	}
	if err := CheckBundle("multiline", bundle, "loop.ts", nil); err != nil {
		t.Fatalf("CheckBundle multiline: %v", err)
	}

	// 2. Single-file loop using ES import of a host package.
	single := directive() + "import { extraFn as runExtra } from 'pkg'\nfunction loop() { return runExtra(3) }\n"
	resolvedSingle, err := ResolveSource("single.ts", single)
	if err != nil {
		t.Fatalf("ResolveSource ES package import: %v", err)
	}
	if !strings.Contains(resolvedSingle, "function extraFn(") || !strings.Contains(resolvedSingle, "const runExtra = extraFn;") {
		t.Fatalf("unexpected ResolveSource output:\n%s", resolvedSingle)
	}
	if err := CheckSource("single.ts", single, ""); err != nil {
		t.Fatalf("CheckSource ES package import: %v", err)
	}

	// 3. CheckPackageFile validates relative sibling ES imports inside a package.
	if err := CheckPackageFile("pkg", "extra.ts", directive()+"import { baseFn as b } from './base'\nexport function extraFn(x: number): number { return b(x) * 3 }\n"); err != nil {
		t.Fatalf("CheckPackageFile sibling import: %v", err)
	}

	// 4. Virtual single-file & virtual package file checks with ES imports.
	vPkgs := map[string]map[string]string{
		"shared": {
			"base.ts":  directive() + "export function vBase(x: number): number { return x + 5 }\n",
			"index.ts": directive() + "import { vBase } from './base'\nexport function vWrap(x: number): number { return vBase(x) }\n",
		},
	}
	if err := CheckVirtualSource("vloop.ts", directive()+"import { vWrap } from 'shared'\nfunction loop() { return vWrap(1) }\n", vPkgs); err != nil {
		t.Fatalf("CheckVirtualSource ES package import: %v", err)
	}
	if err := CheckVirtualPackageFile("shared", "index.ts", directive()+"import { vBase as vb } from './base'\nexport function vWrap(x: number): number { return vb(x) }\n", vPkgs); err != nil {
		t.Fatalf("CheckVirtualPackageFile sibling import: %v", err)
	}
}

func TestInferEntryFileNumberedDirectory(t *testing.T) {
	withTestBuiltins(t)
	dir := t.TempDir()
	// 00_types.ts mentions `function loop()` in a comment; 90_loop.ts actually defines it.
	writeFile(t, filepath.Join(dir, "00_types.ts"), directive()+"// Shared types used by function loop()\ninterface Msg { text: string }\n")
	writeFile(t, filepath.Join(dir, "10_config.ts"), directive()+"const PREFIX = 'ok:'\n")
	writeFile(t, filepath.Join(dir, "90_loop.ts"), directive()+"function loop() { return PREFIX }\n")

	files, entry, order, err := ReadLoopDir(dir)
	if err != nil {
		t.Fatalf("ReadLoopDir: %v", err)
	}
	if entry != "90_loop.ts" {
		t.Fatalf("ReadLoopDir entry = %q, want %q", entry, "90_loop.ts")
	}

	resolved, err := ResolveBundle(files, "", order)
	if err != nil {
		t.Fatalf("ResolveBundle: %v", err)
	}
	idx00 := strings.Index(resolved, "interface Msg")
	idx10 := strings.Index(resolved, "const PREFIX")
	idx90 := strings.Index(resolved, "function loop() { return PREFIX }")
	if idx00 < 0 || idx10 < 0 || idx90 < 0 || !(idx00 < idx10 && idx10 < idx90) {
		t.Fatalf("expected 00_types.ts -> 10_config.ts -> 90_loop.ts order, got:\n%s", resolved)
	}

	// Explicit manifest.yaml entry still overrides inference.
	writeFile(t, filepath.Join(dir, "manifest.yaml"), "entry: 10_config.ts\n")
	_, explicitEntry, _, err := ReadLoopDir(dir)
	if err != nil {
		t.Fatalf("ReadLoopDir with manifest: %v", err)
	}
	if explicitEntry != "10_config.ts" {
		t.Fatalf("explicit manifest entry = %q, want %q", explicitEntry, "10_config.ts")
	}
}

func TestTypeOnlyAliasAndNamespaceImports(t *testing.T) {
	withTestBuiltins(t)
	bundle := map[string]string{
		"lib/types.ts": directive() + "export interface Foo { a: number }\nexport function helper(x: number): number { return x + 1 }\n",
		"loop.ts": directive() + `import type { Foo as OnlyType } from './lib/types'
import { type Foo as Bar, helper as h } from './lib/types'
import type * as NS from './lib/types'
function loop(): number {
  const _a: OnlyType | Bar | NS.Foo = { a: 1 }
  return h(_a.a)
}
`,
	}
	resolved, err := ResolveBundle(bundle, "loop.ts", nil)
	if err != nil {
		t.Fatalf("ResolveBundle type-only alias: %v", err)
	}
	if strings.Contains(resolved, "const Bar = Foo") {
		t.Fatalf("type-only alias should not emit runtime binding, got:\n%s", resolved)
	}
	if !strings.Contains(resolved, "const h = helper;") {
		t.Fatalf("expected runtime alias const h = helper, got:\n%s", resolved)
	}
	if err := CheckBundle("type-alias", bundle, "loop.ts", nil); err != nil {
		t.Fatalf("CheckBundle type-alias: %v", err)
	}

	// Value namespace import must still be rejected clearly.
	bad := map[string]string{
		"lib/types.ts": directive() + "export function helper(): void {}\n",
		"loop.ts":      directive() + "import * as NS from './lib/types'\nfunction loop() { NS.helper() }\n",
	}
	if _, err := ResolveBundle(bad, "loop.ts", nil); err == nil || !strings.Contains(err.Error(), "namespace import") {
		t.Fatalf("expected namespace import error, got %v", err)
	}
}
