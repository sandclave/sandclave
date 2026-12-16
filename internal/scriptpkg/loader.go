// Package scriptpkg resolves, version-gates, and expands script source chunks for
// Sandclave: single files, multi-file loop directories, named packages
// ("package:<name>" and "// af-import: <name>"), and registered embedded
// builtins ("plugin:<name>", shadowable via plugins.dir).
//
// This package holds no embedded script of its own; the runtime's default
// embedded chunks live in internal/builtins and register themselves via
// SetBuiltins. That keeps core Go packages (session, supervisor, reload,
// looptest) decoupled from shipped script scripts.
//
// Every chunk this package hands out — embedded, shadowed, or read from a
// path — has passed the prelude version gate (vm.CheckChunkVersion): it
// declares the prelude API version it targets and that version is the one this
// core provides. Resolve returns a refusal instead of source for a chunk that
// does not, and SupportChunks returns one too, which is what stops a core
// upgrade from silently loading script written against a different API.
package scriptpkg

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/vm"
)

var (
	mu             sync.RWMutex
	builtinSources map[string]string
	supportOrder   []string
)

// SetBuiltins registers the embedded core-contract script chunks and the ordered
// subset loaded into every session before its loop (support chunks).
// Safe for boot-time and concurrent test/runtime inspection.
func SetBuiltins(sources map[string]string, order []string) {
	mu.Lock()
	defer mu.Unlock()
	if sources == nil {
		builtinSources = nil
	} else {
		cp := make(map[string]string, len(sources))
		for k, v := range sources {
			cp[k] = v
		}
		builtinSources = cp
	}
	if order == nil {
		supportOrder = nil
	} else {
		supportOrder = append([]string(nil), order...)
	}
}

// Names returns the registered builtin plugin names as config spells them —
// "plugin:per_chat", not "per_chat".
//
// The "plugin:" prefix marks this vocabulary alone. Returning the config
// spelling lets a caller compare a configured value against this list directly
// and say which vocabulary it belongs to.
func Names() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(builtinSources))
	for n := range builtinSources {
		out = append(out, "plugin:"+n)
	}
	sort.Strings(out)
	return out
}

// BuiltinNames returns the raw sorted names of all registered builtins
// (without the "plugin:" prefix).
func BuiltinNames() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(builtinSources))
	for n := range builtinSources {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// SupportOrder returns the ordered names of registered support chunks.
func SupportOrder() []string {
	mu.RLock()
	defer mu.RUnlock()
	return append([]string(nil), supportOrder...)
}

// BuiltinSource returns the embedded script source for a registered builtin name.
func BuiltinSource(name string) (string, bool) {
	mu.RLock()
	defer mu.RUnlock()
	src, ok := builtinSources[name]
	return src, ok
}

// pluginDir is the deployment's plugins.dir, set at boot via SetPluginDir or
// updated when Studio enables plugin overrides.
var pluginDir string

// SetPluginDir points the loader at the deployment's plugins dir.
func SetPluginDir(dir string) {
	mu.Lock()
	defer mu.Unlock()
	pluginDir = dir
}

// PluginDir returns the active plugins.dir path.
func PluginDir() string {
	mu.RLock()
	defer mu.RUnlock()
	return pluginDir
}

// packages maps a deployment package name to its directory (config packages:).
// A loop imports one with "// af-import: <name>" or refers to it directly as
// "package:<name>". The package's files are version-gated and concatenated
// before the importing chunk, so a package is shared source, not a runtime
// module: it defines tables/functions the importing loop uses.
var packages map[string]string

// SetPackages installs the deployment's package map.
func SetPackages(m map[string]string) {
	mu.Lock()
	defer mu.Unlock()
	if m == nil {
		packages = nil
		return
	}
	cp := make(map[string]string, len(m))
	for k, v := range m {
		cp[k] = v
	}
	packages = cp
}

// Packages returns a copy of the registered package directories keyed by name.
func Packages() map[string]string {
	mu.RLock()
	defer mu.RUnlock()
	out := make(map[string]string, len(packages))
	for k, v := range packages {
		out[k] = v
	}
	return out
}

// PackagePaths returns the directories the reload watcher should poll. A
// package edit changes every loop that imports it.
func PackagePaths() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(packages))
	for _, dir := range packages {
		out = append(out, dir)
	}
	sort.Strings(out)
	return out
}

// packageManifest is optional; a package without one loads its *.ts/*.js files
// in lexical order. prelude_api pins the package to this core's prelude API.
type packageManifest struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	Version     string   `yaml:"version"`
	PreludeAPI  int      `yaml:"prelude_api"`
	Files       []string `yaml:"files"`
}

func isScriptFile(name string) bool {
	if strings.HasSuffix(name, ".d.ts") {
		return false
	}
	return strings.HasSuffix(name, ".ts") || strings.HasSuffix(name, ".js")
}

// packageSource loads one package, recursively expanding its own imports.
// Caller must hold mu.RLock.
func packageSourceLocked(name string, stack []string) (string, string, error) {
	dir, ok := packages[name]
	if !ok {
		return "", "", fmt.Errorf("unknown package %q (declare it under packages:)", name)
	}
	for _, s := range stack {
		if s == name {
			return "", "", fmt.Errorf("package import cycle: %s -> %s", strings.Join(stack, " -> "), name)
		}
	}
	if dir == "" {
		return "", "", fmt.Errorf("package %q has no directory", name)
	}
	files := []string{}
	manifestPath := filepath.Join(dir, "manifest.yaml")
	if b, err := os.ReadFile(manifestPath); err == nil {
		var m packageManifest
		if err := yaml.Unmarshal(b, &m); err != nil {
			return "", "", fmt.Errorf("package %q: manifest: %w", name, err)
		}
		if m.PreludeAPI != 0 && m.PreludeAPI != vm.PreludeVersion {
			return "", "", fmt.Errorf("package %q: manifest prelude_api %d, this core provides %d", name, m.PreludeAPI, vm.PreludeVersion)
		}
		files = append(files, m.Files...)
	} else if !os.IsNotExist(err) {
		return "", "", fmt.Errorf("package %q: manifest: %w", name, err)
	}
	if len(files) == 0 {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return "", "", fmt.Errorf("package %q: %w", name, err)
		}
		for _, e := range entries {
			if !e.IsDir() && isScriptFile(e.Name()) {
				files = append(files, e.Name())
			}
		}
		sort.Strings(files)
	}
	if len(files) == 0 {
		return "", "", fmt.Errorf("package %q: no .ts or .js files", name)
	}
	var parts []string
	for _, f := range files {
		p := f
		if !filepath.IsAbs(p) {
			p = filepath.Join(dir, p)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return "", "", fmt.Errorf("package %q: read %s: %w", name, p, err)
		}
		if err := vm.CheckChunkVersion(p, string(b)); err != nil {
			return "", "", err
		}
		expanded, err := expandImportsLocked(string(b), append(stack, name))
		if err != nil {
			return "", "", fmt.Errorf("package %q: %w", name, err)
		}
		parts = append(parts, expanded)
	}
	return strings.Join(parts, "\n"), dir, nil
}

// expandImportsLocked replaces "// af-import: <name>" lines with the package's
// source. Caller must hold mu.RLock.
func expandImportsLocked(src string, stack []string) (string, error) {
	lines := strings.Split(src, "\n")
	out := make([]string, 0, len(lines)+8)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(trimmed, "// af-import:"); ok {
			name := strings.TrimSpace(rest)
			if name == "" {
				return "", fmt.Errorf("af-import: missing package name")
			}
			body, _, err := packageSourceLocked(name, stack)
			if err != nil {
				return "", err
			}
			// The package was version-gated on its own file. Its directive
			// must not join the importing chunk's leading comment block: the
			// gate would see two declarations and refuse the whole loop.
			out = append(out, stripPreludeDirective(body))
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n"), nil
}

var preludeDirectiveLineRe = regexp.MustCompile(`^[ \t]*//[ \t]*af-prelude-version[ \t]*:[ \t]*\d+[ \t]*$`)

// stripPreludeDirective removes af-prelude-version lines from embedded package
// source. The package file was already checked; leaving its directive in place
// would make the concatenated loop declare the version twice.
func stripPreludeDirective(src string) string {
	src = strings.ReplaceAll(src, "\r\n", "\n")
	src = strings.ReplaceAll(src, "\r", "\n")
	lines := strings.Split(src, "\n")
	out := lines[:0]
	for _, line := range lines {
		if preludeDirectiveLineRe.MatchString(line) {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// shadowLocked returns the deployment's override for a builtin name, if one exists.
// Prefers <name>.ts over <name>.js. Caller must hold mu.RLock.
func shadowLocked(name string) (src, path string, ok bool) {
	if pluginDir == "" {
		return "", "", false
	}
	for _, ext := range []string{".ts", ".js"} {
		p := filepath.Join(pluginDir, name+ext)
		if b, err := os.ReadFile(p); err == nil {
			return string(b), p, true
		}
	}
	return "", "", false
}

// SupportChunkPaths returns the file backing each support chunk that
// plugins.dir overrides, keyed by chunk name. Only a shadow has a path: an
// embedded chunk has no file, so there is nothing on disk to watch. The
// deployment's reload watcher polls these, which is what makes a shadowed
// support chunk hot-reloadable rather than new-session-only.
func SupportChunkPaths() map[string]string {
	mu.RLock()
	defer mu.RUnlock()
	out := map[string]string{}
	for _, name := range supportOrder {
		if _, path, ok := shadowLocked(name); ok {
			out[name] = path
		}
	}
	return out
}

// SupportChunks returns the support chunks loaded into every session state
// before the loop plugin, or a prelude version refusal for one this core cannot
// serve. A chunk shadowed in plugins.dir loads from disk (and is re-read on
// every session start — the first one and each reload restart — so a shadow
// edit takes effect on the next restart of every session).
func SupportChunks() ([]string, error) {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(supportOrder))
	for _, name := range supportOrder {
		src, path, ok := shadowLocked(name)
		if !ok {
			src, path = builtinSources[name], "builtin:"+name
		}
		if err := vm.CheckChunkVersion(path, src); err != nil {
			return nil, err
		}
		out = append(out, src)
	}
	return out, nil
}

// BuiltinSupportChunks returns the embedded support chunks without reading any
// host plugins.dir shadow overrides (used for isolated cell execution).
func BuiltinSupportChunks() ([]string, error) {
	out := make([]string, 0, len(supportOrder))
	for _, name := range supportOrder {
		src := builtinSources[name]
		if err := vm.CheckChunkVersion("builtin:"+name, src); err != nil {
			return nil, err
		}
		out = append(out, src)
	}
	return out, nil
}

// resolveSingleSourceLocked validates a standalone chunk's prelude version
// and expands both "// af-import:" and ES "import" statements against
// resolvePkg. When no imports are present and the source is untouched, it
// returns src verbatim.
func resolveSingleSourceLocked(fromFile, src, selfPkg string, resolvePkg pkgResolverFn) (string, error) {
	if err := vm.CheckChunkVersion(fromFile, src); err != nil {
		return "", err
	}
	boundAliases := make(map[string]string)
	cleaned, imports, err := extractAndRewriteImports(fromFile, src, nil, boundAliases)
	if err != nil {
		return "", err
	}
	if len(imports) == 0 && cleaned == src {
		return src, nil
	}
	visiting := make(map[string]bool)
	if selfPkg != "" {
		visiting["pkg:"+selfPkg] = true
	}
	visited := make(map[string]bool)
	var chunks []string
	for _, imp := range imports {
		if imp.isRelative {
			return "", fmt.Errorf("scriptpkg: %s: relative import %q requires a directory or bundle", fromFile, imp.target)
		}
		pkgChunk, err := resolvePkg(imp.target, visiting, visited)
		if err != nil {
			return "", err
		}
		if pkgChunk != "" {
			chunks = append(chunks, pkgChunk)
		}
	}
	chunks = append(chunks, stripPreludeDirective(cleaned))
	var b strings.Builder
	fmt.Fprintf(&b, "// af-prelude-version: %d\n", vm.PreludeVersion)
	for _, c := range chunks {
		trimmed := strings.TrimSpace(c)
		if trimmed == "" {
			continue
		}
		b.WriteString(trimmed)
		b.WriteString("\n")
	}
	return b.String(), nil
}

// Resolve turns a loop/route reference into script source. "plugin:<name>"
// resolves to a registered embedded builtin unless plugins.dir shadows it (the
// shadow file then also becomes the hot-reload watch path); anything else is a
// file or directory path. The second return value is the watch path for
// hot-reload ("" for unshadowed builtins): a file watches itself; a directory
// is concatenated as its *.ts/*.js files in sorted name order and the directory is
// watched as a whole.
//
// Every chunk returned has passed the prelude version gate, named in the error
// by the path the chunk was read from. A directory is checked member by member,
// not as the concatenation: only the first member's directive would lead the
// joined source, so a support member written against an older prelude would be
// invisible to a check on the result.
func Resolve(ref string) (src string, watchPath string, err error) {
	mu.RLock()
	defer mu.RUnlock()
	if name, ok := strings.CutPrefix(ref, "package:"); ok {
		dir := packages[name]
		sub, err := packageSourceBundleLocked(name, make(map[string]bool), make(map[string]bool), nil)
		if err != nil {
			return "", "", err
		}
		return fmt.Sprintf("// af-prelude-version: %d\n%s", vm.PreludeVersion, strings.TrimSpace(sub)+"\n"), dir, nil
	}
	if name, ok := strings.CutPrefix(ref, "plugin:"); ok {
		if _, found := builtinSources[name]; !found {
			return "", "", fmt.Errorf("unknown plugin %q (builtins are named plugin:<name>, e.g. plugin:per_chat)", ref)
		}
		if src, path, ok := shadowLocked(name); ok {
			expanded, err := resolveSingleSourceLocked(path, src, "", func(pkg string, visiting, visited map[string]bool) (string, error) {
				return packageSourceBundleLocked(pkg, visiting, visited, nil)
			})
			if err != nil {
				return "", "", err
			}
			return expanded, path, nil
		}
		expanded, err := resolveSingleSourceLocked("builtin:"+name, builtinSources[name], "", func(pkg string, visiting, visited map[string]bool) (string, error) {
			return packageSourceBundleLocked(pkg, visiting, visited, nil)
		})
		if err != nil {
			return "", "", err
		}
		return expanded, "", nil
	}
	fi, err := os.Stat(ref)
	if err != nil {
		return "", "", fmt.Errorf("read plugin %s: %w", ref, err)
	}
	if !fi.IsDir() {
		b, err := os.ReadFile(ref)
		if err != nil {
			return "", "", fmt.Errorf("read plugin %s: %w", ref, err)
		}
		expanded, err := resolveSingleSourceLocked(ref, string(b), "", func(pkg string, visiting, visited map[string]bool) (string, error) {
			return packageSourceBundleLocked(pkg, visiting, visited, nil)
		})
		if err != nil {
			return "", "", err
		}
		return expanded, ref, nil
	}
	// Directory loop: recursively read script files and optional manifest.yaml,
	// expanding relative and package imports in deterministic order.
	files, entry, order, err := ReadLoopDir(ref)
	if err != nil {
		return "", "", err
	}
	for rel, src := range files {
		if err := vm.CheckChunkVersion(filepath.Join(ref, filepath.FromSlash(rel)), src); err != nil {
			return "", "", err
		}
	}
	expanded, err := resolveBundleWithPkg(files, entry, order, func(pkg string, visiting, visited map[string]bool) (string, error) {
		return packageSourceBundleLocked(pkg, visiting, visited, nil)
	})
	if err != nil {
		return "", "", err
	}
	return expanded, ref, nil
}

// ResolveWithPackages resolves ref using an explicit package map without
// mutating global deployment packages.
func ResolveWithPackages(ref string, pkgs map[string]string) (src string, watchPath string, err error) {
	mu.RLock()
	defer mu.RUnlock()
	return resolveWithPackagesLocked(ref, pkgs)
}

func resolveWithPackagesLocked(ref string, pkgs map[string]string) (src string, watchPath string, err error) {
	pkgFn := func(pkg string, visiting, visited map[string]bool) (string, error) {
		return packageSourceBundleFromMap(pkgs, pkg, visiting, visited, nil)
	}
	if name, ok := strings.CutPrefix(ref, "package:"); ok {
		dir := pkgs[name]
		sub, err := packageSourceBundleFromMap(pkgs, name, make(map[string]bool), make(map[string]bool), nil)
		if err != nil {
			return "", "", err
		}
		return fmt.Sprintf("// af-prelude-version: %d\n%s", vm.PreludeVersion, strings.TrimSpace(sub)+"\n"), dir, nil
	}
	if name, ok := strings.CutPrefix(ref, "plugin:"); ok {
		if _, found := builtinSources[name]; !found {
			return "", "", fmt.Errorf("unknown plugin %q (builtins are named plugin:<name>, e.g. plugin:per_chat)", ref)
		}
		if src, path, ok := shadowLocked(name); ok {
			expanded, err := resolveSingleSourceLocked(path, src, "", pkgFn)
			if err != nil {
				return "", "", err
			}
			return expanded, path, nil
		}
		expanded, err := resolveSingleSourceLocked("builtin:"+name, builtinSources[name], "", pkgFn)
		if err != nil {
			return "", "", err
		}
		return expanded, "", nil
	}
	fi, err := os.Stat(ref)
	if err != nil {
		return "", "", fmt.Errorf("read plugin %s: %w", ref, err)
	}
	if !fi.IsDir() {
		b, err := os.ReadFile(ref)
		if err != nil {
			return "", "", fmt.Errorf("read plugin %s: %w", ref, err)
		}
		expanded, err := resolveSingleSourceLocked(ref, string(b), "", pkgFn)
		if err != nil {
			return "", "", err
		}
		return expanded, ref, nil
	}
	files, entry, order, err := ReadLoopDir(ref)
	if err != nil {
		return "", "", err
	}
	for rel, src := range files {
		if err := vm.CheckChunkVersion(filepath.Join(ref, filepath.FromSlash(rel)), src); err != nil {
			return "", "", err
		}
	}
	expanded, err := resolveBundleWithPkg(files, entry, order, pkgFn)
	if err != nil {
		return "", "", err
	}
	return expanded, ref, nil
}

// ResolveSource validates an inline script chunk against the prelude version gate
// and expands any "// af-import:" or ES "import" directives, without writing to disk.
func ResolveSource(name, src string) (string, error) {
	mu.RLock()
	defer mu.RUnlock()
	return resolveSingleSourceLocked(name, src, "", func(pkg string, visiting, visited map[string]bool) (string, error) {
		return packageSourceBundleLocked(pkg, visiting, visited, nil)
	})
}

// ResolveSourceWithPackages validates an inline script chunk and expands imports
// against pkgs without reading or mutating global deployment packages.
func ResolveSourceWithPackages(name, src string, pkgs map[string]string) (string, error) {
	mu.RLock()
	defer mu.RUnlock()
	return resolveSingleSourceLocked(name, src, "", func(pkg string, visiting, visited map[string]bool) (string, error) {
		return packageSourceBundleFromMap(pkgs, pkg, visiting, visited, nil)
	})
}

// CheckSource validates a script chunk against the prelude version gate, expands
// any "// af-import:" or ES "import" directives, and checks script syntax/compilation. When
// selfPkg is non-empty it seeds the import cycle stack so a package file
// importing itself fails cleanly.
func CheckSource(name, src, selfPkg string) error {
	mu.RLock()
	expanded, err := resolveSingleSourceLocked(name, src, selfPkg, func(pkg string, visiting, visited map[string]bool) (string, error) {
		return packageSourceBundleLocked(pkg, visiting, visited, nil)
	})
	mu.RUnlock()
	if err != nil {
		return err
	}
	return vm.CompileCheck(name, expanded)
}

// CheckPackageFile validates and compiles a single file inside a host package,
// overlaying src onto the package's existing files on disk so relative sibling
// imports and ES imports resolve cleanly.
func CheckPackageFile(pkg, filePath, src string) error {
	label := "package:" + pkg + "/" + filePath
	if err := vm.CheckChunkVersion(label, src); err != nil {
		return err
	}
	normFile, err := ValidateRelativeScriptPath(filePath)
	if err != nil {
		return err
	}

	mu.RLock()
	defer mu.RUnlock()

	dir, ok := packages[pkg]
	if !ok || dir == "" {
		expanded, err := resolveSingleSourceLocked(label, src, pkg, func(p string, visiting, visited map[string]bool) (string, error) {
			return packageSourceBundleLocked(p, visiting, visited, nil)
		})
		if err != nil {
			return err
		}
		return vm.CompileCheck(label, expanded)
	}

	files, entry, order, rerr := ReadLoopDir(dir)
	if rerr != nil {
		files = map[string]string{}
		entry = ""
		order = nil
	}
	files[normFile] = src

	visiting := map[string]bool{"pkg:" + pkg: true}
	visited := map[string]bool{}
	sub, err := resolveSubBundle(files, entry, order, visiting, visited, func(p string, vst, vsd map[string]bool) (string, error) {
		return packageSourceBundleLocked(p, vst, vsd, []string{pkg})
	})
	if err != nil {
		return err
	}
	expanded := fmt.Sprintf("// af-prelude-version: %d\n%s\n", vm.PreludeVersion, strings.TrimSpace(sub))
	return vm.CompileCheck(label, expanded)
}

func cloneVirtualPackages(pkgFiles map[string]map[string]string) map[string]map[string]string {
	out := make(map[string]map[string]string, len(pkgFiles))
	for k, files := range pkgFiles {
		cp := make(map[string]string, len(files))
		for fk, fv := range files {
			cp[fk] = fv
		}
		out[k] = cp
	}
	return out
}

func virtualPackageFiles(files map[string]string) []string {
	out := make([]string, 0, len(files))
	for f := range files {
		if isScriptFile(f) {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	for i, name := range out {
		if name == "init.ts" {
			return append([]string{"init.ts"}, append(out[:i], out[i+1:]...)...)
		}
	}
	for i, name := range out {
		if name == "init.js" {
			return append([]string{"init.js"}, append(out[:i], out[i+1:]...)...)
		}
	}
	return out
}

func expandVirtualImports(src string, pkgFiles map[string]map[string]string, stack []string) (string, error) {
	lines := strings.Split(src, "\n")
	out := make([]string, 0, len(lines)+8)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(trimmed, "// af-import:"); ok {
			name := strings.TrimSpace(rest)
			if name == "" {
				return "", fmt.Errorf("af-import: missing package name")
			}
			body, err := virtualPackageSource(name, pkgFiles, stack)
			if err != nil {
				return "", err
			}
			out = append(out, stripPreludeDirective(body))
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n"), nil
}

func virtualPackageSource(name string, pkgFiles map[string]map[string]string, stack []string) (string, error) {
	files, ok := pkgFiles[name]
	if !ok {
		return "", fmt.Errorf("unknown virtual package %q", name)
	}
	for _, s := range stack {
		if s == name {
			return "", fmt.Errorf("package import cycle: %s -> %s", strings.Join(stack, " -> "), name)
		}
	}
	ordered := virtualPackageFiles(files)
	if len(ordered) == 0 {
		return "", fmt.Errorf("package %q: no .ts or .js files", name)
	}
	var parts []string
	for _, f := range ordered {
		content := files[f]
		label := name + "/" + f
		if err := vm.CheckChunkVersion(label, content); err != nil {
			return "", err
		}
		expanded, err := expandVirtualImports(content, pkgFiles, append(stack, name))
		if err != nil {
			return "", fmt.Errorf("package %q: %w", name, err)
		}
		parts = append(parts, expanded)
	}
	return strings.Join(parts, "\n"), nil
}

// ResolveVirtualSource validates a virtual-cell chunk against the prelude version
// gate and expands any "// af-import:" or ES "import" directives strictly from pkgFiles.
func ResolveVirtualSource(label, src string, pkgFiles map[string]map[string]string) (string, error) {
	return resolveSingleSourceLocked(label, src, "", func(pkg string, visiting, visited map[string]bool) (string, error) {
		return virtualPackageSourceBundle(pkg, pkgFiles, visiting, visited, nil)
	})
}

// CheckVirtualSource validates, expands virtual imports, and compiles a chunk.
func CheckVirtualSource(label, src string, pkgFiles map[string]map[string]string) error {
	expanded, err := ResolveVirtualSource(label, src, pkgFiles)
	if err != nil {
		return err
	}
	return vm.CompileCheck(label, expanded)
}

// CheckVirtualPackageFile validates and compiles a single file inside a virtual package,
// overlaying src onto pkgFiles[pkg][filePath] and resolving relative/package imports.
func CheckVirtualPackageFile(pkg, filePath, src string, pkgFiles map[string]map[string]string) error {
	label := pkg + "/" + filePath
	if err := vm.CheckChunkVersion(label, src); err != nil {
		return err
	}
	normFile, err := ValidateRelativeScriptPath(filePath)
	if err != nil {
		return err
	}
	overlay := cloneVirtualPackages(pkgFiles)
	if overlay[pkg] == nil {
		overlay[pkg] = map[string]string{}
	}
	overlay[pkg][normFile] = src
	sub, err := virtualPackageSourceBundle(pkg, overlay, make(map[string]bool), make(map[string]bool), nil)
	if err != nil {
		return err
	}
	expanded := fmt.Sprintf("// af-prelude-version: %d\n%s\n", vm.PreludeVersion, strings.TrimSpace(sub))
	return vm.CompileCheck(label, expanded)
}
