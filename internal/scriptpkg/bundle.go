package scriptpkg

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/standardloops"
	"github.com/sandclave/sandclave/internal/standardtools"
	"github.com/sandclave/sandclave/internal/vm"
)

// LoopManifest is the optional manifest.yaml inside a multi-file loop directory.
type LoopManifest struct {
	Entry      string   `yaml:"entry,omitempty"`
	Files      []string `yaml:"files,omitempty"`
	PreludeAPI int      `yaml:"prelude_api,omitempty"`
}

var (
	loopExports    = standardloops.Catalog().Methods
	afImportLineRe = regexp.MustCompile(`(?m)^[ \t]*//[ \t]*af-import:[ \t]*(\S+)[ \t]*$`)
	// Matches single-line or multi-line ES imports:
	//   import './foo'
	//   import { a, b as c } from './foo'
	//   import def, { a, b as c } from './foo'
	//   import def from './foo'
	esImportLineRe     = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+(?:(type)[ \t]+)?(?:(\*)[ \t]+as[ \t]+([A-Za-z_$][\w$]*)[ \t]+from[ \t]+|([A-Za-z_$][\w$]*)[ \t]*,[ \t]*(\{[^}]*\})\s+from\s+|(\{[^}]*\})\s+from\s+|([A-Za-z_$][\w$]*)[ \t]+from[ \t]+)?['"]([^'"]+)['"][ \t]*;?[ \t]*(?://[^\r\n]*)?$`)
	importBlockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	validJSIdentRe     = regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)
)

// ValidateRelativeScriptPath normalizes and validates a relative path inside a loop bundle.
func ValidateRelativeScriptPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("scriptpkg: empty script path")
	}
	if strings.Contains(trimmed, "\\") {
		return "", fmt.Errorf("scriptpkg: invalid script path %q (backslashes not allowed)", raw)
	}
	if strings.HasPrefix(trimmed, "/") || (len(trimmed) >= 2 && trimmed[1] == ':') {
		return "", fmt.Errorf("scriptpkg: script path %q must be relative", raw)
	}
	clean := path.Clean(trimmed)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("scriptpkg: invalid script path %q", raw)
	}
	base := path.Base(clean)
	if base == "manifest.yaml" || base == "manifest.yml" {
		return "", fmt.Errorf("scriptpkg: %q is reserved for loop manifest", raw)
	}
	if !isScriptFile(base) {
		return "", fmt.Errorf("scriptpkg: unsupported script file extension %q", raw)
	}
	return clean, nil
}

// ReadLoopDir recursively reads all script files and optional manifest.yaml from dir.
func ReadLoopDir(dir string) (files map[string]string, entry string, order []string, err error) {
	files = make(map[string]string)
	var manifest LoopManifest
	var hasManifest bool
	var manifestName string

	walkErr := filepath.WalkDir(dir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("loop symlink %q is unsupported", p)
		}
		name := d.Name()
		if d.IsDir() {
			if p != dir && (strings.HasPrefix(name, ".") || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		relOS, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(relOS)
		if rel == "manifest.yaml" || rel == "manifest.yml" {
			if hasManifest && manifestName == "manifest.yaml" {
				return nil
			}
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			var m LoopManifest
			if err := yaml.Unmarshal(raw, &m); err != nil {
				return fmt.Errorf("scriptpkg: parse %s: %w", p, err)
			}
			manifest = m
			hasManifest = true
			manifestName = rel
			return nil
		}
		if !isScriptFile(name) {
			return nil
		}
		norm, err := ValidateRelativeScriptPath(rel)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files[norm] = string(raw)
		return nil
	})
	if walkErr != nil {
		return nil, "", nil, walkErr
	}
	if len(files) == 0 {
		return nil, "", nil, fmt.Errorf("scriptpkg: loop directory %s contains no script files", dir)
	}

	if hasManifest {
		if manifest.PreludeAPI != 0 && manifest.PreludeAPI != vm.PreludeVersion {
			return nil, "", nil, fmt.Errorf("scriptpkg: manifest prelude_api %d, this core provides %d", manifest.PreludeAPI, vm.PreludeVersion)
		}
		if manifest.Entry != "" {
			normEntry, err := ValidateRelativeScriptPath(manifest.Entry)
			if err != nil {
				return nil, "", nil, fmt.Errorf("scriptpkg: manifest entry: %w", err)
			}
			if _, ok := files[normEntry]; !ok {
				return nil, "", nil, fmt.Errorf("scriptpkg: manifest entry %q not found in %s", normEntry, dir)
			}
			entry = normEntry
		}
		for _, f := range manifest.Files {
			normF, err := ValidateRelativeScriptPath(f)
			if err != nil {
				return nil, "", nil, fmt.Errorf("scriptpkg: manifest files: %w", err)
			}
			if _, ok := files[normF]; !ok {
				return nil, "", nil, fmt.Errorf("scriptpkg: manifest file %q not found in %s", normF, dir)
			}
			order = append(order, normF)
		}
	}

	if entry == "" {
		entry = inferEntryFile(files, order)
	}
	return files, entry, order, nil
}

var (
	loopDeclEntryRe = regexp.MustCompile(`(?m)(?:^|\s)(?:export\s+)?(?:async\s+)?function\s+loop\s*\(|(?:^|\s)(?:export\s+)?(?:const|let|var)\s+loop\s*=`)
	entryBaseNameRe = regexp.MustCompile(`(?i)(?:^|[_-])(loop|main|index)\.(ts|js)$`)
)

// stripJSComments blanks out //, /*...*/, and string/template literals so comment
// mentions of `function loop()` do not false-match during entry file inference.
func stripJSComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	n := len(src)
	i := 0
	for i < n {
		c := src[i]
		if c == '/' && i+1 < n && src[i+1] == '/' {
			b.WriteByte(' ')
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '*' {
			b.WriteByte(' ')
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				if src[i] == '\n' {
					b.WriteByte('\n')
				}
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				i = n
			}
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			quote := c
			b.WriteByte(' ')
			i++
			for i < n {
				if src[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if src[i] == '\n' {
					b.WriteByte('\n')
				}
				if src[i] == quote {
					i++
					break
				}
				i++
			}
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

func fileDefinesLoop(src string) bool {
	return loopDeclEntryRe.MatchString(stripJSComments(src))
}

func looksLikeEntryName(p string) bool {
	base := path.Base(p)
	return entryBaseNameRe.MatchString(base)
}

func inferEntryFile(files map[string]string, order []string) string {
	if len(files) == 0 {
		return ""
	}
	wellKnown := []string{"loop.ts", "index.ts", "main.ts", "loop.js", "index.js", "main.js"}
	for _, candidate := range wellKnown {
		if src, ok := files[candidate]; ok && fileDefinesLoop(src) {
			return candidate
		}
	}
	for _, candidate := range wellKnown {
		if _, ok := files[candidate]; ok {
			return candidate
		}
	}
	if len(order) > 0 {
		return order[len(order)-1]
	}
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	sort.Strings(names)

	var loopCandidates []string
	for _, name := range names {
		if fileDefinesLoop(files[name]) {
			loopCandidates = append(loopCandidates, name)
		}
	}
	if len(loopCandidates) > 0 {
		for i := len(loopCandidates) - 1; i >= 0; i-- {
			if looksLikeEntryName(loopCandidates[i]) {
				return loopCandidates[i]
			}
		}
		return loopCandidates[len(loopCandidates)-1]
	}

	for i := len(names) - 1; i >= 0; i-- {
		if looksLikeEntryName(names[i]) {
			return names[i]
		}
	}
	return names[len(names)-1]
}

// ResolveBundle resolves a multi-file loop bundle against host-registered packages.
func ResolveBundle(files map[string]string, entry string, order []string) (string, error) {
	mu.RLock()
	defer mu.RUnlock()
	return resolveBundleWithPkg(files, entry, order, func(pkg string, visiting, visited map[string]bool) (sourceFiles, error) {
		return packageSourceBundleLocked(pkg, visiting, visited, nil)
	})
}

// ResolveBundleWithPackages resolves a multi-file loop bundle against an explicit package map.
func ResolveBundleWithPackages(files map[string]string, entry string, order []string, pkgs map[string]string) (string, error) {
	return resolveBundleWithPkg(files, entry, order, func(pkg string, visiting, visited map[string]bool) (sourceFiles, error) {
		return packageSourceBundleFromMap(pkgs, pkg, visiting, visited, nil)
	})
}

// CheckBundle validates and compile-checks a multi-file loop bundle against host-registered packages.
func CheckBundle(label string, files map[string]string, entry string, order []string) error {
	expanded, err := ResolveBundle(files, entry, order)
	if err != nil {
		return err
	}
	return vm.CompileCheck(label, expanded)
}

// ResolveVirtualBundle resolves a multi-file loop bundle against virtual-cell packages.
func ResolveVirtualBundle(files map[string]string, entry string, order []string, packages map[string]map[string]string) (string, error) {
	return resolveBundleWithPkg(files, entry, order, func(pkg string, visiting, visited map[string]bool) (sourceFiles, error) {
		return virtualPackageSourceBundle(pkg, packages, visiting, visited, nil)
	})
}

// CheckVirtualBundle validates and compile-checks a multi-file loop bundle against virtual-cell packages.
func CheckVirtualBundle(label string, files map[string]string, entry string, order []string, packages map[string]map[string]string) error {
	expanded, err := ResolveVirtualBundle(files, entry, order, packages)
	if err != nil {
		return err
	}
	return vm.CompileCheck(label, expanded)
}

type pkgResolverFn func(pkg string, visiting, visited map[string]bool) (sourceFiles, error)

func resolveBundleWithPkg(files map[string]string, entry string, order []string, resolvePkg pkgResolverFn) (string, error) {
	if len(files) == 0 {
		return "", fmt.Errorf("scriptpkg: empty loop bundle")
	}
	normFiles := make(map[string]string, len(files))
	for k, v := range files {
		nk, err := ValidateRelativeScriptPath(k)
		if err != nil {
			return "", err
		}
		if err := vm.CheckChunkVersion(nk, v); err != nil {
			return "", err
		}
		normFiles[nk] = v
	}

	normEntry := ""
	if entry != "" {
		var err error
		normEntry, err = ValidateRelativeScriptPath(entry)
		if err != nil {
			return "", err
		}
		if _, ok := normFiles[normEntry]; !ok {
			return "", fmt.Errorf("scriptpkg: entry file %q not found in bundle", normEntry)
		}
	}

	var normOrder []string
	seenOrder := make(map[string]bool, len(order))
	for _, f := range order {
		nf, err := ValidateRelativeScriptPath(f)
		if err != nil {
			return "", err
		}
		if _, ok := normFiles[nf]; !ok {
			return "", fmt.Errorf("scriptpkg: ordered file %q not found in bundle", nf)
		}
		if !seenOrder[nf] {
			seenOrder[nf] = true
			normOrder = append(normOrder, nf)
		}
	}
	if normEntry == "" {
		normEntry = inferEntryFile(normFiles, normOrder)
	}

	// Build deterministic evaluation order: ordered helpers, remaining sorted helpers, then entry last.
	var evalOrder []string
	inEval := make(map[string]bool, len(normFiles))
	for _, f := range normOrder {
		if f == normEntry {
			continue
		}
		inEval[f] = true
		evalOrder = append(evalOrder, f)
	}
	var rest []string
	for f := range normFiles {
		if f == normEntry || inEval[f] {
			continue
		}
		rest = append(rest, f)
	}
	sort.Strings(rest)
	evalOrder = append(evalOrder, rest...)
	evalOrder = append(evalOrder, normEntry)

	visiting := make(map[string]bool)
	visited := make(map[string]bool)
	boundAliases := make(map[string]string)
	var chunks sourceFiles

	var visitFile func(file string, chain []string) error
	visitFile = func(file string, chain []string) error {
		key := "file:" + file
		if visited[key] {
			return nil
		}
		if visiting[key] {
			return fmt.Errorf("scriptpkg: relative import cycle detected: %s -> %s", strings.Join(chain, " -> "), file)
		}
		visiting[key] = true
		src := normFiles[file]
		cleaned, imports, err := extractAndRewriteImports(file, src, normFiles, boundAliases)
		if err != nil {
			return err
		}
		for _, imp := range imports {
			if imp.isRelative {
				if err := visitFile(imp.target, append(chain, file)); err != nil {
					return err
				}
			} else {
				pkgChunk, err := resolvePkg(imp.target, visiting, visited)
				if err != nil {
					return err
				}
				chunks = append(chunks, pkgChunk...)
			}
		}
		delete(visiting, key)
		visited[key] = true
		chunks.add(file, cleaned, imports)
		return nil
	}

	for _, f := range evalOrder {
		if err := visitFile(f, nil); err != nil {
			return "", err
		}
	}

	return chunks.join()
}

type loopBinding struct {
	local, method string
}

type parsedImport struct {
	loopBindings []loopBinding
	named        bool
	isRelative   bool
	target       string
}

func isRelativeSpec(spec string) bool {
	return strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../")
}

func resolveRelativeTarget(fromFile, spec string, files map[string]string) (string, error) {
	dir := path.Dir(fromFile)
	joined := path.Clean(path.Join(dir, spec))
	if joined == ".." || strings.HasPrefix(joined, "../") || strings.HasPrefix(joined, "/") {
		return "", fmt.Errorf("scriptpkg: %s: import %q escapes bundle root", fromFile, spec)
	}
	candidates := []string{
		joined,
		joined + ".ts",
		joined + ".tsx",
		joined + ".js",
		joined + ".mjs",
		joined + ".mts",
		path.Join(joined, "index.ts"),
		path.Join(joined, "index.js"),
	}
	for _, c := range candidates {
		if _, ok := files[c]; ok {
			return c, nil
		}
	}
	return "", fmt.Errorf("scriptpkg: %s: relative import %q not found", fromFile, spec)
}

// computeNonCodeMask marks bytes that are inside string literals, template
// literal text (outside ${...}), or comments. Line comments (`//`) are marked
// starting at the third byte so callers can distinguish top-level `//`
// directives from `//` appearing inside strings, templates, or `/* ... */`.
func computeNonCodeMask(src string) []bool {
	n := len(src)
	masked := make([]bool, n)
	var tplStack []int
	braceDepth := 0
	i := 0
	for i < n {
		c := src[i]
		if c == '/' && i+1 < n {
			if src[i+1] == '/' {
				i += 2
				for i < n && src[i] != '\n' {
					masked[i] = true
					i++
				}
				continue
			}
			if src[i+1] == '*' {
				masked[i] = true
				masked[i+1] = true
				i += 2
				for i < n {
					masked[i] = true
					if src[i] == '*' && i+1 < n && src[i+1] == '/' {
						masked[i+1] = true
						i += 2
						break
					}
					i++
				}
				continue
			}
		}
		if c == '\'' || c == '"' {
			quote := c
			masked[i] = true
			i++
			for i < n {
				masked[i] = true
				if src[i] == '\\' && i+1 < n {
					i++
					masked[i] = true
					i++
					continue
				}
				if src[i] == quote {
					i++
					break
				}
				if src[i] == '\n' {
					i++
					break
				}
				i++
			}
			continue
		}
		if c == '`' {
			masked[i] = true
			i++
			for i < n {
				if src[i] == '\\' && i+1 < n {
					masked[i] = true
					i++
					masked[i] = true
					i++
					continue
				}
				if src[i] == '`' {
					masked[i] = true
					i++
					break
				}
				if src[i] == '$' && i+1 < n && src[i+1] == '{' {
					masked[i] = true
					masked[i+1] = true
					i += 2
					tplStack = append(tplStack, braceDepth)
					break
				}
				masked[i] = true
				i++
			}
			continue
		}
		if c == '{' {
			braceDepth++
			i++
			continue
		}
		if c == '}' {
			if len(tplStack) > 0 && tplStack[len(tplStack)-1] == braceDepth {
				tplStack = tplStack[:len(tplStack)-1]
				masked[i] = true
				i++
				for i < n {
					if src[i] == '\\' && i+1 < n {
						masked[i] = true
						i++
						masked[i] = true
						i++
						continue
					}
					if src[i] == '`' {
						masked[i] = true
						i++
						break
					}
					if src[i] == '$' && i+1 < n && src[i+1] == '{' {
						masked[i] = true
						masked[i+1] = true
						i += 2
						tplStack = append(tplStack, braceDepth)
						break
					}
					masked[i] = true
					i++
				}
				continue
			}
			if braceDepth > 0 {
				braceDepth--
			}
			i++
			continue
		}
		i++
	}
	return masked
}

func replaceOutsideMask(src string, re *regexp.Regexp, masked []bool, fn func(string) string) string {
	idxs := re.FindAllStringIndex(src, -1)
	if len(idxs) == 0 {
		return src
	}
	var sb strings.Builder
	pos := 0
	for _, loc := range idxs {
		start, end := loc[0], loc[1]
		if start > pos {
			sb.WriteString(src[pos:start])
		}
		check := start
		for check < end && (src[check] == ' ' || src[check] == '\t' || src[check] == '\r' || src[check] == '\n') {
			check++
		}
		if check < len(masked) && masked[check] {
			sb.WriteString(src[start:end])
		} else {
			sb.WriteString(fn(src[start:end]))
		}
		pos = end
	}
	if pos < len(src) {
		sb.WriteString(src[pos:])
	}
	return sb.String()
}

func extractAndRewriteImports(fromFile, src string, files map[string]string, boundAliases map[string]string) (string, []parsedImport, error) {
	var imports []parsedImport
	var firstErr error
	src = strings.ReplaceAll(src, "\r\n", "\n")
	src = strings.ReplaceAll(src, "\r", "\n")
	mask1 := computeNonCodeMask(src)

	// 1. Handle // af-import: <spec>
	out := replaceOutsideMask(src, afImportLineRe, mask1, func(line string) string {
		if firstErr != nil {
			return ""
		}
		m := afImportLineRe.FindStringSubmatch(line)
		if len(m) < 2 {
			return line
		}
		spec := strings.TrimSpace(m[1])
		if spec == standardloops.Specifier || strings.HasPrefix(spec, "sandclave:loops/") {
			firstErr = fmt.Errorf("scriptpkg: %s: %q must use ES named import: import { run, assistant } from %q", fromFile, spec, standardloops.Specifier)
			return ""
		}
		if isRelativeSpec(spec) {
			if files == nil {
				firstErr = fmt.Errorf("scriptpkg: %s: relative import %q requires a directory or bundle", fromFile, spec)
				return ""
			}
			target, err := resolveRelativeTarget(fromFile, spec, files)
			if err != nil {
				firstErr = err
				return ""
			}
			imports = append(imports, parsedImport{isRelative: true, target: target})
			return ""
		}
		imports = append(imports, parsedImport{isRelative: false, target: spec})
		return ""
	})
	if firstErr != nil {
		return "", nil, firstErr
	}

	// 2. Handle ES import sugar
	mask2 := computeNonCodeMask(out)
	out = replaceOutsideMask(out, esImportLineRe, mask2, func(line string) string {
		newlines := strings.Repeat("\n", strings.Count(line, "\n"))
		if firstErr != nil {
			return newlines
		}
		m := esImportLineRe.FindStringSubmatch(line)
		if len(m) < 9 {
			return line
		}
		isType := m[1] == "type"
		star := m[2] == "*"
		starAlias := m[3]
		namedBlock := m[5]
		if namedBlock == "" {
			namedBlock = m[6]
		}
		defaultIdent := m[4]
		if defaultIdent == "" {
			defaultIdent = m[7]
		}
		spec := strings.TrimSpace(m[8])

		if strings.HasPrefix(spec, "sandclave:loops/") && spec != standardloops.Specifier {
			firstErr = fmt.Errorf("scriptpkg: unsupported standard loops package %q (supported: %s)", spec, standardloops.Specifier)
			return newlines
		}
		if isType {
			// Strip type-only import; TS types are erased anyway.
			return newlines
		}

		isStdLoops := spec == standardloops.Specifier

		if star && starAlias != "" {
			firstErr = fmt.Errorf("scriptpkg: %s: namespace import `* as %s` is not supported; use named imports", fromFile, starAlias)
			return newlines
		}

		if isStdLoops {
			if defaultIdent != "" {
				firstErr = fmt.Errorf("scriptpkg: %s: default import from %q is not supported; use import { run, assistant } from %q", fromFile, spec, standardloops.Specifier)
				return newlines
			}
			if namedBlock == "" {
				firstErr = fmt.Errorf("scriptpkg: %s: side-effect import of %q is not supported; use import { run, assistant } from %q", fromFile, spec, standardloops.Specifier)
				return newlines
			}
		} else if isRelativeSpec(spec) {
			if files == nil {
				firstErr = fmt.Errorf("scriptpkg: %s: relative import %q requires a directory or bundle", fromFile, spec)
				return newlines
			}
			target, err := resolveRelativeTarget(fromFile, spec, files)
			if err != nil {
				firstErr = err
				return newlines
			}
			imports = append(imports, parsedImport{isRelative: true, target: target, named: namedBlock != ""})
		} else {
			imports = append(imports, parsedImport{isRelative: false, target: spec, named: namedBlock != ""})
		}

		if namedBlock != "" {
			inner := strings.TrimSuffix(strings.TrimPrefix(namedBlock, "{"), "}")
			inner = importBlockComment.ReplaceAllString(inner, " ")
			// Strip // line comments inside multi-line import blocks before splitting on commas.
			innerLines := strings.Split(inner, "\n")
			for idx, il := range innerLines {
				if cidx := strings.Index(il, "//"); cidx >= 0 {
					innerLines[idx] = il[:cidx]
				}
			}
			inner = strings.Join(innerLines, " ")
			var aliases []string
			var loopBindings []loopBinding
			for _, part := range strings.Split(inner, ",") {
				fields := strings.Fields(strings.TrimSpace(part))
				if len(fields) == 0 {
					continue
				}
				if fields[0] == "type" {
					continue
				}
				if isStdLoops {
					method, local := fields[0], fields[0]
					if !slices.Contains(loopExports, method) {
						firstErr = fmt.Errorf("scriptpkg: %s: %q does not export %q", fromFile, spec, method)
						return newlines
					}
					if len(fields) == 3 && fields[1] == "as" && validJSIdentRe.MatchString(fields[2]) {
						local = fields[2]
					} else if len(fields) != 1 {
						firstErr = fmt.Errorf("scriptpkg: %s: invalid import specifier %q from %q", fromFile, strings.TrimSpace(part), spec)
						return newlines
					}
					if boundAliases != nil {
						target := standardloops.BindingName + "." + method
						if prev, exists := boundAliases[local]; exists && prev != target {
							firstErr = fmt.Errorf("scriptpkg: %s: ambiguous import binding %q", fromFile, local)
							return newlines
						}
						boundAliases[local] = target
					}
					loopBindings = append(loopBindings, loopBinding{local: local, method: method})
					continue
				}
				if len(fields) == 3 && fields[1] == "as" && fields[0] != "" && fields[2] != "" && fields[0] != fields[2] {
					if boundAliases != nil {
						if prev, exists := boundAliases[fields[2]]; exists && prev != fields[0] {
							firstErr = fmt.Errorf("scriptpkg: %s: ambiguous import binding %q", fromFile, fields[2])
							return newlines
						}
						boundAliases[fields[2]] = fields[0]
					}
					aliases = append(aliases, fmt.Sprintf("const %s = %s;", fields[2], fields[0]))
				}
			}
			if len(loopBindings) != 0 {
				imports = append(imports, parsedImport{target: spec, named: true, loopBindings: loopBindings})
			}
			if len(aliases) > 0 {
				return strings.Join(aliases, " ") + newlines
			}
			return newlines
		}
		if defaultIdent != "" {
			return newlines
		}
		return newlines
	})
	if firstErr != nil {
		return "", nil, firstErr
	}

	return out, imports, nil
}

func packageSourceBundleLocked(name string, visiting, visited map[string]bool, stack []string) (sourceFiles, error) {
	return packageSourceBundleFromMap(packages, name, visiting, visited, stack)
}

func packageSourceBundleFromMap(pkgs map[string]string, name string, visiting, visited map[string]bool, stack []string) (sourceFiles, error) {
	key := "pkg:" + name
	if visited[key] {
		return nil, nil
	}
	if visiting[key] {
		return nil, fmt.Errorf("scriptpkg: package import cycle detected: %s -> %s", strings.Join(stack, " -> "), name)
	}
	if name == standardloops.Specifier {
		if _, conflict := pkgs[name]; conflict {
			return nil, fmt.Errorf("scriptpkg: configured package %q conflicts with built-in standard loops package", name)
		}
		visited[key] = true
		return sourceFiles{{name: name, body: standardloops.Source}}, nil
	}
	if strings.HasPrefix(name, "sandclave:loops/") {
		if _, ok := pkgs[name]; !ok {
			return nil, fmt.Errorf("scriptpkg: unsupported standard loops package %q (supported: %s)", name, standardloops.Specifier)
		}
	}
	dir, ok := pkgs[name]
	if !ok && name == "standard_tools" {
		visited[key] = true
		return sourceFiles{{name: name, body: standardtools.Package}}, nil
	}
	if !ok {
		return nil, fmt.Errorf("scriptpkg: unknown package %q", name)
	}
	visiting[key] = true

	files, entry, order, err := ReadLoopDir(dir)
	if err != nil {
		return nil, fmt.Errorf("scriptpkg: read package %q: %w", name, err)
	}
	// Resolve package as a sub-bundle sharing visiting/visited.
	sub, err := resolveSubBundle(name, files, entry, order, visiting, visited, func(pkg string, vst, vsd map[string]bool) (sourceFiles, error) {
		return packageSourceBundleFromMap(pkgs, pkg, vst, vsd, append(stack, name))
	})
	if err != nil {
		return nil, err
	}
	delete(visiting, key)
	visited[key] = true
	return sub, nil
}

func virtualPackageSourceBundle(name string, packages map[string]map[string]string, visiting, visited map[string]bool, stack []string) (sourceFiles, error) {
	key := "pkg:" + name
	if visited[key] {
		return nil, nil
	}
	if visiting[key] {
		return nil, fmt.Errorf("scriptpkg: package import cycle detected: %s -> %s", strings.Join(stack, " -> "), name)
	}
	if name == standardloops.Specifier {
		if _, conflict := packages[name]; conflict {
			return nil, fmt.Errorf("scriptpkg: configured package %q conflicts with built-in standard loops package", name)
		}
		visited[key] = true
		return sourceFiles{{name: name, body: standardloops.Source}}, nil
	}
	if strings.HasPrefix(name, "sandclave:loops/") {
		if _, ok := packages[name]; !ok {
			return nil, fmt.Errorf("scriptpkg: unsupported standard loops package %q (supported: %s)", name, standardloops.Specifier)
		}
	}
	files, ok := packages[name]
	if !ok && name == "standard_tools" {
		visited[key] = true
		return sourceFiles{{name: name, body: standardtools.Package}}, nil
	}
	if !ok {
		return nil, fmt.Errorf("scriptpkg: unknown package %q", name)
	}
	scriptFiles := make(map[string]string, len(files))
	var manifest LoopManifest
	var hasManifest bool
	for k, v := range files {
		if k == "manifest.yaml" || (!hasManifest && k == "manifest.yml") {
			if err := yaml.Unmarshal([]byte(v), &manifest); err != nil {
				return nil, fmt.Errorf("scriptpkg: package %q manifest: %w", name, err)
			}
			hasManifest = true
			continue
		}
		if isScriptFile(path.Base(k)) {
			scriptFiles[k] = v
		}
	}
	if hasManifest && manifest.PreludeAPI != 0 && manifest.PreludeAPI != vm.PreludeVersion {
		return nil, fmt.Errorf("scriptpkg: package %q manifest prelude_api %d, this core provides %d", name, manifest.PreludeAPI, vm.PreludeVersion)
	}
	if len(scriptFiles) == 0 {
		return nil, fmt.Errorf("scriptpkg: package %q contains no script files", name)
	}
	if hasManifest {
		if manifest.Entry != "" {
			ne, err := ValidateRelativeScriptPath(manifest.Entry)
			if err != nil {
				return nil, fmt.Errorf("scriptpkg: package %q manifest entry: %w", name, err)
			}
			if _, exists := scriptFiles[ne]; !exists {
				return nil, fmt.Errorf("scriptpkg: package %q manifest entry %q not found", name, ne)
			}
			manifest.Entry = ne
		}
		for idx, mf := range manifest.Files {
			nf, err := ValidateRelativeScriptPath(mf)
			if err != nil {
				return nil, fmt.Errorf("scriptpkg: package %q manifest file: %w", name, err)
			}
			if _, exists := scriptFiles[nf]; !exists {
				return nil, fmt.Errorf("scriptpkg: package %q manifest file %q not found", name, nf)
			}
			manifest.Files[idx] = nf
		}
	}
	visiting[key] = true
	sub, err := resolveSubBundle(name, scriptFiles, manifest.Entry, manifest.Files, visiting, visited, func(pkg string, vst, vsd map[string]bool) (sourceFiles, error) {
		return virtualPackageSourceBundle(pkg, packages, vst, vsd, append(stack, name))
	})
	if err != nil {
		return nil, err
	}
	delete(visiting, key)
	visited[key] = true
	return sub, nil
}

func resolveSubBundle(pkg string, files map[string]string, entry string, order []string, visiting, visited map[string]bool, resolvePkg pkgResolverFn) (sourceFiles, error) {
	normFiles := make(map[string]string, len(files))
	for k, v := range files {
		nk, err := ValidateRelativeScriptPath(k)
		if err != nil {
			return nil, err
		}
		if err := vm.CheckChunkVersion(nk, v); err != nil {
			return nil, err
		}
		normFiles[nk] = v
	}
	if entry != "" {
		ne, err := ValidateRelativeScriptPath(entry)
		if err != nil {
			return nil, err
		}
		if _, ok := normFiles[ne]; !ok {
			return nil, fmt.Errorf("scriptpkg: entry %q not found in bundle", ne)
		}
		entry = ne
	}
	var names []string
	inOrder := make(map[string]bool)
	for _, f := range order {
		nf, err := ValidateRelativeScriptPath(f)
		if err != nil {
			return nil, err
		}
		if _, ok := normFiles[nf]; !ok {
			return nil, fmt.Errorf("scriptpkg: ordered file %q not found in bundle", nf)
		}
		if !inOrder[nf] {
			inOrder[nf] = true
			names = append(names, nf)
		}
	}
	var rest []string
	for f := range normFiles {
		if !inOrder[f] && f != entry {
			rest = append(rest, f)
		}
	}
	sort.Strings(rest)
	names = append(names, rest...)
	if entry != "" && !inOrder[entry] {
		names = append(names, entry)
	}

	boundAliases := make(map[string]string)
	var chunks sourceFiles
	var visitFile func(file string, chain []string) error
	visitFile = func(file string, chain []string) error {
		key := "pkgfile:" + file + ":" + fmt.Sprintf("%p", files)
		if visited[key] {
			return nil
		}
		if visiting[key] {
			return fmt.Errorf("scriptpkg: relative import cycle detected: %s -> %s", strings.Join(chain, " -> "), file)
		}
		visiting[key] = true
		cleaned, imports, err := extractAndRewriteImports(file, normFiles[file], normFiles, boundAliases)
		if err != nil {
			return err
		}
		for _, imp := range imports {
			if imp.isRelative {
				if err := visitFile(imp.target, append(chain, file)); err != nil {
					return err
				}
			} else {
				pkgChunk, err := resolvePkg(imp.target, visiting, visited)
				if err != nil {
					return err
				}
				chunks = append(chunks, pkgChunk...)
			}
		}
		delete(visiting, key)
		visited[key] = true
		chunks.add("package:"+pkg+"/"+file, cleaned, imports)
		return nil
	}
	for _, f := range names {
		if err := visitFile(f, nil); err != nil {
			return nil, err
		}
	}
	return chunks, nil
}
