package scriptpkg

import (
	"fmt"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/sandclave/sandclave/internal/script"
	"github.com/sandclave/sandclave/internal/vm"
)

// Keep files distinct until the outermost bundle is assembled. A package can
// itself contain several helpers, each with its own source locations.
type sourceFiles []sourceFile

type sourceFile struct {
	name, body string
	named      bool
}

func (files *sourceFiles) add(name, cleaned string, imports []parsedImport) {
	if filepath.IsAbs(name) {
		name = filepath.Base(name)
	}
	name = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '_'
		}
		return r
	}, name)
	named := false
	for _, imp := range imports {
		named = named || imp.named
	}
	*files = append(*files, sourceFile{name, stripPreludeDirective(cleaned), named})
}

// Named imports look like isolated modules but run in one lexical scope.
// Only check across modules. Same-file declarations and plain shared scripts
// keep their existing language and load-order rules.
func (files sourceFiles) checkBindings() error {
	if len(files) < 2 {
		return nil
	}
	seen := make(map[string]script.SourceOrigin)
	for _, file := range files {
		if !file.named && !strings.Contains(file.body, "export") {
			continue
		}
		bindings, exports := script.TopLevelBindings(file.body)
		if !file.named && !exports {
			continue
		}
		for _, b := range bindings {
			if prev, exists := seen[b.Name]; exists {
				if prev.File == file.name {
					continue
				}
				return fmt.Errorf("scriptpkg: duplicate top-level binding %q in %s:%d and %s:%d. Bundle files share a scope. Rename one declaration or move it inside a function", b.Name, prev.File, prev.Line, file.name, b.Line)
			}
			seen[b.Name] = script.SourceOrigin{File: file.name, Line: b.Line}
		}
	}
	return nil
}

func (files sourceFiles) join() (string, error) {
	if err := files.checkBindings(); err != nil {
		return "", err
	}
	origins := make([]script.SourceOrigin, 0, len(files))
	line := 3 // prelude version and source table
	var body strings.Builder
	for _, file := range files {
		origins = append(origins, script.SourceOrigin{File: file.name, Line: line})
		body.WriteString(file.body)
		body.WriteByte('\n')
		line += strings.Count(file.body, "\n") + 1
	}
	return fmt.Sprintf("// af-prelude-version: %d\n%s\n%s", vm.PreludeVersion, script.SourceHeader(origins, body.String()), body.String()), nil
}
