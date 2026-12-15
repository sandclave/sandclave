package vm

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/standardtools"
)

// TestAfDTSMatchesPrelude enforces that api/ts/af.d.ts stays synchronized with
// the runtime prelude in internal/vm/prelude.go so IDE types, Studio docs, and
// loop scripts cannot drift apart.
func TestAfDTSMatchesPrelude(t *testing.T) {
	dtsPath := filepath.Join("..", "..", "api", "ts", "af.d.ts")
	raw, err := os.ReadFile(dtsPath)
	if err != nil {
		t.Fatalf("read %s: %v", dtsPath, err)
	}
	dts := string(raw)
	if !strings.Contains(dts, standardtools.Names()) {
		t.Fatal("run go generate ./internal/standardtools")
	}

	// 1. Every top-level `global.<name> =` in prelude must appear as both a
	// SandclaveGlobals property and a `declare global` const in api/ts/af.d.ts.
	globalRe := regexp.MustCompile(`(?m)^\s*global\.([a-zA-Z_]\w*)\s*=`)
	seen := make(map[string]bool)
	for _, m := range globalRe.FindAllStringSubmatch(prelude, -1) {
		name := m[1]
		if seen[name] {
			continue
		}
		seen[name] = true

		propRe := regexp.MustCompile(`(?m)^\s*readonly\s+` + regexp.QuoteMeta(name) + `:\s`)
		if !propRe.MatchString(dts) {
			t.Errorf("prelude defines global.%s, missing `readonly %s:` in SandclaveGlobals of api/ts/af.d.ts", name, name)
		}
		declRe := regexp.MustCompile(`(?m)^\s*(?:declare\s+)?const\s+` + regexp.QuoteMeta(name) + `:\s`)
		if !declRe.MatchString(dts) {
			t.Errorf("prelude defines global.%s, missing global declaration `const %s:` in api/ts/af.d.ts", name, name)
		}
	}
	if len(seen) < 20 {
		t.Fatalf("expected at least 20 prelude globals, parsed %d", len(seen))
	}

	// 2. Verify every public namespace's methods defined via JS object literals
	// or assignments are declared inside api/ts/af.d.ts.
	st := New(1_000_000)
	defer st.Close()
	if err := st.LoadBase(); err != nil {
		t.Fatal(err)
	}
	for ns := range seen {
		rawKeys, err := st.rt.Eval(context.Background(), "@inspect", fmt.Sprintf("typeof globalThis[%q] === 'object' && globalThis[%q] !== null ? Object.keys(globalThis[%q]) : null", ns, ns, ns))
		if err != nil {
			t.Errorf("inspecting global.%s failed: %v", ns, err)
			continue
		}
		if rawKeys == "" {
			t.Errorf("global.%s did not evaluate to an object", ns)
			continue
		}
		var keys []string
		if err := json.Unmarshal([]byte(rawKeys), &keys); err != nil {
			t.Errorf("unmarshaling keys for global.%s (%q): %v", ns, rawKeys, err)
			continue
		}
		for _, k := range keys {
			methodRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(k) + `\b`)
			if !methodRe.MatchString(dts) {
				t.Errorf("prelude exposes %s.%s, which is not mentioned in api/ts/af.d.ts", ns, k)
			}
			rawSubKeys, err := st.rt.Eval(context.Background(), "@inspect-sub", fmt.Sprintf("typeof globalThis[%q][%q] === 'object' && globalThis[%q][%q] !== null ? Object.keys(globalThis[%q][%q]) : null", ns, k, ns, k, ns, k))
			if err == nil && rawSubKeys != "" && rawSubKeys != "null" {
				var subKeys []string
				if err := json.Unmarshal([]byte(rawSubKeys), &subKeys); err == nil {
					for _, sk := range subKeys {
						subRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(sk) + `\b`)
						if !subRe.MatchString(dts) {
							t.Errorf("prelude exposes %s.%s.%s, which is not mentioned in api/ts/af.d.ts", ns, k, sk)
						}
					}
				}
			}
		}
	}

	// 3. Retired shell handle ops must not reappear in prelude or af.d.ts.
	retired := []string{"shell.spawn", "shell.exec", "shell.write", "shell.destroy"}
	for _, name := range retired {
		if strings.Contains(prelude, name) {
			t.Errorf("retired op %q still present in prelude.go", name)
		}
		// Catalog IDs such as "shell.exec" are model-tool identifiers, not VM methods.
		api := strings.Replace(dts, standardtools.Names(), "", 1)
		if strings.Contains(api, name) {
			t.Errorf("retired op %q still present in api/ts/af.d.ts", name)
		}
	}
	// Specifically ensure shell namespace block in af.d.ts lacks spawn/exec/write/destroy.
	shellBlockRe := regexp.MustCompile(`(?s)readonly\s+shell:\s*\{([^}]+)\}`)
	sm := shellBlockRe.FindStringSubmatch(dts)
	if len(sm) != 2 {
		t.Fatal("could not locate `readonly shell: { ... }` block in api/ts/af.d.ts")
	}
	for _, bad := range []string{"spawn(", "exec(", "write(", "destroy("} {
		if strings.Contains(sm[1], bad) {
			t.Errorf("retired method %q found inside shell interface in api/ts/af.d.ts", bad)
		}
	}
}
