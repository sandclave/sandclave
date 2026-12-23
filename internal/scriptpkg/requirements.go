package scriptpkg

import (
	"regexp"
	"slices"
	"strings"

	"github.com/sandclave/sandclave/internal/standardloops"
)

var (
	loopRequirements = standardloops.Catalog().Requirements
	loopAlias        = regexp.MustCompile(`\bconst\s+([a-zA-Z_$][\w$]*)\s*=\s*` + standardloops.BindingName + `\.(\w+)\s*;`)
	loopFunction     = regexp.MustCompile(`[a-zA-Z_$][\w$]*\s*\(`)
	loopCall         = regexp.MustCompile(`([a-zA-Z_$][\w$]*)\s*\.\s*(\w+)\s*\(`)
)

// MissingLoopGrants checks direct standard-library calls in a resolved bundle.
// This is advisory. Dynamic calls and handler bodies still need host checks.
func MissingLoopGrants(src string, granted map[string]bool) []string {
	src = strings.ReplaceAll(src, standardloops.Source, "")
	aliases := loopAlias.FindAllStringSubmatchIndex(src, -1)
	if len(aliases) == 0 {
		return nil
	}
	mask := computeNonCodeMask(src)
	names := map[string]string{}
	for _, m := range aliases {
		if !mask[m[0]] {
			names[src[m[2]:m[3]]] = src[m[4]:m[5]]
		}
	}
	var missing []string
	for _, m := range loopFunction.FindAllStringIndex(src, -1) {
		if mask[m[0]] {
			continue
		}
		name := strings.TrimSpace(src[m[0] : m[1]-1])
		method, found := names[name]
		if !found || strings.HasSuffix(strings.TrimSpace(src[:m[0]]), ".") {
			continue
		}
		for _, cap := range loopRequirements[method] {
			if !granted[cap] {
				missing = append(missing, method+" requires "+cap)
			}
		}
	}
	slices.Sort(missing)
	return slices.Compact(missing)
}

const MissingModelWarning = "No default model configured. Select a model before live chat. Mock tests can still run."

// UsesChat is an advisory check for direct calls and standard helpers.
func UsesChat(src string) bool {
	for _, grant := range MissingLoopGrants(src, nil) {
		if strings.HasSuffix(grant, " requires llm.chat") {
			return true
		}
	}
	src = strings.ReplaceAll(src, standardloops.Source, "")
	mask := computeNonCodeMask(src)
	for _, m := range loopCall.FindAllStringSubmatchIndex(src, -1) {
		if !mask[m[0]] && src[m[2]:m[3]] == "llm" && src[m[4]:m[5]] == "chat" {
			return true
		}
	}
	return false
}
