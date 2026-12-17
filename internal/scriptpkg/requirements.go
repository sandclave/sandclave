package scriptpkg

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/sandclave/sandclave/internal/standardloops"
)

var (
	loopAlias = regexp.MustCompile(`\bconst\s+([a-zA-Z_$][\w$]*)\s*=\s*` + standardloops.BindingName + `\s*;`)
	loopCall  = regexp.MustCompile(`([a-zA-Z_$][\w$]*)\s*\.\s*(\w+)\s*\(`)
)

// MissingLoopGrants checks direct standard-library calls in a resolved bundle.
// This is advisory. Dynamic calls and handler bodies still need host checks.
func MissingLoopGrants(src string, granted map[string]bool) []string {
	aliases := loopAlias.FindAllStringSubmatchIndex(src, -1)
	if len(aliases) == 0 {
		return nil
	}
	mask := computeNonCodeMask(src)
	names := map[string]bool{}
	for _, m := range aliases {
		if !mask[m[0]] {
			names[src[m[2]:m[3]]] = true
		}
	}
	var desc standardloops.Descriptor
	if err := json.Unmarshal([]byte(standardloops.DescriptorJSON), &desc); err != nil {
		panic(err)
	}
	var missing []string
	for _, m := range loopCall.FindAllStringSubmatchIndex(src, -1) {
		if mask[m[0]] || !names[src[m[2]:m[3]]] {
			continue
		}
		method := src[m[4]:m[5]]
		for _, cap := range desc.Requirements[method] {
			if !granted[cap] {
				missing = append(missing, "loops."+method+" requires "+cap)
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
