package script

import "strings"

// usesStandardTools detects an opt-in before the VM freezes its namespaces.
// Use the TS lexer so strings, docs and commented-out registrations stay inert.
func usesStandardTools(src string) bool {
	if !strings.Contains(src, "tool") || (!strings.Contains(src, "builtin") && !strings.Contains(src, "use")) {
		return false
	}
	tokens := lex(src)
	for i, t := range tokens {
		if t.raw == "tool" && i+2 < len(tokens) && tokens[i+1].raw == "." && (tokens[i+2].raw == "use" || tokens[i+2].raw == "builtin") {
			return true
		}
	}
	return false
}
