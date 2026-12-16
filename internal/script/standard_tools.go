package script

import "strings"

// usesStandardTools detects an opt-in before the VM freezes its namespaces.
// Use the TS lexer so strings, docs and commented-out registrations stay inert.
func usesStandardTools(src string) bool {
	if !strings.Contains(src, "tool") || (!strings.Contains(src, "builtin") && !strings.Contains(src, "use") && !strings.Contains(src, "set")) {
		return false
	}
	tokens := lex(src)
	for i, t := range tokens {
		if t.raw == "tool" && i+2 < len(tokens) && tokens[i+1].raw == "." {
			switch tokens[i+2].raw {
			case "use", "builtin", "set":
				return true
			}
		}
	}
	return false
}
