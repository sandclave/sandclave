package script

// Binding identifies a value declaration in a source file.
type Binding struct {
	Name string
	Line int
}

// TopLevelBindings finds named declarations that would share the script's
// global scope. The boolean indicates an ES export. Use the TS lexer so local
// functions and declaration-like text in comments or literals stay inert.
func TopLevelBindings(src string) ([]Binding, bool) {
	tokens := lex(src)
	var bindings []Binding
	depth := 0
	exports := false
	for i, t := range tokens {
		switch t.raw {
		case "{", "(", "[":
			depth++
		case "}", ")", "]":
			depth--
		}
		if depth != 0 || t.kind != tokIdent {
			continue
		}
		switch t.raw {
		case "export":
			if i == 0 || tokens[i-1].raw != "." {
				exports = true
			}
			continue
		case "function", "class", "var", "let", "const":
		default:
			continue
		}

		// A named function or class expression does not introduce a
		// binding outside its own body, including after a line break.
		p := i - 1
		if p >= 0 && tokens[p].raw == "async" {
			p--
		}
		if p >= 0 {
			prev := tokens[p]
			switch prev.raw {
			case ";", "}", "export":
			default:
				if prev.line == t.line || !prev.isValueEnd() || prev.raw == "declare" {
					continue
				}
			}
		}

		j := i + 1
		if j < len(tokens) && t.raw == "function" && tokens[j].raw == "*" {
			j++
		}
		if j < len(tokens) && tokens[j].kind == tokIdent {
			bindings = append(bindings, Binding{Name: tokens[j].raw, Line: tokens[j].line})
		}
	}
	return bindings, exports
}
