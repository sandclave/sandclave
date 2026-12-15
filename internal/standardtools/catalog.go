// Package standardtools assembles the opt-in TypeScript library from trusted,
// embedded sources. No agent or model input participates in code generation.
package standardtools

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

//go:embed catalog.json
var catalog string

//go:embed factory.ts
var factory string

//go:embed library.ts.tmpl
var library string

// Digest lets Studio verify that its local, editable sources match the runtime.
var Digest = fmt.Sprintf("%x", sha256.Sum256([]byte(catalog+factory+library)))

var capabilities = map[string]string{}

// Capability returns the host grant for a model-facing standard tool name.
func Capability(name string) string { return capabilities[name] }

// Source is compiled by the VM only for opted-in loops.
var Source = assemble()

// Package is an optional scriptpkg alias for projects using af-import.
var Package = packageSource()

func packageSource() string {
	var c struct{ Tools map[string]any }
	if err := json.Unmarshal([]byte(catalog), &c); err != nil {
		panic(err)
	}
	var ids []string
	for id := range c.Tools {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	data, _ := json.Marshal(ids)
	return `const standardTools = (() => {
  const api = { use: tool.use, builtin: tool.builtin };
  for (const id of ` + string(data) + `) {
    const path = id.split(".");
    const key = path.pop();
    let group = api;
    for (const part of path) group = group[part] || (group[part] = {});
    group[key] = (options) => tool.builtin(id, options);
  }
  return api;
})();`
}

func assemble() string {
	var c struct {
		Tools   map[string]map[string]any `json:"tools"`
		Presets map[string][]string       `json:"presets"`
	}
	if err := json.Unmarshal([]byte(catalog), &c); err != nil {
		panic(err)
	}
	var calls []string
	for id, spec := range c.Tools {
		capabilities[spec["name"].(string)] = spec["capability"].(string)
		calls = append(calls, fmt.Sprintf("%q: (a, run) => %s", id, spec["invoke"].(string)))
		delete(spec, "invoke")
	}
	sort.Strings(calls)
	data, err := json.Marshal(c)
	if err != nil {
		panic(err)
	}
	return strings.NewReplacer("/*FACTORY*/", factory, "/*CATALOG*/", string(data), "/*CALLS*/", "{"+strings.Join(calls, ",\n")+"}").Replace(library)
}

//go:generate go run ./generate

// Names returns the public TS unions from the same catalog used by the VM.
func Names() string {
	var c struct {
		Tools   map[string]struct{ Group string }
		Presets map[string][]string
	}
	if err := json.Unmarshal([]byte(catalog), &c); err != nil {
		panic(err)
	}
	groups := map[string]bool{}
	var names, groupNames []string
	for id, t := range c.Tools {
		groups[t.Group] = true
		names = append(names, id)
	}
	for group := range groups {
		groupNames = append(groupNames, group)
	}
	for preset := range c.Presets {
		groupNames = append(groupNames, "preset."+preset)
	}
	sort.Strings(names)
	sort.Strings(groupNames)
	var b strings.Builder
	for _, set := range []struct {
		name   string
		values []string
	}{{"StandardToolName", names}, {"StandardToolGroup", groupNames}} {
		fmt.Fprintf(&b, "export type %s =\n", set.name)
		for i, v := range set.values {
			fmt.Fprintf(&b, "  | %q", v)
			if i == len(set.values)-1 {
				b.WriteString(";")
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}
