package standardtools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCatalog(t *testing.T) {
	var c struct {
		Tools map[string]struct {
			Name, Description, Group, Capability, Effect, Invoke string
			Params                                               struct {
				Properties map[string]any
				Required   []string
			}
		}
		Presets map[string][]string
	}
	if err := json.Unmarshal([]byte(catalog), &c); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for id, def := range c.Tools {
		if def.Name != strings.ReplaceAll(id, ".", "_") || names[def.Name] || def.Description == "" || def.Group == "" || def.Capability == "" || def.Effect == "" || def.Invoke == "" {
			t.Errorf("invalid or duplicate definition %s", id)
		}
		names[def.Name] = true
		for _, key := range def.Params.Required {
			if def.Params.Properties[key] == nil {
				t.Errorf("%s requires missing field %s", id, key)
			}
		}
	}
	for preset, ids := range c.Presets {
		for _, id := range ids {
			def, ok := c.Tools[id]
			if !ok || def.Effect == "delete" || preset == "readonly" && def.Effect != "read" {
				t.Errorf("unexpected member %s in %s", id, preset)
			}
		}
	}
}
