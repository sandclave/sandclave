package tools

import (
	"context"
	"reflect"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
)

func testToolRegistry() *Registry {
	r := NewRegistry()
	r.Register(ToolSpec{
		Name:        "mcp:docs/search",
		Description: "Search documentation.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{"type": "string", "description": "Search query"},
			},
			"required": []string{"query"},
		},
		Autonomous: true,
		Invoke: func(_ context.Context, args map[string]any) (any, error) {
			return map[string]any{"ok": true, "query": args["query"]}, nil
		},
	})
	r.Register(ToolSpec{
		Name:        "http:billing_charge",
		Description: "Create a test charge.",
		Parameters: map[string]any{
			"type":       "object",
			"properties": map[string]any{"amount": map[string]any{"type": "number"}},
			"required":   []string{"amount"},
		},
		Invoke: func(context.Context, map[string]any) (any, error) {
			return map[string]any{"ok": true}, nil
		},
	})
	return r
}

func TestRegistryExpose(t *testing.T) {
	r := testToolRegistry()
	as := r.Expose([]string{"mcp:docs/search"}, config.ToolsPolicy{Default: "all"}, false)
	if len(as.Tools) != 1 {
		t.Fatalf("expected 1 tool, got %d", len(as.Tools))
	}
	if _, ok := as.ByName["mcp:docs/search"]; !ok {
		t.Fatal("mcp:docs/search not exposed")
	}
}

// TestExposeDefaultNone: with tools.policy.default: none and no skills, an
// agent exposes zero tools — even though tools are registered. Default all
// (or unset) still exposes everything, and explicit skills filter exactly.
func TestExposeDefaultNone(t *testing.T) {
	r := testToolRegistry()

	as := r.Expose(nil, config.ToolsPolicy{Default: "none"}, false)
	if len(as.Tools) != 0 {
		t.Fatalf("default none + no skills: expected 0 tools, got %d", len(as.Tools))
	}
	if len(as.ByName) != 0 {
		t.Fatalf("default none + no skills: ByName not empty: %d", len(as.ByName))
	}

	all := len(r.tools)
	for _, pol := range []config.ToolsPolicy{{Default: "all"}, {}} {
		as = r.Expose(nil, pol, false)
		if len(as.Tools) != all {
			t.Fatalf("default %q: expected %d tools, got %d", pol.Default, all, len(as.Tools))
		}
	}

	as = r.Expose([]string{"mcp:docs/search"}, config.ToolsPolicy{Default: "none"}, false)
	if len(as.Tools) != 1 {
		t.Fatalf("explicit skills under default none: expected 1 tool, got %d", len(as.Tools))
	}
	if _, ok := as.ByName["mcp:docs/search"]; !ok {
		t.Fatal("explicit skill not exposed under default none")
	}
}

// TestJSONOmitsEmptyRequired: an empty `required` in a tool schema must never
// be emitted — it round-trips through script as `{}`, invalid JSON Schema.
func TestJSONOmitsEmptyRequired(t *testing.T) {
	spec := ToolSpec{
		Name: "t",
		Parameters: map[string]any{
			"type":       "object",
			"properties": map[string]any{"q": map[string]any{"type": "string"}},
			"required":   []string{},
		},
	}
	fn := spec.JSON()["function"].(map[string]any)
	params := fn["parameters"].(map[string]any)
	if _, has := params["required"]; has {
		t.Fatalf("empty required should be omitted, got %v", params["required"])
	}

	// Non-empty required survives; nested empty required is dropped.
	spec.Parameters["required"] = []string{"q"}
	spec.Parameters["properties"] = map[string]any{
		"sub": map[string]any{"type": "object", "required": []any{}, "properties": map[string]any{}},
	}
	params = spec.JSON()["function"].(map[string]any)["parameters"].(map[string]any)
	if _, has := params["required"]; !has {
		t.Fatal("non-empty required should be kept")
	}
	sub := params["properties"].(map[string]any)["sub"].(map[string]any)
	if _, has := sub["required"]; has {
		t.Fatalf("nested empty required should be omitted, got %v", sub["required"])
	}
}

// TestNormalizeSchemaDropsMangledRequired: a `required` that already crossed
// the bridge as an object is dropped (defense in depth at any boundary).
func TestNormalizeSchemaDropsMangledRequired(t *testing.T) {
	in := map[string]any{
		"type":     "object",
		"required": map[string]any{},
		"items":    map[string]any{"type": "string", "required": map[string]any{}},
	}
	out := NormalizeSchema(in)
	if _, has := out["required"]; has {
		t.Fatalf("object-form required should be dropped: %v", out["required"])
	}
	items := out["items"].(map[string]any)
	if _, has := items["required"]; has {
		t.Fatalf("nested object-form required should be dropped: %v", items["required"])
	}
	// The input map is not mutated.
	if _, has := in["required"]; !has {
		t.Fatal("NormalizeSchema must copy, not mutate the input")
	}
}

func TestRegistryHasNoDefaultBuiltinTools(t *testing.T) {
	r := NewRegistry()
	if len(r.Names()) != 0 {
		t.Fatalf("expected empty default registry, got %v", r.Names())
	}
	if !reflect.DeepEqual(r.Expose(nil, config.ToolsPolicy{}, false).Tools, []ToolSpec{}) && len(r.Expose(nil, config.ToolsPolicy{}, false).Tools) != 0 {
		t.Fatalf("expected 0 exposed tools from empty registry")
	}
}

func TestForbidden(t *testing.T) {
	r := testToolRegistry()
	as := r.Expose([]string{"mcp:docs/search"}, config.ToolsPolicy{Forbidden: []string{"mcp:docs/search"}}, false)
	if len(as.Tools) != 0 {
		t.Fatalf("expected no tools, got %d", len(as.Tools))
	}
}
