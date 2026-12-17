package session

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

type stubShellResolver struct{}

func (stubShellResolver) ResolveShellInfo(ctx context.Context, _ string, raw map[string]any) map[string]any {
	u := PersonalUUIDFromCtx(ctx)
	maxT := float64(600)
	if u == "tenant-free" {
		maxT = 120
	}
	out := sanitizeShellInfo(raw)
	out["max_timeout"] = maxT
	if t, ok := out["timeout"].(float64); ok && t > maxT {
		out["timeout"] = maxT
	}
	return out
}

func TestActorInfoJSONShellResolverAndSanitize(t *testing.T) {
	a := &Actor{
		Identity: Identity{SessionID: "s1", Agent: "coder"},
		Info: &Info{
			Name: "coder",
			Shell: map[string]any{
				"provider":               "sandbox",
				"environment":            "alpine",
				"timeout":                300 * time.Second,
				"default_timeout":        60 * time.Second,
				"max_timeout":            600 * time.Second,
				"background_max_timeout": 7200 * time.Second,
			},
		},
	}

	// Without resolver: sanitizeShellInfo converts durations to seconds and drops default_timeout.
	var noRes map[string]any
	if err := json.Unmarshal([]byte(a.infoJSON(context.Background())), &noRes); err != nil {
		t.Fatal(err)
	}
	sh, _ := noRes["shell"].(map[string]any)
	if sh["timeout"] != float64(300) || sh["max_timeout"] != float64(600) || sh["background_max_timeout"] != float64(7200) {
		t.Fatalf("sanitized shell = %+v", sh)
	}
	if _, has := sh["default_timeout"]; has {
		t.Fatalf("did not expect default_timeout in sanitized shell: %+v", sh)
	}

	// With resolver: per-turn tenant context drives effective max_timeout/timeout.
	a.SetShellInfoResolver(stubShellResolver{})
	uFree := "tenant-free"
	ctxFree := a.opContext(context.Background(), &Message{
		ID:         "m1",
		Type:       "user",
		From:       "user:tenant-free",
		Provenance: &Provenance{Kind: "channel", UserUUID: &uFree},
	})
	var freeInfo map[string]any
	if err := json.Unmarshal([]byte(a.infoJSON(ctxFree)), &freeInfo); err != nil {
		t.Fatal(err)
	}
	freeSh, _ := freeInfo["shell"].(map[string]any)
	if freeSh["timeout"] != float64(120) || freeSh["max_timeout"] != float64(120) {
		t.Fatalf("tenant-free shell = %+v; want 120/120", freeSh)
	}
}

func TestInlineToolDiscoveryUsesBoundShell(t *testing.T) {
	a := &Actor{
		Info: &Info{Shell: map[string]any{"environment": "studio"}},
		handlers: map[string]OpHandler{
			"tools.declared": func(ctx context.Context, op Op) (string, bool) {
				return "{}", ShellFromCtx(ctx)["environment"] == "studio"
			},
		},
	}
	if _, ok, _ := a.dispatchInline(t.Context(), Op{Type: "tools.declared"}, &Message{}); !ok {
		t.Fatal("tool discovery lost the shell profile")
	}
}
