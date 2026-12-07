package tools

import (
	"context"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
)

func TestRequireCapabilitiesHidesRestrictedTool(t *testing.T) {
	r := NewRegistry()
	r.Register(ToolSpec{
		Name:               "api:http_probe",
		RequiresCapability: "net.http",
		Invoke:             func(context.Context, map[string]any) (any, error) { return nil, nil },
	})
	set := r.Expose(nil, config.ToolsPolicy{}, false)
	if got := len(set.RequireCapabilities(map[string]bool{"tools": true}).Tools); got != 0 {
		t.Fatalf("tool visible without net.http: %d tools", got)
	}
	if got := len(set.RequireCapabilities(map[string]bool{"tools": true, "net.http": true}).Tools); got != 1 {
		t.Fatalf("tool hidden with net.http: %d tools", got)
	}
}
