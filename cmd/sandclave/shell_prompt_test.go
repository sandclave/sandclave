package main

import (
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/shelljobs"
	"github.com/sandclave/sandclave/internal/core/shellops"
	"github.com/sandclave/sandclave/internal/drivers/nixpkg"
)

func TestShellToolContext(t *testing.T) {
	cfg := &config.Config{Environments: map[string]config.Environment{
		"studio": {Image: config.StudioAlpine},
		"custom": {Image: "private.example/secret"},
	}}
	jobs := &shelljobs.Service{}
	w := agentWiring{cfg: cfg, shellFront: &shellops.Front{Jobs: jobs}}
	if got := w.shellToolContext(t.Context()); got != nil {
		t.Fatalf("unbound shell: %+v", got)
	}
	profile := map[string]any{"environment": "studio", "network": "public", "env": map[string]string{"TOKEN": "secret"}, "workdir": "secret"}
	ctx := session.WithShell(t.Context(), profile)
	got := w.shellToolContext(ctx)
	if !got.PackagesDisabled || !strings.Contains(got.Summary, "disabled") {
		t.Fatal(got)
	}
	jobs.SetNixEngine(&nixpkg.Engine{})
	got = w.shellToolContext(ctx)
	for _, want := range []string{"Alpine", "BusyBox", "/workspace", "Public network", "Nix packages enabled"} {
		if got.PackagesDisabled || !strings.Contains(got.Summary, want) || strings.Contains(got.Summary, "secret") {
			t.Fatalf("expected %q in safe context: %+v", want, got)
		}
	}
	profile["environment"], profile["network"] = "custom", "none"
	cfg.Runtime.Sandbox.Provider = "remote"
	got = w.shellToolContext(ctx)
	if got.PackagesDisabled || !strings.Contains(got.Summary, "worker") || !strings.Contains(got.Summary, "Networking is off") || strings.Contains(got.Summary, "Alpine") || strings.Contains(got.Summary, "secret") {
		t.Fatalf("remote defaults: %+v", got)
	}
}
