package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
)

type recordingStreamRunner struct {
	lastSpec sandbox.Spec
	cleaned  int
}

func (r *recordingStreamRunner) Available() error { return nil }
func (r *recordingStreamRunner) Run(context.Context, sandbox.Spec) (*sandbox.Result, error) {
	return &sandbox.Result{}, nil
}
func (r *recordingStreamRunner) PrepareCommand(_ context.Context, spec sandbox.Spec) (*sandbox.PreparedCommand, error) {
	r.lastSpec = spec
	return &sandbox.PreparedCommand{
		Cmd:     exec.Command("true"),
		Cleanup: func() { r.cleaned++ },
	}, nil
}

func TestPrepareMCPCommand(t *testing.T) {
	dir := t.TempDir()
	rootfs := filepath.Join(dir, "rootfs")
	if err := os.MkdirAll(rootfs, 0o755); err != nil {
		t.Fatal(err)
	}
	docsDir := filepath.Join(dir, "docs")
	if err := os.MkdirAll(docsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	runner := &recordingStreamRunner{}
	envs := sandbox.NewEnvs(dir, map[string]sandbox.EnvSpec{
		"node": {Rootfs: rootfs, Env: map[string]string{"BASE": "1"}},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	w := &sandboxWiring{
		runner:     runner,
		envs:       envs,
		sandboxDir: filepath.Join(dir, "sbx"),
		limits:     sandbox.Limits{MemoryBytes: 256 << 20},
		cfg:        &config.Config{},
		log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	resolveCred := func(_ context.Context, raw string) (string, bool) {
		if raw == "cred:gh_tok" {
			return "ghp_secret", true
		}
		if raw == "cred:missing" {
			return "", false
		}
		return raw, true
	}

	srv := config.MCPServer{
		Command: "npx",
		Args:    []string{"-y", "@modelcontextprotocol/server-github"},
		Sandbox: &config.MCPSandboxConfig{
			Env:     "node",
			EnvVars: map[string]string{"GITHUB_TOKEN": "cred:gh_tok"},
			Mounts:  []config.MCPSandboxMount{{Source: "./docs", Dest: "/docs"}},
		},
	}

	cmd, cleanup, err := w.PrepareMCPCommand(context.Background(), "git/hub", srv, dir, resolveCred)
	if err != nil {
		t.Fatalf("PrepareMCPCommand: %v", err)
	}
	if cmd == nil || cleanup == nil {
		t.Fatal("expected non-nil cmd and cleanup")
	}
	wantArgv := []string{"npx", "-y", "@modelcontextprotocol/server-github"}
	if !slices.Equal(runner.lastSpec.Argv, wantArgv) {
		t.Fatalf("Argv = %v, want %v", runner.lastSpec.Argv, wantArgv)
	}
	if runner.lastSpec.Env["GITHUB_TOKEN"] != "ghp_secret" || runner.lastSpec.Env["BASE"] != "1" {
		t.Fatalf("unexpected sandbox env: %v", runner.lastSpec.Env)
	}
	if len(runner.lastSpec.Binds) != 1 || runner.lastSpec.Binds[0].Source != docsDir || !runner.lastSpec.Binds[0].ReadOnly {
		t.Fatalf("unexpected mounts: %+v", runner.lastSpec.Binds)
	}
	if runner.lastSpec.Network != "none" {
		t.Fatalf("Network = %q, want none", runner.lastSpec.Network)
	}
	ws := runner.lastSpec.Workspace
	if _, err := os.Stat(ws); err != nil {
		t.Fatalf("expected workspace %q to exist: %v", ws, err)
	}
	cleanup()
	if runner.cleaned != 1 {
		t.Fatalf("inner cleanup called %d times, want 1", runner.cleaned)
	}
	if _, err := os.Stat(ws); !os.IsNotExist(err) {
		t.Fatalf("expected workspace %q removed on cleanup", ws)
	}

	// Unresolved credential must fail closed and leave no workspace behind.
	bad := srv
	bad.Sandbox = &config.MCPSandboxConfig{
		Rootfs:  rootfs,
		EnvVars: map[string]string{"BAD": "cred:missing"},
	}
	if _, _, err := w.PrepareMCPCommand(context.Background(), "bad", bad, dir, resolveCred); err == nil || !strings.Contains(err.Error(), "unresolved credential") {
		t.Fatalf("expected unresolved credential error, got %v", err)
	}
}
