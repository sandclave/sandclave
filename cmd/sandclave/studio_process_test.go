package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
)

func TestStudioMicrosandboxDNS(t *testing.T) {
	for _, tc := range []struct {
		name, binary, image string
		wantProxy           bool
	}{
		{"bundled", "", config.StudioAlpine, runtime.GOOS == "windows"},
		{"custom launcher", "msb", config.StudioAlpine, false},
		{"custom image", "", "custom:latest", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.SandboxConfig{Provider: "microsandbox", Microsandbox: tc.binary}
			envs := map[string]sandbox.EnvSpec{"studio": {Image: tc.image}}
			runner, _, release := studioSandbox(cfg, t.TempDir(), envs, nil)
			defer release()
			if got := runner.(*sandbox.Microsandbox).StudioDNS != nil; got != tc.wantProxy {
				t.Fatalf("Studio DNS proxy on %s/%s = %v, want %v", runtime.GOOS, runtime.GOARCH, got, tc.wantProxy)
			}
		})
	}
}

func TestStudioPrivateControl(t *testing.T) {
	token := strings.Repeat("a1", 32)
	r := strings.NewReader(token + "rest")
	if got, err := readStudioToken(r); err != nil || got != token || r.Len() != 4 {
		t.Fatal("wrong control framing")
	}
	for _, bad := range []string{"", token[1:], strings.Repeat("x", 64)} {
		if _, err := readStudioToken(strings.NewReader(bad)); err == nil {
			t.Fatal("accepted invalid credential")
		}
	}
	socket := filepath.Join(t.TempDir(), "admin.sock")
	if runtime.GOOS == "windows" {
		socket = `\\.\pipe\sandclave-studio-test`
	}
	var cfg config.Config
	cfg.Gateway.Listen = ":8080"
	if configureStudioProcess(&cfg, socket) == nil {
		t.Fatal("public gateway accepted")
	}
	cfg.Gateway.Listen = "127.0.0.1:0"
	if configureStudioProcess(&cfg, "relative") == nil {
		t.Fatal("invalid socket accepted")
	}
	cfg.Runtime.ConfigStore = "database"
	if configureStudioProcess(&cfg, socket) == nil {
		t.Fatal("database config accepted")
	}
	cfg.Runtime.ConfigStore = "file"
	if err := configureStudioProcess(&cfg, socket); err != nil || cfg.Runtime.Admin.TCPEnabled() || cfg.Runtime.Admin.Socket != socket {
		t.Fatal("admin should only be available on the private transport", err)
	}
}

func TestStudioStarterSavesLoopInPlace(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	if code := cmdInit([]string{"-studio-local", dir}, &stdout, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	src, err := config.ResolveSource(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(src.Path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Runtime.Studio.Workspace != dir {
		t.Fatalf("unexpected generated workspace: %q", cfg.Runtime.Studio.Workspace)
	}
	for _, configured := range []string{cfg.Runtime.Studio.Workspace, ""} {
		root := studioWorkspaceRoot(src, configured, true)
		ws := studio.NewWorkspace("", src.Path, root, cfg, nil)
		source, file, _ := ws.SourcePaths("assistant", false)
		if source != filepath.Join(dir, "loops", "assistant.ts") || file != source {
			t.Fatalf("configured root %q: %q would save to %q", configured, source, file)
		}
	}
	if got := studioWorkspaceRoot(src, "", false); got != "" {
		t.Fatal("changed standalone default")
	}
	custom := filepath.Join(dir, "custom")
	if got := studioWorkspaceRoot(src, custom, true); got != custom {
		t.Fatal("overrode explicit workspace")
	}
	if err := os.Mkdir(filepath.Join(dir, "studio"), 0700); err != nil {
		t.Fatal(err)
	}
	if got := studioWorkspaceRoot(src, "", true); got != "" {
		t.Fatal("redirected an existing studio workspace")
	}
}

func TestStudioNixPaths(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", "")
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	host := filepath.Join(dir, ".nix-profile", "bin", "nix")
	if runtime.GOOS == "windows" {
		host += ".exe"
	}
	if err := os.MkdirAll(filepath.Dir(host), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(host, nil, 0700); err != nil {
		t.Fatal(err)
	}
	bundled := filepath.Join(dir, "Sandclave Studio.app", "bin", "nova-nix")
	private := filepath.Join(dir, "sandbox", "nova-store")
	t.Setenv("SANDCLAVE_STUDIO_NOVA_NIX", bundled)
	check := func(platform, backend, override, wantBin, wantStore string) {
		t.Helper()
		cfg := config.NixConfig{Backend: backend, NixBin: override}
		bin, store := studioNixPaths(cfg, filepath.Join(dir, "sandbox"), platform)
		if bin != wantBin || store != wantStore {
			t.Errorf("%s backend %q: got (%q, %q), want (%q, %q)", platform, backend, bin, store, wantBin, wantStore)
		}
	}
	for _, platform := range []string{"darwin", "windows"} {
		for _, backend := range []string{"", "auto", "nova-nix"} {
			check(platform, backend, "", bundled, private)
		}
		check(platform, "nix", "", host, "")
		check(platform, "auto", "custom", "custom", "")
	}
	check("linux", "auto", "", host, "")
	check("linux", "nova-nix", "", "", "")
	for _, invalid := range []string{"", "relative/nova-nix"} {
		t.Setenv("SANDCLAVE_STUDIO_NOVA_NIX", invalid)
		check("darwin", "auto", "", host, "")
		check("darwin", "nova-nix", "", "", "")
	}
}

func TestLocalTraceDetailsDefault(t *testing.T) {
	var cfg config.Config
	cfg.Gateway.Listen = "127.0.0.1:8080"
	if localTraceDetails(&cfg, "") != nil {
		t.Fatal("standalone loopback server accepted local trace overrides")
	}
	if details := localTraceDetails(&cfg, "desktop"); details == nil || !*details || cfg.Runtime.Studio.TracePayloads {
		t.Fatal("expected operation details without payloads in bundled workspaces")
	}
	off, on := false, true
	cfg.Runtime.Studio.LocalTraceDetails = &off
	if details := localTraceDetails(&cfg, "desktop"); details == nil || *details {
		t.Fatal("workspace opt-out must retain explicit per-turn control")
	}
	cfg.Runtime.Studio.LocalTraceDetails = &on
	if localTraceDetails(&cfg, "") != nil {
		t.Fatal("portable desktop configuration changed standalone capture")
	}
	cfg.Runtime.Studio.TracePayloads = true
	if localTraceDetails(&cfg, "desktop") != nil {
		t.Fatal("explicit full payload capture must take precedence")
	}
	cfg.Runtime.Studio.TracePayloads = false
	cfg.Runtime.Cells.Enabled = true
	if localTraceDetails(&cfg, "desktop") != nil {
		t.Fatal("cell runtime accepted local trace overrides")
	}
}
