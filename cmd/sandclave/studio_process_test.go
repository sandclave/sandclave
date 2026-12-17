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
)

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
		source, file, _ := ws.SourcePaths("echo", false)
		if source != filepath.Join(dir, "loops", "echo.ts") || file != source {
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
