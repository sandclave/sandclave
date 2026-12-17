package main

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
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
