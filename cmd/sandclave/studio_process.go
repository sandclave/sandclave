package main

import (
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/sandclave/sandclave/internal/config"
)

// Only the dedicated Studio launch mode owns these overrides. Keep the saved
// deployment portable: it can still be run as an ordinary standalone process.
func configureStudioProcess(cfg *config.Config, socket string) error {
	if cfg.IsRegional() || cfg.ConfigStoreMode() == "database" || !config.LoopbackListen(cfg.Gateway.Listen) {
		return errors.New("use a single local deployment with a loopback gateway and file configuration")
	}
	if runtime.GOOS == "windows" {
		if !strings.HasPrefix(socket, `\\.\pipe\sandclave-studio-`) {
			return errors.New("expected a Studio named pipe")
		}
	} else if !filepath.IsAbs(socket) {
		return errors.New("expected an absolute Studio socket path")
	}
	off := false
	cfg.Runtime.Admin = config.AdminConfig{Socket: socket, TCP: &off}
	return nil
}

// A non-nil default lets the private desktop broker accept per-turn
// overrides. Never infer desktop ownership from a loopback address.
func localTraceDetails(cfg *config.Config, socket string) *bool {
	s := cfg.Runtime.Studio
	if socket == "" || !s.IsEnabled() || cfg.Runtime.Cells.Enabled || s.TracePayloads {
		return nil
	}
	enabled := s.LocalTraceDetails == nil || *s.LocalTraceDetails
	return &enabled
}

// Older desktop starters omitted runtime.studio.workspace. Use the same
// root as init for a local workspace that has never saved into studio/.
// Keep existing Studio projects, prompts and loops together at their old root.
func studioWorkspaceRoot(source config.Source, configured string, desktop bool) string {
	if !desktop || configured != "" || source.IsDir {
		return configured
	}
	if _, err := os.Lstat(filepath.Join(source.Dir, "studio")); os.IsNotExist(err) {
		return source.Dir
	}
	return configured
}

func readStudioToken(r io.Reader) (string, error) {
	var raw [64]byte
	if _, err := io.ReadFull(r, raw[:]); err != nil {
		return "", err
	}
	if _, err := hex.DecodeString(string(raw[:])); err != nil {
		return "", errors.New("invalid Studio token")
	}
	return string(raw[:]), nil
}
