package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"runtime"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
)

// Only the private Studio child resolves binaries against its installation.
// Never substitute a binary from PATH when the installation is incomplete.
func studioSandbox(cfg config.SandboxConfig, data string, envs map[string]sandbox.EnvSpec, log *slog.Logger) (sandbox.Runner, sandbox.Inspector, func()) {
	release := func() {}
	exe, err := os.Executable()
	if err != nil {
		// Studio launches this child with an absolute path.
		exe = os.Args[0]
	}
	dir := filepath.Join(filepath.Dir(exe), "sandbox")
	env := envs["studio"]
	if cfg.ProviderName() == "microsandbox" {
		bin := cfg.Microsandbox
		if bin == "" {
			bin = filepath.Join(dir, "microsandbox", "msb")
			if runtime.GOOS == "windows" {
				bin += ".exe"
			}
		}
		m := sandbox.NewMicrosandbox(bin, data, log)
		if cfg.Microsandbox == "" && env.Image == config.StudioAlpine {
			release = m.UseBundledImage(env.Image, filepath.Join(dir, "alpine.tar"))
		}
		return m, m, release
	}

	if cfg.Runsc == "" {
		// The Debian dependency owns runsc and its matching gvisor-bin
		// helpers. Keep them together and do not search the workspace PATH.
		cfg.Runsc = "/usr/bin/runsc"
	}
	r := sandbox.NewRunsc(cfg.Runsc, data, log)
	r.RequireLimits = true
	if env.Image == config.StudioAlpine {
		root, err := os.MkdirTemp(filepath.Dir(exe), "alpine-")
		if err == nil {
			err = sandbox.UnpackStudioRootfs(root, filepath.Join(dir, "alpine.tar.gz"))
		}
		if err != nil {
			log.Warn("Studio root filesystem unavailable", "err", err)
			if root != "" {
				os.RemoveAll(root)
			}
			root = ""
		} else {
			release = func() { os.RemoveAll(root) }
		}
		env.Image, env.Rootfs = "", root
		envs["studio"] = env
	}
	return r, r, release
}
