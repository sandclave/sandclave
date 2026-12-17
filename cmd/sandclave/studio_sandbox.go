package main

import (
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
	"github.com/sandclave/sandclave/internal/worker/netstack"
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
			// Both Windows builds use the same Microsandbox resolver.
			// Bypass the 0.8.5 disconnect seen on ARM64 and retain its firewall.
			if runtime.GOOS == "windows" {
				m.StudioDNS = netstack.StartStudioDNS
			}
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
	r.StudioNetworkHelper = filepath.Join(dir, "studio-net")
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

// Only the bundled evaluator gets a private store. An explicit binary
// or backend takes precedence over Studio's platform defaults.
func studioNixPaths(cfg config.NixConfig, sandboxDir, platform string) (bin, store string) {
	if cfg.NixBin != "" {
		return cfg.NixBin, ""
	}
	backend := strings.ToLower(strings.TrimSpace(cfg.Backend))
	if backend != "nix" && (platform == "windows" || platform == "darwin") {
		if bundled := os.Getenv("SANDCLAVE_STUDIO_NOVA_NIX"); filepath.IsAbs(bundled) {
			return bundled, filepath.Join(sandboxDir, "nova-store")
		}
	}
	if backend == "nova-nix" || (platform == "windows" && backend != "nix") {
		return "", "" // Let the engine discover nova-nix on PATH.
	}
	return studioHostNix(), ""
}

// A desktop launch may not source the user's shell profile.
func studioHostNix() string {
	if bin, err := exec.LookPath("nix"); err == nil {
		return bin
	}
	if home, err := os.UserHomeDir(); err == nil {
		for _, profile := range []string{".nix-profile", ".local/state/nix/profile"} {
			if bin, err := exec.LookPath(filepath.Join(home, profile, "bin", "nix")); err == nil {
				return bin
			}
		}
	}
	if bin, err := exec.LookPath("/nix/var/nix/profiles/default/bin/nix"); err == nil {
		return bin
	}
	return ""
}
