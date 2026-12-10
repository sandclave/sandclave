package main

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/drivers/nixpkg"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
)

func newSandboxRunner(sbx config.SandboxConfig, dir string, log *slog.Logger) (sandbox.Runner, sandbox.Inspector) {
	switch sbx.ProviderName() {
	case "microsandbox":
		m := sandbox.NewMicrosandbox(sbx.Microsandbox, dir, log)
		return m, m
	default:
		r := sandbox.NewRunsc(sbx.Runsc, dir, log)
		return r, r
	}
}

// doctorSandbox reports whether shell jobs can run on this host, and what
// each declared environment needs before its first job.
//
// A sandbox that cannot run is a warning, not a failure: the deployment still
// boots and every other feature works, and a config written for a Linux/KVM
// host is routinely checked on another machine. The message says exactly what
// a shell call would say.
func doctorSandbox(cfg *config.Config, add func(status, check, detail string)) {
	inUse := sandboxInUse(cfg)
	if !inUse && len(cfg.Environments) == 0 {
		return
	}

	provider := cfg.Runtime.Sandbox.ProviderName()
	if provider == "remote" {
		if !cfg.Files.HasExplicitStore() && cfg.Media.Backend != "s3" {
			add("WARN", "sandbox", "remote worker pool configured, but media.backend is not s3 and files.s3 is unset; remote workers need shared S3/R2 storage")
		} else {
			add("PASS", "sandbox", "remote worker pool (/worker/api/v1); shell jobs execute on remote workers, not this host")
		}
		if cfg.Runtime.Sandbox.InterceptAptEnabled() {
			add("PASS", "sandbox apt interception", "enabled (read-only apt-get/apt/dpkg/sudo shims direct to declarative Nix packages)")
		} else {
			add("SKIP", "sandbox apt interception", "disabled (runtime.sandbox.intercept_apt: false)")
		}
		if cfg.Runtime.Sandbox.Nix.Enabled {
			if provider == "remote" {
				add("PASS", "sandbox nix", "enabled (resolved on remote worker hosts)")
			} else {
				nixEng, nerr := nixpkg.NewEngine(nixpkg.Config{
					Enabled:           true,
					NixBin:            cfg.Runtime.Sandbox.Nix.NixBin,
					NixpkgsRef:        cfg.Runtime.Sandbox.Nix.EffectiveNixpkgsRef(),
					Substituters:      cfg.Runtime.Sandbox.Nix.EffectiveSubstituters(),
					TrustedPublicKeys: cfg.Runtime.Sandbox.Nix.EffectiveTrustedPublicKeys(),
					AllowSourceBuild:  cfg.Runtime.Sandbox.Nix.AllowSourceBuild,
					StoreDir:          cfg.Runtime.Sandbox.Nix.EffectiveStoreDir(),
					CacheDir:          filepath.Join(cfg.SandboxDataDir(), "nix-profiles"),
				})
				if nerr != nil {
					add("WARN", "sandbox nix", nerr.Error())
				} else if aerr := nixEng.Available(); aerr != nil {
					add("WARN", "sandbox nix", aerr.Error())
				} else {
					add("PASS", "sandbox nix", fmt.Sprintf("%s (%s, binary-cache=%v)", nixEng.Version(), cfg.Runtime.Sandbox.Nix.EffectiveNixpkgsRef(), !cfg.Runtime.Sandbox.Nix.AllowSourceBuild))
				}
			}
		}

		names := make([]string, 0, len(cfg.Environments))
		for name := range cfg.Environments {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			e := cfg.Environments[name]
			check := "environment " + name
			if e.Rootfs != "" {
				add("PASS", check, "rootfs "+e.Rootfs+" (evaluated on remote worker hosts)")
				continue
			}
			ref, err := sandbox.ParseImageRef(e.Image)
			if err != nil {
				add("WARN", check, err.Error())
				continue
			}
			add("PASS", check, fmt.Sprintf("%s/%s (pulled/cached by remote workers)", ref.Registry, ref.Repo))
		}
		return
	}

	// Probed in a scratch directory: the real data directory may belong to a
	// running engine, and a probe there would clear that engine's job state.
	scratch, err := os.MkdirTemp("", "sandclave-doctor-sandbox-")
	if err != nil {
		add("WARN", "sandbox", "could not create a scratch directory to probe in: "+err.Error())
		return
	}
	defer os.RemoveAll(scratch)
	runner, inspector := newSandboxRunner(cfg.Runtime.Sandbox, scratch, nil)
	if err := runner.Available(); err != nil {
		detail := strings.TrimPrefix(err.Error(), sandbox.ErrUnavailable.Error()+": ")
		if inUse {
			add("WARN", "sandbox", "shell jobs cannot run on this host: "+detail)
		} else {
			add("SKIP", "sandbox", "not usable on this host ("+detail+"); no agent has a sandbox shell profile")
		}
	} else {
		mode := "microVM"
		if provider == "gvisor" {
			mode = "rootless"
			if os.Geteuid() == 0 {
				mode = "as root"
			}
		}
		add("PASS", "sandbox", fmt.Sprintf("%s (%s, %s)", provider, inspector.Version(), mode))
		if enforced, note := inspector.Limiting(); enforced {
			add("PASS", "sandbox limits", note)
		} else {
			add("WARN", "sandbox limits", note+". The process count, tmpfs sizes, time limit and output cap still apply")
		}
	}

	if cfg.Runtime.Sandbox.InterceptAptEnabled() {
		add("PASS", "sandbox apt interception", "enabled (read-only apt-get/apt/dpkg/sudo shims direct to declarative Nix packages)")
	} else {
		add("SKIP", "sandbox apt interception", "disabled (runtime.sandbox.intercept_apt: false)")
	}
	if cfg.Runtime.Sandbox.Nix.Enabled {
		if provider == "remote" {
			add("PASS", "sandbox nix", "enabled (resolved on remote worker hosts)")
		} else {
			nixEng, nerr := nixpkg.NewEngine(nixpkg.Config{
				Enabled:           true,
				NixBin:            cfg.Runtime.Sandbox.Nix.NixBin,
				NixpkgsRef:        cfg.Runtime.Sandbox.Nix.EffectiveNixpkgsRef(),
				Substituters:      cfg.Runtime.Sandbox.Nix.EffectiveSubstituters(),
				TrustedPublicKeys: cfg.Runtime.Sandbox.Nix.EffectiveTrustedPublicKeys(),
				AllowSourceBuild:  cfg.Runtime.Sandbox.Nix.AllowSourceBuild,
				StoreDir:          cfg.Runtime.Sandbox.Nix.EffectiveStoreDir(),
				CacheDir:          filepath.Join(cfg.SandboxDataDir(), "nix-profiles"),
			})
			if nerr != nil {
				add("WARN", "sandbox nix", nerr.Error())
			} else if aerr := nixEng.Available(); aerr != nil {
				add("WARN", "sandbox nix", aerr.Error())
			} else {
				add("PASS", "sandbox nix", fmt.Sprintf("%s (%s, binary-cache=%v)", nixEng.Version(), cfg.Runtime.Sandbox.Nix.EffectiveNixpkgsRef(), !cfg.Runtime.Sandbox.Nix.AllowSourceBuild))
			}
		}
	}

	names := make([]string, 0, len(cfg.Environments))
	for name := range cfg.Environments {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		e := cfg.Environments[name]
		check := "environment " + name
		if e.Rootfs != "" {
			if st, err := os.Stat(e.Rootfs); err != nil || !st.IsDir() {
				add("WARN", check, fmt.Sprintf("root filesystem %s is not a directory on this host", e.Rootfs))
			} else if _, err := os.Lstat(filepath.Join(e.Rootfs, "bin", "sh")); err != nil {
				add("WARN", check, fmt.Sprintf("root filesystem %s has no /bin/sh; commands run through it", e.Rootfs))
			} else {
				add("PASS", check, "root filesystem "+e.Rootfs)
			}
			continue
		}
		ref, err := sandbox.ParseImageRef(e.Image)
		if err != nil {
			add("WARN", check, err.Error())
			continue
		}
		if provider == "microsandbox" {
			add("PASS", check, fmt.Sprintf("%s/%s, managed by microsandbox (pulled/cached by msb on first use)", ref.Registry, ref.Repo))
			continue
		}
		cached := filepath.Join(cfg.SandboxDataDir(), "images", strings.TrimPrefix(ref.Digest, "sha256:"), "env.json")
		if _, err := os.Stat(cached); err == nil {
			add("PASS", check, fmt.Sprintf("%s/%s, already unpacked on this host", ref.Registry, ref.Repo))
		} else {
			add("PASS", check, fmt.Sprintf("%s/%s, pulled on its first use (the first job in it waits for the download)", ref.Registry, ref.Repo))
		}
	}
}
