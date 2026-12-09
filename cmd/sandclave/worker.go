package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/drivers/nixpkg"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
	"github.com/sandclave/sandclave/internal/worker"
	"github.com/sandclave/sandclave/internal/worker/netstack"
)

func cmdWorker(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sandclave worker", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		serverURL      = fs.String("server", "", "core gateway base URL (e.g. https://core.example.com)")
		token          = fs.String("token", os.Getenv("SANDCLAVE_WORKER_TOKEN"), "worker bearer token (default $SANDCLAVE_WORKER_TOKEN)")
		labelsCSV      = fs.String("labels", "", "comma-separated worker capability labels (e.g. hk,kvm,gpu)")
		provider       = fs.String("provider", "gvisor", "sandbox provider: gvisor | microsandbox")
		concurrency    = fs.Int("concurrency", 4, "maximum concurrent sandbox jobs")
		maxJobMemory   = fs.String("max-job-memory", "", "maximum memory ceiling per sandbox task (e.g. 2GiB; empty = unlimited)")
		maxTotalMemory = fs.String("max-total-memory", "", "maximum total concurrent RAM budget across all worker slots (e.g. 48GiB; empty = unlimited)")
		requireLimits  = fs.Bool("require-limits", false, "refuse to start if kernel/hypervisor memory and CPU limits are not enforced")
		cacheDir       = fs.String("cache-dir", "", "NVMe blob cache directory (default under -data-dir)")
		scratchDir     = fs.String("scratch-dir", "", "per-job workspace scratch directory (default under -data-dir, co-located with -cache-dir)")
		cacheMaxBytes  = fs.Int64("cache-max-bytes", 32<<30, "maximum blob cache size in bytes")
		name           = fs.String("name", "", "human-readable worker name (default hostname)")
		workerID       = fs.String("worker-id", "", "stable worker id (default random)")
		dataDir        = fs.String("data-dir", "./data", "worker sandbox & cache data directory")
		egressMax      = fs.Int64("egress-max-bytes", 256<<20, "maximum outbound egress bytes per public-network job (0 = unlimited)")
		netMaxConns    = fs.Int("net-max-conns", 64, "maximum concurrent outbound connections per public-network job")
		netAllowUDP    = fs.Bool("net-allow-udp", false, "allow non-DNS outbound UDP for public-network jobs")
		netAllowPriv   = fs.Bool("net-allow-private", false, "disable netguard private/metadata IP blocking (unsafe)")
		netAllowPorts  = fs.String("net-allow-ports", "", "comma-separated allowed destination TCP ports (empty = all)")
		netDNS         = fs.String("net-dns", "", "comma-separated upstream DNS servers (empty = host resolver)")
		nixEnabled     = fs.Bool("nix", true, "enable worker-side Nix (nixpkgs binary cache) package engine")
		nixBin         = fs.String("nix-bin", "", "path to nix binary (default \"nix\" on PATH)")
		nixRef         = fs.String("nix-nixpkgs", nixpkg.DefaultNixpkgsRef, "pinned nixpkgs flake reference")
		nixSubs        = fs.String("nix-substituters", nixpkg.DefaultSubstituters, "space-separated Nix binary cache substituters")
		nixKeys        = fs.String("nix-trusted-public-keys", nixpkg.DefaultTrustedPublicKeys, "space-separated Nix trusted public keys")
		nixStoreDir    = fs.String("nix-store-dir", nixpkg.DefaultNixStoreDir, "host Nix store directory")
		nixAllowBuild  = fs.Bool("nix-allow-source-build", false, "allow fallback source builds when binary cache misses")
		nixMaxProfiles = fs.Int("nix-max-profiles", nixpkg.DefaultMaxProfiles, "maximum cached Nix profile unions on disk")
		nixMaxPkgs     = fs.Int("nix-max-packages", nixpkg.DefaultMaxPackages, "maximum Nix packages allowed per job")
		interceptApt   = fs.Bool("intercept-apt", true, "mount read-only apt-get/apt/dpkg/sudo shims in sandboxes")
		defaultRootfs  = fs.String("default-rootfs", "", "fallback slim Debian FHS rootfs directory when a job omits image/rootfs")
	)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*serverURL) == "" {
		fmt.Fprintln(stderr, "sandclave worker: -server is required")
		return 2
	}
	if strings.TrimSpace(*token) == "" {
		fmt.Fprintln(stderr, "sandclave worker: -token or $SANDCLAVE_WORKER_TOKEN is required")
		return 2
	}
	prov := strings.ToLower(strings.TrimSpace(*provider))
	if prov != "gvisor" && prov != "microsandbox" {
		fmt.Fprintf(stderr, "sandclave worker: unsupported -provider %q (want gvisor or microsandbox)\n", *provider)
		return 2
	}

	var maxJobMemBytes int64
	if raw := strings.TrimSpace(*maxJobMemory); raw != "" {
		n, perr := config.ParseByteSize(raw)
		if perr != nil || n < 0 {
			fmt.Fprintf(stderr, "sandclave worker: invalid -max-job-memory %q: %v\n", *maxJobMemory, perr)
			return 2
		}
		maxJobMemBytes = n
	}

	var maxTotalMemBytes int64
	if raw := strings.TrimSpace(*maxTotalMemory); raw != "" {
		n, perr := config.ParseByteSize(raw)
		if perr != nil || n < 0 {
			fmt.Fprintf(stderr, "sandclave worker: invalid -max-total-memory %q: %v\n", *maxTotalMemory, perr)
			return 2
		}
		maxTotalMemBytes = n
	}

	var labels []string
	for _, part := range strings.Split(*labelsCSV, ",") {
		if s := strings.TrimSpace(part); s != "" {
			labels = append(labels, s)
		}
	}

	var allowPorts []uint16
	for _, part := range strings.Split(*netAllowPorts, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		p, perr := strconv.ParseUint(s, 10, 16)
		if perr != nil || p == 0 {
			fmt.Fprintf(stderr, "sandclave worker: invalid port %q in -net-allow-ports\n", s)
			return 2
		}
		allowPorts = append(allowPorts, uint16(p))
	}

	var dnsServers []string
	for _, part := range strings.Split(*netDNS, ",") {
		if s := strings.TrimSpace(part); s != "" {
			dnsServers = append(dnsServers, s)
		}
	}

	netPolicy := netstack.Policy{
		NetGuard: netguard.Policy{
			AllowPrivate:   *netAllowPriv,
			AllowPorts:     allowPorts,
			AllowUDP:       *netAllowUDP,
			MaxConns:       *netMaxConns,
			MaxEgressBytes: *egressMax,
		},
		AllowedPorts:   allowPorts,
		AllowUDP:       *netAllowUDP,
		MaxConns:       *netMaxConns,
		MaxEgressBytes: *egressMax,
		DNSServers:     dnsServers,
	}

	cDir := strings.TrimSpace(*cacheDir)
	if cDir == "" {
		cDir = filepath.Join(*dataDir, "worker-cache")
	}
	sDir := strings.TrimSpace(*scratchDir)
	if sDir == "" {
		sDir = filepath.Join(filepath.Dir(cDir), "worker-scratch")
	}

	log := slog.New(slog.NewTextHandler(stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	sbxCfg := config.SandboxConfig{Provider: prov}
	runner, inspector := newSandboxRunner(sbxCfg, *dataDir, log)
	if *requireLimits && inspector != nil {
		if ok, note := inspector.Limiting(); !ok {
			fmt.Fprintf(stderr, "sandclave worker: -require-limits refused startup: %s\n", note)
			return 1
		}
	}
	envs := sandbox.NewEnvs(*dataDir, nil, log)
	if prov == "microsandbox" {
		envs.SetNativeImages(true)
	}

	var nixEng *nixpkg.Engine
	if *nixEnabled {
		var nerr error
		nixEng, nerr = nixpkg.NewEngine(nixpkg.Config{
			Enabled:           true,
			NixBin:            *nixBin,
			NixpkgsRef:        *nixRef,
			Substituters:      *nixSubs,
			TrustedPublicKeys: *nixKeys,
			AllowSourceBuild:  *nixAllowBuild,
			StoreDir:          *nixStoreDir,
			CacheDir:          filepath.Join(*dataDir, "nix-profiles"),
			MaxProfiles:       *nixMaxProfiles,
			MaxPackages:       *nixMaxPkgs,
			Log:               log,
		})
		if nerr != nil {
			fmt.Fprintf(stderr, "sandclave worker: nix engine setup failed: %v\n", nerr)
			return 1
		}
	}

	aptFlag := *interceptApt
	ag, err := worker.New(worker.Config{
		WorkerID:            *workerID,
		Name:                *name,
		ServerURL:           *serverURL,
		Token:               *token,
		Labels:              labels,
		Provider:            prov,
		Concurrency:         *concurrency,
		MaxJobMemoryBytes:   maxJobMemBytes,
		MaxTotalMemoryBytes: maxTotalMemBytes,
		CacheDir:            cDir,
		ScratchDir:          sDir,
		CacheMaxBytes:       *cacheMaxBytes,
		SandboxRunner:       runner,
		SandboxEnvs:         envs,
		Nix:                 nixEng,
		InterceptApt:        &aptFlag,
		DefaultRootfs:       *defaultRootfs,
		NetPolicy:           netPolicy,
		Log:                 log,
	})
	if err != nil {
		fmt.Fprintf(stderr, "sandclave worker: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Info("starting disaggregated sandbox worker", "server", *serverURL, "provider", prov, "labels", labels, "concurrency", *concurrency)
	_ = ag.Run(ctx)
	return 0
}
