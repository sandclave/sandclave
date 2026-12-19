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
	"runtime"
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
		networkHelper    = fs.String("rootless-network-helper", "", "absolute path to trusted static studio-net guest helper for rootless Linux gVisor")
		serverURL        = fs.String("server", "", "core gateway base URL (e.g. https://core.example.com)")
		token            = fs.String("token", os.Getenv("SANDCLAVE_WORKER_TOKEN"), "worker bearer token (default $SANDCLAVE_WORKER_TOKEN)")
		labelsCSV        = fs.String("labels", "", "comma-separated worker capability labels (e.g. hk,kvm,gpu)")
		provider         = fs.String("provider", "gvisor", "sandbox provider: gvisor | microsandbox")
		msbBin           = fs.String("msb-bin", "", "path to microsandbox msb binary (default \"msb\" on PATH)")
		concurrency      = fs.Int("concurrency", 4, "maximum concurrent sandbox jobs")
		maxJobMemory     = fs.String("max-job-memory", "", "maximum memory ceiling per sandbox task (e.g. 2GiB; empty = unlimited)")
		maxTotalMemory   = fs.String("max-total-memory", "", "maximum total concurrent RAM budget across all worker slots (e.g. 48GiB; empty = unlimited)")
		requireLimits    = fs.Bool("require-limits", false, "refuse to start if kernel/hypervisor memory and CPU limits are not enforced")
		cacheDir         = fs.String("cache-dir", "", "NVMe blob cache directory (default under -data-dir)")
		scratchDir       = fs.String("scratch-dir", "", "per-job workspace scratch directory (default under -data-dir, co-located with -cache-dir)")
		cacheMaxBytes    = fs.Int64("cache-max-bytes", 32<<30, "maximum blob cache size in bytes")
		name             = fs.String("name", "", "human-readable worker name (default hostname)")
		workerID         = fs.String("worker-id", "", "stable worker id (default random)")
		dataDir          = fs.String("data-dir", "./data", "worker sandbox & cache data directory")
		egressMax        = fs.Int64("egress-max-bytes", 256<<20, "maximum outbound egress bytes per public-network job (0 = unlimited)")
		netMaxConns      = fs.Int("net-max-conns", 64, "maximum concurrent outbound connections per public-network job")
		netAllowUDP      = fs.Bool("net-allow-udp", false, "allow non-DNS outbound UDP for public-network jobs")
		netAllowPriv     = fs.Bool("net-allow-private", false, "disable netguard private/metadata IP blocking (unsafe)")
		netAllowPorts    = fs.String("net-allow-ports", "", "comma-separated allowed destination TCP ports (empty = all)")
		netDNS           = fs.String("net-dns", "", "comma-separated upstream DNS servers (empty = host resolver)")
		netInterface     = fs.String("net-interface", "", "bind worker outbound sockets to OS network interface (e.g. eth1)")
		netLocalAddr     = fs.String("net-local-addr", "", "bind worker outbound sockets to local source IP")
		netProxy         = fs.String("net-proxy", "", "mandatory upstream proxy URL (http://, https://, socks5://, socks5h://; or $SANDCLAVE_WORKER_NET_PROXY)")
		netProxyDNS      = fs.Bool("net-proxy-dns", false, "delegate target DNS resolution to -net-proxy instead of local anti-SSRF DNS checks")
		netBypassHosts   = fs.String("net-bypass-hosts", "", "comma-separated host patterns that bypass -net-proxy (still bound & ACL-checked)")
		netAllowOptOut   = fs.Bool("net-allow-opt-out", false, "allow jobs marked egress_direct to bypass worker -net-interface / -net-proxy")
		nixEnabled       = fs.Bool("nix", true, "enable worker-side Nix (nixpkgs binary cache) package engine")
		nixBackend       = fs.String("nix-backend", "auto", "Nix evaluator backend: auto | nix | nova-nix")
		nixGuestSystem   = fs.String("nix-system", "", "target Linux system for nova-nix eval (default x86_64-linux or aarch64-linux)")
		nixBin           = fs.String("nix-bin", "", "path to nix or nova-nix binary")
		nixRef           = fs.String("nix-nixpkgs", nixpkg.DefaultNixpkgsRef, "pinned nixpkgs flake reference (nix backend)")
		nixNixpkgsURL    = fs.String("nix-nixpkgs-url", "", "pinned nixpkgs tarball URL for nova-nix eval")
		nixNixpkgsSHA256 = fs.String("nix-nixpkgs-sha256", "", "expected SHA-256 hex digest for -nix-nixpkgs-url")
		nixNixpkgsDir    = fs.String("nix-nixpkgs-dir", "", "local nixpkgs directory override for nova-nix eval")
		nixSubs          = fs.String("nix-substituters", nixpkg.DefaultSubstituters, "space-separated Nix binary cache substituters")
		nixKeys          = fs.String("nix-trusted-public-keys", nixpkg.DefaultTrustedPublicKeys, "space-separated Nix trusted public keys")
		nixStoreDir      = fs.String("nix-store-dir", nixpkg.DefaultNixStoreDir, "host Nix store directory")
		nixAllowBuild    = fs.Bool("nix-allow-source-build", false, "allow fallback source builds when binary cache misses")
		nixMaxProfiles   = fs.Int("nix-max-profiles", nixpkg.DefaultMaxProfiles, "maximum cached Nix profile unions on disk")
		nixMaxPkgs       = fs.Int("nix-max-packages", nixpkg.DefaultMaxPackages, "maximum Nix packages allowed per job")
		interceptApt     = fs.Bool("intercept-apt", true, "mount read-only apt-get/apt/dpkg/sudo shims in sandboxes")
		defaultRootfs    = fs.String("default-rootfs", "", "fallback slim Debian FHS rootfs directory when a job omits image/rootfs")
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

	var bypassHosts []string
	for _, part := range strings.Split(*netBypassHosts, ",") {
		if s := strings.TrimSpace(part); s != "" {
			bypassHosts = append(bypassHosts, s)
		}
	}
	proxyURL := strings.TrimSpace(*netProxy)
	if proxyURL == "" {
		proxyURL = strings.TrimSpace(os.Getenv("SANDCLAVE_WORKER_NET_PROXY"))
	}

	netPolicy := netstack.Policy{
		NetGuard: netguard.Policy{
			AllowPrivate:   *netAllowPriv,
			AllowPorts:     allowPorts,
			AllowUDP:       *netAllowUDP,
			MaxConns:       *netMaxConns,
			MaxEgressBytes: *egressMax,
			Egress: netguard.EgressConfig{
				Interface:   strings.TrimSpace(*netInterface),
				LocalAddr:   strings.TrimSpace(*netLocalAddr),
				ProxyURL:    proxyURL,
				ProxyDNS:    *netProxyDNS,
				BypassHosts: bypassHosts,
			},
		},
		AllowedPorts:   allowPorts,
		AllowUDP:       *netAllowUDP,
		MaxConns:       *netMaxConns,
		MaxEgressBytes: *egressMax,
		DNSServers:     dnsServers,
	}
	if err := netPolicy.NetGuard.Validate(); err != nil {
		fmt.Fprintf(stderr, "sandclave worker: invalid network egress config: %v\n", err)
		return 2
	}

	// The sandbox validates bind sources as absolute paths, including paths
	// derived from the default relative data directory.
	for _, path := range []*string{dataDir, cacheDir, scratchDir, defaultRootfs} {
		if strings.TrimSpace(*path) == "" {
			continue
		}
		abs, err := filepath.Abs(strings.TrimSpace(*path))
		if err != nil {
			fmt.Fprintf(stderr, "sandclave worker: resolve local path: %v\n", err)
			return 2
		}
		*path = abs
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
	sbxCfg := config.SandboxConfig{Provider: prov, Microsandbox: strings.TrimSpace(*msbBin)}
	runner, inspector := newSandboxRunner(sbxCfg, *dataDir, log)
	var netFactory func(netstack.Policy, *slog.Logger) (worker.JobNetworkHandle, error)
	if *networkHelper != "" {
		r, ok := runner.(*sandbox.Runsc)
		if !ok || runtime.GOOS != "linux" || os.Geteuid() == 0 || !filepath.IsAbs(*networkHelper) {
			fmt.Fprintln(stderr, "sandclave worker: -rootless-network-helper requires non-root Linux gVisor and an absolute path")
			return 2
		}
		fi, err := os.Stat(*networkHelper)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0111 == 0 || fi.Mode().Perm()&0022 != 0 {
			fmt.Fprintln(stderr, "sandclave worker: expected an executable network helper without group or other write access")
			return 2
		}
		r.StudioNetworkHelper = *networkHelper
		netFactory = worker.NewStudioJobNetwork
	}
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
			Backend:           *nixBackend,
			GuestSystem:       *nixGuestSystem,
			NixBin:            *nixBin,
			NixpkgsRef:        *nixRef,
			NixpkgsURL:        *nixNixpkgsURL,
			NixpkgsSHA256:     *nixNixpkgsSHA256,
			NixpkgsDir:        *nixNixpkgsDir,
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
		WorkerID:             *workerID,
		Name:                 *name,
		ServerURL:            *serverURL,
		Token:                *token,
		Labels:               labels,
		Provider:             prov,
		Concurrency:          *concurrency,
		MaxJobMemoryBytes:    maxJobMemBytes,
		MaxTotalMemoryBytes:  maxTotalMemBytes,
		CacheDir:             cDir,
		ScratchDir:           sDir,
		CacheMaxBytes:        *cacheMaxBytes,
		SandboxRunner:        runner,
		SandboxEnvs:          envs,
		Nix:                  nixEng,
		InterceptApt:         &aptFlag,
		DefaultRootfs:        *defaultRootfs,
		NetPolicy:            netPolicy,
		NetFactory:           netFactory,
		AllowNetEgressOptOut: *netAllowOptOut,
		Log:                  log,
	})
	if err != nil {
		fmt.Fprintf(stderr, "sandclave worker: %v\n", err)
		return 1
	}

	if !netPolicy.NetGuard.Egress.IsZero() {
		log.Info("worker egress configured",
			"interface", netPolicy.NetGuard.Egress.Interface,
			"local_addr", netPolicy.NetGuard.Egress.LocalAddr,
			"proxy", netguard.RedactProxyURL(netPolicy.NetGuard.Egress.ProxyURL),
			"proxy_dns", netPolicy.NetGuard.Egress.ProxyDNS,
			"bypass_hosts", len(netPolicy.NetGuard.Egress.BypassHosts),
			"allow_opt_out", *netAllowOptOut)
		if netPolicy.NetGuard.Egress.ProxyDNS {
			log.Warn("worker -net-proxy-dns is enabled: target IP SSRF checks are delegated to the upstream proxy",
				"proxy", netguard.RedactProxyURL(netPolicy.NetGuard.Egress.ProxyURL))
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if runtime.GOOS != "linux" && prov == "microsandbox" {
		if netPolicy.NetGuard.Egress.HasTransport() {
			log.Error("non-linux microsandbox worker cannot enforce -net-interface, -net-local-addr, or -net-proxy")
			return 2
		}
		log.Info("non-linux microsandbox worker uses msb --net-rule for network:public ACLs; per-job byte counters are Linux netstack-only")
	}
	log.Info("starting disaggregated sandbox worker", "server", *serverURL, "provider", prov, "labels", labels, "concurrency", *concurrency)
	_ = ag.Run(ctx)
	return 0
}
