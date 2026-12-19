package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sandclave/sandclave/internal/core/netguard"
)

type msbCaps struct {
	hasRootfsFlag bool
	hasMountDisk  bool
	hasNetRule    bool
	hasNoTTY      bool
}

// Microsandbox runs isolated shell jobs out-of-process via the `msb` CLI from
// superradcompany/microsandbox (libkrun microVMs over KVM on Linux, Apple Silicon
// HVF on macOS, or WHP on Windows), keeping the sandclave binary 100% pure Go
// (`CGO_ENABLED=0`).
type Microsandbox struct {
	// StudioDNS starts a per-job filtered resolver for bundled Windows
	// runners. Explicit servers become upstreams of the same filter.
	StudioDNS func(context.Context, netguard.Policy, []string, *slog.Logger) (string, func(), error)

	bin string // resolved path to msb binary
	dir string // sandbox data directory
	log *slog.Logger

	// checkHypervisor is called once during probe(); nil uses the OS default
	// (requiring accessible /dev/kvm on Linux; no-op on macOS/Windows).
	checkHypervisor func() error

	bundle     *bundledImage
	availErr   error
	version    string
	caps       msbCaps
	probedHelp bool
	once       sync.Once
}

// NewMicrosandbox prepares a Microsandbox runner. bin may be empty (look for
// "msb" on PATH). Nothing is probed until Available, Version, Limiting, or
// Run is called.
func NewMicrosandbox(bin, dir string, log *slog.Logger) *Microsandbox {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Microsandbox{bin: bin, dir: dir, log: log.With("module", "sandbox", "provider", "microsandbox")}
}

// Available reports why microsandbox jobs cannot run here, or nil.
func (m *Microsandbox) Available() error {
	m.once.Do(m.probe)
	return m.availErr
}

// Version returns the first line reported by `msb --version`, or empty if
// unavailable.
func (m *Microsandbox) Version() string {
	m.once.Do(m.probe)
	return m.version
}

// Limiting reports whether memory and CPU limits are enforced for jobs.
// Microsandbox passes VM resource limits directly to the hypervisor.
func (m *Microsandbox) Limiting() (enforced bool, note string) {
	m.once.Do(m.probe)
	if m.availErr != nil {
		return false, m.availErr.Error()
	}
	return true, "memory and CPU limits are enforced by the microsandbox microVM hypervisor"
}

func defaultHypervisorCheck() error {
	switch runtime.GOOS {
	case "linux":
		f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
		if err != nil {
			return fmt.Errorf("/dev/kvm is not accessible (%v); KVM hardware virtualization is required for microsandbox on Linux", err)
		}
		_ = f.Close()
		return nil
	case "darwin", "windows":
		return nil
	default:
		return fmt.Errorf("microsandbox is not supported on %s", runtime.GOOS)
	}
}

func (m *Microsandbox) probe() {
	if m.bundle != nil && m.bundle.err != nil {
		m.availErr = fmt.Errorf("%w: create private Microsandbox home: %v", ErrUnavailable, m.bundle.err)
		return
	}
	switch runtime.GOOS {
	case "linux", "darwin", "windows":
	default:
		m.availErr = fmt.Errorf("%w: microsandbox is not supported on %s", ErrUnavailable, runtime.GOOS)
		return
	}
	bin := strings.TrimSpace(m.bin)
	if bin == "" {
		bin = "msb"
	}
	p, err := exec.LookPath(bin)
	if err != nil {
		m.availErr = fmt.Errorf("%w: msb was not found (%s): install microsandbox (https://github.com/superradcompany/microsandbox) and put msb on PATH, or set runtime.sandbox.microsandbox", ErrUnavailable, bin)
		return
	}
	if p, err = filepath.Abs(p); err != nil {
		m.availErr = fmt.Errorf("%w: %v", ErrUnavailable, err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	versionCmd := m.localCommand(ctx, p, "--version")
	out, err := versionCmd.Output()
	if err != nil {
		m.availErr = fmt.Errorf("%w: %s --version failed: %v", ErrUnavailable, p, err)
		return
	}
	hv := m.checkHypervisor
	if hv == nil {
		hv = defaultHypervisorCheck
	}
	if err := hv(); err != nil {
		m.availErr = fmt.Errorf("%w: %v", ErrUnavailable, err)
		return
	}
	m.bin = p
	m.version, _, _ = strings.Cut(strings.TrimSpace(string(out)), "\n")
	m.caps = msbCaps{hasRootfsFlag: true, hasMountDisk: true, hasNetRule: true}
	helpCmd := m.localCommand(ctx, p, "run", "--help")
	helpOut, herr := helpCmd.CombinedOutput()
	if herr == nil && strings.Contains(string(helpOut), "Usage:") {
		hs := string(helpOut)
		m.probedHelp = true
		m.caps = msbCaps{
			hasRootfsFlag: strings.Contains(hs, "--rootfs"),
			hasMountDisk:  strings.Contains(hs, "--mount-disk"),
			hasNetRule:    strings.Contains(hs, "--net-rule"),
			hasNoTTY:      strings.Contains(hs, "--no-tty") && strings.Contains(hs, "--no-stdin"),
		}
	}
	if m.dir != "" {
		if absDir, err := filepath.Abs(m.dir); err == nil {
			m.dir = absDir
		}
		_ = os.MkdirAll(filepath.Join(m.dir, "microsandbox"), 0o700)
	}
	m.log.Info("microsandbox ready", "msb", m.bin, "version", m.version)
}

// buildMicrosandboxArgs constructs the `msb run` CLI arguments for spec.
func buildMicrosandboxArgs(spec Spec) []string {
	args, _ := buildMicrosandboxArgsWithCaps(spec, msbCaps{
		hasRootfsFlag: true,
		hasMountDisk:  true,
		hasNetRule:    true,
	}, false, nil)
	return args
}

// A non-nil plan collects validated upstreams during firewall translation.
// Only the proxy address is exposed to msb, never a second unfiltered resolver.
type msbDNSPlan struct {
	enabled bool
	servers []string
}

func buildMicrosandboxArgsWithCaps(spec Spec, caps msbCaps, interactive bool, dns *msbDNSPlan) ([]string, error) {
	args := []string{"run"}

	if !interactive && caps.hasNoTTY {
		args = append(args, "--no-tty", "--no-stdin")
	}

	if spec.Limits.MemoryBytes > 0 {
		mib := (spec.Limits.MemoryBytes + (1 << 20) - 1) >> 20
		if mib < 128 {
			mib = 128
		}
		args = append(args, "--memory", fmt.Sprintf("%dM", mib))
	}
	if spec.Limits.CPUs > 0 {
		cpus := int(math.Ceil(spec.Limits.CPUs))
		if cpus < 1 {
			cpus = 1
		}
		args = append(args, "--cpus", strconv.Itoa(cpus))
	}
	switch {
	case spec.Network == "" || spec.Network == "none":
		args = append(args, "--no-net")
	case spec.Network == "public" && spec.NetNSPath != "":
		if rc := strings.TrimSpace(spec.ResolvConf); rc != "" {
			nsArgs, err := parseMSBResolvConf(rc)
			if err != nil {
				return nil, err
			}
			args = append(args, nsArgs...)
		}
	case spec.Network == "public" && spec.NetNSPath == "" && spec.NetPolicy != nil:
		netArgs, err := translateNetPolicyToMSBArgs(spec.NetPolicy, dns)
		if err != nil {
			return nil, err
		}
		args = append(args, netArgs...)
	}

	for _, b := range spec.Binds {
		if err := validateMSBHostPath(b.Source); err != nil {
			return nil, fmt.Errorf("invalid bind mount path: %w", err)
		}
		if err := validateMSBGuestPath(b.Dest); err != nil {
			return nil, fmt.Errorf("invalid bind mount path: %w", err)
		}
	}
	for _, d := range spec.DiskMounts {
		if err := validateMSBHostPath(d.Source); err != nil {
			return nil, fmt.Errorf("invalid disk mount path: %w", err)
		}
		if err := validateMSBGuestPath(d.Dest); err != nil {
			return nil, fmt.Errorf("invalid disk mount path: %w", err)
		}
		if strings.ContainsAny(d.Format+d.FSType, ",;:= \t\x00\n\r") {
			return nil, fmt.Errorf("invalid disk mount options")
		}
	}
	mount := spec.mount()
	if err := validateMSBHostPath(spec.Workspace); err != nil {
		return nil, fmt.Errorf("invalid workspace mount path: %w", err)
	}
	if err := validateMSBGuestPath(mount); err != nil {
		return nil, fmt.Errorf("invalid workspace mount path: %w", err)
	}
	args = append(args, "--mount-dir", fmt.Sprintf("%s:%s:rw", spec.Workspace, mount))
	for _, b := range spec.Binds {
		mode := "rw"
		if b.ReadOnly {
			mode = "ro"
		}
		args = append(args, "--mount-dir", fmt.Sprintf("%s:%s:%s", b.Source, b.Dest, mode))
	}
	for _, d := range spec.DiskMounts {
		var opts []string
		if d.ReadOnly {
			opts = append(opts, "ro")
		} else {
			opts = append(opts, "rw")
		}
		if d.Format != "" {
			opts = append(opts, "format="+d.Format)
		}
		if d.FSType != "" {
			opts = append(opts, "fstype="+d.FSType)
		}
		args = append(args, "--mount-disk", fmt.Sprintf("%s:%s:%s", d.Source, d.Dest, strings.Join(opts, ",")))
	}

	cwd := mount
	if spec.WorkDir != "" {
		cwd = path.Join(mount, spec.WorkDir)
	}
	args = append(args, "--workdir", cwd)

	env := make(map[string]string, len(spec.Env)+2)
	for k, v := range spec.Env {
		env[k] = v
	}
	if _, ok := env["PATH"]; !ok {
		env["PATH"] = defaultPath
	}
	if _, ok := env["HOME"]; !ok {
		env["HOME"] = "/tmp"
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := validateMSBEnvKey(k); err != nil {
			return nil, err
		}
		if strings.ContainsRune(env[k], '\x00') {
			return nil, fmt.Errorf("invalid env value for %q", k)
		}
		args = append(args, "--env", k+"="+env[k])
	}

	if img := strings.TrimSpace(spec.Image); img != "" {
		if strings.HasPrefix(img, "-") {
			return nil, fmt.Errorf("invalid image name")
		}
		args = append(args, img)
	} else {
		rootfs := strings.TrimSpace(spec.Rootfs)
		if rootfs == "" || strings.HasPrefix(rootfs, "-") || strings.ContainsAny(rootfs, "\x00\n\r") {
			return nil, fmt.Errorf("invalid rootfs path")
		}
		if caps.hasRootfsFlag {
			args = append(args, "--rootfs", rootfs)
		} else {
			args = append(args, rootfs)
		}
	}

	args = append(args, "--")
	if len(spec.Argv) > 0 {
		args = append(args, spec.Argv...)
	} else {
		shell := spec.Shell
		if len(shell) == 0 {
			shell = []string{"/bin/sh", "-c"}
		}
		args = append(args, shell...)
		args = append(args, spec.Command)
	}
	return args, nil
}

func translateNetPolicyToMSBArgs(pol *NetworkPolicy, dns *msbDNSPlan) ([]string, error) {
	if pol == nil {
		return nil, fmt.Errorf("sandbox: missing network policy")
	}
	if err := pol.Guard.Validate(); err != nil {
		return nil, err
	}
	if pol.Guard.Egress.HasTransport() {
		return nil, fmt.Errorf("sandbox: microsandbox cannot enforce configured egress interface, local_addr, or proxy")
	}
	if pol.Guard.DenyAll {
		return []string{"--no-net"}, nil
	}
	for _, pat := range pol.Guard.DenyHosts {
		if strings.TrimSpace(pat) == "*" {
			return []string{"--no-net"}, nil
		}
	}

	args := []string{"--net-default-egress", "deny", "--net-default-ingress", "deny"}
	var rules []string

	for _, pfx := range pol.Guard.DenyCIDRs {
		rules = append(rules, "deny@"+formatMSBCIDRTarget(pfx))
	}

	protos := []string{"tcp"}
	if pol.Guard.AllowUDP {
		protos = append(protos, "udp")
	}
	for _, port := range pol.Guard.DenyPorts {
		for _, proto := range protos {
			rules = append(rules, fmt.Sprintf("deny@any:%s:%d", proto, port))
		}
	}

	for _, pat := range pol.Guard.DenyHosts {
		target, err := formatMSBHostTarget(pat)
		if err != nil {
			return nil, fmt.Errorf("sandbox: deny_hosts %q: %w", pat, err)
		}
		rules = append(rules, "deny@"+target)
	}

	denyPorts := make(map[uint16]bool, len(pol.Guard.DenyPorts))
	for _, p := range pol.Guard.DenyPorts {
		denyPorts[p] = true
	}
	var ports []string
	if len(pol.Guard.AllowPorts) > 0 {
		for _, p := range pol.Guard.AllowPorts {
			if !denyPorts[p] {
				ports = append(ports, strconv.Itoa(int(p)))
			}
		}
		if len(ports) == 0 {
			return []string{"--no-net"}, nil
		}
	} else {
		ports = []string{"any"}
	}

	for _, pfx := range pol.Guard.AllowCIDRs {
		target := formatMSBCIDRTarget(pfx)
		for _, proto := range protos {
			for _, port := range ports {
				rules = append(rules, fmt.Sprintf("allow@%s:%s:%s", target, proto, port))
			}
		}
	}

	// msb evaluates --net-rule first-match-wins, and its internal guest DNS
	// gateway (host.microsandbox.internal) falls inside private/host ranges,
	// so allow@dns must precede deny@private and deny@host.
	if denyPorts[53] {
		// A later hostname allow can also authorize DNS in msb. Deny the
		// gateway explicitly for both transports before any such allow.
		rules = append(rules, "deny@dns")
	} else {
		rules = append(rules, "allow@dns")
		if dns != nil {
			dns.enabled = true
		}
	}
	for _, ns := range pol.DNSServers {
		if s := strings.TrimSpace(ns); s != "" {
			if strings.HasPrefix(s, "-") {
				return nil, fmt.Errorf("sandbox: invalid dns server %q", ns)
			}
			addr, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("sandbox: invalid dns server %q: %w", ns, err)
			}
			if dns != nil {
				dns.servers = append(dns.servers, addr.String())
			} else if !denyPorts[53] {
				args = append(args, "--dns-nameserver", addr.String())
			}
		}
	}

	if !pol.Guard.AllowPrivate {
		rules = append(rules,
			"deny@private",
			"deny@loopback",
			"deny@link-local",
			"deny@meta",
			"deny@host",
			"deny@multicast",
			"deny@100.64.0.0/10",
		)
	} else {
		args = append(args, "--no-dns-rebind-protection")
	}

	broadTarget := "public"
	if pol.Guard.AllowPrivate {
		broadTarget = "any"
	}

	if len(pol.Guard.AllowHosts) > 0 {
		for _, pat := range pol.Guard.AllowHosts {
			var target string
			if strings.TrimSpace(pat) == "*" {
				target = broadTarget
			} else {
				var err error
				target, err = formatMSBHostTarget(pat)
				if err != nil {
					return nil, fmt.Errorf("sandbox: allow_hosts %q: %w", pat, err)
				}
			}
			for _, proto := range protos {
				for _, port := range ports {
					rules = append(rules, fmt.Sprintf("allow@%s:%s:%s", target, proto, port))
				}
			}
		}
		if pol.Guard.AllowRawIP {
			for _, proto := range protos {
				for _, port := range ports {
					rules = append(rules, fmt.Sprintf("allow@%s:%s:%s", broadTarget, proto, port))
				}
			}
		}
	} else if !strings.EqualFold(strings.TrimSpace(pol.Guard.Default), "deny") {
		for _, proto := range protos {
			for _, port := range ports {
				rules = append(rules, fmt.Sprintf("allow@%s:%s:%s", broadTarget, proto, port))
			}
		}
	}

	if len(rules) > 0 {
		args = append(args, "--net-rule", strings.Join(rules, ","))
	}
	if bw := strings.TrimSpace(pol.EgressBandwidth); bw != "" {
		if !validMSBBandwidth(bw) {
			return nil, fmt.Errorf("sandbox: invalid egress bandwidth %q", pol.EgressBandwidth)
		}
		args = append(args, "--net-egress-bandwidth", bw)
	}
	return args, nil
}

func formatMSBCIDRTarget(pfx netip.Prefix) string {
	if pfx.Addr().Is6() {
		return "[" + pfx.String() + "]"
	}
	return pfx.String()
}

func formatMSBHostTarget(pat string) (string, error) {
	p := strings.TrimSpace(strings.ToLower(pat))
	p = strings.TrimPrefix(p, "[")
	p = strings.TrimSuffix(p, "]")
	p = strings.TrimSuffix(p, ".")
	if p == "" || strings.HasPrefix(p, "-") || strings.ContainsAny(p, ",:@/\\ \t\r\n\x00") {
		return "", fmt.Errorf("invalid host pattern %q", pat)
	}
	if ip, err := netip.ParseAddr(p); err == nil {
		if ip.Is6() {
			return "[" + ip.String() + "]", nil
		}
		return ip.String(), nil
	}
	if strings.HasPrefix(p, "*.") {
		suffix := strings.TrimPrefix(p, "*.")
		if !strings.Contains(suffix, ".") || !validMSBHostname(suffix) {
			return "", fmt.Errorf("msb --net-rule requires a valid multi-label domain in suffix %q", pat)
		}
		return p, nil
	}
	if !validMSBHostname(p) {
		return "", fmt.Errorf("invalid host pattern %q", pat)
	}
	if !strings.Contains(p, ".") {
		return "domain=" + p, nil
	}
	return p, nil
}

func validMSBHostname(h string) bool {
	if h == "" || strings.Contains(h, "..") || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func validateMSBHostPath(p string) error {
	return validateMSBHostPathForOS(p, runtime.GOOS)
}

func validateMSBHostPathForOS(p, goos string) error {
	if p == "" || strings.HasPrefix(p, "-") || strings.ContainsAny(p, "\x00\n\r") {
		return fmt.Errorf("unsafe host path")
	}
	check := p
	if goos == "windows" && len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		check = p[2:]
	}
	if strings.ContainsRune(check, ':') {
		return fmt.Errorf("unexpected ':' in host path")
	}
	return nil
}

func validateMSBGuestPath(p string) error {
	if p == "" || strings.HasPrefix(p, "-") || strings.ContainsAny(p, ":\x00\n\r") {
		return fmt.Errorf("unsafe guest path")
	}
	return nil
}

func validateMSBEnvKey(k string) error {
	if k == "" || strings.HasPrefix(k, "-") || strings.ContainsAny(k, "= \t\r\n\x00") {
		return fmt.Errorf("invalid env key %q", k)
	}
	return nil
}

func validMSBBandwidth(bw string) bool {
	if bw == "" || strings.HasPrefix(bw, "-") || strings.ContainsAny(bw, " \t\r\n\x00") {
		return false
	}
	for i := 0; i < len(bw); i++ {
		c := bw[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '/' || c == '.') {
			return false
		}
	}
	return true
}

func parseMSBResolvConf(resolvPath string) ([]string, error) {
	raw, err := os.ReadFile(resolvPath)
	if err != nil {
		return nil, fmt.Errorf("sandbox: read resolv.conf %q: %w", resolvPath, err)
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			addr, perr := netip.ParseAddr(fields[1])
			if perr != nil {
				return nil, fmt.Errorf("sandbox: invalid nameserver %q in resolv.conf: %w", fields[1], perr)
			}
			out = append(out, "--dns-nameserver", addr.String())
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("sandbox: no nameserver found in %q", resolvPath)
	}
	return out, nil
}

// buildMicrosandboxCommand resolves the host executable and arguments for msb,
// entering spec.NetNSPath via nsenter on Linux or passing through directly when
// msb's built-in userspace firewall handles Network="public" on non-Linux hosts.
func buildMicrosandboxCommand(bin string, args []string, spec Spec, lookPath func(string) (string, error)) (string, []string, error) {
	if spec.Network == "" || spec.Network == "none" {
		return bin, args, nil
	}
	if spec.Network != "public" {
		return "", nil, fmt.Errorf("sandbox: network %q is not supported", spec.Network)
	}
	if spec.NetNSPath == "" {
		if spec.NetPolicy != nil {
			return bin, args, nil
		}
		return "", nil, fmt.Errorf("sandbox: network %q requires an isolated NetNSPath or NetPolicy", spec.Network)
	}
	if runtime.GOOS != "linux" {
		return "", nil, fmt.Errorf("sandbox: isolated public networking requires Linux netns (host is %s)", runtime.GOOS)
	}
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	nsenterBin, err := lookPath("nsenter")
	if err != nil {
		return "", nil, fmt.Errorf("sandbox: network %q requires nsenter on Linux: %w", spec.Network, err)
	}
	wrapped := make([]string, 0, 3+len(args))
	wrapped = append(wrapped, "--net="+spec.NetNSPath, "--", bin)
	wrapped = append(wrapped, args...)
	return nsenterBin, wrapped, nil
}

const msbMissingExit = "exec session ended without exit event"

var ErrStudioImage = errors.New("import bundled Alpine image")

var launcherCode = regexp.MustCompile(`(?i)\b(?:os error [0-9]{1,10}|HRESULT 0x[0-9a-f]{8})\b`)

// LauncherDiagnostic extracts only fixed categories and system error codes.
// Never put arbitrary launcher output, arguments or host paths in admin state.
func LauncherDiagnostic(stderr string) (issue, reason string) {
	text := strings.ToLower(stderr)
	issue, reason = "launch", "unrecognized launcher error"
	for _, item := range []struct{ category, match string }{
		{"launch", msbMissingExit},
		{"hypervisor", "windows hypervisor platform"},
		{"hypervisor", "winhvplatform.dll"},
		{"hypervisor", "whvgetcapability"},
		{"firmware", "libkrunfw"},
		{"image", "cannot resolve programdata"},
		{"image", "private storage grants access to another account"},
		{"image", "unable to open database file"},
		{"image", "failed to read entire block"},
		{"image", "manifest parse error"},
		{"image", "digest mismatch for layer"},
		{"image", "materialization failed for layer"},
		{"image", "cache error"},
		{"mount", "incompatible disk mode"},
		{"mount", "disk image"},
		{"mount", "erofs"},
		{"mount", "virtiofs"},
		{"mount", "mount"},
		{"launch", "permission denied"},
		{"launch", "access is denied"},
		{"launch", "no space left"},
		{"launch", "not enough space"},
		{"launch", "file not found"},
		{"launch", "no such file"},
		{"timeout", "timed out"},
	} {
		if strings.Contains(text, item.match) {
			issue, reason = item.category, item.match
			break
		}
	}
	if code := launcherCode.FindString(stderr); code != "" {
		reason += " (" + code + ")"
	}
	return issue, reason
}

type bundledImage struct {
	ref, archive, home string
	once               sync.Once
	err                error
}

// UseBundledImage configures the private desktop installation before first use.
// Keep the public digest in workspace definitions and the local tag inside msb.
func (m *Microsandbox) UseBundledImage(ref, archive string) func() {
	// Derived Unix socket paths exceed the OS limit under normal macOS
	// application support and TMPDIR paths. Use a short, private home.
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = os.TempDir()
	}
	home, err := os.MkdirTemp(base, "sc-msb-")
	m.bundle = &bundledImage{ref: ref, archive: archive, home: home, err: err}
	return func() {
		if home != "" {
			os.RemoveAll(home)
		}
	}
}

func (m *Microsandbox) localCommand(ctx context.Context, bin string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, bin, args...)
	if m.bundle != nil {
		cmd.Dir = m.bundle.home
		cmd.Env = append(os.Environ(), "MSB_HOME="+cmd.Dir)
		// The desktop verifies this pair together. Use it for the CLI's
		// child VM too, regardless of the caller's PATH and working directory.
		if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
			firmware := "libkrunfw.dll"
			if runtime.GOOS == "darwin" {
				firmware = "libkrunfw.5.dylib"
			}
			cmd.Env = append(cmd.Env, "MSB_PATH="+bin,
				"MSB_LIBKRUNFW_PATH="+filepath.Join(filepath.Dir(bin), firmware))
		}
	}
	cmd.WaitDelay = 5 * time.Second
	tieToParent(cmd)
	return cmd
}

func (m *Microsandbox) command(ctx context.Context, spec Spec, interactive bool) (*PreparedCommand, error) {
	var extra []string
	var dns *msbDNSPlan
	if b := m.bundle; b != nil && spec.Image == b.ref {
		if m.StudioDNS != nil && spec.Network == "public" && spec.NetNSPath == "" {
			if spec.NetPolicy == nil {
				return nil, errors.New("microsandbox: missing Studio network policy")
			}
			dns = &msbDNSPlan{}
		}
		const local = "studio.invalid/sandclave/alpine:3.23.8"
		b.once.Do(func() {
			load := m.localCommand(ctx, m.bin, "image", "load", "--input", b.archive, "--tag", local, "--quiet")
			stderr := &capped{limit: 8192}
			load.Stderr = stderr
			if err := runCommandManaged(load); err != nil {
				_, hint := LauncherDiagnostic(stderr.String())
				b.err = fmt.Errorf("%w: %w (%s)", ErrStudioImage, err, hint)
			}
		})
		if b.err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, b.err)
		}
		spec.Image = local
		// Launcher progress must never become part of the guest's stdout.
		extra = append(extra, "--quiet", "--pull", "never")
		if spec.Limits.PIDs > 0 {
			extra = append(extra, "--rlimit", fmt.Sprintf("nproc=%d", spec.Limits.PIDs))
		}
		if mib := spec.Limits.tmpBytes() >> 20; mib > 0 {
			extra = append(extra, "--tmpfs", fmt.Sprintf("/tmp:%dM", mib))
		} else {
			return nil, fmt.Errorf("%w: microsandbox requires at least 1 MiB of tmp space", ErrUnavailable)
		}
	}
	args, err := buildMicrosandboxArgsWithCaps(spec, m.caps, interactive, dns)
	if err != nil {
		return nil, err
	}
	cleanup := func() {}
	// The bundled launcher accepts an explicit upstream on the host side
	// of its DNS gateway. No guest access to host loopback is needed.
	if dns != nil && dns.enabled {
		addr, stop, err := m.StudioDNS(ctx, spec.NetPolicy.Guard, dns.servers, m.log)
		if err != nil {
			return nil, fmt.Errorf("microsandbox: start Studio DNS: %w", err)
		}
		cleanup = stop
		extra = append(extra, "--dns-nameserver", addr)
	}
	if len(extra) > 0 {
		args = append(append([]string{"run"}, extra...), args[1:]...)
	}
	bin, args, err := buildMicrosandboxCommand(m.bin, args, spec, exec.LookPath)
	if err != nil {
		cleanup()
		return nil, err
	}
	return &PreparedCommand{Cmd: m.localCommand(ctx, bin, args...), Cleanup: cleanup}, nil
}

// PrepareCommand builds a long-lived microsandbox *exec.Cmd whose stdio is
// owned by the caller (for example a persistent stdio MCP child).
func (m *Microsandbox) PrepareCommand(ctx context.Context, spec Spec) (*PreparedCommand, error) {
	if err := m.Available(); err != nil {
		return nil, err
	}
	if err := spec.validateMicrosandbox(); err != nil {
		return nil, err
	}
	if err := m.checkSpecCaps(spec); err != nil {
		return nil, err
	}
	return m.command(ctx, spec, true)
}

func (m *Microsandbox) checkSpecCaps(spec Spec) error {
	if !m.probedHelp {
		return nil
	}
	if len(spec.DiskMounts) > 0 && !m.caps.hasMountDisk {
		return fmt.Errorf("%w: installed msb (%s) does not support --mount-disk; upgrade microsandbox", ErrUnavailable, m.version)
	}
	if spec.Network == "public" && spec.NetNSPath == "" && spec.NetPolicy != nil && !m.caps.hasNetRule {
		return fmt.Errorf("%w: installed msb (%s) does not support --net-rule; upgrade microsandbox", ErrUnavailable, m.version)
	}
	return nil
}

// Run executes one command inside an ephemeral microsandbox microVM and
// returns its captured stdout/stderr, exit code, duration, and timeout state.
func (m *Microsandbox) Run(ctx context.Context, spec Spec) (*Result, error) {
	if err := m.Available(); err != nil {
		return nil, err
	}
	if err := spec.validateMicrosandbox(); err != nil {
		return nil, err
	}
	if err := m.checkSpecCaps(spec); err != nil {
		return nil, err
	}

	runCtx := ctx
	if spec.Timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}

	stdout := &capped{limit: spec.Limits.outputBytes()}
	stderr := &capped{limit: spec.Limits.outputBytes()}
	if spec.OnOutput != nil {
		stdout.tap = func(p []byte) { spec.OnOutput("stdout", p) }
		stderr.tap = func(p []byte) { spec.OnOutput("stderr", p) }
	}

	prepared, err := m.command(runCtx, spec, false)
	if err != nil {
		return nil, err
	}
	defer prepared.Cleanup()
	cmd := prepared.Cmd
	cmd.Stdout, cmd.Stderr = stdout, stderr

	start := time.Now()
	err = runCommandManaged(cmd)
	res := &Result{
		Stdout:    stdout.String(),
		Stderr:    stderr.String(),
		Duration:  time.Since(start),
		CPUTime:   processCPUTime(cmd.ProcessState),
		Truncated: stdout.wasTruncated() || stderr.wasTruncated(),
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if runCtx.Err() != nil {
		res.TimedOut = true
		res.ExitCode = -1
		return res, nil
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		res.ExitCode = exit.ExitCode()
		// msb buffers the guest streams until ExecExited. Its own status 1
		// after a disconnected session says nothing about the command's exit.
		if res.ExitCode == 1 && res.Stdout == "" && strings.TrimSpace(res.Stderr) == "error: runtime error: "+msbMissingExit {
			res.ExitCode = -1
			return res, errors.New("Microsandbox lost the VM connection before reporting the command's exit status. The command may have run. Check for side effects before retrying")
		}
	default:
		return nil, fmt.Errorf("%w: start msb: %v", ErrUnavailable, err)
	}
	return res, nil
}
