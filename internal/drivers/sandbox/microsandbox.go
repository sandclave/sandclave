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
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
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
	bin string // resolved path to msb binary
	dir string // sandbox data directory
	log *slog.Logger

	// checkHypervisor is called once during probe(); nil uses the OS default
	// (requiring accessible /dev/kvm on Linux; no-op on macOS/Windows).
	checkHypervisor func() error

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
	out, err := exec.CommandContext(ctx, p, "--version").Output()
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
	helpOut, herr := exec.CommandContext(ctx, p, "run", "--help").CombinedOutput()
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
	}, false)
	return args
}

func buildMicrosandboxArgsWithCaps(spec Spec, caps msbCaps, interactive bool) ([]string, error) {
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
	case spec.Network == "public" && spec.NetNSPath == "" && spec.NetPolicy != nil:
		netArgs, err := translateNetPolicyToMSBArgs(spec.NetPolicy)
		if err != nil {
			return nil, err
		}
		args = append(args, netArgs...)
	}

	for _, b := range spec.Binds {
		if strings.ContainsAny(b.Source+b.Dest, ":\x00\n\r") {
			return nil, fmt.Errorf("invalid bind mount path")
		}
	}
	for _, d := range spec.DiskMounts {
		if strings.ContainsAny(d.Source+d.Dest, ":\x00\n\r") {
			return nil, fmt.Errorf("invalid disk mount path")
		}
	}
	mount := spec.mount()
	if strings.ContainsAny(spec.Workspace+mount, ":\x00\n\r") {
		return nil, fmt.Errorf("invalid workspace mount path")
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
		args = append(args, "--env", k+"="+env[k])
	}

	if img := strings.TrimSpace(spec.Image); img != "" {
		if strings.HasPrefix(img, "-") {
			return nil, fmt.Errorf("invalid image name")
		}
		args = append(args, img)
	} else if caps.hasRootfsFlag {
		args = append(args, "--rootfs", spec.Rootfs)
	} else {
		args = append(args, spec.Rootfs)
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

func translateNetPolicyToMSBArgs(pol *NetworkPolicy) ([]string, error) {
	if pol == nil {
		return nil, fmt.Errorf("sandbox: missing network policy")
	}
	if err := pol.Guard.Validate(); err != nil {
		return nil, err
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
	if !denyPorts[53] {
		rules = append(rules, "allow@dns")
	}
	for _, ns := range pol.DNSServers {
		if s := strings.TrimSpace(ns); s != "" {
			args = append(args, "--dns-nameserver", s)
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
	if p == "" {
		return "", fmt.Errorf("empty host pattern")
	}
	if strings.HasPrefix(p, "*.") {
		suffix := strings.TrimPrefix(p, "*.")
		if !strings.Contains(suffix, ".") {
			return "", fmt.Errorf("msb --net-rule requires at least two domain labels in suffix %q", pat)
		}
		return p, nil
	}
	if ip, err := netip.ParseAddr(p); err == nil {
		if ip.Is6() {
			return "[" + ip.String() + "]", nil
		}
		return ip.String(), nil
	}
	if !strings.Contains(p, ".") {
		return "domain=" + p, nil
	}
	return p, nil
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
	args, err := buildMicrosandboxArgsWithCaps(spec, m.caps, true)
	if err != nil {
		return nil, err
	}
	cmdBin, cmdArgs, err := buildMicrosandboxCommand(m.bin, args, spec, exec.LookPath)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, cmdBin, cmdArgs...)
	cmd.WaitDelay = 5 * time.Second
	tieToParent(cmd)
	return &PreparedCommand{Cmd: cmd, Cleanup: func() {}}, nil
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

	args, err := buildMicrosandboxArgsWithCaps(spec, m.caps, false)
	if err != nil {
		return nil, err
	}
	cmdBin, cmdArgs, err := buildMicrosandboxCommand(m.bin, args, spec, exec.LookPath)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(runCtx, cmdBin, cmdArgs...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 5 * time.Second
	tieToParent(cmd)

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
	default:
		return nil, fmt.Errorf("%w: start msb: %v", ErrUnavailable, err)
	}
	return res, nil
}
