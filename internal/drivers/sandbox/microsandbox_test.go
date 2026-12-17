package sandbox

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/netguard"
)

func TestBuildMicrosandboxArgs(t *testing.T) {
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(filepath.Join(ws, "app"), 0o755); err != nil {
		t.Fatal(err)
	}

	spec := Spec{
		ID:        "job-42",
		Command:   "pytest -q",
		Image:     "python:3.12-slim@sha256:" + strings.Repeat("a", 64),
		Workspace: ws,
		WorkDir:   "app",
		Env:       map[string]string{"CI": "1", "PATH": "/custom"},
		Limits:    Limits{MemoryBytes: 300 << 20, CPUs: 1.5},
		Binds:     []Bind{{Source: "/srv/ro", Dest: "/ro", ReadOnly: true}, {Source: "/srv/rw", Dest: "/rw"}},
		Network:   "none",
	}
	args := buildMicrosandboxArgs(spec)
	joined := strings.Join(args, "\n")

	for _, want := range []string{
		"run",
		"--memory\n300M",
		"--cpus\n2",
		"--no-net",
		"--mount-dir\n" + ws + ":/workspace:rw",
		"--mount-dir\n/srv/ro:/ro:ro",
		"--mount-dir\n/srv/rw:/rw:rw",
		"--workdir\n/workspace/app",
		"--env\nCI=1",
		"--env\nHOME=/tmp",
		"--env\nPATH=/custom",
		spec.Image,
		"--\n/bin/sh\n-c\npytest -q",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("args missing %q in:\n%s", want, joined)
		}
	}

	// Memory < 128 MiB clamps to 128M, custom rootfs emits --rootfs instead of image.
	rootSpec := Spec{
		ID:        "job-43",
		Command:   "echo hi",
		Rootfs:    "/srv/rootfs",
		Workspace: ws,
		Shell:     []string{"/bin/bash", "-lc"},
		Limits:    Limits{MemoryBytes: 64 << 20},
	}
	rootArgs := strings.Join(buildMicrosandboxArgs(rootSpec), "\n")
	if !strings.Contains(rootArgs, "--memory\n128M") {
		t.Errorf("expected minimum 128M memory limit, got:\n%s", rootArgs)
	}
	if !strings.Contains(rootArgs, "--rootfs\n/srv/rootfs") {
		t.Errorf("expected --rootfs flag, got:\n%s", rootArgs)
	}
	if !strings.Contains(rootArgs, "--\n/bin/bash\n-lc\necho hi") {
		t.Errorf("expected custom shell invocation, got:\n%s", rootArgs)
	}
}

func TestMicrosandboxMissingBinaryIsUnavailable(t *testing.T) {
	m := NewMicrosandbox("nonexistent-msb-binary-sandclave-test", t.TempDir(), nil)
	err := m.Available()
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Available() = %v; want ErrUnavailable", err)
	}
	if enforced, _ := m.Limiting(); enforced {
		t.Fatal("Limiting() reported enforced=true when binary is missing")
	}
}

// buildFakeMSB compiles a small Go helper binary that acts as `msb` across
// Windows, macOS, and Linux so Microsandbox.Run can be tested end-to-end.
func buildFakeMSB(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := `package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Println("msb 0.2.6-test")
		return
	}
	if os.Getenv("AF_TEST_MODE") == "" {
		for _, a := range os.Args[1:] {
			if strings.HasPrefix(a, "AF_TEST_MODE=") {
				os.Setenv("AF_TEST_MODE", strings.TrimPrefix(a, "AF_TEST_MODE="))
			}
		}
	}
	// Detect mode from the final shell command argument.
	cmd := os.Args[len(os.Args)-1]
	switch {
	case strings.Contains(cmd, "ARGS"):
		fmt.Println(strings.Join(os.Args[1:], "|"))
		fmt.Fprintln(os.Stderr, "err-line")
	case cmd == "DISCONNECTED":
		fmt.Fprintln(os.Stderr, "error: runtime error: exec session ended without exit event")
		os.Exit(1)
	case strings.Contains(cmd, "FAIL3"):
		fmt.Fprintln(os.Stderr, "boom")
		os.Exit(3)
	case strings.Contains(cmd, "BIG"):
		fmt.Print(strings.Repeat("x", 64))
	case strings.Contains(cmd, "SLEEP"):
		time.Sleep(2 * time.Second)
	case strings.Contains(cmd, "ECHO_STDIN"):
		buf := make([]byte, 256)
		n, _ := os.Stdin.Read(buf)
		fmt.Printf("reply:%s", strings.TrimSpace(string(buf[:n])))
	}
}
`
	srcPath := filepath.Join(dir, "main.go")
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "msb")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	out, err := exec.Command("go", "build", "-o", bin, srcPath).CombinedOutput()
	if err != nil {
		t.Fatalf("build fake msb: %v\n%s", err, out)
	}
	return bin
}

func TestMicrosandboxRunSubprocess(t *testing.T) {
	fake := buildFakeMSB(t)
	dataDir := t.TempDir()
	ws := t.TempDir()

	newRunner := func() *Microsandbox {
		m := NewMicrosandbox(fake, dataDir, nil)
		m.checkHypervisor = func() error { return nil }
		return m
	}

	m := newRunner()
	if err := m.Available(); err != nil {
		t.Fatalf("Available(): %v", err)
	}
	if got := m.Version(); got != "msb 0.2.6-test" {
		t.Fatalf("Version() = %q", got)
	}
	if enforced, _ := m.Limiting(); !enforced {
		t.Fatal("Limiting() = false, want true")
	}

	img := "python:3.12-slim@sha256:" + strings.Repeat("b", 64)

	t.Run("lost launcher session has no command status", func(t *testing.T) {
		res, err := m.Run(t.Context(), Spec{ID: "lost", Command: "DISCONNECTED", Image: img, Workspace: ws})
		if err == nil || !strings.Contains(err.Error(), "exit status") || res == nil || res.TimedOut || res.ExitCode != -1 {
			t.Fatalf("got %+v, %v", res, err)
		}
	})

	t.Run("success and tap", func(t *testing.T) {
		var mu sync.Mutex
		var streamed string
		res, err := m.Run(context.Background(), Spec{
			ID:        "job-ok",
			Command:   "ARGS",
			Image:     img,
			Workspace: ws,
			Limits:    Limits{MemoryBytes: 512 << 20, CPUs: 2},
			OnOutput: func(stream string, p []byte) {
				mu.Lock()
				streamed += stream + ":" + string(p)
				mu.Unlock()
			},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if res.ExitCode != 0 {
			t.Fatalf("ExitCode = %d, want 0", res.ExitCode)
		}
		if !strings.Contains(res.Stdout, "--memory|512M") || !strings.Contains(res.Stdout, img) {
			t.Errorf("unexpected argv stdout: %q", res.Stdout)
		}
		if strings.TrimSpace(res.Stderr) != "err-line" {
			t.Errorf("Stderr = %q, want err-line", res.Stderr)
		}
		mu.Lock()
		gotStream := streamed
		mu.Unlock()
		if !strings.Contains(gotStream, "stdout:") || !strings.Contains(gotStream, "stderr:") {
			t.Errorf("OnOutput missed stream data: %q", gotStream)
		}
	})

	t.Run("non-zero exit", func(t *testing.T) {
		res, err := m.Run(context.Background(), Spec{
			ID:        "job-fail",
			Command:   "FAIL3",
			Image:     img,
			Workspace: ws,
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if res.ExitCode != 3 || strings.TrimSpace(res.Stderr) != "boom" {
			t.Fatalf("got ExitCode=%d Stderr=%q, want 3/boom", res.ExitCode, res.Stderr)
		}
	})

	t.Run("output truncation", func(t *testing.T) {
		res, err := m.Run(context.Background(), Spec{
			ID:        "job-big",
			Command:   "BIG",
			Image:     img,
			Workspace: ws,
			Limits:    Limits{OutputBytes: 16},
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !res.Truncated || len(res.Stdout) != 16 {
			t.Fatalf("got Truncated=%v len=%d, want true/16", res.Truncated, len(res.Stdout))
		}
	})

	t.Run("timeout", func(t *testing.T) {
		res, err := m.Run(context.Background(), Spec{
			ID:        "job-timeout",
			Command:   "SLEEP",
			Image:     img,
			Workspace: ws,
			Timeout:   80 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !res.TimedOut || res.ExitCode != -1 {
			t.Fatalf("got TimedOut=%v ExitCode=%d, want true/-1", res.TimedOut, res.ExitCode)
		}
	})
}

func TestNativeImagesResolveSkipsHostRootfs(t *testing.T) {
	img := "python:3.12-slim@sha256:" + strings.Repeat("c", 64)
	envs := NewEnvs(t.TempDir(), map[string]EnvSpec{
		"py": {Image: img, Env: map[string]string{"FOO": "bar"}},
	}, nil)
	envs.SetNativeImages(true)

	got, err := envs.Resolve(context.Background(), "py")
	if err != nil {
		t.Fatalf("Resolve with SetNativeImages(true) failed: %v", err)
	}
	if got.Image != img || got.Rootfs != "" || got.Env["FOO"] != "bar" {
		t.Fatalf("unexpected resolved env: %+v", got)
	}
}

func TestMicrosandboxPublicNetworkCommand(t *testing.T) {
	spec := Spec{
		ID:        "job-pub",
		Command:   "curl https://example.com",
		Image:     "alpine:3.20@sha256:" + strings.Repeat("d", 64),
		Workspace: t.TempDir(),
		Network:   "public",
	}
	args := buildMicrosandboxArgs(spec)
	if strings.Contains(strings.Join(args, "\n"), "--no-net") {
		t.Fatalf("public network spec unexpectedly included --no-net: %v", args)
	}
	if _, _, err := buildMicrosandboxCommand("/usr/bin/msb", args, spec, nil); err == nil {
		t.Fatal("expected fail-closed error when NetNSPath is empty for network=public")
	}

	spec.NetNSPath = "/proc/999/fd/7"
	fakeLookPath := func(name string) (string, error) {
		if name == "nsenter" {
			return "/usr/bin/nsenter", nil
		}
		return "", errors.New("not found")
	}
	bin, gotArgs, err := buildMicrosandboxCommand("/usr/bin/msb", args, spec, fakeLookPath)
	if runtime.GOOS == "linux" {
		if err != nil {
			t.Fatalf("buildMicrosandboxCommand(linux) failed: %v", err)
		}
		if bin != "/usr/bin/nsenter" {
			t.Fatalf("bin = %q, want /usr/bin/nsenter", bin)
		}
		if len(gotArgs) < 3 || gotArgs[0] != "--net=/proc/999/fd/7" || gotArgs[1] != "--" || gotArgs[2] != "/usr/bin/msb" {
			t.Fatalf("unexpected wrapped args: %v", gotArgs)
		}
	} else if err == nil {
		t.Fatalf("expected non-linux error, got %s %v", bin, gotArgs)
	}
}

func TestMicrosandboxPrepareCommandDirectArgvAndStdio(t *testing.T) {
	fake := buildFakeMSB(t)
	ws := t.TempDir()
	m := NewMicrosandbox(fake, t.TempDir(), nil)
	m.checkHypervisor = func() error { return nil }

	prep, err := m.PrepareCommand(context.Background(), Spec{
		ID:        "mcp-stdio",
		Argv:      []string{"node", "server.js", "ECHO_STDIN"},
		Image:     "node:22-alpine@sha256:" + strings.Repeat("e", 64),
		Workspace: ws,
	})
	if err != nil {
		t.Fatalf("PrepareCommand: %v", err)
	}
	defer prep.Cleanup()

	prep.Cmd.Stdin = strings.NewReader("hello-mcp\n")
	out, err := prep.Cmd.Output()
	if err != nil {
		t.Fatalf("prepared command failed: %v", err)
	}
	if string(out) != "reply:hello-mcp" {
		t.Fatalf("stdout = %q, want reply:hello-mcp", string(out))
	}
}

func TestMicrosandboxDiskMountsAndWindowsNetPolicy(t *testing.T) {
	ws := t.TempDir()
	imgPath := filepath.Join(t.TempDir(), "nix.erofs")
	if err := os.WriteFile(imgPath, []byte("erofs"), 0o644); err != nil {
		t.Fatal(err)
	}

	spec := Spec{
		ID:        "job-win-net",
		Command:   "jq --version",
		Image:     "alpine:3.20@sha256:" + strings.Repeat("f", 64),
		Workspace: ws,
		Network:   "public",
		DiskMounts: []DiskMount{{
			Source:   imgPath,
			Dest:     "/nix",
			Format:   "raw",
			FSType:   "erofs",
			ReadOnly: true,
		}},
		NetPolicy: &NetworkPolicy{
			DNSServers: []string{"1.1.1.1"},
			Guard: netguard.Policy{
				AllowHosts: []string{"api.github.com", "*.npmjs.org"},
				DenyHosts:  []string{"evil.npmjs.org"},
				DenyCIDRs:  []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
				AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.5/32")},
				AllowPorts: []uint16{443},
			},
		},
	}
	if err := spec.validateMicrosandbox(); err != nil {
		t.Fatalf("validateMicrosandbox: %v", err)
	}

	args, err := buildMicrosandboxArgsWithCaps(spec, msbCaps{hasRootfsFlag: true, hasMountDisk: true, hasNetRule: true, hasNoTTY: true}, false, nil)
	if err != nil {
		t.Fatalf("buildMicrosandboxArgsWithCaps: %v", err)
	}
	joined := strings.Join(args, "\n")
	for _, want := range []string{
		"--no-tty",
		"--no-stdin",
		"--mount-disk\n" + imgPath + ":/nix:ro,format=raw,fstype=erofs",
		"--net-default-egress\ndeny",
		"--net-default-ingress\ndeny",
		"--dns-nameserver\n1.1.1.1",
		"deny@198.51.100.0/24",
		"deny@evil.npmjs.org",
		"allow@10.0.0.5/32:tcp:443",
		"deny@private,deny@loopback,deny@link-local,deny@meta,deny@host,deny@multicast",
		"allow@dns",
		"allow@api.github.com:tcp:443",
		"allow@*.npmjs.org:tcp:443",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("args missing %q in:\n%s", want, joined)
		}
	}
	dnsIdx := strings.Index(joined, "allow@dns")
	privIdx := strings.Index(joined, "deny@private,deny@loopback,deny@link-local,deny@meta,deny@host,deny@multicast")
	if dnsIdx < 0 || privIdx < 0 || dnsIdx > privIdx {
		t.Fatalf("allow@dns (idx=%d) must precede deny@private (idx=%d) in:\n%s", dnsIdx, privIdx, joined)
	}

	denyDNSArgs, err := translateNetPolicyToMSBArgs(&NetworkPolicy{Guard: netguard.Policy{DenyPorts: []uint16{53}}}, nil)
	if err != nil {
		t.Fatalf("DenyPorts 53: %v", err)
	}
	if rules := strings.Join(denyDNSArgs, " "); strings.Contains(rules, "allow@dns") || !strings.Contains(rules, "deny@dns") {
		t.Fatalf("expected DenyPorts [53] to omit allow@dns, got: %v", denyDNSArgs)
	}

	bin, gotArgs, err := buildMicrosandboxCommand("/usr/bin/msb", args, spec, nil)
	if err != nil {
		t.Fatalf("buildMicrosandboxCommand with NetPolicy failed: %v", err)
	}
	if bin != "/usr/bin/msb" || len(gotArgs) != len(args) {
		t.Fatalf("unexpected direct command: bin=%q len=%d", bin, len(gotArgs))
	}

	// DenyAll collapses to --no-net without --net-default-egress.
	denyAllArgs, err := translateNetPolicyToMSBArgs(&NetworkPolicy{Guard: netguard.Policy{DenyAll: true}}, nil)
	if err != nil || strings.Join(denyAllArgs, " ") != "--no-net" {
		t.Fatalf("DenyAll = (%v, %v), want [--no-net]", denyAllArgs, err)
	}

	// AllowPrivate emits --no-dns-rebind-protection and omits private denials.
	privArgs, err := translateNetPolicyToMSBArgs(&NetworkPolicy{Guard: netguard.Policy{AllowPrivate: true}}, nil)
	if err != nil {
		t.Fatalf("AllowPrivate: %v", err)
	}
	privJoined := strings.Join(privArgs, " ")
	if !strings.Contains(privJoined, "--no-dns-rebind-protection") || strings.Contains(privJoined, "deny@private") {
		t.Fatalf("unexpected AllowPrivate args: %s", privJoined)
	}

	// Single-label wildcard *.com must fail closed.
	if _, err := translateNetPolicyToMSBArgs(&NetworkPolicy{Guard: netguard.Policy{AllowHosts: []string{"*.com"}}}, nil); err == nil {
		t.Fatal("expected single-label wildcard *.com to fail closed")
	}

	// Host path validation allows Windows drive prefixes on windows, rejects extra ':' and leading '-'.
	if err := validateMSBHostPathForOS(`C:\Users\demo\ws`, "windows"); err != nil {
		t.Fatalf("expected windows drive path to be accepted: %v", err)
	}
	if err := validateMSBHostPathForOS(`C:\bad:path`, "windows"); err == nil {
		t.Fatal("expected extra ':' in windows path to be rejected")
	}
	if err := validateMSBHostPathForOS(`/tmp/bad:path`, "linux"); err == nil {
		t.Fatal("expected ':' in linux path to be rejected")
	}
	// --env key and --net-rule injection attempts must fail.
	if _, err := buildMicrosandboxArgsWithCaps(Spec{
		ID: "j1", Workspace: t.TempDir(), Image: "alpine:3.20", Env: map[string]string{"--flag": "1"},
	}, msbCaps{}, false, nil); err == nil {
		t.Fatal("expected leading '-' env key to be rejected")
	}
	if _, err := translateNetPolicyToMSBArgs(&NetworkPolicy{Guard: netguard.Policy{AllowHosts: []string{"a.com,allow@any:any:any"}}}, nil); err == nil {
		t.Fatal("expected comma/rule injection in AllowHosts to be rejected")
	}
}

func TestBundledMicrosandboxCommand(t *testing.T) {
	fake := buildFakeMSB(t)
	runner := NewMicrosandbox(fake, t.TempDir(), nil)
	runner.checkHypervisor = func() error { return nil }
	t.Cleanup(runner.UseBundledImage("test", filepath.Join(t.TempDir(), "alpine.tar")))
	if err := runner.Available(); err != nil {
		t.Fatal(err)
	}
	prepared, err := runner.command(t.Context(), Spec{Image: "test", Network: "none", Workspace: t.TempDir(), Command: "echo test"}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Cleanup()
	cmd := prepared.Cmd
	if !strings.Contains(strings.Join(cmd.Args, " "), "run --quiet --pull never") {
		t.Fatalf("unexpected run arguments: %v", cmd.Args)
	}
	firmware := map[string]string{"windows": "libkrunfw.dll", "darwin": "libkrunfw.5.dylib"}[runtime.GOOS]
	if firmware != "" {
		for _, want := range []string{"MSB_PATH=" + fake, "MSB_LIBKRUNFW_PATH=" + filepath.Join(filepath.Dir(fake), firmware)} {
			if !slices.Contains(cmd.Environ(), want) {
				t.Errorf("missing %q", want)
			}
		}
	}
}

func TestLauncherDiagnostic(t *testing.T) {
	issue, hint := LauncherDiagnostic("mount failed for C:\\Users\\private (os error 5)\nAuthorization: Bearer sensitive")
	if issue != "mount" || hint != "mount (os error 5)" {
		t.Fatalf("unexpected diagnostic: %q %q", issue, hint)
	}
}

func TestStudioImageDiagnostic(t *testing.T) {
	for _, tc := range []struct{ stderr, want string }{
		{"error: invalid config: cannot resolve ProgramData", "cannot resolve programdata"},
		{`error: cache error at C:\Users\private\alpine.tar: (os error 32)`, "cache error (os error 32)"},
		{"error: database error: private storage grants access to another account (S-1-private)", "private storage grants access to another account"},
		{"error: manifest parse error: docker manifest.json: sensitive", "manifest parse error"},
		{"error: failed to read entire block", "failed to read entire block"},
	} {
		issue, hint := LauncherDiagnostic(tc.stderr)
		if issue != "image" || hint != tc.want {
			t.Errorf("unexpected diagnostic: %q %q", issue, hint)
		}
	}
}

func TestStudioMicrosandboxDNS(t *testing.T) {
	m := NewMicrosandbox(buildFakeMSB(t), t.TempDir(), nil)
	m.checkHypervisor = func() error { return nil }
	t.Cleanup(m.UseBundledImage("studio", filepath.Join(t.TempDir(), "alpine.tar")))
	if err := m.Available(); err != nil {
		t.Fatal(err)
	}
	starts, stops := 0, 0
	var upstreams []string
	m.StudioDNS = func(ctx context.Context, g netguard.Policy, servers []string, _ *slog.Logger) (string, func(), error) {
		starts++
		upstreams = servers
		if !slices.Contains(g.DenyHosts, "internal.test") {
			t.Error("missing policy")
		}
		return "127.0.0.1:50123", func() { stops++ }, nil
	}
	for _, tc := range []struct {
		name, network, image string
		guard                netguard.Policy
		dns                  []string
		want                 string
	}{
		{"filtered", "public", "studio", netguard.Policy{DenyHosts: []string{"internal.test"}}, nil, "127.0.0.1:50123"},
		{"explicit", "public", "studio", netguard.Policy{DenyHosts: []string{"internal.test"}}, []string{"192.168.1.1", "2001:db8::1"}, "127.0.0.1:50123"},
		{"offline", "none", "studio", netguard.Policy{}, nil, ""},
		{"other image", "public", "other", netguard.Policy{}, nil, ""},
		{"port denied", "public", "studio", netguard.Policy{DenyPorts: []uint16{53}, AllowHosts: []string{"example.com"}}, []string{"192.168.1.1"}, ""},
		{"all denied", "public", "studio", netguard.Policy{DenyHosts: []string{"*"}}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := Spec{ID: "test", Image: tc.image, Network: tc.network, Workspace: t.TempDir(), Command: "ARGS",
				NetPolicy: &NetworkPolicy{Guard: tc.guard, DNSServers: tc.dns}}
			result, err := m.Run(t.Context(), spec)
			if err != nil || result.ExitCode != 0 {
				t.Fatalf("got %+v %v", result, err)
			}
			args := strings.Split(result.Stdout, "|")
			i := slices.Index(args, "--dns-nameserver")
			if (i < 0) != (tc.want == "") || i >= 0 && (args[i+1] != tc.want || slices.Contains(args[i+1:], "--dns-nameserver")) {
				t.Fatalf("unexpected nameservers: %q", args)
			}
			if tc.want != "" && !slices.Equal(upstreams, tc.dns) {
				t.Fatalf("proxy upstreams = %v, want %v", upstreams, tc.dns)
			}
			if tc.want != "" && (!strings.Contains(result.Stdout, "deny@private") || !strings.Contains(result.Stdout, "allow@dns") || slices.Contains(args, "--no-dns-rebind-protection")) {
				t.Fatalf("missing firewall rules: %q", args)
			}
			if starts != stops {
				t.Fatalf("leaked resolver: %d starts, %d stops", starts, stops)
			}
		})
	}
	if starts != 2 {
		t.Fatalf("started %d times", starts)
	}
	spec := Spec{ID: "test", Image: "studio", Network: "public", Workspace: t.TempDir(), Command: "ARGS"}
	if res, err := m.Run(t.Context(), spec); err == nil || res != nil {
		t.Fatalf("launched without a policy: %+v %v", res, err)
	}
	spec.NetPolicy = &NetworkPolicy{}
	failed := errors.New("DNS listener unavailable")
	m.StudioDNS = func(context.Context, netguard.Policy, []string, *slog.Logger) (string, func(), error) {
		return "", nil, failed
	}
	if res, err := m.Run(t.Context(), spec); !errors.Is(err, failed) || res != nil {
		t.Fatalf("expected proxy failure to prevent launch: %+v %v", res, err)
	}
}
