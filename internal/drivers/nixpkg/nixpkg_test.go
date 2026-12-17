package nixpkg

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/drivers/sandbox"
)

func TestValidateAndNormalizePackages(t *testing.T) {
	got, err := NormalizePackages([]string{" jq ", "python3Packages.numpy", "jq", "ffmpeg"}, 32)
	if err != nil {
		t.Fatalf("NormalizePackages: %v", err)
	}
	want := []string{"ffmpeg", "jq", "python3Packages.numpy"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d]=%q, want %q", i, got[i], want[i])
		}
	}

	bad := []string{
		"",
		"   ",
		"-v",
		"--max-jobs=1",
		"nixpkgs#jq",
		"jq;rm -rf /",
		"jq$(id)",
		"a/b",
		"a:b",
		"../foo",
		"a.b.c.d",
		strings.Repeat("a", 129),
	}
	for _, b := range bad {
		if _, err := ValidatePackage(b); err == nil {
			t.Errorf("ValidatePackage(%q) unexpectedly succeeded", b)
		}
	}

	if _, err := NormalizePackages([]string{"a", "b", "c"}, 2); err == nil {
		t.Fatal("expected max_packages error")
	}
}

func TestPolicyAndAptTranslation(t *testing.T) {
	if err := CheckPolicy([]string{"jq", "python3Packages.numpy"}, []string{"jq", "python3Packages.*"}, []string{"python3Packages.numpy"}); err == nil {
		t.Fatal("expected deny to win over allow")
	}
	if err := CheckPolicy([]string{"jq", "python3Packages.requests"}, []string{"jq", "python3Packages.*"}, []string{"python3Packages.numpy"}); err != nil {
		t.Fatalf("expected policy to allow: %v", err)
	}
	if err := CheckPolicy([]string{"ffmpeg"}, []string{"jq"}, nil); err == nil {
		t.Fatal("expected allowlist rejection")
	}
	if err := ValidatePattern("python3Packages.*"); err != nil {
		t.Fatalf("ValidatePattern: %v", err)
	}
	if err := ValidatePattern("-bad"); err == nil {
		t.Fatal("expected invalid pattern error")
	}

	hints := AptHints([]string{"jq", "python3-pip", "libssl-dev"})
	if len(hints) != 2 || len(hints["python3-pip"]) != 2 || hints["libssl-dev"][0] != "openssl" {
		t.Fatalf("unexpected AptHints: %v", hints)
	}

	translated, trMap := TranslateAptPackages([]string{"jq", "build-essential", "libssl-dev"})
	if len(trMap) != 2 || len(translated) != 5 {
		t.Fatalf("TranslateAptPackages = (%v, %v)", translated, trMap)
	}
}

func makeFakeNixStorePkg(t *testing.T, storeDir, name string, withPython, withNode, withPkgConfig, withSbin bool) string {
	t.Helper()
	pkgDir := filepath.Join(storeDir, name)
	for _, d := range []string{"bin"} {
		if err := os.MkdirAll(filepath.Join(pkgDir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "bin", name), []byte("#!/bin/sh\necho "+name+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if withSbin {
		_ = os.MkdirAll(filepath.Join(pkgDir, "sbin"), 0o755)
		_ = os.WriteFile(filepath.Join(pkgDir, "sbin", name+"d"), []byte("#!/bin/sh\n"), 0o755)
	}
	if withPython {
		_ = os.MkdirAll(filepath.Join(pkgDir, "lib", "python3.12", "site-packages"), 0o755)
	}
	if withNode {
		_ = os.MkdirAll(filepath.Join(pkgDir, "lib", "node_modules"), 0o755)
	}
	if withPkgConfig {
		_ = os.MkdirAll(filepath.Join(pkgDir, "lib", "pkgconfig"), 0o755)
		_ = os.WriteFile(filepath.Join(pkgDir, "lib", "pkgconfig", name+".pc"), []byte("Name: "+name+"\n"), 0o644)
	}
	return pkgDir
}

func TestEngineResolveCacheSingleFlightAndLRU(t *testing.T) {
	storeDir := t.TempDir()
	cacheDir := t.TempDir()

	jqPath := makeFakeNixStorePkg(t, storeDir, "0001-jq", false, false, true, true)
	pyPath := makeFakeNixStorePkg(t, storeDir, "0002-python3", true, true, false, false)

	var calls atomic.Int32
	var lastArgs []string
	var mu sync.Mutex

	eng, err := NewEngine(Config{
		Enabled:          true,
		Backend:          "nix",
		GuestSystem:      "aarch64-linux",
		StoreDir:         storeDir,
		CacheDir:         cacheDir,
		MaxProfiles:      2,
		AllowSourceBuild: false,
		execCmd: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if args[0] == "path-info" {
				return []byte(jqPath + "\n" + pyPath + "\n"), nil
			}
			calls.Add(1)
			mu.Lock()
			lastArgs = append([]string(nil), args...)
			mu.Unlock()
			// Small delay so concurrent callers exercise single-flight coalescing.
			time.Sleep(25 * time.Millisecond)
			if strings.Contains(strings.Join(args, " "), "badpkg") {
				return []byte("error: attribute 'badpkg' not found"), errors.New("exit status 1")
			}
			return []byte(jqPath + "\n" + pyPath + "\n"), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Concurrent Resolve for the same package set coalesces into 1 nix build.
	var wg sync.WaitGroup
	profs := make([]*Profile, 4)
	errs := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			profs[idx], errs[idx] = eng.Resolve(context.Background(), []string{"python3", "jq"})
		}(i)
	}
	wg.Wait()
	for i, perr := range errs {
		if perr != nil {
			t.Fatalf("goroutine %d failed: %v", i, perr)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 nix build due to single-flight, got %d", calls.Load())
	}
	if !strings.Contains(strings.Join(lastArgs, " "), "--max-jobs 0") {
		t.Fatalf("expected --max-jobs 0 for binary-cache-only mode, got %v", lastArgs)
	}

	if !strings.Contains(strings.Join(lastArgs, " "), "#legacyPackages.aarch64-linux.jq") {
		t.Fatalf("missing Linux target: %q", lastArgs)
	}
	other := eng.cfg
	other.GuestSystem = "x86_64-linux"
	if (&Engine{cfg: other}).profileKey([]string{"jq"}) == eng.profileKey([]string{"jq"}) {
		t.Fatal("different Linux targets shared the same profile")
	}

	p := profs[0]
	if _, ok := p.Env["LD_LIBRARY_PATH"]; ok {
		t.Fatalf("LD_LIBRARY_PATH must never be set on Nix profiles: %v", p.Env)
	}
	if !strings.Contains(p.Env["PYTHONPATH"], "python3.12/site-packages") {
		t.Fatalf("expected PYTHONPATH, got %v", p.Env)
	}
	if !strings.Contains(p.Env["NODE_PATH"], "lib/node_modules") {
		t.Fatalf("expected NODE_PATH, got %v", p.Env)
	}
	if !strings.Contains(p.Env["PKG_CONFIG_PATH"], "/opt/sandclave/nix/lib/pkgconfig") {
		t.Fatalf("expected PKG_CONFIG_PATH, got %v", p.Env)
	}
	target, err := os.Readlink(filepath.Join(p.ProfileDir, "bin", "0001-jq"))
	if err != nil || filepath.ToSlash(target) != "/nix/store/0001-jq/bin/0001-jq" {
		t.Fatalf("symlink target = %q, err=%v", target, err)
	}

	// Second call hits warm cache with 0 nix invocations.
	warm, err := eng.Resolve(context.Background(), []string{"jq", "python3"})
	if err != nil {
		t.Fatal(err)
	}
	if !warm.CacheHit || calls.Load() != 1 {
		t.Fatalf("expected warm cache hit without nix call: hit=%v calls=%d", warm.CacheHit, calls.Load())
	}

	// LRU eviction with MaxProfiles=2: resolving 2 more distinct sets evicts oldest.
	_, err = eng.Resolve(context.Background(), []string{"git"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = eng.Resolve(context.Background(), []string{"curl"})
	if err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(cacheDir)
	if len(ents) != 2 {
		t.Fatalf("expected MaxProfiles=2 dirs after LRU eviction, got %d", len(ents))
	}
}

func TestApplyToSpecAndShimsPrecedence(t *testing.T) {
	storeDir := t.TempDir()
	cacheDir := t.TempDir()
	rootfs := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rootfs, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"apt-get", "apt"} {
		if err := os.WriteFile(filepath.Join(rootfs, "usr", "bin", b), []byte("real"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	profDir := filepath.Join(cacheDir, "env")
	_ = os.MkdirAll(filepath.Join(profDir, "bin"), 0o755)
	_ = os.MkdirAll(filepath.Join(profDir, "sbin"), 0o755)

	shimsDir, err := EnsureShims(filepath.Join(t.TempDir(), "shims"))
	if err != nil {
		t.Fatal(err)
	}

	prof := &Profile{
		ProfileDir: profDir, ClosurePaths: []string{"/nix/store/0001-jq"},
		StoreDir: storeDir,
		Env:      map[string]string{"PYTHONPATH": "/nix/store/x/lib/python3.12/site-packages"},
	}

	// gVisor spec gets /usr/bin/apt-get and /usr/bin/apt file binds + shims first in PATH.
	gSpec := sandbox.Spec{Rootfs: rootfs, Env: map[string]string{}}
	ApplyShimsToSpec(&gSpec, shimsDir, "gvisor")
	ApplyToSpec(&gSpec, prof)

	wantPrefix := SandboxShimsMount + ":" + SandboxNixProfileMount + "/bin:" + SandboxNixProfileMount + "/sbin:"
	if !strings.HasPrefix(gSpec.Env["PATH"], wantPrefix) {
		t.Fatalf("PATH = %q, want prefix %q", gSpec.Env["PATH"], wantPrefix)
	}
	dests := map[string]bool{}
	for _, b := range gSpec.Binds {
		dests[b.Dest] = true
		if !b.ReadOnly {
			t.Fatalf("bind %v must be read-only", b)
		}
	}
	if dests[SandboxNixStoreMount] {
		t.Fatal("mounted entire store")
	}
	for _, req := range []string{SandboxShimsMount, SandboxNixStoreMount + "/0001-jq", SandboxNixProfileMount, "/usr/bin/apt-get", "/usr/bin/apt"} {
		if !dests[req] {
			t.Fatalf("missing gVisor bind %q in %v", req, gSpec.Binds)
		}
	}

	// Microsandbox spec must NOT add single-file /usr/bin/* binds.
	mSpec := sandbox.Spec{Rootfs: rootfs, Env: map[string]string{}}
	ApplyToSpec(&mSpec, prof)
	ApplyShimsToSpec(&mSpec, shimsDir, "microsandbox")
	for _, b := range mSpec.Binds {
		if strings.HasPrefix(b.Dest, "/usr/bin/") {
			t.Fatalf("microsandbox must not receive single-file bind %v", b)
		}
	}
	if !strings.HasPrefix(mSpec.Env["PATH"], wantPrefix) {
		t.Fatalf("microsandbox PATH = %q, want prefix %q", mSpec.Env["PATH"], wantPrefix)
	}
}

func TestShimsExecution(t *testing.T) {
	shimsDir, err := EnsureShims(filepath.Join(t.TempDir(), "shims"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh interception shims run inside Linux sandboxes")
	}

	runShim := func(bin string, args ...string) (int, string) {
		cmd := exec.Command(filepath.Join(shimsDir, bin), args...)
		out, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else {
				t.Fatalf("exec %s: %v", bin, err)
			}
		}
		return code, string(out)
	}

	// 1. apt-get update exits 0 with stderr notice.
	code, out := runShim("apt-get", "update")
	if code != 0 || !strings.Contains(out, "no-op") {
		t.Fatalf("apt-get update = (%d, %q), want (0, no-op)", code, out)
	}

	// 2. apt-get install exits 100 with translated nixpkgs JSON hint and no baked-in tool name.
	code, out = runShim("apt-get", "install", "-y", "jq", "python3-pip", "libssl-dev")
	if code != 100 {
		t.Fatalf("apt-get install exit = %d, want 100 (out=%q)", code, out)
	}
	if strings.Contains(out, "shell_packages") {
		t.Fatalf("shim output must be tool-name-agnostic, got %q", out)
	}
	if !strings.Contains(out, `"python3Packages.pip"`) || !strings.Contains(out, `"openssl"`) {
		t.Fatalf("apt-get install output missing expected suggestions: %q", out)
	}
	foundJSON := false
	for _, line := range strings.Split(out, "\n") {
		if idx := strings.Index(line, "Suggested nixpkgs JSON: "); idx >= 0 {
			raw := strings.TrimSpace(line[idx+len("Suggested nixpkgs JSON: "):])
			var parsed []string
			if jerr := json.Unmarshal([]byte(raw), &parsed); jerr != nil {
				t.Fatalf("invalid JSON in shim suggestion %q: %v", raw, jerr)
			}
			foundJSON = true
		}
	}
	if !foundJSON {
		t.Fatalf("missing Suggested nixpkgs JSON line in %q", out)
	}

	// 3. dpkg -i is intercepted with exit 100.
	code, out = runShim("dpkg", "-i", "foo.deb")
	if code != 100 || !strings.Contains(out, ".sandclave/shell.yaml") || strings.Contains(out, "shell_packages") {
		t.Fatalf("dpkg -i = (%d, %q), want (100, neutral .sandclave/shell.yaml guidance)", code, out)
	}

	// 4. apt-get remove exits 100 with removal package list.
	code, out = runShim("apt-get", "remove", "-y", "jq")
	if code != 100 || !strings.Contains(out, `["jq"]`) || strings.Contains(out, "shell_packages") {
		t.Fatalf("apt-get remove = (%d, %q), want (100, [\"jq\"])", code, out)
	}
}

func TestParseStorePaths(t *testing.T) {
	storeDir := t.TempDir()
	eng, err := NewEngine(Config{
		Enabled:  true,
		Backend:  "nix",
		StoreDir: storeDir,
		CacheDir: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}

	localPkg := filepath.Join(storeDir, "0001-jq")
	out := strings.Join([]string{
		"warning: Git tree is dirty",
		"",
		"/nix/store/0002-git",
		localPkg,
		"/nix/store/0002-git",
	}, "\n")
	paths, err := eng.parseStorePaths(out)
	if err != nil {
		t.Fatalf("parseStorePaths valid: %v", err)
	}
	if len(paths) != 2 {
		t.Fatalf("parseStorePaths got %d paths (%v), want 2", len(paths), paths)
	}
	if filepath.ToSlash(paths[0]) != "/nix/store/0002-git" || paths[1] != localPkg {
		t.Fatalf("parseStorePaths = %v", paths)
	}

	for _, invalid := range []string{"/etc/passwd", "/nix/store/0002-git/bin/git", filepath.Join(localPkg, "bin", "jq")} {
		if _, err := eng.parseStorePaths(invalid + "\n"); err == nil {
			t.Errorf("expected parseStorePaths to reject %q", invalid)
		}
	}
}
