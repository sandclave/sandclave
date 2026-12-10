package nixpkg

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sandclave/sandclave/internal/drivers/sandbox"
)

const (
	// DefaultNixpkgsRef pins the default nixpkgs flake input used by workers.
	DefaultNixpkgsRef = "github:NixOS/nixpkgs/nixos-24.11"
	// DefaultSubstituters is the default binary cache URL.
	DefaultSubstituters = "https://cache.nixos.org"
	// DefaultTrustedPublicKeys is the public key for cache.nixos.org.
	DefaultTrustedPublicKeys = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="
	// DefaultNixStoreDir is the host Nix store directory.
	DefaultNixStoreDir = "/nix/store"
	// SandboxNixStoreMount is where the read-only Nix store is mounted inside sandboxes.
	SandboxNixStoreMount = "/nix/store"
	// SandboxNixProfileMount is where the resolved symlink-union profile is mounted inside sandboxes.
	SandboxNixProfileMount = "/opt/sandclave/nix"
	// DefaultMaxProfiles is the maximum number of cached symlink-union profiles kept on disk.
	DefaultMaxProfiles = 128
	// DefaultResolveTimeout bounds a single `nix build` cache fetch.
	DefaultResolveTimeout = 3 * time.Minute
	// DefaultFHSPath is the baseline Debian FHS PATH used when a spec has no PATH yet.
	DefaultFHSPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// Config configures a worker-side Nix package engine.
type Config struct {
	Enabled           bool
	NixBin            string
	NixpkgsRef        string
	Substituters      string
	TrustedPublicKeys string
	AllowSourceBuild  bool
	StoreDir          string
	CacheDir          string
	MaxProfiles       int
	MaxPackages       int
	AllowPackages     []string
	DenyPackages      []string
	ResolveTimeout    time.Duration
	Log               *slog.Logger

	// execCmd is an optional test seam replacing `nix` CLI execution.
	execCmd func(ctx context.Context, bin string, args ...string) ([]byte, error)
}

// Profile is a materialized, immutable Nix environment ready to bind into a sandbox.
type Profile struct {
	Key        string            `json:"key"`
	Packages   []string          `json:"packages"`
	ProfileDir string            `json:"profile_dir"`
	StoreDir   string            `json:"store_dir"`
	StorePaths []string          `json:"store_paths"`
	Env        map[string]string `json:"env,omitempty"`
	CacheHit   bool              `json:"-"`
}

// Engine resolves declarative nixpkgs attribute sets into cached symlink-union
// directories backed by the Nix binary cache.
type Engine struct {
	cfg Config
	log *slog.Logger

	probeOnce sync.Once
	availErr  error
	version   string
	nixBin    string

	mu       sync.Mutex
	resolves map[string]*sync.Mutex
}

// NewEngine constructs an Engine with defaults applied.
func NewEngine(cfg Config) (*Engine, error) {
	if strings.TrimSpace(cfg.NixpkgsRef) == "" {
		cfg.NixpkgsRef = DefaultNixpkgsRef
	}
	if strings.TrimSpace(cfg.Substituters) == "" {
		cfg.Substituters = DefaultSubstituters
	}
	if strings.TrimSpace(cfg.TrustedPublicKeys) == "" {
		cfg.TrustedPublicKeys = DefaultTrustedPublicKeys
	}
	if strings.TrimSpace(cfg.StoreDir) == "" {
		cfg.StoreDir = DefaultNixStoreDir
	}
	if abs, err := filepath.Abs(cfg.StoreDir); err == nil {
		cfg.StoreDir = abs
	}
	if strings.TrimSpace(cfg.CacheDir) == "" {
		cfg.CacheDir = filepath.Join(os.TempDir(), "sandclave-nix-profiles")
	}
	if abs, err := filepath.Abs(cfg.CacheDir); err == nil {
		cfg.CacheDir = abs
	}
	if cfg.MaxProfiles <= 0 {
		cfg.MaxProfiles = DefaultMaxProfiles
	}
	if cfg.MaxPackages <= 0 {
		cfg.MaxPackages = DefaultMaxPackages
	}
	if cfg.ResolveTimeout <= 0 {
		cfg.ResolveTimeout = DefaultResolveTimeout
	}
	if err := os.MkdirAll(cfg.CacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("nixpkg: create cache dir %s: %w", cfg.CacheDir, err)
	}
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Engine{
		cfg:      cfg,
		log:      log.With("module", "nixpkg"),
		resolves: map[string]*sync.Mutex{},
	}, nil
}

// Available reports whether `nix` and StoreDir are usable on this host.
func (e *Engine) Available() error {
	e.probeOnce.Do(e.probe)
	return e.availErr
}

// Version returns the first line of `nix --version`, or empty if unavailable.
func (e *Engine) Version() string {
	e.probeOnce.Do(e.probe)
	return e.version
}

func (e *Engine) probe() {
	if e.cfg.execCmd != nil {
		e.nixBin = "nix"
		e.version = "nix (mock)"
		return
	}
	bin := strings.TrimSpace(e.cfg.NixBin)
	if bin == "" {
		bin = "nix"
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		e.availErr = fmt.Errorf("nixpkg: nix binary not found (%s): install Nix (with flakes) or set runtime.sandbox.nix.nix_bin", bin)
		return
	}
	if abs, aerr := filepath.Abs(path); aerr == nil {
		path = abs
	}
	st, err := os.Stat(e.cfg.StoreDir)
	if err != nil || !st.IsDir() {
		e.availErr = fmt.Errorf("nixpkg: store dir %q is not a directory", e.cfg.StoreDir)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "--version").CombinedOutput()
	if err != nil {
		e.availErr = fmt.Errorf("nixpkg: %s --version failed: %v", path, err)
		return
	}
	e.nixBin = path
	e.version, _, _ = strings.Cut(strings.TrimSpace(string(out)), "\n")
}

func (e *Engine) profileKey(pkgs []string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(e.cfg.NixpkgsRef))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(e.cfg.Substituters))
	for _, p := range pkgs {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

// Resolve ensures all requested nixpkgs packages are fetched from the binary
// cache (or reused from a warm profile cache) and returns a Profile whose
// ProfileDir is a pure-Go symlink union ready to bind-mount into sandboxes.
func (e *Engine) Resolve(ctx context.Context, packages []string) (*Profile, error) {
	if len(packages) == 0 {
		return nil, nil
	}
	pkgs, err := NormalizePackages(packages, e.cfg.MaxPackages)
	if err != nil {
		return nil, err
	}
	if err := CheckPolicy(pkgs, e.cfg.AllowPackages, e.cfg.DenyPackages); err != nil {
		return nil, err
	}
	key := e.profileKey(pkgs)

	if prof, ok := e.readCachedProfile(key); ok {
		prof.CacheHit = true
		return prof, nil
	}

	lock := e.lockForKey(key)
	lock.Lock()
	defer lock.Unlock()

	if prof, ok := e.readCachedProfile(key); ok {
		prof.CacheHit = true
		return prof, nil
	}

	if err := e.Available(); err != nil {
		return nil, err
	}

	baseDir := filepath.Join(e.cfg.CacheDir, key)
	rootsDir := filepath.Join(baseDir, "roots")
	envDir := filepath.Join(baseDir, "env")
	tmpEnvDir := filepath.Join(baseDir, "env.tmp")
	readyFile := filepath.Join(baseDir, "ready.json")

	_ = os.RemoveAll(tmpEnvDir)
	if err := os.MkdirAll(rootsDir, 0o755); err != nil {
		return nil, fmt.Errorf("nixpkg: create profile root dir: %w", err)
	}

	args := []string{
		"build",
		"--extra-experimental-features", "nix-command flakes",
		"--no-write-lock-file",
		"--print-out-paths",
		"--out-link", filepath.Join(rootsDir, "pkg"),
		"--option", "sandbox", "true",
		"--option", "allow-import-from-derivation", "false",
	}
	if !e.cfg.AllowSourceBuild {
		args = append(args, "--max-jobs", "0")
	}
	if sub := strings.TrimSpace(e.cfg.Substituters); sub != "" {
		args = append(args, "--option", "extra-substituters", sub)
	}
	if keys := strings.TrimSpace(e.cfg.TrustedPublicKeys); keys != "" {
		args = append(args, "--option", "extra-trusted-public-keys", keys)
	}
	for _, pkg := range pkgs {
		args = append(args, e.cfg.NixpkgsRef+"#"+pkg)
	}

	runCtx, cancel := context.WithTimeout(ctx, e.cfg.ResolveTimeout)
	defer cancel()

	var out []byte
	var runErr error
	if e.cfg.execCmd != nil {
		out, runErr = e.cfg.execCmd(runCtx, e.nixBin, args...)
	} else {
		cmd := exec.CommandContext(runCtx, e.nixBin, args...)
		out, runErr = cmd.CombinedOutput()
	}
	if runErr != nil {
		hintMsg := ""
		if hints := AptHints(pkgs); len(hints) > 0 {
			hintMsg = fmt.Sprintf(" (apt-name hints: %v)", hints)
		}
		return nil, fmt.Errorf("nixpkg: resolve %v failed: %w%s: %s", pkgs, runErr, hintMsg, clipOutput(string(out), 600))
	}

	storePaths, err := e.parseStorePaths(string(out))
	if err != nil {
		return nil, err
	}
	if len(storePaths) == 0 {
		return nil, fmt.Errorf("nixpkg: nix build returned no store paths for %v", pkgs)
	}

	envVars, err := e.buildUnionDir(tmpEnvDir, storePaths)
	if err != nil {
		_ = os.RemoveAll(tmpEnvDir)
		return nil, err
	}
	_ = os.RemoveAll(envDir)
	if err := os.Rename(tmpEnvDir, envDir); err != nil {
		_ = os.RemoveAll(tmpEnvDir)
		return nil, fmt.Errorf("nixpkg: activate profile env dir: %w", err)
	}

	prof := &Profile{
		Key:        key,
		Packages:   pkgs,
		ProfileDir: envDir,
		StoreDir:   e.cfg.StoreDir,
		StorePaths: storePaths,
		Env:        envVars,
	}
	raw, err := json.MarshalIndent(prof, "", "  ")
	if err != nil {
		return nil, err
	}
	tmpReady := readyFile + ".tmp"
	if err := os.WriteFile(tmpReady, raw, 0o644); err != nil {
		_ = os.Remove(tmpReady)
		return nil, err
	}
	if err := os.Rename(tmpReady, readyFile); err != nil {
		_ = os.Remove(tmpReady)
		return nil, err
	}

	e.evictLRU(key)
	e.log.Info("nix profile resolved", "key", key, "packages", pkgs, "store_paths", len(storePaths))
	return prof, nil
}

func (e *Engine) lockForKey(key string) *sync.Mutex {
	e.mu.Lock()
	defer e.mu.Unlock()
	l := e.resolves[key]
	if l == nil {
		l = &sync.Mutex{}
		e.resolves[key] = l
	}
	return l
}

func (e *Engine) readCachedProfile(key string) (*Profile, bool) {
	baseDir := filepath.Join(e.cfg.CacheDir, key)
	readyFile := filepath.Join(baseDir, "ready.json")
	raw, err := os.ReadFile(readyFile)
	if err != nil {
		return nil, false
	}
	var prof Profile
	if err := json.Unmarshal(raw, &prof); err != nil {
		return nil, false
	}
	if prof.ProfileDir == "" || len(prof.StorePaths) == 0 {
		return nil, false
	}
	if st, err := os.Stat(prof.ProfileDir); err != nil || !st.IsDir() {
		return nil, false
	}
	for _, sp := range prof.StorePaths {
		hostPath := e.hostStorePath(sp)
		if _, err := os.Stat(hostPath); err != nil {
			return nil, false
		}
	}
	now := time.Now()
	_ = os.Chtimes(readyFile, now, now)
	prof.StoreDir = e.cfg.StoreDir
	return &prof, true
}

func (e *Engine) hostStorePath(storePath string) string {
	base := filepath.Base(storePath)
	return filepath.Join(e.cfg.StoreDir, base)
}

func (e *Engine) parseStorePaths(out string) ([]string, error) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var paths []string
	seen := map[string]bool{}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "/") && !filepath.IsAbs(line) {
			continue
		}
		clean := filepath.Clean(line)
		cleanSlash := filepath.ToSlash(clean)
		if !strings.HasPrefix(cleanSlash, "/nix/store/") && !strings.HasPrefix(clean, e.cfg.StoreDir+string(filepath.Separator)) {
			return nil, fmt.Errorf("nixpkg: unexpected store path %q from nix build", line)
		}
		if !seen[clean] {
			seen[clean] = true
			paths = append(paths, clean)
		}
	}
	return paths, nil
}

func (e *Engine) buildUnionDir(dstDir string, storePaths []string) (map[string]string, error) {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return nil, fmt.Errorf("nixpkg: create union dir: %w", err)
	}
	subDirs := []string{"bin", "sbin", "lib/pkgconfig", "share/pkgconfig", "include"}
	var pythonPaths []string
	var nodePaths []string
	hasLibPkgConfig := false
	hasSharePkgConfig := false

	for _, sp := range storePaths {
		hostSP := e.hostStorePath(sp)
		sandboxSP := SandboxNixStoreMount + "/" + filepath.Base(sp)

		for _, sub := range subDirs {
			srcSub := filepath.Join(hostSP, filepath.FromSlash(sub))
			entries, err := os.ReadDir(srcSub)
			if err != nil {
				continue
			}
			dstSub := filepath.Join(dstDir, filepath.FromSlash(sub))
			if err := os.MkdirAll(dstSub, 0o755); err != nil {
				return nil, err
			}
			for _, ent := range entries {
				dstLink := filepath.Join(dstSub, ent.Name())
				if _, lerr := os.Lstat(dstLink); lerr == nil {
					continue
				}
				target := sandboxSP + "/" + sub + "/" + ent.Name()
				if err := os.Symlink(target, dstLink); err != nil {
					return nil, fmt.Errorf("nixpkg: symlink %s -> %s: %w", dstLink, target, err)
				}
				if sub == "lib/pkgconfig" {
					hasLibPkgConfig = true
				} else if sub == "share/pkgconfig" {
					hasSharePkgConfig = true
				}
			}
		}

		// Discover python*/site-packages without walking deep trees.
		libDir := filepath.Join(hostSP, "lib")
		if libEntries, err := os.ReadDir(libDir); err == nil {
			for _, ent := range libEntries {
				name := ent.Name()
				if strings.HasPrefix(name, "python") && ent.IsDir() {
					spDir := filepath.Join(libDir, name, "site-packages")
					if st, serr := os.Stat(spDir); serr == nil && st.IsDir() {
						pythonPaths = append(pythonPaths, sandboxSP+"/lib/"+name+"/site-packages")
					}
				}
				if name == "node_modules" && ent.IsDir() {
					nodePaths = append(nodePaths, sandboxSP+"/lib/node_modules")
				}
			}
		}
	}

	env := map[string]string{}
	if len(pythonPaths) > 0 {
		env["PYTHONPATH"] = strings.Join(pythonPaths, ":")
	}
	if len(nodePaths) > 0 {
		env["NODE_PATH"] = strings.Join(nodePaths, ":")
	}
	var pkgConfig []string
	if hasLibPkgConfig {
		pkgConfig = append(pkgConfig, SandboxNixProfileMount+"/lib/pkgconfig")
	}
	if hasSharePkgConfig {
		pkgConfig = append(pkgConfig, SandboxNixProfileMount+"/share/pkgconfig")
	}
	if len(pkgConfig) > 0 {
		env["PKG_CONFIG_PATH"] = strings.Join(pkgConfig, ":")
	}
	return env, nil
}

func (e *Engine) evictLRU(keepKey string) {
	entries, err := os.ReadDir(e.cfg.CacheDir)
	if err != nil {
		return
	}
	type item struct {
		name string
		mod  time.Time
	}
	var items []item
	for _, ent := range entries {
		if !ent.IsDir() || ent.Name() == keepKey {
			continue
		}
		ready := filepath.Join(e.cfg.CacheDir, ent.Name(), "ready.json")
		st, serr := os.Stat(ready)
		if serr != nil {
			if dirInfo, derr := ent.Info(); derr == nil {
				items = append(items, item{name: ent.Name(), mod: dirInfo.ModTime()})
			}
			continue
		}
		items = append(items, item{name: ent.Name(), mod: st.ModTime()})
	}
	if len(items)+1 <= e.cfg.MaxProfiles {
		return
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].mod.Before(items[j].mod)
	})
	toDelete := len(items) + 1 - e.cfg.MaxProfiles
	for i := 0; i < toDelete && i < len(items); i++ {
		_ = os.RemoveAll(filepath.Join(e.cfg.CacheDir, items[i].name))
	}
}

// ApplyToSpec mounts prof's read-only Nix store and symlink-union profile into
// spec and prepends /opt/sandclave/nix/bin (preserving /opt/sandclave/shims first
// when present) plus PYTHONPATH / NODE_PATH / PKG_CONFIG_PATH. It never sets
// LD_LIBRARY_PATH so Debian FHS binaries remain unaffected.
func ApplyToSpec(spec *sandbox.Spec, prof *Profile) {
	if spec == nil || prof == nil {
		return
	}
	if prof.StoreDir != "" {
		appendBindUnique(spec, sandbox.Bind{
			Source:   prof.StoreDir,
			Dest:     SandboxNixStoreMount,
			ReadOnly: true,
		})
	}
	if prof.ProfileDir != "" {
		appendBindUnique(spec, sandbox.Bind{
			Source:   prof.ProfileDir,
			Dest:     SandboxNixProfileMount,
			ReadOnly: true,
		})
	}
	if spec.Env == nil {
		spec.Env = map[string]string{}
	}
	var nixBins []string
	if prof.ProfileDir != "" {
		nixBins = append(nixBins, SandboxNixProfileMount+"/bin")
		if st, err := os.Stat(filepath.Join(prof.ProfileDir, "sbin")); err == nil && st.IsDir() {
			nixBins = append(nixBins, SandboxNixProfileMount+"/sbin")
		}
	}
	if len(nixBins) > 0 {
		curPath := spec.Env["PATH"]
		if curPath == "" {
			curPath = DefaultFHSPath
		}
		spec.Env["PATH"] = prependPathKeepingShimsFirst(curPath, nixBins...)
	}
	for k, v := range prof.Env {
		if v == "" {
			continue
		}
		if cur := spec.Env[k]; cur != "" {
			spec.Env[k] = v + ":" + cur
		} else {
			spec.Env[k] = v
		}
	}
}

func appendBindUnique(spec *sandbox.Spec, b sandbox.Bind) {
	for _, existing := range spec.Binds {
		if existing.Dest == b.Dest {
			return
		}
	}
	spec.Binds = append(spec.Binds, b)
}

func prependPathKeepingShimsFirst(curPath string, additions ...string) string {
	parts := strings.Split(curPath, ":")
	hasShims := false
	rest := make([]string, 0, len(parts))
	seen := map[string]bool{}
	for _, p := range parts {
		if p == "" {
			continue
		}
		if p == SandboxShimsMount {
			hasShims = true
			continue
		}
		if !seen[p] {
			seen[p] = true
			rest = append(rest, p)
		}
	}
	var out []string
	if hasShims {
		out = append(out, SandboxShimsMount)
		seen[SandboxShimsMount] = true
	}
	for _, a := range additions {
		if a != "" && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	out = append(out, rest...)
	return strings.Join(out, ":")
}

func clipOutput(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "...(truncated)"
}
