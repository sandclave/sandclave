package nixpkg

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ClosureManifest describes a resolved Nix package closure for a target Linux
// system without downloading or unpacking the full NAR payloads.
type ClosureManifest struct {
	Key            string         `json:"key"`
	System         string         `json:"system"`
	Packages       []string       `json:"packages"`
	RootStorePaths []string       `json:"root_store_paths"`
	Entries        []ClosureEntry `json:"entries"`
	TotalNarBytes  int64          `json:"total_nar_bytes"`
	CacheHit       bool           `json:"-"`
}

// ValidateGuestSystem validates a target Linux Nix system identifier.
func ValidateGuestSystem(system string) (string, error) {
	s := strings.TrimSpace(system)
	switch s {
	case "aarch64-linux", "x86_64-linux":
		return s, nil
	default:
		return "", fmt.Errorf("nixpkg: unsupported guest system %q (want aarch64-linux or x86_64-linux)", system)
	}
}

func (e *Engine) closureKey(system string, pkgs []string) string {
	h := sha256.New()
	backend := e.EffectiveBackend()
	_, _ = h.Write([]byte("closure-v1"))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(backend))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(system))
	_, _ = h.Write([]byte{0})
	if backend == "nova-nix" {
		_, _ = h.Write([]byte(e.cfg.NixpkgsDir))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(e.effectiveNixpkgsURL()))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(e.effectiveNixpkgsSHA256()))
	} else {
		_, _ = h.Write([]byte(e.cfg.NixpkgsRef))
	}
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(e.cfg.Substituters))
	for _, p := range pkgs {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

// ResolveClosure evaluates packages for guestSystem (defaulting to
// EffectiveGuestSystem when empty) and resolves the full verified .narinfo
// closure metadata without downloading NAR payloads.
func (e *Engine) ResolveClosure(ctx context.Context, guestSystem string, packages []string, maxTotalBytes int64) (*ClosureManifest, error) {
	if len(packages) == 0 {
		return nil, fmt.Errorf("nixpkg: at least one package is required")
	}
	var sys string
	if strings.TrimSpace(guestSystem) == "" {
		sys = e.EffectiveGuestSystem()
	} else {
		var err error
		sys, err = ValidateGuestSystem(guestSystem)
		if err != nil {
			return nil, err
		}
	}
	pkgs, err := NormalizePackages(packages, e.cfg.MaxPackages)
	if err != nil {
		return nil, err
	}
	if err := CheckPolicy(pkgs, e.cfg.AllowPackages, e.cfg.DenyPackages); err != nil {
		return nil, err
	}

	key := e.closureKey(sys, pkgs)
	if cached, ok := e.readCachedClosure(key, maxTotalBytes); ok {
		cached.CacheHit = true
		return cached, nil
	}

	lock := e.lockForKey("closure:" + key)
	lock.Lock()
	defer lock.Unlock()

	if cached, ok := e.readCachedClosure(key, maxTotalBytes); ok {
		cached.CacheHit = true
		return cached, nil
	}

	if err := e.Available(); err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithTimeout(ctx, e.cfg.ResolveTimeout)
	defer cancel()

	rootStorePaths, err := e.evalStorePaths(runCtx, sys, pkgs)
	if err != nil {
		return nil, err
	}

	narCacheDir := filepath.Join(e.cfg.CacheDir, "nar-cache")
	bc, err := NewBinaryCache(e.cfg.Substituters, e.cfg.TrustedPublicKeys, narCacheDir, e.cfg.HTTPClient)
	if err != nil {
		return nil, err
	}
	entries, totalBytes, err := bc.ResolveClosureMeta(runCtx, rootStorePaths, maxTotalBytes)
	if err != nil {
		return nil, err
	}

	man := &ClosureManifest{
		Key:            key,
		System:         sys,
		Packages:       pkgs,
		RootStorePaths: rootStorePaths,
		Entries:        entries,
		TotalNarBytes:  totalBytes,
	}
	if err := e.writeCachedClosure(key, man); err != nil {
		e.log.Warn("failed to cache closure manifest", "key", key, "err", err)
	}
	return man, nil
}

// FetchNARByHash fetches, verifies, decompresses, and caches the uncompressed
// NAR for storeHash using the engine's binary cache without invoking nix eval.
func (e *Engine) FetchNARByHash(ctx context.Context, storeHash string, maxNarBytes int64) (CachedNAR, string, error) {
	narCacheDir := filepath.Join(e.cfg.CacheDir, "nar-cache")
	bc, err := NewBinaryCache(e.cfg.Substituters, e.cfg.TrustedPublicKeys, narCacheDir, e.cfg.HTTPClient)
	if err != nil {
		return CachedNAR{}, "", err
	}
	return bc.FetchNARByHash(ctx, storeHash, maxNarBytes)
}

func (e *Engine) evalStorePaths(ctx context.Context, system string, pkgs []string) ([]string, error) {
	var args []string
	backend := e.EffectiveBackend()
	if backend == "nova-nix" {
		nixpkgsDir, err := e.ensureNixpkgsTree(ctx)
		if err != nil {
			return nil, err
		}
		expr := buildNovaNixEvalExpr(system, pkgs)
		args = []string{
			"eval",
			"--strict",
			"--json",
			"--nix-path", "nixpkgs=" + nixpkgsDir,
			"--expr", expr,
		}
	} else {
		applyExpr := buildNixFlakeApplyExpr(pkgs)
		args = []string{
			"eval",
			"--json",
			"--extra-experimental-features", "nix-command flakes",
			"--option", "allow-import-from-derivation", "false",
			"--apply", applyExpr,
			e.cfg.NixpkgsRef + "#legacyPackages." + system,
		}
	}

	var out []byte
	var runErr error
	if e.cfg.execCmd != nil {
		out, runErr = e.cfg.execCmd(ctx, e.nixBin, args...)
	} else {
		cmd := exec.CommandContext(ctx, e.nixBin, args...)
		out, runErr = cmd.CombinedOutput()
	}
	if runErr != nil {
		hintMsg := ""
		if hints := AptHints(pkgs); len(hints) > 0 {
			hintMsg = fmt.Sprintf(" (apt-name hints: %v)", hints)
		}
		return nil, fmt.Errorf("nixpkg: %s eval %v (%s) failed: %w%s: %s", backend, pkgs, system, runErr, hintMsg, clipOutput(string(out), 600))
	}

	var rootStorePaths []string
	if uerr := json.Unmarshal(bytesTrimSpace(out), &rootStorePaths); uerr != nil {
		return nil, fmt.Errorf("nixpkg: parse %s eval JSON output: %w (output=%s)", backend, uerr, clipOutput(string(out), 300))
	}
	if len(rootStorePaths) == 0 {
		return nil, fmt.Errorf("nixpkg: %s eval returned no store paths for %v", backend, pkgs)
	}
	for _, sp := range rootStorePaths {
		if err := validateCanonicalStorePath(sp); err != nil {
			return nil, err
		}
	}
	return rootStorePaths, nil
}

func buildNixFlakeApplyExpr(pkgs []string) string {
	var b strings.Builder
	b.WriteString("pkgs: [")
	for _, pkg := range pkgs {
		b.WriteString(" pkgs")
		for _, seg := range strings.Split(pkg, ".") {
			b.WriteByte('.')
			b.WriteString(nixQuoteString(seg))
		}
		b.WriteString(".outPath")
	}
	b.WriteString(" ]")
	return b.String()
}

func (e *Engine) readCachedClosure(key string, maxTotalBytes int64) (*ClosureManifest, bool) {
	p := filepath.Join(e.cfg.CacheDir, "closures", key+".json")
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	var man ClosureManifest
	if err := json.Unmarshal(raw, &man); err != nil {
		return nil, false
	}
	if len(man.RootStorePaths) == 0 || len(man.Entries) == 0 {
		return nil, false
	}
	if maxTotalBytes > 0 && man.TotalNarBytes > maxTotalBytes {
		return nil, false
	}
	now := time.Now()
	_ = os.Chtimes(p, now, now)
	return &man, true
}

func (e *Engine) writeCachedClosure(key string, man *ClosureManifest) error {
	dir := filepath.Join(e.cfg.CacheDir, "closures")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return err
	}
	target := filepath.Join(dir, key+".json")
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
