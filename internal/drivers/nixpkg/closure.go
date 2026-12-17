package nixpkg

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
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
	defer trimNARCache(narCacheDir, "", narCacheBudget)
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
	item, source, err := bc.FetchNARByHash(ctx, storeHash, maxNarBytes)
	trimNARCache(narCacheDir, item.NARPath, narCacheBudget)
	return item, source, err
}

func (e *Engine) evalStorePaths(ctx context.Context, system string, pkgs []string) ([]string, error) {
	if len(pkgs) == 0 {
		return nil, nil
	}
	backend := e.EffectiveBackend()
	envKey := e.evalEnvKey(backend, system)

	results := make([]string, len(pkgs))
	var missing []string
	seenMissing := make(map[string]bool, len(pkgs))
	for i, pkg := range pkgs {
		if sp, ok := e.readEvalCacheEntry(backend, system, envKey, pkg); ok {
			results[i] = sp
			continue
		}
		if !seenMissing[pkg] {
			seenMissing[pkg] = true
			missing = append(missing, pkg)
		}
	}
	if len(missing) == 0 {
		return results, nil
	}

	lock := e.lockForKey("eval:" + envKey)
	lock.Lock()
	defer lock.Unlock()

	var stillMissing []string
	seenStillMissing := make(map[string]bool, len(missing))
	for i, pkg := range pkgs {
		if results[i] != "" {
			continue
		}
		if sp, ok := e.readEvalCacheEntry(backend, system, envKey, pkg); ok {
			results[i] = sp
			continue
		}
		if !seenStillMissing[pkg] {
			seenStillMissing[pkg] = true
			stillMissing = append(stillMissing, pkg)
		}
	}
	if len(stillMissing) == 0 {
		return results, nil
	}

	evaluated, err := e.execEvalStorePaths(ctx, backend, system, stillMissing)
	if err != nil {
		return nil, err
	}

	resolved := make(map[string]string, len(stillMissing))
	for j, pkg := range stillMissing {
		sp := evaluated[j]
		resolved[pkg] = sp
		if werr := e.writeEvalCacheEntry(backend, system, envKey, pkg, sp); werr != nil {
			e.log.Warn("failed to cache nix eval result", "pkg", pkg, "err", werr)
		}
	}
	for i, pkg := range pkgs {
		if results[i] == "" {
			results[i] = resolved[pkg]
		}
	}
	return results, nil
}

func (e *Engine) execEvalStorePaths(ctx context.Context, backend, system string, pkgs []string) ([]string, error) {
	var args []string
	if backend == "nova-nix" {
		nixpkgsDir, err := e.ensureNixpkgsTree(ctx)
		if err != nil {
			return nil, err
		}
		expr := buildNovaNixEvalExpr(system, pkgs)
		args = []string{
			"eval",
			"--strict",
			"--no-allow-import-from-derivation",
			// -I takes a single path. --nix-path splits on spaces in profile names.
			"-I", "nixpkgs=" + nixpkgsDir,
			"--expr", expr,
		}
		if e.cfg.NovaStoreDir != "" {
			args = append(args, "--store", e.cfg.NovaStoreDir)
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
	var errOut []byte
	var runErr error
	if e.cfg.execCmd != nil {
		out, runErr = e.cfg.execCmd(ctx, e.nixBin, args...)
	} else {
		var stdoutBuf, stderrBuf bytes.Buffer
		cmd := exec.CommandContext(ctx, e.nixBin, args...)
		hideEvaluatorWindow(cmd)
		cmd.Stdout = &stdoutBuf
		cmd.Stderr = &stderrBuf
		runErr = cmd.Run()
		out = stdoutBuf.Bytes()
		errOut = stderrBuf.Bytes()
	}
	if runErr != nil {
		hintMsg := ""
		if hints := AptHints(pkgs); len(hints) > 0 {
			hintMsg = fmt.Sprintf(" (apt-name hints: %v)", hints)
		}
		detail := strings.TrimSpace(string(errOut))
		if outStr := strings.TrimSpace(string(out)); outStr != "" {
			if detail == "" {
				detail = outStr
			} else {
				detail = detail + "\n" + outStr
			}
		}
		return nil, fmt.Errorf("nixpkg: %s eval %v (%s) failed: %w%s: %s", backend, pkgs, system, runErr, hintMsg, clipOutput(detail, 600))
	}

	rootStorePaths, perr := parseEvalStorePathsOutput(out)
	if perr != nil {
		return nil, fmt.Errorf("nixpkg: parse %s eval output: %w (output=%s)", backend, perr, clipOutput(string(out), 300))
	}
	if len(rootStorePaths) == 0 {
		return nil, fmt.Errorf("nixpkg: %s eval returned no store paths for %v", backend, pkgs)
	}
	if len(rootStorePaths) != len(pkgs) {
		return nil, fmt.Errorf("nixpkg: %s eval returned %d store paths for %d packages %v", backend, len(rootStorePaths), len(pkgs), pkgs)
	}
	for _, sp := range rootStorePaths {
		if err := validateCanonicalStorePath(sp); err != nil {
			return nil, err
		}
	}
	return rootStorePaths, nil
}

// parseEvalStorePathsOutput parses either a JSON string array (`nix eval --json`)
// or a Nix `printAmbiguous` list (`nova-nix eval`, e.g. `[ "/nix/store/..." "/nix/store/..." ]`).
func parseEvalStorePathsOutput(out []byte) ([]string, error) {
	trimmed := bytesTrimSpace(out)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty output")
	}
	var paths []string
	if err := json.Unmarshal(trimmed, &paths); err == nil {
		return paths, nil
	}
	return parseNixListOutput(string(trimmed))
}

func parseNixListOutput(s string) ([]string, error) {
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("expected Nix list [...], got %q", clipOutput(s, 120))
	}
	i := 1
	end := len(s) - 1
	skipSpace := func() {
		for i < end && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n') {
			i++
		}
	}

	var out []string
	for {
		skipSpace()
		if i < end && s[i] == ',' {
			i++
			skipSpace()
		}
		if i >= end {
			break
		}
		if s[i] != '"' {
			rest := strings.TrimSpace(s[i:end])
			return nil, fmt.Errorf("expected quoted store path in Nix list, found %q", clipOutput(rest, 40))
		}
		i++ // consume opening '"'
		var b strings.Builder
		closed := false
		for i < end {
			ch := s[i]
			i++
			if ch == '"' {
				closed = true
				break
			}
			if ch == '\\' {
				if i >= end {
					return nil, fmt.Errorf("unterminated escape in Nix string")
				}
				esc := s[i]
				i++
				switch esc {
				case '"', '\\', '$':
					b.WriteByte(esc)
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				default:
					b.WriteByte(esc)
				}
				continue
			}
			b.WriteByte(ch)
		}
		if !closed {
			return nil, fmt.Errorf("unterminated string in Nix list")
		}
		out = append(out, b.String())
	}
	return out, nil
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
	tmp, err := os.CreateTemp(dir, key+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	target := filepath.Join(dir, key+".json")
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(target)
		if rerr := os.Rename(tmpPath, target); rerr != nil {
			return rerr
		}
	}
	cleanupTmp = false
	e.trimClosuresDir(dir, target)
	return nil
}

const (
	maxCachedClosures = 512
	maxClosuresBytes  = 64 << 20
)

func (e *Engine) trimClosuresDir(dir, keep string) {
	e.cacheTrimMu.Lock()
	defer e.cacheTrimMu.Unlock()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type item struct {
		path string
		info os.FileInfo
	}
	var items []item
	var total int64
	for _, ent := range entries {
		if filepath.Ext(ent.Name()) != ".json" {
			continue
		}
		st, err := ent.Info()
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		total += st.Size()
		p := filepath.Join(dir, ent.Name())
		if p != keep {
			items = append(items, item{path: p, info: st})
		}
	}
	count := len(items)
	if keep != "" {
		count++
	}
	if count <= maxCachedClosures && total <= maxClosuresBytes {
		return
	}
	sort.Slice(items, func(i, j int) bool { return items[i].info.ModTime().Before(items[j].info.ModTime()) })
	for _, it := range items {
		if count <= maxCachedClosures && total <= maxClosuresBytes {
			break
		}
		if os.Remove(it.path) == nil {
			total -= it.info.Size()
			count--
		}
	}
}
