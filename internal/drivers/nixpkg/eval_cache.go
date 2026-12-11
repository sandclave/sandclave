package nixpkg

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
)

type evalCacheEntry struct {
	Backend string `json:"backend"`
	System  string `json:"system"`
	EnvKey  string `json:"env_key"`
	Package string `json:"package"`
	OutPath string `json:"out_path"`
}

func (e *Engine) evalEnvKey(backend, system string) string {
	h := sha256.New()
	_, _ = h.Write([]byte("eval-v1"))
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
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func evalPackageKey(envKey, pkg string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(envKey))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(pkg))
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func (e *Engine) readEvalCacheEntry(backend, system, envKey, pkg string) (string, bool) {
	entryKey := evalPackageKey(envKey, pkg)

	e.evalCacheMu.RLock()
	cached := e.evalCache[entryKey]
	e.evalCacheMu.RUnlock()
	if cached != "" && validateCanonicalStorePath(cached) == nil {
		return cached, true
	}

	p := filepath.Join(e.cfg.CacheDir, "eval-cache", entryKey+".json")
	raw, err := os.ReadFile(p)
	if err != nil {
		return "", false
	}
	var ent evalCacheEntry
	if err := json.Unmarshal(raw, &ent); err != nil {
		return "", false
	}
	if ent.Backend != backend || ent.System != system || ent.EnvKey != envKey || ent.Package != pkg {
		return "", false
	}
	if err := validateCanonicalStorePath(ent.OutPath); err != nil {
		return "", false
	}

	e.evalCacheMu.Lock()
	e.evalCache[entryKey] = ent.OutPath
	e.evalCacheMu.Unlock()
	return ent.OutPath, true
}

func (e *Engine) writeEvalCacheEntry(backend, system, envKey, pkg, outPath string) error {
	if err := validateCanonicalStorePath(outPath); err != nil {
		return err
	}
	entryKey := evalPackageKey(envKey, pkg)

	e.evalCacheMu.Lock()
	e.evalCache[entryKey] = outPath
	e.evalCacheMu.Unlock()

	dir := filepath.Join(e.cfg.CacheDir, "eval-cache")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(evalCacheEntry{
		Backend: backend,
		System:  system,
		EnvKey:  envKey,
		Package: pkg,
		OutPath: outPath,
	}, "", "  ")
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, entryKey+".tmp-*")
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

	target := filepath.Join(dir, entryKey+".json")
	if err := os.Rename(tmpPath, target); err != nil {
		// Windows os.Rename may fail if target already exists; remove and retry once.
		_ = os.Remove(target)
		if rerr := os.Rename(tmpPath, target); rerr != nil {
			return rerr
		}
	}
	cleanupTmp = false
	return nil
}
