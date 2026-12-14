package nixpkg

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/ulikunitz/xz"
)

func (e *Engine) effectiveNixpkgsURL() string {
	if s := strings.TrimSpace(e.cfg.NixpkgsURL); s != "" {
		return s
	}
	return DefaultNixpkgsTarballURL
}

func (e *Engine) effectiveNixpkgsSHA256() string {
	if s := strings.TrimSpace(e.cfg.NixpkgsSHA256); s != "" {
		return strings.ToLower(s)
	}
	if strings.TrimSpace(e.cfg.NixpkgsURL) == "" {
		return DefaultNixpkgsTarballSHA256
	}
	return ""
}

func (e *Engine) resolveViaNovaNix(ctx context.Context, key string, pkgs []string) (*Profile, error) {
	runCtx, cancel := context.WithTimeout(ctx, e.cfg.ResolveTimeout)
	defer cancel()

	rootStorePaths, err := e.evalStorePaths(runCtx, e.EffectiveGuestSystem(), pkgs)
	if err != nil {
		return nil, err
	}

	narCacheDir := filepath.Join(e.cfg.CacheDir, "nar-cache")
	defer trimNARCache(narCacheDir, "", narCacheBudget)
	bc, err := NewBinaryCache(e.cfg.Substituters, e.cfg.TrustedPublicKeys, narCacheDir, e.cfg.HTTPClient)
	if err != nil {
		return nil, err
	}
	closure, err := bc.FetchClosure(runCtx, rootStorePaths)
	if err != nil {
		return nil, err
	}

	baseDir := filepath.Join(e.cfg.CacheDir, key)
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		return nil, fmt.Errorf("nixpkg: create profile dir: %w", err)
	}
	imagePath := filepath.Join(baseDir, "nix.erofs")
	readyFile := filepath.Join(baseDir, "ready.json")

	envVars, allStorePaths, err := buildEROFSFromClosure(imagePath, rootStorePaths, closure)
	if err != nil {
		return nil, err
	}

	prof := &Profile{
		Key:           key,
		Packages:      pkgs,
		ImagePath:     imagePath,
		ImageFSType:   "erofs",
		ImageMount:    SandboxNixImageMount,
		IncludesShims: true,
		StorePaths:    allStorePaths,
		Env:           envVars,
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
	e.log.Info("nix erofs profile resolved", "backend", "nova-nix", "key", key, "packages", pkgs, "store_paths", len(allStorePaths))
	return prof, nil
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

func buildNovaNixEvalExpr(system string, pkgs []string) string {
	var b strings.Builder
	b.WriteString("let pkgs = import <nixpkgs> { system = ")
	b.WriteString(nixQuoteString(system))
	b.WriteString("; config = { allowUnfree = false; }; }; in [")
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

func nixQuoteString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '$':
			b.WriteString(`\$`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func buildEROFSFromClosure(outPath string, rootStorePaths []string, closure []CachedNAR) (map[string]string, []string, error) {
	root := newEROFSRoot()
	storeDir := root.ensureDir("store")

	allStorePaths := make([]string, 0, len(closure))
	for _, item := range closure {
		allStorePaths = append(allStorePaths, item.StorePath)
		pkgRoot := storeDir.ensureDir(item.BaseName)

		f, err := os.Open(item.NARPath)
		if err != nil {
			return nil, nil, fmt.Errorf("nixpkg: open cached nar %s: %w", item.NARPath, err)
		}
		perr := ParseNAR(f, func(ent NAREntry) error {
			switch ent.Kind {
			case NARDirectory:
				if ent.Path != "" {
					pkgRoot.ensureDir(ent.Path)
				}
			case NARRegular:
				mode := uint16(0o644)
				if ent.Executable {
					mode = 0o755
				}
				if ent.Path == "" {
					pkgRoot.children["__root__"] = &erofsNode{
						kind:      erofsNodeFile,
						mode:      mode,
						srcPath:   item.NARPath,
						srcOffset: ent.DataOffset,
						size:      ent.Size,
					}
				} else {
					pkgRoot.addFileSlice(ent.Path, mode, item.NARPath, ent.DataOffset, ent.Size)
				}
			case NARSymlink:
				if ent.Path != "" {
					pkgRoot.addSymlink(ent.Path, ent.Target)
				}
			}
			return nil
		})
		_ = f.Close()
		if perr != nil {
			return nil, nil, fmt.Errorf("nixpkg: parse nar %s: %w", item.StorePath, perr)
		}
	}

	profileRoot := root.ensureDir("profile")
	subDirs := []string{"bin", "sbin", "lib/pkgconfig", "share/pkgconfig", "include"}
	var pythonPaths, nodePaths []string
	var hasLibPkgConfig, hasSharePkgConfig bool

	for _, sp := range rootStorePaths {
		baseName := path.Base(sp)
		pkgNode := storeDir.lookup(baseName)
		if pkgNode == nil || pkgNode.kind != erofsNodeDir {
			continue
		}
		sandboxSP := SandboxNixImageMount + "/store/" + baseName

		for _, sub := range subDirs {
			subNode := pkgNode.lookup(sub)
			if subNode == nil || subNode.kind != erofsNodeDir {
				continue
			}
			dstSub := profileRoot.ensureDir(sub)
			for _, entName := range subNode.childNamesSorted() {
				if dstSub.children[entName] != nil {
					continue
				}
				target := sandboxSP + "/" + sub + "/" + entName
				dstSub.addSymlink(entName, target)
				if sub == "lib/pkgconfig" {
					hasLibPkgConfig = true
				} else if sub == "share/pkgconfig" {
					hasSharePkgConfig = true
				}
			}
		}

		if libNode := pkgNode.lookup("lib"); libNode != nil && libNode.kind == erofsNodeDir {
			for _, name := range libNode.childNamesSorted() {
				child := libNode.children[name]
				if child.kind != erofsNodeDir {
					continue
				}
				if strings.HasPrefix(name, "python") {
					if spNode := child.lookup("site-packages"); spNode != nil && spNode.kind == erofsNodeDir {
						pythonPaths = append(pythonPaths, sandboxSP+"/lib/"+name+"/site-packages")
					}
				}
				if name == "node_modules" {
					nodePaths = append(nodePaths, sandboxSP+"/lib/node_modules")
				}
			}
		}
	}

	shimsRoot := root.ensureDir("shims")
	for name, content := range shimsMap() {
		shimsRoot.addFileBytes(name, 0o755, []byte(content))
	}

	if err := WriteEROFS(root, outPath); err != nil {
		return nil, nil, err
	}

	env := make(map[string]string)
	if len(pythonPaths) > 0 {
		env["PYTHONPATH"] = strings.Join(pythonPaths, ":")
	}
	if len(nodePaths) > 0 {
		env["NODE_PATH"] = strings.Join(nodePaths, ":")
	}
	var pkgConfig []string
	if hasLibPkgConfig {
		pkgConfig = append(pkgConfig, SandboxNixImageProfileMount+"/lib/pkgconfig")
	}
	if hasSharePkgConfig {
		pkgConfig = append(pkgConfig, SandboxNixImageProfileMount+"/share/pkgconfig")
	}
	if len(pkgConfig) > 0 {
		env["PKG_CONFIG_PATH"] = strings.Join(pkgConfig, ":")
	}
	return env, allStorePaths, nil
}

func (e *Engine) ensureNixpkgsTree(ctx context.Context) (string, error) {
	if dir := strings.TrimSpace(e.cfg.NixpkgsDir); dir != "" {
		st, err := os.Stat(dir)
		if err != nil || !st.IsDir() {
			return "", fmt.Errorf("nixpkg: nixpkgs_dir %q is not a directory", dir)
		}
		return dir, nil
	}
	e.nixpkgsMu.Lock()
	defer e.nixpkgsMu.Unlock()
	if e.nixpkgsDir != "" {
		if st, err := os.Stat(e.nixpkgsDir); err == nil && st.IsDir() {
			return e.nixpkgsDir, nil
		}
	}

	rawURL := e.effectiveNixpkgsURL()
	wantSHA := e.effectiveNixpkgsSHA256()
	sum := sha256.Sum256([]byte("extract-v2\x00" + rawURL + "\x00" + wantSHA))
	key := hex.EncodeToString(sum[:])[:16]
	targetDir := filepath.Join(e.cfg.CacheDir, "nixpkgs", key)
	readyMarker := filepath.Join(targetDir, ".ready")
	if _, err := os.Stat(readyMarker); err == nil {
		e.nixpkgsDir = targetDir
		return targetDir, nil
	}

	if e.cfg.execCmd != nil {
		// Mocked eval tests do not need a real nixpkgs tarball download.
		if err := os.MkdirAll(targetDir, 0o755); err != nil {
			return "", err
		}
		_ = os.WriteFile(readyMarker, []byte("mock\n"), 0o644)
		e.nixpkgsDir = targetDir
		return targetDir, nil
	}

	client := e.cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout:   10 * time.Minute,
			Transport: (netguard.Policy{}).Transport(),
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", fmt.Errorf("nixpkg: invalid nixpkgs URL %q: %w", rawURL, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("nixpkg: download nixpkgs %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("nixpkg: download nixpkgs %s returned HTTP %d", rawURL, resp.StatusCode)
	}

	tmpArchive, err := os.CreateTemp(e.cfg.CacheDir, "nixpkgs-dl-*")
	if err != nil {
		return "", err
	}
	tmpArchivePath := tmpArchive.Name()
	defer func() {
		_ = tmpArchive.Close()
		_ = os.Remove(tmpArchivePath)
	}()

	const maxNixpkgsArchiveBytes = 512 << 20
	hasher := sha256.New()
	nCopied, err := io.Copy(io.MultiWriter(tmpArchive, hasher), io.LimitReader(resp.Body, maxNixpkgsArchiveBytes+1))
	if err != nil {
		return "", fmt.Errorf("nixpkg: download nixpkgs: %w", err)
	}
	if nCopied > maxNixpkgsArchiveBytes {
		return "", fmt.Errorf("nixpkg: nixpkgs archive exceeds %d bytes", maxNixpkgsArchiveBytes)
	}
	if err := tmpArchive.Close(); err != nil {
		return "", err
	}
	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if wantSHA != "" && gotSHA != wantSHA {
		return "", fmt.Errorf("nixpkg: nixpkgs tarball SHA-256 mismatch: got %s want %s", gotSHA, wantSHA)
	}

	tmpDir := targetDir + ".tmp"
	_ = os.RemoveAll(tmpDir)
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return "", err
	}
	if err := extractNixpkgsTarball(tmpArchivePath, rawURL, tmpDir); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", fmt.Errorf("nixpkg: extract nixpkgs: %w", err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, ".ready"), []byte(gotSHA+"\n"), 0o644); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", err
	}
	_ = os.RemoveAll(targetDir)
	if err := os.Rename(tmpDir, targetDir); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", err
	}
	e.nixpkgsDir = targetDir
	return targetDir, nil
}

func extractNixpkgsTarball(archivePath, rawURL, dstDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	var r io.Reader = f
	lowerURL := strings.ToLower(rawURL)
	switch {
	case strings.HasSuffix(lowerURL, ".tar.gz"), strings.HasSuffix(lowerURL, ".tgz"):
		gr, gerr := gzip.NewReader(f)
		if gerr != nil {
			return gerr
		}
		defer gr.Close()
		r = gr
	default:
		xr, xerr := xz.NewReader(f)
		if xerr != nil {
			return xerr
		}
		r = xr
	}

	const (
		maxExtractedBytes   = 2 << 30
		maxExtractedEntries = 250_000
	)
	var totalBytes int64
	var entries int

	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		entries++
		if entries > maxExtractedEntries {
			return fmt.Errorf("nixpkgs archive exceeds %d entries", maxExtractedEntries)
		}
		clean := path.Clean("/" + strings.TrimPrefix(hdr.Name, "./"))
		parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
		if len(parts) <= 1 {
			continue // strip single top-level directory (e.g. nixos-24.11...)
		}
		relSlash := strings.Join(parts[1:], "/")
		if relSlash == "" || relSlash == "." || strings.Contains(relSlash, "..") {
			continue
		}
		target := filepath.Join(dstDir, filepath.FromSlash(relSlash))
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			rem := maxExtractedBytes - totalBytes
			if rem < 0 {
				_ = out.Close()
				return fmt.Errorf("nixpkgs extracted bytes exceed %d", maxExtractedBytes)
			}
			written, err := io.Copy(out, io.LimitReader(tr, rem+1))
			if err != nil {
				_ = out.Close()
				return err
			}
			totalBytes += written
			if totalBytes > maxExtractedBytes {
				_ = out.Close()
				return fmt.Errorf("nixpkgs extracted bytes exceed %d", maxExtractedBytes)
			}
			if err := out.Close(); err != nil {
				return err
			}
			if hdr.Mode&0o100 != 0 {
				if err := markNixpkgsFileExecutable(target); err != nil {
					return err
				}
			}
		case tar.TypeSymlink:
			linkName := strings.TrimSpace(hdr.Linkname)
			if linkName == "" || filepath.IsAbs(linkName) || strings.HasPrefix(linkName, "/") || strings.HasPrefix(linkName, "\\") {
				continue
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(target), filepath.FromSlash(linkName)))
			relToDst, rerr := filepath.Rel(dstDir, resolved)
			if rerr != nil || relToDst == ".." || strings.HasPrefix(relToDst, ".."+string(filepath.Separator)) {
				continue
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			_ = os.Remove(target)
			_ = os.Symlink(filepath.FromSlash(linkName), target)
		}
	}
	return nil
}
