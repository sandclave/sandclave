package nixpkg

import (
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/ulikunitz/xz"
)

const (
	nixBase32Alphabet    = "0123456789abcdfghijklmnpqrsvwxyz"
	maxClosureStorePaths = 2048
	maxClosureNarBytes   = 4 << 30 // 4 GiB uncompressed NAR cap per closure
	maxNarInfoBytes      = 256 << 10
)

var nixBase32DecodeTable = func() [256]int8 {
	var t [256]int8
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(nixBase32Alphabet); i++ {
		t[nixBase32Alphabet[i]] = int8(i)
	}
	return t
}()

// EncodeNixBase32 encodes hash bytes using Nix's base32 alphabet and bit order.
func EncodeNixBase32(hash []byte) string {
	if len(hash) == 0 {
		return ""
	}
	encodedLen := (len(hash)*8 + 4) / 5
	out := make([]byte, encodedLen)
	for n := encodedLen - 1; n >= 0; n-- {
		b := n * 5
		i := b / 8
		j := b % 8
		c := hash[i] >> j
		if i+1 < len(hash) {
			c |= hash[i+1] << (8 - j)
		}
		out[encodedLen-1-n] = nixBase32Alphabet[c&0x1f]
	}
	return string(out)
}

// DecodeNixBase32 decodes a Nix base32 string into raw hash bytes.
func DecodeNixBase32(s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("empty nixbase32 string")
	}
	hashLen := (len(s) * 5) / 8
	out := make([]byte, hashLen)
	for n := 0; n < len(s); n++ {
		ch := s[len(s)-1-n]
		v := nixBase32DecodeTable[ch]
		if v < 0 {
			return nil, fmt.Errorf("invalid nixbase32 character %q", ch)
		}
		b := n * 5
		i := b / 8
		j := b % 8
		digit := byte(v)
		if i < len(out) {
			out[i] |= digit << j
		}
		shifted := digit >> (8 - j)
		if i+1 < len(out) {
			out[i+1] |= shifted
		} else if shifted != 0 {
			return nil, fmt.Errorf("non-zero padding bits in nixbase32")
		}
	}
	return out, nil
}

// ParseNixSHA256 parses sha256:<nixbase32>, sha256:<hex>, or sha256-<base64> and
// returns the 32-byte digest and canonical "sha256:<nixbase32>" string.
func ParseNixSHA256(raw string) ([]byte, string, error) {
	s := strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(s, "sha256:"):
		rest := strings.TrimPrefix(s, "sha256:")
		if len(rest) == 64 {
			digest, err := hex.DecodeString(rest)
			if err != nil || len(digest) != 32 {
				return nil, "", fmt.Errorf("invalid sha256 hex %q", raw)
			}
			return digest, "sha256:" + EncodeNixBase32(digest), nil
		}
		if len(rest) == 52 {
			digest, err := DecodeNixBase32(rest)
			if err != nil || len(digest) != 32 {
				return nil, "", fmt.Errorf("invalid sha256 nixbase32 %q: %v", raw, err)
			}
			return digest, "sha256:" + EncodeNixBase32(digest), nil
		}
		return nil, "", fmt.Errorf("unexpected sha256 length in %q", raw)
	case strings.HasPrefix(s, "sha256-"):
		rest := strings.TrimPrefix(s, "sha256-")
		digest, err := base64.StdEncoding.DecodeString(rest)
		if err != nil || len(digest) != 32 {
			return nil, "", fmt.Errorf("invalid sha256 SRI %q", raw)
		}
		return digest, "sha256:" + EncodeNixBase32(digest), nil
	default:
		return nil, "", fmt.Errorf("unsupported hash format %q", raw)
	}
}

// NarInfo represents a parsed Nix binary cache .narinfo record.
type NarInfo struct {
	StorePath   string
	URL         string
	Compression string
	FileHash    string
	FileSize    int64
	NarHash     string
	NarSize     int64
	References  []string
	Sigs        []string
}

// TrustedKey is a named Ed25519 public key used to verify .narinfo signatures.
type TrustedKey struct {
	Name string
	Pub  ed25519.PublicKey
}

// ParseTrustedKeys parses space-separated "<name>:<base64-pubkey>" entries.
func ParseTrustedKeys(raw string) ([]TrustedKey, error) {
	fields := strings.Fields(raw)
	keys := make([]TrustedKey, 0, len(fields))
	for _, f := range fields {
		name, b64, ok := strings.Cut(f, ":")
		if !ok || name == "" || b64 == "" {
			return nil, fmt.Errorf("nixpkg: invalid trusted public key %q", f)
		}
		pub, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("nixpkg: invalid ed25519 public key for %q", name)
		}
		keys = append(keys, TrustedKey{Name: name, Pub: ed25519.PublicKey(pub)})
	}
	return keys, nil
}

// ParseNarInfo parses a .narinfo text document.
func ParseNarInfo(raw string) (*NarInfo, error) {
	info := &NarInfo{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "StorePath":
			info.StorePath = v
		case "URL":
			info.URL = v
		case "Compression":
			info.Compression = strings.ToLower(v)
		case "FileHash":
			info.FileHash = v
		case "FileSize":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("narinfo: invalid FileSize %q", v)
			}
			info.FileSize = n
		case "NarHash":
			info.NarHash = v
		case "NarSize":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n <= 0 {
				return nil, fmt.Errorf("narinfo: invalid NarSize %q", v)
			}
			info.NarSize = n
		case "References":
			for _, ref := range strings.Fields(v) {
				if ref != "" {
					info.References = append(info.References, ref)
				}
			}
		case "Sig":
			if v != "" {
				info.Sigs = append(info.Sigs, v)
			}
		}
	}
	if !strings.HasPrefix(info.StorePath, "/nix/store/") {
		return nil, fmt.Errorf("narinfo: invalid StorePath %q", info.StorePath)
	}
	if info.URL == "" {
		return nil, fmt.Errorf("narinfo: missing URL for %s", info.StorePath)
	}
	if _, canonNarHash, err := ParseNixSHA256(info.NarHash); err != nil {
		return nil, fmt.Errorf("narinfo: invalid NarHash for %s: %w", info.StorePath, err)
	} else {
		info.NarHash = canonNarHash
	}
	if info.NarSize <= 0 {
		return nil, fmt.Errorf("narinfo: missing NarSize for %s", info.StorePath)
	}
	return info, nil
}

// Fingerprint returns the canonical Nix signing string for Ed25519 verification.
func (n *NarInfo) Fingerprint() string {
	refs := make([]string, 0, len(n.References))
	seen := make(map[string]bool, len(n.References))
	for _, r := range n.References {
		if r == "" {
			continue
		}
		full := r
		if !strings.HasPrefix(full, "/nix/store/") {
			full = "/nix/store/" + strings.TrimPrefix(path.Base(r), "/")
		}
		if !seen[full] {
			seen[full] = true
			refs = append(refs, full)
		}
	}
	sort.Strings(refs)
	return "1;" + n.StorePath + ";" + n.NarHash + ";" + strconv.FormatInt(n.NarSize, 10) + ";" + strings.Join(refs, ",")
}

// VerifyNarInfo verifies that at least one Sig matches a trusted Ed25519 key.
func VerifyNarInfo(info *NarInfo, keys []TrustedKey) error {
	if len(keys) == 0 {
		return fmt.Errorf("nixpkg: no trusted public keys configured")
	}
	if len(info.Sigs) == 0 {
		return fmt.Errorf("nixpkg: narinfo for %s has no signatures", info.StorePath)
	}
	fp := []byte(info.Fingerprint())
	for _, sig := range info.Sigs {
		name, b64, ok := strings.Cut(sig, ":")
		if !ok || name == "" || b64 == "" {
			continue
		}
		sigBytes, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			continue
		}
		for _, k := range keys {
			if k.Name == name && ed25519.Verify(k.Pub, fp, sigBytes) {
				return nil
			}
		}
	}
	return fmt.Errorf("nixpkg: narinfo signature verification failed for %s", info.StorePath)
}

// CachedNAR represents one verified uncompressed NAR file stored locally.
type CachedNAR struct {
	StorePath string
	BaseName  string
	NARPath   string
	NarSize   int64
}

// BinaryCache fetches, verifies, decompresses, and caches Linux Nix closures.
type BinaryCache struct {
	substituters []string
	keys         []TrustedKey
	cacheDir     string
	client       *http.Client

	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

// NewBinaryCache constructs a BinaryCache using space-separated substituter URLs
// and trusted public keys.
func NewBinaryCache(substituters, trustedKeys, narCacheDir string, client *http.Client) (*BinaryCache, error) {
	subs := strings.Fields(substituters)
	if len(subs) == 0 {
		return nil, fmt.Errorf("nixpkg: at least one binary cache substituter is required")
	}
	for i, s := range subs {
		u, err := url.Parse(s)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, fmt.Errorf("nixpkg: invalid substituter URL %q", s)
		}
		subs[i] = strings.TrimRight(s, "/")
	}
	keys, err := ParseTrustedKeys(trustedKeys)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("nixpkg: trusted public keys are required")
	}
	if err := os.MkdirAll(narCacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("nixpkg: create nar cache dir: %w", err)
	}
	if client == nil {
		client = &http.Client{
			Timeout:   3 * time.Minute,
			Transport: (netguard.Policy{}).Transport(),
		}
	}
	return &BinaryCache{
		substituters: subs,
		keys:         keys,
		cacheDir:     narCacheDir,
		client:       client,
		locks:        make(map[string]*sync.Mutex),
	}, nil
}

func (c *BinaryCache) lockFor(baseName string) *sync.Mutex {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.locks[baseName]
	if l == nil {
		l = &sync.Mutex{}
		c.locks[baseName] = l
	}
	return l
}

// FetchClosure downloads and verifies the full transitive closure of rootStorePaths.
func (c *BinaryCache) FetchClosure(ctx context.Context, rootStorePaths []string) ([]CachedNAR, error) {
	queue := append([]string(nil), rootStorePaths...)
	visited := make(map[string]bool, len(rootStorePaths)*4)
	var result []CachedNAR
	var totalNarBytes int64

	for len(queue) > 0 {
		sp := queue[0]
		queue = queue[1:]

		sp = path.Clean(sp)
		if visited[sp] {
			continue
		}
		if err := validateCanonicalStorePath(sp); err != nil {
			return nil, err
		}
		visited[sp] = true
		if len(visited) > maxClosureStorePaths {
			return nil, fmt.Errorf("nixpkg: closure exceeds %d store paths", maxClosureStorePaths)
		}

		cached, refs, err := c.fetchOne(ctx, sp)
		if err != nil {
			return nil, err
		}
		totalNarBytes += cached.NarSize
		if totalNarBytes > maxClosureNarBytes {
			return nil, fmt.Errorf("nixpkg: closure uncompressed size exceeds %d bytes", maxClosureNarBytes)
		}
		result = append(result, cached)

		for _, ref := range refs {
			full := ref
			if !strings.HasPrefix(full, "/nix/store/") {
				full = "/nix/store/" + strings.TrimPrefix(path.Base(ref), "/")
			}
			if !visited[full] {
				queue = append(queue, full)
			}
		}
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].StorePath < result[j].StorePath
	})
	return result, nil
}

// ValidateStoreHash validates a 32-character Nix base32 store path hash.
func ValidateStoreHash(hash string) error {
	if len(hash) != 32 || strings.ContainsAny(hash, "/\\.") {
		return fmt.Errorf("nixpkg: invalid store hash %q", hash)
	}
	if _, err := DecodeNixBase32(hash); err != nil {
		return fmt.Errorf("nixpkg: invalid store hash %q: %w", hash, err)
	}
	return nil
}

// ClosureEntry describes one verified store path in a Nix closure manifest.
type ClosureEntry struct {
	StorePath  string   `json:"store_path"`
	BaseName   string   `json:"base_name"`
	StoreHash  string   `json:"store_hash"`
	NarHash    string   `json:"nar_hash"`
	NarSHA256  string   `json:"nar_sha256"`
	NarSize    int64    `json:"nar_size"`
	References []string `json:"references,omitempty"`
}

func validateCanonicalStorePath(sp string) error {
	if !strings.HasPrefix(sp, "/nix/store/") {
		return fmt.Errorf("nixpkg: invalid store path %q", sp)
	}
	base := strings.TrimPrefix(sp, "/nix/store/")
	if base == "" || strings.Contains(base, "/") || strings.Contains(base, "..") {
		return fmt.Errorf("nixpkg: invalid store path %q", sp)
	}
	hashPart, _, ok := strings.Cut(base, "-")
	if !ok {
		return fmt.Errorf("nixpkg: invalid store path hash in %q", sp)
	}
	if err := ValidateStoreHash(hashPart); err != nil {
		return fmt.Errorf("nixpkg: invalid store path hash in %q: %w", sp, err)
	}
	return nil
}

// FetchNarInfo fetches, verifies, and caches the .narinfo metadata for a 32-char
// Nix base32 storeHash without downloading the NAR payload.
func (c *BinaryCache) FetchNarInfo(ctx context.Context, storeHash string) (*NarInfo, error) {
	if err := ValidateStoreHash(storeHash); err != nil {
		return nil, err
	}
	lock := c.lockFor("info:" + storeHash)
	lock.Lock()
	defer lock.Unlock()

	infoPath := filepath.Join(c.cacheDir, storeHash+".narinfo")
	expectedPrefix := "/nix/store/" + storeHash + "-"
	if rawInfo, err := os.ReadFile(infoPath); err == nil {
		if info, perr := ParseNarInfo(string(rawInfo)); perr == nil && strings.HasPrefix(info.StorePath, expectedPrefix) {
			if verr := VerifyNarInfo(info, c.keys); verr == nil {
				return info, nil
			}
		}
	}

	var lastErr error
	for _, sub := range c.substituters {
		infoURL := sub + "/" + storeHash + ".narinfo"
		rawInfo, status, err := c.httpGetText(ctx, infoURL, maxNarInfoBytes)
		if err != nil {
			lastErr = err
			continue
		}
		if status == http.StatusNotFound {
			lastErr = fmt.Errorf("404 at %s", infoURL)
			continue
		}
		if status != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d from %s", status, infoURL)
			continue
		}
		info, err := ParseNarInfo(rawInfo)
		if err != nil {
			lastErr = err
			continue
		}
		if !strings.HasPrefix(info.StorePath, expectedPrefix) {
			lastErr = fmt.Errorf("narinfo StorePath mismatch: got %q want prefix %q", info.StorePath, expectedPrefix)
			continue
		}
		if err := VerifyNarInfo(info, c.keys); err != nil {
			return nil, err
		}
		tmpInfo := infoPath + ".tmp"
		if err := os.WriteFile(tmpInfo, []byte(rawInfo), 0o644); err == nil {
			_ = os.Rename(tmpInfo, infoPath)
		}
		return info, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no substituter had %s.narinfo", storeHash)
	}
	return nil, fmt.Errorf("nixpkg: fetch narinfo %s: %w", storeHash, lastErr)
}

// ResolveClosureMeta resolves and verifies the full transitive closure metadata
// (.narinfo only, no NAR downloads) for rootStorePaths.
func (c *BinaryCache) ResolveClosureMeta(ctx context.Context, rootStorePaths []string, maxTotalBytes int64) ([]ClosureEntry, int64, error) {
	if maxTotalBytes <= 0 {
		maxTotalBytes = maxClosureNarBytes
	}
	visited := make(map[string]bool, len(rootStorePaths)*4)
	frontier := make([]string, 0, len(rootStorePaths))
	for _, raw := range rootStorePaths {
		sp := path.Clean(raw)
		if err := validateCanonicalStorePath(sp); err != nil {
			return nil, 0, err
		}
		if !visited[sp] {
			visited[sp] = true
			frontier = append(frontier, sp)
		}
	}
	if len(visited) > maxClosureStorePaths {
		return nil, 0, fmt.Errorf("nixpkg: closure exceeds %d store paths", maxClosureStorePaths)
	}

	var entries []ClosureEntry
	var totalBytes int64

	for len(frontier) > 0 {
		wave := frontier
		frontier = nil

		waveCtx, cancel := context.WithCancel(ctx)
		type waveRes struct {
			entry ClosureEntry
			refs  []string
			err   error
		}
		results := make([]waveRes, len(wave))

		workers := 8
		if len(wave) < workers {
			workers = len(wave)
		}
		jobs := make(chan int, len(wave))
		for i := range wave {
			jobs <- i
		}
		close(jobs)

		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					if waveCtx.Err() != nil {
						return
					}
					sp := wave[idx]
					baseName := path.Base(sp)
					hashPart, _, _ := strings.Cut(baseName, "-")
					info, err := c.FetchNarInfo(waveCtx, hashPart)
					if err != nil {
						results[idx].err = err
						cancel()
						return
					}
					if info.StorePath != sp {
						results[idx].err = fmt.Errorf("nixpkg: narinfo StorePath mismatch: got %q want %q", info.StorePath, sp)
						cancel()
						return
					}
					narDigest, _, err := ParseNixSHA256(info.NarHash)
					if err != nil {
						results[idx].err = err
						cancel()
						return
					}
					refs := make([]string, 0, len(info.References))
					refSeen := make(map[string]bool, len(info.References))
					for _, r := range info.References {
						if r == "" {
							continue
						}
						full := r
						if !strings.HasPrefix(full, "/nix/store/") {
							full = "/nix/store/" + strings.TrimPrefix(path.Base(r), "/")
						}
						full = path.Clean(full)
						if err := validateCanonicalStorePath(full); err != nil {
							results[idx].err = err
							cancel()
							return
						}
						if !refSeen[full] {
							refSeen[full] = true
							refs = append(refs, full)
						}
					}
					sort.Strings(refs)
					results[idx] = waveRes{
						entry: ClosureEntry{
							StorePath:  sp,
							BaseName:   baseName,
							StoreHash:  hashPart,
							NarHash:    info.NarHash,
							NarSHA256:  hex.EncodeToString(narDigest),
							NarSize:    info.NarSize,
							References: refs,
						},
						refs: refs,
					}
				}
			}()
		}
		wg.Wait()
		cancel()

		for _, r := range results {
			if r.err != nil {
				return nil, 0, r.err
			}
			totalBytes += r.entry.NarSize
			if totalBytes > maxTotalBytes {
				return nil, 0, fmt.Errorf("nixpkg: closure uncompressed size %d exceeds %d bytes", totalBytes, maxTotalBytes)
			}
			entries = append(entries, r.entry)
			for _, ref := range r.refs {
				if !visited[ref] {
					visited[ref] = true
					if len(visited) > maxClosureStorePaths {
						return nil, 0, fmt.Errorf("nixpkg: closure exceeds %d store paths", maxClosureStorePaths)
					}
					frontier = append(frontier, ref)
				}
			}
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].StorePath < entries[j].StorePath
	})
	return entries, totalBytes, nil
}

// FetchNARByHash fetches, verifies, decompresses, and caches the uncompressed
// NAR for storeHash, returning its CachedNAR metadata and lowercase hex SHA-256.
func (c *BinaryCache) FetchNARByHash(ctx context.Context, storeHash string, maxNarBytes int64) (CachedNAR, string, error) {
	info, err := c.FetchNarInfo(ctx, storeHash)
	if err != nil {
		return CachedNAR{}, "", err
	}
	narDigest, _, err := ParseNixSHA256(info.NarHash)
	if err != nil {
		return CachedNAR{}, "", err
	}
	narHex := hex.EncodeToString(narDigest)
	if maxNarBytes > 0 && info.NarSize > maxNarBytes {
		return CachedNAR{}, "", fmt.Errorf("nixpkg: nar size %d exceeds max_nar_bytes (%d)", info.NarSize, maxNarBytes)
	}

	baseName := path.Base(info.StorePath)
	lock := c.lockFor("nar:" + storeHash)
	lock.Lock()
	defer lock.Unlock()

	narPath := filepath.Join(c.cacheDir, storeHash+".nar")
	legacyNarPath := filepath.Join(c.cacheDir, baseName+".nar")
	for _, candidate := range []string{narPath, legacyNarPath} {
		if st, serr := os.Stat(candidate); serr == nil && st.Mode().IsRegular() && st.Size() == info.NarSize {
			now := time.Now()
			_ = os.Chtimes(candidate, now, now)
			return CachedNAR{
				StorePath: info.StorePath,
				BaseName:  baseName,
				NARPath:   candidate,
				NarSize:   info.NarSize,
			}, narHex, nil
		}
	}

	var lastErr error
	for _, sub := range c.substituters {
		narURL, uerr := resolveSubURL(sub, info.URL)
		if uerr != nil {
			return CachedNAR{}, "", uerr
		}
		if derr := c.downloadAndVerifyNAR(ctx, narURL, info, narPath); derr != nil {
			lastErr = derr
			continue
		}
		return CachedNAR{
			StorePath: info.StorePath,
			BaseName:  baseName,
			NARPath:   narPath,
			NarSize:   info.NarSize,
		}, narHex, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no substituter had %s", info.StorePath)
	}
	return CachedNAR{}, "", fmt.Errorf("nixpkg: fetch nar %s: %w", storeHash, lastErr)
}

func (c *BinaryCache) fetchOne(ctx context.Context, storePath string) (CachedNAR, []string, error) {
	baseName := path.Base(storePath)
	hashPart, _, _ := strings.Cut(baseName, "-")

	lock := c.lockFor(baseName)
	lock.Lock()
	defer lock.Unlock()

	narPath := filepath.Join(c.cacheDir, baseName+".nar")
	infoPath := filepath.Join(c.cacheDir, baseName+".narinfo")

	if rawInfo, err := os.ReadFile(infoPath); err == nil {
		if info, perr := ParseNarInfo(string(rawInfo)); perr == nil && info.StorePath == storePath {
			if verr := VerifyNarInfo(info, c.keys); verr == nil {
				if st, serr := os.Stat(narPath); serr == nil && st.Mode().IsRegular() && st.Size() == info.NarSize {
					now := time.Now()
					_ = os.Chtimes(narPath, now, now)
					_ = os.Chtimes(infoPath, now, now)
					return CachedNAR{
						StorePath: storePath,
						BaseName:  baseName,
						NARPath:   narPath,
						NarSize:   info.NarSize,
					}, info.References, nil
				}
			}
		}
	}

	var lastErr error
	for _, sub := range c.substituters {
		infoURL := sub + "/" + hashPart + ".narinfo"
		rawInfo, status, err := c.httpGetText(ctx, infoURL, maxNarInfoBytes)
		if err != nil {
			lastErr = err
			continue
		}
		if status == http.StatusNotFound {
			lastErr = fmt.Errorf("404 at %s", infoURL)
			continue
		}
		if status != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d from %s", status, infoURL)
			continue
		}
		info, err := ParseNarInfo(rawInfo)
		if err != nil {
			lastErr = err
			continue
		}
		if info.StorePath != storePath {
			lastErr = fmt.Errorf("narinfo StorePath mismatch: got %q want %q", info.StorePath, storePath)
			continue
		}
		if err := VerifyNarInfo(info, c.keys); err != nil {
			return CachedNAR{}, nil, err
		}

		narURL, err := resolveSubURL(sub, info.URL)
		if err != nil {
			return CachedNAR{}, nil, err
		}
		if err := c.downloadAndVerifyNAR(ctx, narURL, info, narPath); err != nil {
			lastErr = err
			continue
		}
		tmpInfo := infoPath + ".tmp"
		if err := os.WriteFile(tmpInfo, []byte(rawInfo), 0o644); err == nil {
			_ = os.Rename(tmpInfo, infoPath)
		}
		return CachedNAR{
			StorePath: storePath,
			BaseName:  baseName,
			NARPath:   narPath,
			NarSize:   info.NarSize,
		}, info.References, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no substituter had %s", storePath)
	}
	return CachedNAR{}, nil, fmt.Errorf("nixpkg: fetch %s: %w", storePath, lastErr)
}

func resolveSubURL(subBase, relOrPath string) (string, error) {
	u, err := url.Parse(relOrPath)
	if err != nil {
		return "", fmt.Errorf("nixpkg: invalid narinfo URL %q: %w", relOrPath, err)
	}
	if u.IsAbs() || u.Host != "" {
		return "", fmt.Errorf("nixpkg: narinfo URL %q must be relative to substituter", relOrPath)
	}
	clean := path.Clean("/" + strings.TrimPrefix(u.Path, "/"))
	return subBase + clean, nil
}

func (c *BinaryCache) httpGetText(ctx context.Context, rawURL string, limit int64) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", 0, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", resp.StatusCode, nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return "", resp.StatusCode, err
	}
	if int64(len(b)) > limit {
		return "", resp.StatusCode, fmt.Errorf("response exceeds %d bytes", limit)
	}
	return string(b), resp.StatusCode, nil
}

func (c *BinaryCache) downloadAndVerifyNAR(ctx context.Context, narURL string, info *NarInfo, dstPath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, narURL, nil)
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s returned HTTP %d", narURL, resp.StatusCode)
	}

	var wantFileDigest []byte
	if info.FileHash != "" {
		wantFileDigest, _, err = ParseNixSHA256(info.FileHash)
		if err != nil {
			return err
		}
	}
	wantNarDigest, _, err := ParseNixSHA256(info.NarHash)
	if err != nil {
		return err
	}

	maxCompressed := info.FileSize
	if maxCompressed <= 0 {
		maxCompressed = info.NarSize*2 + (16 << 20)
		if maxCompressed < 0 || maxCompressed > maxClosureNarBytes {
			maxCompressed = maxClosureNarBytes
		}
	}
	fileHasher := sha256.New()
	var fileCount int64
	countedBody := &hashCountReader{r: io.LimitReader(resp.Body, maxCompressed+1), h: fileHasher, n: &fileCount}

	decomp, cleanup, err := wrapDecompressor(countedBody, info.Compression)
	if err != nil {
		return err
	}
	defer cleanup()

	tmpPath := dstPath + ".tmp"
	outFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer func() {
		if outFile != nil {
			_ = outFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	narHasher := sha256.New()
	limitedNar := io.LimitReader(decomp, info.NarSize+1)
	narWritten, err := io.Copy(io.MultiWriter(outFile, narHasher), limitedNar)
	if err != nil {
		return fmt.Errorf("decompress/write nar: %w", err)
	}
	if narWritten != info.NarSize {
		return fmt.Errorf("nar size mismatch: got %d want %d", narWritten, info.NarSize)
	}
	// Drain any remaining framing bytes from compressed stream (e.g. xz/gzip trailer)
	// so fileHasher sees the complete compressed body.
	if _, drainErr := io.Copy(io.Discard, countedBody); drainErr != nil {
		return fmt.Errorf("drain compressed nar: %w", drainErr)
	}
	if fileCount > maxCompressed {
		return fmt.Errorf("compressed nar size %d exceeds limit %d", fileCount, maxCompressed)
	}

	if info.FileSize > 0 && fileCount != info.FileSize {
		return fmt.Errorf("compressed file size mismatch: got %d want %d", fileCount, info.FileSize)
	}
	if wantFileDigest != nil {
		gotFileDigest := fileHasher.Sum(nil)
		if string(gotFileDigest) != string(wantFileDigest) {
			return fmt.Errorf("compressed file hash mismatch for %s", info.StorePath)
		}
	}
	gotNarDigest := narHasher.Sum(nil)
	if string(gotNarDigest) != string(wantNarDigest) {
		return fmt.Errorf("nar hash mismatch for %s", info.StorePath)
	}

	if err := outFile.Close(); err != nil {
		return err
	}
	outFile = nil
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

type hashCountReader struct {
	r io.Reader
	h io.Writer
	n *int64
}

func (hc *hashCountReader) Read(p []byte) (int, error) {
	n, err := hc.r.Read(p)
	if n > 0 {
		*hc.n += int64(n)
		_, _ = hc.h.Write(p[:n])
	}
	return n, err
}

func wrapDecompressor(r io.Reader, compression string) (io.Reader, func(), error) {
	switch strings.ToLower(strings.TrimSpace(compression)) {
	case "", "none":
		return r, func() {}, nil
	case "xz":
		xr, err := xz.NewReader(r)
		if err != nil {
			return nil, func() {}, fmt.Errorf("xz reader: %w", err)
		}
		return xr, func() {}, nil
	case "zstd":
		zr, err := zstd.NewReader(r)
		if err != nil {
			return nil, func() {}, fmt.Errorf("zstd reader: %w", err)
		}
		return zr, zr.Close, nil
	case "gzip":
		gr, err := gzip.NewReader(r)
		if err != nil {
			return nil, func() {}, fmt.Errorf("gzip reader: %w", err)
		}
		return gr, func() { _ = gr.Close() }, nil
	default:
		return nil, func() {}, fmt.Errorf("unsupported nar compression %q", compression)
	}
}

var narCacheTrimMu sync.Mutex

// Evict completed cache entries oldest first. Ignore temporary files and
// preserve the archive being returned to a caller.
func trimNARCache(dir, keep string, budget int64) {
	narCacheTrimMu.Lock()
	defer narCacheTrimMu.Unlock()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var files []os.FileInfo
	var total int64
	for _, ent := range entries {
		switch filepath.Ext(ent.Name()) {
		case ".nar", ".narinfo":
		default:
			continue
		}
		st, err := ent.Info()
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		total += st.Size()
		if filepath.Join(dir, ent.Name()) != keep {
			files = append(files, st)
		}
	}
	if total <= budget {
		return
	}
	sort.Slice(files, func(i, j int) bool { return files[i].ModTime().Before(files[j].ModTime()) })
	for _, st := range files {
		if os.Remove(filepath.Join(dir, st.Name())) == nil {
			total -= st.Size()
		}
		if total <= budget {
			break
		}
	}
}

const narCacheBudget int64 = 4 << 30
