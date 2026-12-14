package nixpkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

type testCacheFixture struct {
	srv        *httptest.Server
	trustedKey string
	hits       atomic.Int32
}

func newTestBinaryCache(t *testing.T, specs []struct {
	sp    string
	nar   []byte
	refs  []string
	codec string
}) *testCacheFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyName := "test-cache-1"
	trustedKey := keyName + ":" + base64.StdEncoding.EncodeToString(pub)

	type entry struct {
		narinfo string
		comp    []byte
	}
	table := map[string]entry{}
	for _, s := range specs {
		base := strings.TrimPrefix(s.sp, "/nix/store/")
		hashPart, _, _ := strings.Cut(base, "-")
		var comp bytes.Buffer
		switch s.codec {
		case "xz":
			xw, werr := xz.NewWriter(&comp)
			if werr != nil {
				t.Fatal(werr)
			}
			_, _ = xw.Write(s.nar)
			_ = xw.Close()
		case "zstd":
			zw, werr := zstd.NewWriter(&comp)
			if werr != nil {
				t.Fatal(werr)
			}
			_, _ = zw.Write(s.nar)
			_ = zw.Close()
		default:
			comp.Write(s.nar)
		}
		fileSum := sha256.Sum256(comp.Bytes())
		narSum := sha256.Sum256(s.nar)
		compName := s.codec
		if compName == "" {
			compName = "none"
		}
		info := &NarInfo{
			StorePath:   s.sp,
			URL:         "nar/" + hashPart + ".nar",
			Compression: compName,
			FileHash:    "sha256:" + EncodeNixBase32(fileSum[:]),
			FileSize:    int64(comp.Len()),
			NarHash:     "sha256:" + EncodeNixBase32(narSum[:]),
			NarSize:     int64(len(s.nar)),
			References:  s.refs,
		}
		sig := ed25519.Sign(priv, []byte(info.Fingerprint()))
		rawInfo := fmt.Sprintf(
			"StorePath: %s\nURL: %s\nCompression: %s\nFileHash: %s\nFileSize: %d\nNarHash: %s\nNarSize: %d\nReferences: %s\nSig: %s:%s\n",
			info.StorePath, info.URL, info.Compression, info.FileHash, info.FileSize, info.NarHash, info.NarSize,
			strings.Join(s.refs, " "), keyName, base64.StdEncoding.EncodeToString(sig),
		)
		table["/"+hashPart+".narinfo"] = entry{narinfo: rawInfo}
		table["/"+info.URL] = entry{comp: comp.Bytes()}
	}

	fix := &testCacheFixture{trustedKey: trustedKey}
	fix.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fix.hits.Add(1)
		ent, ok := table[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if ent.narinfo != "" {
			_, _ = io.WriteString(w, ent.narinfo)
			return
		}
		_, _ = w.Write(ent.comp)
	}))
	t.Cleanup(fix.srv.Close)
	return fix
}

func makeTestStorePath(seed byte, name string) string {
	var raw [20]byte
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	return "/nix/store/" + EncodeNixBase32(raw[:]) + "-" + name
}

func TestValidateStoreHashAndGuestSystem(t *testing.T) {
	validHash := strings.TrimPrefix(makeTestStorePath(1, "jq"), "/nix/store/")
	validHash, _, _ = strings.Cut(validHash, "-")
	if err := ValidateStoreHash(validHash); err != nil {
		t.Fatalf("ValidateStoreHash(%q): %v", validHash, err)
	}
	for _, bad := range []string{"", "short", strings.Repeat("e", 32), "../" + validHash[:29], validHash[:31] + "/"} {
		if err := ValidateStoreHash(bad); err == nil {
			t.Fatalf("expected ValidateStoreHash(%q) to fail", bad)
		}
	}

	for _, okSys := range []string{"aarch64-linux", " x86_64-linux "} {
		if _, err := ValidateGuestSystem(okSys); err != nil {
			t.Fatalf("ValidateGuestSystem(%q): %v", okSys, err)
		}
	}
	for _, badSys := range []string{"", "x86_64-darwin", "i686-linux", "aarch64-linux;id"} {
		if _, err := ValidateGuestSystem(badSys); err == nil {
			t.Fatalf("expected ValidateGuestSystem(%q) to fail", badSys)
		}
	}
}

func TestResolveClosureAndFetchNARByHash(t *testing.T) {
	depSP := makeTestStorePath(10, "glibc-2.40")
	jqSP := makeTestStorePath(20, "jq-1.7.1")
	depHash, _, _ := strings.Cut(strings.TrimPrefix(depSP, "/nix/store/"), "-")
	jqHash, _, _ := strings.Cut(strings.TrimPrefix(jqSP, "/nix/store/"), "-")

	buildSimpleNAR := func(file string, body []byte, exec bool) []byte {
		var buf bytes.Buffer
		if err := WriteNAR(&buf, &NARNode{
			Kind: NARDirectory,
			Entries: map[string]*NARNode{
				"bin": {
					Kind: NARDirectory,
					Entries: map[string]*NARNode{
						file: {Kind: NARRegular, Executable: exec, Data: body},
					},
				},
			},
		}); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	depNAR := buildSimpleNAR("ld.so", []byte("ELF-LD"), true)
	jqNAR := buildSimpleNAR("jq", []byte("ELF-JQ"), true)

	fix := newTestBinaryCache(t, []struct {
		sp    string
		nar   []byte
		refs  []string
		codec string
	}{
		{sp: depSP, nar: depNAR, refs: []string{strings.TrimPrefix(depSP, "/nix/store/")}, codec: "xz"},
		{sp: jqSP, nar: jqNAR, refs: []string{strings.TrimPrefix(depSP, "/nix/store/")}, codec: "zstd"},
	})

	for _, backend := range []string{"nova-nix", "nix"} {
		t.Run(backend, func(t *testing.T) {
			cacheDir := t.TempDir()
			var evalCalls atomic.Int32
			eng, err := NewEngine(Config{
				Enabled:           true,
				Backend:           backend,
				GuestSystem:       "aarch64-linux",
				Substituters:      fix.srv.URL,
				HTTPClient:        fix.srv.Client(),
				TrustedPublicKeys: fix.trustedKey,
				CacheDir:          cacheDir,
				MaxProfiles:       1,
				AllowPackages:     []string{"jq"},
				execCmd: func(_ context.Context, _ string, args ...string) ([]byte, error) {
					evalCalls.Add(1)
					joined := strings.Join(args, " ")
					if backend == "nova-nix" {
						for _, a := range args {
							if a == "--json" {
								return nil, fmt.Errorf("nova-nix eval must not pass --json: %v", args)
							}
						}
						return []byte(fmt.Sprintf("[ %q ]\n", jqSP)), nil
					}
					if !strings.Contains(joined, "#legacyPackages.aarch64-linux") {
						return nil, fmt.Errorf("unexpected flake ref in %q", joined)
					}
					return []byte(fmt.Sprintf("[%q]", jqSP)), nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}

			man, err := eng.ResolveClosure(context.Background(), "aarch64-linux", []string{"jq"}, 10<<20)
			if err != nil {
				t.Fatalf("ResolveClosure(%s): %v", backend, err)
			}
			if man.System != "aarch64-linux" || len(man.Entries) != 2 {
				t.Fatalf("unexpected manifest: %+v", man)
			}
			wantTotal := int64(len(depNAR) + len(jqNAR))
			if man.TotalNarBytes != wantTotal {
				t.Fatalf("TotalNarBytes = %d, want %d", man.TotalNarBytes, wantTotal)
			}

			// Verify ResolveClosure did not download NAR files.
			if _, err := os.Stat(filepath.Join(cacheDir, "nar-cache", jqHash+".nar")); !os.IsNotExist(err) {
				t.Fatalf("ResolveClosure should not download NAR payloads")
			}

			// Second call must hit closure disk cache.
			man2, err := eng.ResolveClosure(context.Background(), "aarch64-linux", []string{"jq"}, 10<<20)
			if err != nil || !man2.CacheHit {
				t.Fatalf("expected cache hit on second ResolveClosure, got err=%v hit=%v", err, man2 != nil && man2.CacheHit)
			}
			if evalCalls.Load() != 1 {
				t.Fatalf("evalCalls = %d, want 1", evalCalls.Load())
			}

			// Exceeding maxTotalBytes must fail cleanly.
			if _, err := eng.ResolveClosure(context.Background(), "aarch64-linux", []string{"jq"}, 10); err == nil {
				t.Fatalf("expected maxTotalBytes error")
			}

			// FetchNARByHash downloads, verifies, and caches uncompressed NAR.
			cached, gotHex, err := eng.FetchNARByHash(context.Background(), jqHash, 1<<20)
			if err != nil {
				t.Fatalf("FetchNARByHash: %v", err)
			}
			wantSum := sha256.Sum256(jqNAR)
			if gotHex != hex.EncodeToString(wantSum[:]) {
				t.Fatalf("gotHex = %s, want %x", gotHex, wantSum)
			}
			gotBytes, err := os.ReadFile(cached.NARPath)
			if err != nil || !bytes.Equal(gotBytes, jqNAR) {
				t.Fatalf("cached NAR mismatch: err=%v len=%d", err, len(gotBytes))
			}

			// MaxNarBytes bound enforced before download.
			if _, _, err := eng.FetchNARByHash(context.Background(), depHash, 10); err == nil {
				t.Fatalf("expected maxNarBytes rejection")
			}

			// evictLRU must preserve closures/ directory.
			eng.evictLRU("other-key")
			if _, err := os.Stat(filepath.Join(cacheDir, "closures", man.Key+".json")); err != nil {
				t.Fatalf("closures directory was evicted: %v", err)
			}
		})
	}
}

func TestParseEvalStorePathsOutput(t *testing.T) {
	p1 := "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-jq-1.7.1"
	p2 := "/nix/store/zyxwvsrqpnmlkjihgfddcba987654321-glibc-2.40"

	cases := []struct {
		name    string
		input   string
		want    []string
		wantErr bool
	}{
		{
			name:  "nova-nix printAmbiguous single",
			input: fmt.Sprintf("  [ %q ]\n", p1),
			want:  []string{p1},
		},
		{
			name:  "nova-nix printAmbiguous multiple",
			input: fmt.Sprintf("[ %q %q ]\n", p1, p2),
			want:  []string{p1, p2},
		},
		{
			name:  "nix eval json array",
			input: fmt.Sprintf("[%q,%q]", p1, p2),
			want:  []string{p1, p2},
		},
		{
			name:  "empty nix list",
			input: "[ ]",
			want:  nil,
		},
		{
			name:  "nix escaped characters",
			input: `[ "/nix/store/a\"b\\c\$d" ]`,
			want:  []string{`/nix/store/a"b\c$d`},
		},
		{
			name:    "empty output",
			input:   "   \n",
			wantErr: true,
		},
		{
			name:    "lazy thunk CODE marker",
			input:   `[ <CODE> ]`,
			wantErr: true,
		},
		{
			name:    "unterminated string",
			input:   `[ "/nix/store/abc ]`,
			wantErr: true,
		},
		{
			name:    "missing brackets",
			input:   `"/nix/store/abc"`,
			wantErr: true,
		},
		{
			name:    "trailing garbage",
			input:   `[ "/nix/store/abc" ] extra`,
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseEvalStorePathsOutput([]byte(tc.input))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %v", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseEvalStorePathsOutput(%q): %v", tc.input, err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("got[%d] = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestExtractNixpkgsTarballPreservesExecutableBit(t *testing.T) {
	dir := t.TempDir()
	archivePath := filepath.Join(dir, "nixexprs.tar.gz")
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)

	writeFile := func(name string, mode int64, body string) {
		t.Helper()
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Typeflag: tar.TypeReg,
			Mode:     mode,
			Size:     int64(len(body)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}

	writeFile("nixpkgs-test/pkgs/stdenv/generic/default-builder.sh", 0o755, "#!/bin/sh\necho build\n")
	writeFile("nixpkgs-test/pkgs/jq/default.nix", 0o644, "{ stdenv }: {}\n")
	writeFile("nixpkgs-test/lib/.version", 0o644, "24.11\n")
	if err := tw.WriteHeader(&tar.Header{
		Name:     "nixpkgs-test/.version",
		Typeflag: tar.TypeSymlink,
		Linkname: "lib/.version",
		Mode:     0o777,
	}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	dstDir := filepath.Join(dir, "out")
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := extractNixpkgsTarball(archivePath, "https://example.test/nixexprs.tar.gz", dstDir); err != nil {
		t.Fatalf("extractNixpkgsTarball: %v", err)
	}

	builderPath := filepath.Join(dstDir, "pkgs", "stdenv", "generic", "default-builder.sh")
	jqNixPath := filepath.Join(dstDir, "pkgs", "jq", "default.nix")

	if runtime.GOOS == "windows" {
		ads, err := os.ReadFile(builderPath + ":nova.exec")
		if err != nil || string(ads) != "1" {
			t.Fatalf("expected :nova.exec ADS on %s, got err=%v data=%q", builderPath, err, string(ads))
		}
		if _, err := os.Stat(jqNixPath + ":nova.exec"); !os.IsNotExist(err) {
			t.Fatalf("unexpected :nova.exec ADS on non-executable %s", jqNixPath)
		}
	} else {
		stExec, err := os.Stat(builderPath)
		if err != nil {
			t.Fatal(err)
		}
		if stExec.Mode()&0o100 == 0 {
			t.Fatalf("expected owner-execute bit on %s, got mode %o", builderPath, stExec.Mode())
		}
		stPlain, err := os.Stat(jqNixPath)
		if err != nil {
			t.Fatal(err)
		}
		if stPlain.Mode()&0o111 != 0 {
			t.Fatalf("expected non-executable mode on %s, got %o", jqNixPath, stPlain.Mode())
		}
		linkTarget, err := os.Readlink(filepath.Join(dstDir, ".version"))
		if err != nil || linkTarget != filepath.FromSlash("lib/.version") {
			t.Fatalf("symlink .version = (%q, %v), want lib/.version", linkTarget, err)
		}
	}
}

func TestEvalStorePathsPerPackageCache(t *testing.T) {
	jqX64 := makeTestStorePath(101, "jq-1.7.1")
	rgX64 := makeTestStorePath(102, "ripgrep-14.1.0")
	jqArm := makeTestStorePath(103, "jq-1.7.1")
	jqOtherRef := makeTestStorePath(104, "jq-1.7.1")

	for _, backend := range []string{"nova-nix", "nix"} {
		t.Run(backend, func(t *testing.T) {
			cacheDir := t.TempDir()
			var calls atomic.Int32
			var mu sync.Mutex
			var lastExpr string
			var failMismatch atomic.Bool

			mkExec := func(jqPath, rgPath string) func(context.Context, string, ...string) ([]byte, error) {
				return func(_ context.Context, _ string, args ...string) ([]byte, error) {
					calls.Add(1)
					joined := strings.Join(args, " ")
					mu.Lock()
					lastExpr = joined
					mu.Unlock()

					if failMismatch.Load() {
						if backend == "nova-nix" {
							return []byte(fmt.Sprintf(`[ %q ]`, jqPath)), nil
						}
						return []byte(fmt.Sprintf(`[%q]`, jqPath)), nil
					}

					var out []string
					if strings.Contains(joined, `"jq"`) {
						out = append(out, jqPath)
					}
					if strings.Contains(joined, `"ripgrep"`) {
						out = append(out, rgPath)
					}
					if backend == "nova-nix" {
						var quoted []string
						for _, p := range out {
							quoted = append(quoted, fmt.Sprintf("%q", p))
						}
						return []byte("[ " + strings.Join(quoted, " ") + " ]"), nil
					}
					var quoted []string
					for _, p := range out {
						quoted = append(quoted, fmt.Sprintf("%q", p))
					}
					return []byte("[" + strings.Join(quoted, ",") + "]"), nil
				}
			}

			newEng := func(sys, ref, url, jqPath, rgPath string) *Engine {
				t.Helper()
				eng, err := NewEngine(Config{
					Enabled:       true,
					Backend:       backend,
					GuestSystem:   sys,
					NixpkgsRef:    ref,
					NixpkgsURL:    url,
					CacheDir:      cacheDir,
					AllowPackages: []string{"jq", "ripgrep", "curl", "fd"},
					execCmd:       mkExec(jqPath, rgPath),
				})
				if err != nil {
					t.Fatalf("NewEngine: %v", err)
				}
				return eng
			}

			eng := newEng("x86_64-linux", "github:NixOS/nixpkgs/nixos-24.11", "", jqX64, rgX64)
			ctx := context.Background()

			// 1. Evaluate ["jq"] -> 1 exec call.
			got, err := eng.evalStorePaths(ctx, "x86_64-linux", []string{"jq"})
			if err != nil || len(got) != 1 || got[0] != jqX64 {
				t.Fatalf("eval [jq] = (%v, %v), want [%s]", got, err, jqX64)
			}
			if calls.Load() != 1 {
				t.Fatalf("calls = %d, want 1", calls.Load())
			}

			// 2. Evaluate ["jq", "ripgrep"] -> 2nd exec call evaluates ONLY "ripgrep".
			got, err = eng.evalStorePaths(ctx, "x86_64-linux", []string{"jq", "ripgrep"})
			if err != nil || len(got) != 2 || got[0] != jqX64 || got[1] != rgX64 {
				t.Fatalf("eval [jq, ripgrep] = (%v, %v), want [%s %s]", got, err, jqX64, rgX64)
			}
			if calls.Load() != 2 {
				t.Fatalf("calls = %d, want 2", calls.Load())
			}
			mu.Lock()
			expr2 := lastExpr
			mu.Unlock()
			if strings.Contains(expr2, `"jq"`) || !strings.Contains(expr2, `"ripgrep"`) {
				t.Fatalf("expected second eval to evaluate only ripgrep, got args: %s", expr2)
			}

			// 3. Reordered ["ripgrep", "jq"] -> 0 new exec calls, preserves requested order.
			got, err = eng.evalStorePaths(ctx, "x86_64-linux", []string{"ripgrep", "jq"})
			if err != nil || len(got) != 2 || got[0] != rgX64 || got[1] != jqX64 {
				t.Fatalf("eval [ripgrep, jq] = (%v, %v), want [%s %s]", got, err, rgX64, jqX64)
			}
			if calls.Load() != 2 {
				t.Fatalf("calls = %d, want 2", calls.Load())
			}

			// 4. Fresh Engine pointing at same CacheDir -> 0 new exec calls (disk persistence).
			engRestart := newEng("x86_64-linux", "github:NixOS/nixpkgs/nixos-24.11", "", jqX64, rgX64)
			got, err = engRestart.evalStorePaths(ctx, "x86_64-linux", []string{"jq", "ripgrep"})
			if err != nil || len(got) != 2 || got[0] != jqX64 || got[1] != rgX64 {
				t.Fatalf("restarted eval [jq, ripgrep] = (%v, %v)", got, err)
			}
			if calls.Load() != 2 {
				t.Fatalf("calls after restart = %d, want 2", calls.Load())
			}

			// 5. Different system -> cache miss.
			engArm := newEng("aarch64-linux", "github:NixOS/nixpkgs/nixos-24.11", "", jqArm, rgX64)
			got, err = engArm.evalStorePaths(ctx, "aarch64-linux", []string{"jq"})
			if err != nil || len(got) != 1 || got[0] != jqArm {
				t.Fatalf("aarch64 eval = (%v, %v), want [%s]", got, err, jqArm)
			}
			if calls.Load() != 3 {
				t.Fatalf("calls after system change = %d, want 3", calls.Load())
			}

			// 6. Different nixpkgs pin -> cache miss.
			engOtherPin := newEng("x86_64-linux", "github:NixOS/nixpkgs/nixos-25.05", "https://example.invalid/nixexprs.tar.xz", jqOtherRef, rgX64)
			got, err = engOtherPin.evalStorePaths(ctx, "x86_64-linux", []string{"jq"})
			if err != nil || len(got) != 1 || got[0] != jqOtherRef {
				t.Fatalf("other pin eval = (%v, %v), want [%s]", got, err, jqOtherRef)
			}
			if calls.Load() != 4 {
				t.Fatalf("calls after pin change = %d, want 4", calls.Load())
			}

			// 7. Corrupt on-disk cache JSON -> self-heals on fresh Engine.
			envKey := eng.evalEnvKey(backend, "x86_64-linux")
			jqCacheFile := filepath.Join(cacheDir, "eval-cache", evalPackageKey(envKey, "jq")+".json")
			if err := os.WriteFile(jqCacheFile, []byte("{corrupt"), 0o644); err != nil {
				t.Fatal(err)
			}
			engHealed := newEng("x86_64-linux", "github:NixOS/nixpkgs/nixos-24.11", "", jqX64, rgX64)
			got, err = engHealed.evalStorePaths(ctx, "x86_64-linux", []string{"jq"})
			if err != nil || len(got) != 1 || got[0] != jqX64 {
				t.Fatalf("corrupt cache heal = (%v, %v)", got, err)
			}
			if calls.Load() != 5 {
				t.Fatalf("calls after corrupt cache = %d, want 5", calls.Load())
			}

			// 8. Misaligned eval output length -> returns error and does not poison cache.
			failMismatch.Store(true)
			if _, err := engHealed.evalStorePaths(ctx, "x86_64-linux", []string{"curl", "fd"}); err == nil {
				t.Fatalf("expected length mismatch error")
			}
			if _, ok := engHealed.readEvalCacheEntry(backend, "x86_64-linux", envKey, "curl"); ok {
				t.Fatalf("mismatch error must not poison eval cache")
			}
		})
	}
}

func TestEvalStorePathsConcurrentOverlap(t *testing.T) {
	jqSP := makeTestStorePath(201, "jq-1.7.1")
	curlSP := makeTestStorePath(202, "curl-8.11.0")
	rgSP := makeTestStorePath(203, "ripgrep-14.1.0")

	var jqEvals atomic.Int32
	eng, err := NewEngine(Config{
		Enabled:       true,
		Backend:       "nova-nix",
		GuestSystem:   "x86_64-linux",
		CacheDir:      t.TempDir(),
		AllowPackages: []string{"jq", "curl", "ripgrep"},
		execCmd: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			time.Sleep(15 * time.Millisecond)
			joined := strings.Join(args, " ")
			var out []string
			if strings.Contains(joined, `"jq"`) {
				jqEvals.Add(1)
				out = append(out, jqSP)
			}
			if strings.Contains(joined, `"curl"`) {
				out = append(out, curlSP)
			}
			if strings.Contains(joined, `"ripgrep"`) {
				out = append(out, rgSP)
			}
			var quoted []string
			for _, p := range out {
				quoted = append(quoted, fmt.Sprintf("%q", p))
			}
			return []byte("[ " + strings.Join(quoted, " ") + " ]"), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, pkgs := range [][]string{{"jq", "curl"}, {"jq", "ripgrep"}} {
		wg.Add(1)
		go func(list []string) {
			defer wg.Done()
			got, err := eng.evalStorePaths(context.Background(), "x86_64-linux", list)
			if err != nil {
				errs <- err
				return
			}
			if len(got) != 2 || got[0] != jqSP {
				errs <- fmt.Errorf("unexpected result for %v: %v", list, got)
			}
		}(pkgs)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if jqEvals.Load() != 1 {
		t.Fatalf("expected jq to be evaluated once across concurrent overlapping calls, got %d", jqEvals.Load())
	}
}

func TestEvictLRUPreservesEvalCache(t *testing.T) {
	cacheDir := t.TempDir()
	eng, err := NewEngine(Config{
		Enabled:     true,
		Backend:     "nova-nix",
		GuestSystem: "x86_64-linux",
		CacheDir:    cacheDir,
		MaxProfiles: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	envKey := eng.evalEnvKey("nova-nix", "x86_64-linux")
	sp := makeTestStorePath(210, "jq-1.7.1")
	if err := eng.writeEvalCacheEntry("nova-nix", "x86_64-linux", envKey, "jq", sp); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"prof-old", "prof-new"} {
		dir := filepath.Join(cacheDir, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "ready.json"), []byte(`{}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	eng.evictLRU("prof-new")

	evalFile := filepath.Join(cacheDir, "eval-cache", evalPackageKey(envKey, "jq")+".json")
	if _, err := os.Stat(evalFile); err != nil {
		t.Fatalf("expected eval-cache entry to survive evictLRU: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "prof-old")); !os.IsNotExist(err) {
		t.Fatalf("expected prof-old to be evicted")
	}
}
