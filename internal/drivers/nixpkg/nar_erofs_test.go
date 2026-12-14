package nixpkg

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/sandclave/sandclave/internal/drivers/sandbox"
)

func TestNixBase32AndSHA256Parsing(t *testing.T) {
	sum := sha256.Sum256(nil)
	b32 := EncodeNixBase32(sum[:])
	// Known Nix base32 of SHA-256("") = 0mdqa9w1p6cmli6976v4wi049r4p536bd498791846b891c34818
	if len(b32) != 52 {
		t.Fatalf("len(EncodeNixBase32) = %d, want 52", len(b32))
	}
	decoded, err := DecodeNixBase32(b32)
	if err != nil || !bytes.Equal(decoded, sum[:]) {
		t.Fatalf("DecodeNixBase32(%q) = %x, %v; want %x", b32, decoded, err, sum[:])
	}

	hexStr := "sha256:" + hex.EncodeToString(sum[:])
	sriStr := "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
	b32Str := "sha256:" + b32
	for _, in := range []string{hexStr, sriStr, b32Str} {
		gotBytes, canon, err := ParseNixSHA256(in)
		if err != nil {
			t.Fatalf("ParseNixSHA256(%q): %v", in, err)
		}
		if !bytes.Equal(gotBytes, sum[:]) || canon != b32Str {
			t.Fatalf("ParseNixSHA256(%q) = (%x, %q), want (%x, %q)", in, gotBytes, canon, sum[:], b32Str)
		}
	}
}

func TestNarInfoParseAndEd25519Verify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyName := "cache.test-1"
	trusted := keyName + ":" + base64.StdEncoding.EncodeToString(pub)
	keys, err := ParseTrustedKeys(trusted)
	if err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256([]byte("test-nar"))
	narHash := "sha256:" + EncodeNixBase32(sum[:])
	sp := "/nix/store/00000000000000000000000000000001-jq-1.7"
	info := &NarInfo{
		StorePath:  sp,
		NarHash:    narHash,
		NarSize:    128,
		References: []string{"00000000000000000000000000000002-glibc", "00000000000000000000000000000001-jq-1.7"},
	}
	sig := ed25519.Sign(priv, []byte(info.Fingerprint()))
	raw := fmt.Sprintf(
		"StorePath: %s\nURL: nar/abc.nar.xz\nCompression: xz\nFileHash: %s\nFileSize: 64\nNarHash: %s\nNarSize: 128\nReferences: %s %s\nSig: %s:%s\n",
		sp, narHash, narHash, info.References[0], info.References[1], keyName, base64.StdEncoding.EncodeToString(sig),
	)

	parsed, err := ParseNarInfo(raw)
	if err != nil {
		t.Fatalf("ParseNarInfo: %v", err)
	}
	if err := VerifyNarInfo(parsed, keys); err != nil {
		t.Fatalf("VerifyNarInfo valid failed: %v", err)
	}

	// Tamper NarSize -> signature must fail.
	tampered := *parsed
	tampered.NarSize = 129
	if err := VerifyNarInfo(&tampered, keys); err == nil {
		t.Fatal("expected VerifyNarInfo to reject tampered NarSize")
	}

	// Tamper References -> signature must fail.
	tamperedRefs := *parsed
	tamperedRefs.References = append([]string(nil), parsed.References...)
	tamperedRefs.References[0] = "00000000000000000000000000000009-evil"
	if err := VerifyNarInfo(&tamperedRefs, keys); err == nil {
		t.Fatal("expected VerifyNarInfo to reject tampered References")
	}

	// Untrusted key -> must fail closed.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	otherKeys, _ := ParseTrustedKeys(keyName + ":" + base64.StdEncoding.EncodeToString(otherPub))
	if err := VerifyNarInfo(parsed, otherKeys); err == nil {
		t.Fatal("expected VerifyNarInfo to reject untrusted key")
	}
}

func TestNARWriteAndParseRoundTrip(t *testing.T) {
	root := &NARNode{
		Kind: NARDirectory,
		Entries: map[string]*NARNode{
			"bin": {
				Kind: NARDirectory,
				Entries: map[string]*NARNode{
					"jq": {Kind: NARRegular, Executable: true, Data: []byte("#!/bin/sh\necho jq\n")},
				},
			},
			"share": {
				Kind: NARDirectory,
				Entries: map[string]*NARNode{
					"Foo::Bar.3pm": {Kind: NARRegular, Data: []byte("perl doc")},
					"README":       {Kind: NARRegular, Data: []byte("upper")},
					"readme":       {Kind: NARRegular, Data: []byte("lower")},
				},
			},
			"lib": {
				Kind: NARDirectory,
				Entries: map[string]*NARNode{
					"libjq.so": {Kind: NARSymlink, Target: "/nix/store/0001-jq/lib/libjq.so.1"},
				},
			},
		},
	}

	var buf bytes.Buffer
	if err := WriteNAR(&buf, root); err != nil {
		t.Fatalf("WriteNAR: %v", err)
	}
	raw := buf.Bytes()

	got := map[string]NAREntry{}
	gotData := map[string][]byte{}
	err := ParseNAR(bytes.NewReader(raw), func(ent NAREntry) error {
		got[ent.Path] = ent
		if ent.Kind == NARRegular {
			b, rerr := io.ReadAll(ent.Reader)
			if rerr != nil {
				return rerr
			}
			gotData[ent.Path] = b
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ParseNAR: %v", err)
	}

	if !got["bin/jq"].Executable || string(gotData["bin/jq"]) != "#!/bin/sh\necho jq\n" {
		t.Fatalf("bin/jq mismatch: %+v data=%q", got["bin/jq"], gotData["bin/jq"])
	}
	if got["lib/libjq.so"].Kind != NARSymlink || got["lib/libjq.so"].Target != "/nix/store/0001-jq/lib/libjq.so.1" {
		t.Fatalf("symlink mismatch: %+v", got["lib/libjq.so"])
	}
	if string(gotData["share/Foo::Bar.3pm"]) != "perl doc" {
		t.Fatalf("colon filename mismatch: %q", gotData["share/Foo::Bar.3pm"])
	}
	if string(gotData["share/README"]) != "upper" || string(gotData["share/readme"]) != "lower" {
		t.Fatalf("case-variant sibling mismatch: %q / %q", gotData["share/README"], gotData["share/readme"])
	}
	// Verify DataOffset points directly into raw NAR bytes.
	jqEnt := got["bin/jq"]
	if !bytes.Equal(raw[jqEnt.DataOffset:jqEnt.DataOffset+jqEnt.Size], []byte("#!/bin/sh\necho jq\n")) {
		t.Fatalf("DataOffset slice mismatch")
	}
}

func TestEROFSWriterAndVerifier(t *testing.T) {
	largePayload := bytes.Repeat([]byte("EROFS-DATA-0123456789abcdef\n"), 400) // > 10 KiB (multi-block FLAT_PLAIN)
	root := newEROFSRoot()
	root.addFileBytes("bin/tool", 0o755, []byte("#!/bin/sh\necho ok\n"))
	root.addFileBytes("share/Foo::Bar.3pm", 0o644, []byte("colon-safe"))
	root.addFileBytes("share/README", 0o644, []byte("upper"))
	root.addFileBytes("share/readme", 0o644, []byte("lower"))
	root.addFileBytes("share/big.bin", 0o644, largePayload)
	root.addSymlink("bin/alias", "/nix/store/test/bin/tool")

	imgPath := filepath.Join(t.TempDir(), "test.erofs")
	if err := WriteEROFS(root, imgPath); err != nil {
		t.Fatalf("WriteEROFS: %v", err)
	}

	files, symlinks, modes := readAndVerifyEROFS(t, imgPath)
	if string(files["/bin/tool"]) != "#!/bin/sh\necho ok\n" || modes["/bin/tool"] != 0o755 {
		t.Fatalf("/bin/tool mismatch: mode=%o content=%q", modes["/bin/tool"], files["/bin/tool"])
	}
	if string(files["/share/Foo::Bar.3pm"]) != "colon-safe" {
		t.Fatalf("colon filename mismatch: %q", files["/share/Foo::Bar.3pm"])
	}
	if string(files["/share/README"]) != "upper" || string(files["/share/readme"]) != "lower" {
		t.Fatalf("case-variant mismatch: %q / %q", files["/share/README"], files["/share/readme"])
	}
	if !bytes.Equal(files["/share/big.bin"], largePayload) {
		t.Fatalf("largePayload mismatch: got len=%d want %d", len(files["/share/big.bin"]), len(largePayload))
	}
	if symlinks["/bin/alias"] != "/nix/store/test/bin/tool" {
		t.Fatalf("symlink mismatch: %q", symlinks["/bin/alias"])
	}
}

func TestBuildShimsEROFSAndApply(t *testing.T) {
	shimsDir := filepath.Join(t.TempDir(), "shims")
	imgPath, err := BuildShimsEROFS(shimsDir)
	if err != nil {
		t.Fatalf("BuildShimsEROFS: %v", err)
	}
	files, _, modes := readAndVerifyEROFS(t, imgPath)
	for _, name := range []string{"apt-get", "apt", "aptitude", "dpkg", "sudo"} {
		p := "/" + name
		if len(files[p]) == 0 || modes[p] != 0o755 {
			t.Fatalf("shim %s invalid: len=%d mode=%o", p, len(files[p]), modes[p])
		}
	}

	spec := sandbox.Spec{Env: map[string]string{}}
	ApplyShimsImageToSpec(&spec, imgPath)
	if len(spec.DiskMounts) != 1 || spec.DiskMounts[0].Dest != SandboxShimsMount || spec.DiskMounts[0].FSType != "erofs" || !spec.DiskMounts[0].ReadOnly {
		t.Fatalf("unexpected DiskMounts: %+v", spec.DiskMounts)
	}
	if !strings.HasPrefix(spec.Env["PATH"], SandboxShimsMount+":") {
		t.Fatalf("PATH = %q, want %s prefix", spec.Env["PATH"], SandboxShimsMount)
	}
}

func TestResolveViaNovaNixEndToEndWithClosureAndCache(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyName := "cache.test-1"
	trustedKey := keyName + ":" + base64.StdEncoding.EncodeToString(pub)

	depSP := "/nix/store/11111111111111111111111111111111-glibc-2.40"
	jqSP := "/nix/store/22222222222222222222222222222222-jq-1.7.1"
	pySP := "/nix/store/33333333333333333333333333333333-python3-3.12"

	depNAR := buildTestNAR(t, &NARNode{
		Kind: NARDirectory,
		Entries: map[string]*NARNode{
			"lib": {
				Kind: NARDirectory,
				Entries: map[string]*NARNode{
					"libc.so.6": {Kind: NARRegular, Executable: true, Data: []byte("ELF-LIBC")},
				},
			},
		},
	})
	jqNAR := buildTestNAR(t, &NARNode{
		Kind: NARDirectory,
		Entries: map[string]*NARNode{
			"bin": {
				Kind: NARDirectory,
				Entries: map[string]*NARNode{
					"jq": {Kind: NARRegular, Executable: true, Data: []byte("ELF-JQ")},
				},
			},
			"lib": {
				Kind: NARDirectory,
				Entries: map[string]*NARNode{
					"pkgconfig": {
						Kind: NARDirectory,
						Entries: map[string]*NARNode{
							"jq.pc": {Kind: NARRegular, Data: []byte("Name: jq\n")},
						},
					},
				},
			},
		},
	})
	pyNAR := buildTestNAR(t, &NARNode{
		Kind: NARDirectory,
		Entries: map[string]*NARNode{
			"bin": {
				Kind: NARDirectory,
				Entries: map[string]*NARNode{
					"python3": {Kind: NARRegular, Executable: true, Data: []byte("ELF-PY")},
				},
			},
			"lib": {
				Kind: NARDirectory,
				Entries: map[string]*NARNode{
					"python3.12": {
						Kind: NARDirectory,
						Entries: map[string]*NARNode{
							"site-packages": {Kind: NARDirectory, Entries: map[string]*NARNode{}},
						},
					},
					"node_modules": {Kind: NARDirectory, Entries: map[string]*NARNode{}},
				},
			},
		},
	})

	type cacheEntry struct {
		narinfo string
		narPath string
		comp    []byte
	}
	entries := map[string]cacheEntry{}
	addCache := func(sp string, nar []byte, refs []string, codec string) {
		base := strings.TrimPrefix(sp, "/nix/store/")
		hashPart, _, _ := strings.Cut(base, "-")
		var comp bytes.Buffer
		switch codec {
		case "xz":
			xw, werr := xz.NewWriter(&comp)
			if werr != nil {
				t.Fatal(werr)
			}
			_, _ = xw.Write(nar)
			_ = xw.Close()
		case "zstd":
			zw, werr := zstd.NewWriter(&comp)
			if werr != nil {
				t.Fatal(werr)
			}
			_, _ = zw.Write(nar)
			_ = zw.Close()
		}
		fileSum := sha256.Sum256(comp.Bytes())
		narSum := sha256.Sum256(nar)
		info := &NarInfo{
			StorePath:   sp,
			URL:         "nar/" + hashPart + ".nar." + codec,
			Compression: codec,
			FileHash:    "sha256:" + EncodeNixBase32(fileSum[:]),
			FileSize:    int64(comp.Len()),
			NarHash:     "sha256:" + EncodeNixBase32(narSum[:]),
			NarSize:     int64(len(nar)),
			References:  refs,
		}
		sig := ed25519.Sign(priv, []byte(info.Fingerprint()))
		rawInfo := fmt.Sprintf(
			"StorePath: %s\nURL: %s\nCompression: %s\nFileHash: %s\nFileSize: %d\nNarHash: %s\nNarSize: %d\nReferences: %s\nSig: %s:%s\n",
			info.StorePath, info.URL, info.Compression, info.FileHash, info.FileSize, info.NarHash, info.NarSize,
			strings.Join(refs, " "), keyName, base64.StdEncoding.EncodeToString(sig),
		)
		entries["/"+hashPart+".narinfo"] = cacheEntry{narinfo: rawInfo}
		entries["/"+info.URL] = cacheEntry{comp: comp.Bytes()}
	}
	addCache(depSP, depNAR, nil, "xz")
	addCache(jqSP, jqNAR, []string{strings.TrimPrefix(depSP, "/nix/store/")}, "zstd")
	addCache(pySP, pyNAR, []string{strings.TrimPrefix(depSP, "/nix/store/")}, "xz")

	var httpHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		ent, ok := entries[r.URL.Path]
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
	defer srv.Close()

	cacheDir := t.TempDir()
	var evalCalls atomic.Int32
	eng, err := NewEngine(Config{
		Enabled:           true,
		Backend:           "nova-nix",
		GuestSystem:       "x86_64-linux",
		Substituters:      srv.URL,
		HTTPClient:        srv.Client(),
		TrustedPublicKeys: trustedKey,
		CacheDir:          cacheDir,
		MaxProfiles:       1,
		execCmd: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			evalCalls.Add(1)
			var hasStrict, hasNoIFD, hasNixPath, hasExpr bool
			for _, a := range args {
				switch a {
				case "--json":
					return nil, fmt.Errorf("nova-nix eval does not support --json (args=%v)", args)
				case "--strict":
					hasStrict = true
				case "--no-allow-import-from-derivation":
					hasNoIFD = true
				case "--nix-path":
					hasNixPath = true
				case "--expr":
					hasExpr = true
				}
			}
			if !hasStrict || !hasNoIFD || !hasNixPath || !hasExpr {
				return nil, fmt.Errorf("missing expected nova-nix eval flags: %v", args)
			}
			joined := strings.Join(args, " ")
			if strings.Contains(joined, `"python3"`) {
				return []byte(fmt.Sprintf("[ %q %q ]\n", jqSP, pySP)), nil
			}
			return []byte(fmt.Sprintf("[ %q ]\n", jqSP)), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	prof, err := eng.Resolve(context.Background(), []string{"jq", "python3"})
	if err != nil {
		t.Fatalf("Resolve(nova-nix): %v", err)
	}
	if prof.ImagePath == "" || prof.ImageFSType != "erofs" || prof.ImageMount != "/nix" || !prof.IncludesShims {
		t.Fatalf("unexpected image profile: %+v", prof)
	}
	if len(prof.StorePaths) != 3 {
		t.Fatalf("expected 3 closure store paths (jq+python3+glibc), got %v", prof.StorePaths)
	}
	if !strings.Contains(prof.Env["PYTHONPATH"], "python3.12/site-packages") {
		t.Fatalf("missing PYTHONPATH: %v", prof.Env)
	}
	if !strings.Contains(prof.Env["NODE_PATH"], "lib/node_modules") {
		t.Fatalf("missing NODE_PATH: %v", prof.Env)
	}
	if !strings.Contains(prof.Env["PKG_CONFIG_PATH"], "/nix/profile/lib/pkgconfig") {
		t.Fatalf("missing PKG_CONFIG_PATH: %v", prof.Env)
	}

	files, symlinks, modes := readAndVerifyEROFS(t, prof.ImagePath)
	if string(files["/store/"+strings.TrimPrefix(depSP, "/nix/store/")+"/lib/libc.so.6"]) != "ELF-LIBC" {
		t.Fatalf("transitive dependency glibc missing from EROFS")
	}
	if string(files["/store/"+strings.TrimPrefix(jqSP, "/nix/store/")+"/bin/jq"]) != "ELF-JQ" || modes["/store/"+strings.TrimPrefix(jqSP, "/nix/store/")+"/bin/jq"] != 0o755 {
		t.Fatalf("jq binary missing or wrong mode in EROFS")
	}
	if symlinks["/profile/bin/jq"] != jqSP+"/bin/jq" {
		t.Fatalf("/profile/bin/jq symlink = %q, want %q", symlinks["/profile/bin/jq"], jqSP+"/bin/jq")
	}
	if len(files["/shims/apt-get"]) == 0 || modes["/shims/apt-get"] != 0o755 {
		t.Fatalf("apt-get shim missing or wrong mode in EROFS")
	}

	spec := sandbox.Spec{Env: map[string]string{}}
	ApplyToSpec(&spec, prof)
	if len(spec.DiskMounts) != 1 || spec.DiskMounts[0].Source != prof.ImagePath || spec.DiskMounts[0].Dest != "/nix" {
		t.Fatalf("unexpected spec.DiskMounts: %+v", spec.DiskMounts)
	}
	wantPrefix := "/nix/shims:/nix/profile/bin:/nix/profile/sbin:"
	if !strings.HasPrefix(spec.Env["PATH"], wantPrefix) {
		t.Fatalf("PATH = %q, want prefix %q", spec.Env["PATH"], wantPrefix)
	}

	// Warm cache hit makes 0 eval/HTTP calls.
	hitsBefore := httpHits.Load()
	evalBefore := evalCalls.Load()
	warm, err := eng.Resolve(context.Background(), []string{"python3", "jq"})
	if err != nil || !warm.CacheHit || httpHits.Load() != hitsBefore || evalCalls.Load() != evalBefore {
		t.Fatalf("expected warm cache hit without eval/HTTP: err=%v hit=%v", err, warm != nil && warm.CacheHit)
	}

	// Resolving a second profile with MaxProfiles=1 evicts the first profile
	// without deleting nar-cache or nixpkgs directories.
	if _, err := eng.Resolve(context.Background(), []string{"jq"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, "nar-cache")); err != nil {
		t.Fatalf("nar-cache was evicted: %v", err)
	}
}

func buildTestNAR(t *testing.T, root *NARNode) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteNAR(&buf, root); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// readAndVerifyEROFS is a pure-Go EROFS v1 reader used in tests to verify
// superblock CRC32C, sorted directory entries, inode modes, file contents, and symlinks.
func readAndVerifyEROFS(t *testing.T, imgPath string) (files map[string][]byte, symlinks map[string]string, modes map[string]uint16) {
	t.Helper()
	raw, err := os.ReadFile(imgPath)
	if err != nil {
		t.Fatalf("read EROFS %s: %v", imgPath, err)
	}
	if len(raw) < erofsBlkSize || len(raw)%erofsBlkSize != 0 {
		t.Fatalf("EROFS size %d is not a non-zero multiple of 4096", len(raw))
	}

	sb := raw[erofsSuperOffset : erofsSuperOffset+erofsSuperblockSize]
	if magic := binary.LittleEndian.Uint32(sb[0x00:0x04]); magic != erofsSuperMagic {
		t.Fatalf("EROFS magic = %#x, want %#x", magic, erofsSuperMagic)
	}
	gotCsum := binary.LittleEndian.Uint32(sb[0x04:0x08])
	var blk0 [erofsBlkSize]byte
	copy(blk0[:], raw[:erofsBlkSize])
	binary.LittleEndian.PutUint32(blk0[erofsSuperOffset+0x04:erofsSuperOffset+0x08], 0)
	wantCsum := ^crc32.Checksum(blk0[erofsSuperOffset:], crc32.MakeTable(crc32.Castagnoli))
	if gotCsum != wantCsum {
		t.Fatalf("EROFS superblock checksum = %#x, want %#x", gotCsum, wantCsum)
	}

	rootNID := uint32(binary.LittleEndian.Uint16(sb[0x0E:0x10]))
	metaBlkAddr := binary.LittleEndian.Uint32(sb[0x28:0x2C])
	metaBase := uint64(metaBlkAddr) * erofsBlkSize

	files = map[string][]byte{}
	symlinks = map[string]string{}
	modes = map[string]uint16{}

	readNodeData := func(nid uint32) (iMode uint16, data []byte) {
		off := metaBase + uint64(nid)*erofsISlotSize
		inode := raw[off : off+erofsInodeExtSize]
		iFormat := binary.LittleEndian.Uint16(inode[0:2])
		if iFormat&1 == 0 {
			t.Fatalf("nid %d is not extended inode", nid)
		}
		layout := uint8((iFormat >> 1) & 0x7)
		iMode = binary.LittleEndian.Uint16(inode[4:6])
		size := binary.LittleEndian.Uint64(inode[8:16])
		startBlk := binary.LittleEndian.Uint32(inode[16:20])

		var out bytes.Buffer
		fullBlks := size / erofsBlkSize
		tail := size % erofsBlkSize
		if layout == erofsLayoutFlatPlain {
			if size > 0 {
				if startBlk == erofsNullAddr {
					t.Fatalf("nid %d FLAT_PLAIN has NULL_ADDR with size %d", nid, size)
				}
				startOff := uint64(startBlk) * erofsBlkSize
				out.Write(raw[startOff : startOff+size])
			}
		} else if layout == erofsLayoutFlatInline {
			if fullBlks > 0 {
				startOff := uint64(startBlk) * erofsBlkSize
				out.Write(raw[startOff : startOff+fullBlks*erofsBlkSize])
			}
			inlineOff := off + erofsInodeExtSize
			out.Write(raw[inlineOff : inlineOff+tail])
		} else {
			t.Fatalf("nid %d unexpected layout %d", nid, layout)
		}
		return iMode, out.Bytes()
	}

	var walk func(nid uint32, curPath string)
	walk = func(nid uint32, curPath string) {
		iMode, dirBytes := readNodeData(nid)
		if iMode&0o170000 != erofsSIFDir {
			t.Fatalf("nid %d at %q not a directory (mode=%#o)", nid, curPath, iMode)
		}
		for blkStart := 0; blkStart < len(dirBytes); blkStart += erofsBlkSize {
			blkEnd := blkStart + erofsBlkSize
			if blkEnd > len(dirBytes) {
				blkEnd = len(dirBytes)
			}
			blk := dirBytes[blkStart:blkEnd]
			firstNameOff := int(binary.LittleEndian.Uint16(blk[8:10]))
			numEntries := firstNameOff / erofsDirentSize
			var prevName []byte
			for i := 0; i < numEntries; i++ {
				doff := i * erofsDirentSize
				childNID := uint32(binary.LittleEndian.Uint64(blk[doff : doff+8]))
				nameOff := int(binary.LittleEndian.Uint16(blk[doff+8 : doff+10]))
				ft := blk[doff+10]
				nameEnd := len(blk)
				if i+1 < numEntries {
					nameEnd = int(binary.LittleEndian.Uint16(blk[(i+1)*erofsDirentSize+8 : (i+1)*erofsDirentSize+10]))
				}
				nameBytes := bytes.TrimRight(blk[nameOff:nameEnd], "\x00")
				if prevName != nil && bytes.Compare(prevName, nameBytes) >= 0 {
					t.Fatalf("dirents in %q not sorted: %q >= %q", curPath, prevName, nameBytes)
				}
				prevName = append([]byte(nil), nameBytes...)
				name := string(nameBytes)
				if name == "." || name == ".." {
					continue
				}
				childPath := curPath + "/" + name
				if curPath == "/" {
					childPath = "/" + name
				}
				switch ft {
				case erofsFTDir:
					walk(childNID, childPath)
				case erofsFTRegFile:
					cm, data := readNodeData(childNID)
					modes[childPath] = cm & 0o777
					files[childPath] = data
				case erofsFTSymlink:
					cm, data := readNodeData(childNID)
					modes[childPath] = cm & 0o777
					symlinks[childPath] = string(data)
				default:
					t.Fatalf("unexpected file_type %d at %q", ft, childPath)
				}
			}
		}
	}
	walk(rootNID, "/")
	return files, symlinks, modes
}
