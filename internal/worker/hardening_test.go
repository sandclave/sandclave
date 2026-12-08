//go:build linux

package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
	"github.com/sandclave/sandclave/internal/workerapi"
)

func TestRemoveAllForceReadOnlyTreeAndSymlinkSafety(t *testing.T) {
	outer := t.TempDir()
	outsideFile := filepath.Join(outer, "keep-ro.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(outsideFile, 0o600) })

	ws := filepath.Join(outer, "scw-ws-ro")
	roDir := filepath.Join(ws, "pkg", "mod", "readonly")
	if err := os.MkdirAll(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	roFile := filepath.Join(roDir, "mod.go")
	if err := os.WriteFile(roFile, []byte("package mod\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(ws, "escape-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roDir, 0o555); err != nil {
		t.Fatal(err)
	}

	if err := removeAllForce(ws); err != nil {
		t.Fatalf("removeAllForce failed: %v", err)
	}
	if _, err := os.Stat(ws); !os.IsNotExist(err) {
		t.Fatalf("expected %s removed, stat err=%v", ws, err)
	}
	// Symlink target outside ws must still exist and keep its original 0400 mode.
	info, err := os.Stat(outsideFile)
	if err != nil {
		t.Fatalf("outside target vanished: %v", err)
	}
	if info.Mode().Perm() != 0o400 {
		t.Fatalf("symlink target mode mutated to %o, want 0400", info.Mode().Perm())
	}
}

func TestOpenRegularNoFollowRejectsSymlinkAndFIFO(t *testing.T) {
	dir := t.TempDir()
	reg := filepath.Join(dir, "ok.txt")
	if err := os.WriteFile(reg, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "sym.txt")
	if err := os.Symlink(reg, sym); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "trap.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}

	f, info, err := openRegularNoFollow(reg)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("openRegularNoFollow(reg) = (%v, %v, %v)", f, info, err)
	}
	_ = f.Close()

	if f, _, err := openRegularNoFollow(sym); !errors.Is(err, errNotRegularFile) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("expected errNotRegularFile on symlink, got %v", err)
	}

	// Opening a FIFO with no writer must return immediately (never hang) with errNotRegularFile.
	done := make(chan error, 1)
	go func() {
		f, _, err := openRegularNoFollow(fifo)
		if f != nil {
			_ = f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errNotRegularFile) {
			t.Fatalf("expected errNotRegularFile on FIFO, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("openRegularNoFollow hung on FIFO!")
	}
}

func TestScratchDirFastPathMtimeAndFIFOSymlinkGuard(t *testing.T) {
	root := t.TempDir()
	cacheDir := filepath.Join(root, "worker-cache")
	scratchDir := filepath.Join(root, "worker-scratch")

	unchangedBody := []byte("unchanged-file-content")
	unchangedSum := sha256.Sum256(unchangedBody)
	unchangedHandle := "media:" + hex.EncodeToString(unchangedSum[:])

	mutatedBody := []byte("aaaa-same-len-12345678")
	mutatedSum := sha256.Sum256(mutatedBody)
	mutatedHandle := "media:" + hex.EncodeToString(mutatedSum[:])
	// Replacement with IDENTICAL byte length to test ctime anti-forge when mtime is backdated!
	forgedBody := []byte("bbbb-same-len-12345678")

	oldTs := time.Now().Add(-10 * time.Minute).Unix()

	var mu sync.Mutex
	var completedAdded []workerqueue.AddedEntry
	var completedDeleted []string
	var completedStatus string
	var wsSeen string
	var hydratedMtime int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == workerapi.Prefix+"/blobs/"+unchangedHandle:
			_, _ = w.Write(unchangedBody)
		case r.Method == http.MethodGet && r.URL.Path == workerapi.Prefix+"/blobs/"+mutatedHandle:
			_, _ = w.Write(mutatedBody)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, workerapi.Prefix+"/blobs/"):
			body, _ := os.ReadFile("/dev/null")
			_ = body
			h := sha256.New()
			n, _ := h.Write(forgedBody)
			_ = n
			// Read actual uploaded bytes.
			var buf []byte
			buf = make([]byte, 0, 64)
			tmp := make([]byte, 1024)
			for {
				k, err := r.Body.Read(tmp)
				if k > 0 {
					buf = append(buf, tmp[:k]...)
				}
				if err != nil {
					break
				}
			}
			sum := sha256.Sum256(buf)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"handle": "media:" + hex.EncodeToString(sum[:]),
				"size":   len(buf),
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/complete"):
			var body struct {
				Status  string                   `json:"status"`
				Added   []workerqueue.AddedEntry `json:"added"`
				Deleted []string                 `json:"deleted"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			completedStatus = body.Status
			completedAdded = body.Added
			completedDeleted = body.Deleted
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	ag, err := New(Config{
		ServerURL:  srv.URL,
		Token:      "afw_test",
		CacheDir:   cacheDir,
		ScratchDir: scratchDir,
		Runner: func(_ context.Context, req ExecRequest) (*sandbox.Result, error) {
			wsSeen = req.WorkDir
			// Verify deterministic mtime was stamped from manifest Entry.Ts.
			if st, serr := os.Stat(filepath.Join(req.WorkDir, "unchanged.txt")); serr == nil {
				hydratedMtime = st.ModTime().Unix()
			}
			// Sleep briefly past coarse kernel tick so ctime advances when backdating mtime.
			time.Sleep(20 * time.Millisecond)
			// Overwrite mutated.txt with identical length AND backdate mtime to oldTs!
			mp := filepath.Join(req.WorkDir, "mutated.txt")
			if werr := os.WriteFile(mp, forgedBody, 0o644); werr != nil {
				return nil, werr
			}
			backTs := time.Unix(oldTs, 0)
			if cerr := os.Chtimes(mp, backTs, backTs); cerr != nil {
				return nil, cerr
			}
			// Plant a malicious FIFO and a symlink to /etc/hostname — walk must ignore both!
			if ferr := syscall.Mkfifo(filepath.Join(req.WorkDir, "evil.fifo"), 0o600); ferr != nil {
				return nil, ferr
			}
			if serr := os.Symlink("/etc/hostname", filepath.Join(req.WorkDir, "leak.txt")); serr != nil {
				return nil, serr
			}
			// Leave a 0555 read-only dir to verify removeAllForce cleanup.
			roDir := filepath.Join(req.WorkDir, "ro-tree")
			_ = os.MkdirAll(roDir, 0o755)
			_ = os.WriteFile(filepath.Join(roDir, "keep.txt"), []byte("x"), 0o444)
			_ = os.Chmod(roDir, 0o555)
			return &sandbox.Result{ExitCode: 0}, nil
		},
	})
	if err != nil {
		t.Fatalf("worker.New: %v", err)
	}
	if ag.ScratchDir() != scratchDir {
		t.Fatalf("ScratchDir = %q, want %q", ag.ScratchDir(), scratchDir)
	}

	ag.executeJob(context.Background(), workerapi.JobPayload{
		ID:        "rj-hardening-1",
		Scope:     "user:u1",
		Project:   "ws",
		Command:   "test",
		TimeoutMS: 5000,
		Manifest: []files.Entry{
			{Path: "unchanged.txt", Handle: unchangedHandle, Size: int64(len(unchangedBody)), Ts: oldTs},
			{Path: "mutated.txt", Handle: mutatedHandle, Size: int64(len(mutatedBody)), Ts: oldTs},
		},
		ReadGrants: map[string]string{unchangedHandle: "g1", mutatedHandle: "g2"},
		WriteGrant: "wg",
	})

	if !strings.HasPrefix(wsSeen, filepath.Join(scratchDir, "scw-ws-")) {
		t.Fatalf("wsDir = %q, want prefix %q", wsSeen, filepath.Join(scratchDir, "scw-ws-"))
	}
	if _, err := os.Stat(wsSeen); !os.IsNotExist(err) {
		t.Fatalf("expected wsDir %s cleaned up despite 0555 dir, stat err=%v", wsSeen, err)
	}
	if hydratedMtime != oldTs {
		t.Fatalf("hydrated mtime = %d, want deterministic manifest Ts %d", hydratedMtime, oldTs)
	}
	if ag.FastPathSkips() != 1 {
		t.Fatalf("FastPathSkips = %d, want 1 (for unchanged.txt)", ag.FastPathSkips())
	}

	mu.Lock()
	defer mu.Unlock()
	if completedStatus != workerqueue.StatusCompleted {
		t.Fatalf("completedStatus = %q, want completed", completedStatus)
	}
	if len(completedDeleted) != 0 {
		t.Fatalf("unexpected deleted files: %v", completedDeleted)
	}
	addedPaths := map[string]bool{}
	for _, a := range completedAdded {
		addedPaths[a.Path] = true
	}
	if !addedPaths["mutated.txt"] {
		t.Fatalf("expected mutated.txt (same size + backdated mtime) to be detected via ctime, added=%+v", completedAdded)
	}
	if addedPaths["unchanged.txt"] || addedPaths["evil.fifo"] || addedPaths["leak.txt"] {
		t.Fatalf("unexpected files in added delta: %+v", completedAdded)
	}
}
