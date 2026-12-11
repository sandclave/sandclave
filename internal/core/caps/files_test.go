package caps

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/pool"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/session"
)

// testFileManager builds a files.Manager over temp stores for handler tests.
func testFileManager(t *testing.T) *files.Manager {
	t.Helper()
	blobs, err := media.Open(filepath.Join(t.TempDir(), "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := runtime.OpenSQLite(filepath.Join(t.TempDir(), "rt.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rt.Close() })
	return files.New(blobs, rt, time.Hour, 1<<20, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func decodeOK(t *testing.T, resp string, ok bool) map[string]any {
	t.Helper()
	if !ok {
		t.Fatalf("op failed: %s", resp)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(resp), &m); err != nil {
		t.Fatalf("resp not JSON: %v (%s)", err, resp)
	}
	if m["ok"] != true {
		t.Fatalf("resp not ok: %s", resp)
	}
	return m
}

// TestFileHandlersScopeIsolation: scope comes from the ctx user stamp — a
// different user (or no user → agent scope) sees nothing.
func TestFileHandlersScopeIsolation(t *testing.T) {
	m := testFileManager(t)
	h := FileHandlers(m, "writer")
	ctx := context.Background()
	u1 := session.WithPersonalIdentity(ctx, "u1")

	resp, ok := h["files.put"](u1, session.Op{Type: "files.put", Project: "p", Path: "a.txt", Content: "hello"})
	decodeOK(t, resp, ok)

	resp, ok = h["files.list"](u1, session.Op{Type: "files.list", Project: "p"})
	if got := decodeOK(t, resp, ok)["entries"].([]any); len(got) != 1 {
		t.Fatalf("u1 list %+v", got)
	}

	// Another user cannot see u1's tree.
	u2 := session.WithPersonalIdentity(ctx, "u2")
	resp, ok = h["files.list"](u2, session.Op{Type: "files.list", Project: "p"})
	if got := decodeOK(t, resp, ok)["entries"].([]any); len(got) != 0 {
		t.Fatalf("cross-user leak: %+v", got)
	}
	resp, ok = h["files.meta"](u2, session.Op{Type: "files.meta", Project: "p", Path: "a.txt"})
	if ok || !strings.Contains(resp, "not found") {
		t.Fatalf("cross-user meta must fail, got ok=%v %s", ok, resp)
	}
	resp, ok = h["files.read"](u2, session.Op{Type: "files.read", Project: "p", Path: "a.txt"})
	if ok || !strings.Contains(resp, "not found") {
		t.Fatalf("cross-user read must fail, got ok=%v %s", ok, resp)
	}
	resp, ok = h["files.grep"](u2, session.Op{Type: "files.grep", Project: "p", Pattern: "hello"})
	if matches := decodeOK(t, resp, ok)["matches"].([]any); len(matches) != 0 {
		t.Fatalf("cross-user grep leak: %+v", matches)
	}
	resp, ok = h["files.patch"](u2, session.Op{Type: "files.patch", Project: "p", Path: "a.txt", OldText: "hello", NewText: "pwn"})
	if ok || !strings.Contains(resp, "not found") {
		t.Fatalf("cross-user patch must fail, got ok=%v %s", ok, resp)
	}

	// No user stamp → agent scope, shared by all turns of that agent.
	resp, ok = h["files.put"](ctx, session.Op{Type: "files.put", Project: "p", Path: "b.txt", Content: "x"})
	decodeOK(t, resp, ok)
	resp, ok = h["files.list"](ctx, session.Op{Type: "files.list", Project: "p"})
	if got := decodeOK(t, resp, ok)["entries"].([]any); len(got) != 1 || got[0].(map[string]any)["path"] != "b.txt" {
		t.Fatalf("agent scope list %+v", got)
	}
}

// TestFileHandlersSnapshots: commit/checkout round-trip through the ops.
func TestFileHandlersSnapshots(t *testing.T) {
	m := testFileManager(t)
	h := FileHandlers(m, "writer")
	ctx := session.WithPersonalIdentity(context.Background(), "u1")

	h["files.put"](ctx, session.Op{Type: "files.put", Project: "p", Path: "a.txt", Content: "v1"})
	resp, ok := h["files.commit"](ctx, session.Op{Type: "files.commit", Project: "p", CommitMsg: "first"})
	c1 := decodeOK(t, resp, ok)["commit"].(map[string]any)

	h["files.put"](ctx, session.Op{Type: "files.put", Project: "p", Path: "a.txt", Content: "v2"})
	resp, ok = h["files.checkout"](ctx, session.Op{Type: "files.checkout", Project: "p", Ref: "main"})
	man := decodeOK(t, resp, ok)["manifest"].(map[string]any)
	if man["commit"].(map[string]any)["id"] != c1["id"] {
		t.Fatalf("checkout by ref must resolve to the committed snapshot")
	}
	files := man["files"].([]any)
	if len(files) != 1 || files[0].(map[string]any)["path"] != "a.txt" {
		t.Fatalf("manifest %+v", man)
	}
}

// TestFileHandlersScratch: scratch is keyed by the op's Owner stamp, never by
// anything Lua supplies.
func TestFileHandlersScratch(t *testing.T) {
	m := testFileManager(t)
	h := FileHandlers(m, "writer")
	ctx := session.WithPersonalIdentity(context.Background(), "u1")

	resp, ok := h["files.scratch.put"](ctx, session.Op{Type: "files.scratch.put", Owner: "sess:A", Path: "tmp.txt", Content: "temp\nline2"})
	decodeOK(t, resp, ok)
	resp, ok = h["files.scratch.meta"](ctx, session.Op{Type: "files.scratch.meta", Owner: "sess:A", Path: "tmp.txt"})
	if entry := decodeOK(t, resp, ok)["entry"].(map[string]any); entry["path"] != "tmp.txt" {
		t.Fatalf("scratch meta %+v", entry)
	}
	resp, ok = h["files.scratch.read"](ctx, session.Op{Type: "files.scratch.read", Owner: "sess:A", Path: "tmp.txt", StartLine: 2})
	if got := decodeOK(t, resp, ok)["content"]; got != "line2" {
		t.Fatalf("scratch read %+v", got)
	}
	resp, ok = h["files.scratch.patch"](ctx, session.Op{Type: "files.scratch.patch", Owner: "sess:A", Path: "tmp.txt", OldText: "line2", NewText: "patched"})
	if got := decodeOK(t, resp, ok)["replacements"]; got != float64(1) {
		t.Fatalf("scratch patch %+v", got)
	}
	resp, ok = h["files.scratch.grep"](ctx, session.Op{Type: "files.scratch.grep", Owner: "sess:A", Pattern: "patched"})
	if matches := decodeOK(t, resp, ok)["matches"].([]any); len(matches) != 1 {
		t.Fatalf("scratch grep %+v", matches)
	}
	resp, ok = h["files.scratch.list"](ctx, session.Op{Type: "files.scratch.list", Owner: "sess:A"})
	if got := decodeOK(t, resp, ok)["entries"].([]any); len(got) != 1 {
		t.Fatalf("scratch list %+v", got)
	}
	// Same user, different session owner: invisible.
	resp, ok = h["files.scratch.list"](ctx, session.Op{Type: "files.scratch.list", Owner: "sess:B"})
	if got := decodeOK(t, resp, ok)["entries"].([]any); len(got) != 0 {
		t.Fatalf("cross-session scratch leak: %+v", got)
	}
	if _, ok = h["files.scratch.read"](ctx, session.Op{Type: "files.scratch.read", Owner: "sess:B", Path: "tmp.txt"}); ok {
		t.Fatalf("cross-session scratch read must fail")
	}
	resp, ok = h["files.scratch.grep"](ctx, session.Op{Type: "files.scratch.grep", Owner: "sess:B", Pattern: "patched"})
	if matches := decodeOK(t, resp, ok)["matches"].([]any); len(matches) != 0 {
		t.Fatalf("cross-session scratch grep leak: %+v", matches)
	}
}

// TestFileHandlersDisabled: a nil manager (store disabled at boot) fails
// every op honestly.
func TestFileHandlersDisabled(t *testing.T) {
	h := FileHandlers(nil, "writer")
	for name := range h {
		resp, ok := h[name](context.Background(), session.Op{Type: name, Project: "p", Path: "a.txt", Content: "x"})
		if ok || !strings.Contains(resp, "unavailable") {
			t.Fatalf("%s on a disabled store: ok=%v %s", name, ok, resp)
		}
	}
}

// TestFilesGate: without the capability every op is a denial naming it.
func TestFilesGate(t *testing.T) {
	m := testFileManager(t)
	gated := Gate(FileHandlers(m, "writer"), "files", "writer", map[string]bool{})
	for _, opName := range []string{"files.put", "files.meta", "files.read", "files.grep", "files.patch", "files.scratch.meta", "files.scratch.read", "files.scratch.grep", "files.scratch.patch"} {
		resp, ok := gated[opName](context.Background(), session.Op{Type: opName, Project: "p", Path: "a", Content: "x", Pattern: "x", OldText: "a", NewText: "b"})
		if ok || !strings.Contains(resp, `lacks the files capability`) {
			t.Fatalf("denial expected for %s, got ok=%v %s", opName, ok, resp)
		}
	}
}

// TestFilesOpsLuaBridge: the full loop-facing surface — put, list, commit,
// checkout, scratch — through the real actor + prelude.
func TestFilesOpsLuaBridge(t *testing.T) {
	m := testFileManager(t)
	handlers := map[string]session.OpHandler{}
	for k, h := range FileHandlers(m, "main") {
		handlers[k] = h
	}

	gw := &schemaGW{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a := session.New("main|test",
		session.Identity{SessionID: "main|test", Agent: "main", Capabilities: map[string]bool{"files": true}},
		&session.Info{Name: "main", HistoryBudget: 100},
		gw, nil, nil, nil, nil, handlers, pool.New(4), log)
	a.LoopSrc = directive() + `
function loop() {
  session.inbox();
  const p = files.put("proj", "hello.txt", "hi there\nsecond line");
  const m = files.meta("proj", "hello.txt");
  const r1 = files.read("proj", "hello.txt");
  const r2 = files.read("proj", "hello.txt", { start_line: 2, limit: 1 });
  const g1 = files.grep("proj", "second");
  const pt1 = files.patch("proj", "hello.txt", { old_text: "second line", new_text: "patched line", expected_revision: 1 });
  const pt2 = files.patch("proj", "hello.txt", [
    { old_text: "hi there", new_text: "hello world" },
    { old_text: "patched line", new_text: "final line" },
  ], { expected_revision: 2 });
  let casBlocked = false;
  try {
    files.patch("proj", "hello.txt", { old_text: "final", new_text: "stale", expected_revision: 1 });
  } catch (e) {
    casBlocked = true;
  }
  const r3 = files.read("proj", "hello.txt");
  const c = files.commit("proj", { ref: "main", message: "init" });
  const k = files.checkout("proj", "main");

  const s = files.scratch.put("tmp.txt", "scratch-body\nline-two");
  const sm = files.scratch.meta("tmp.txt");
  const sr1 = files.scratch.read("tmp.txt", { start_line: 2 });
  const spt = files.scratch.patch("tmp.txt", { old_text: "line-two", new_text: "line-2" });
  const sg = files.scratch.grep("line-2");
  const sl = files.scratch.list();

  if (
    p.ok && m.ok && m.entry.handle === p.entry.handle && m.content === undefined &&
    r1.ok && r1.content === "hi there\nsecond line" && r1.total_lines === 2 &&
    r2.ok && r2.content === "second line" && r2.start_line === 2 && r2.end_line === 2 &&
    g1.ok && g1.matches.length === 1 && g1.matches[0].line === 2 &&
    pt1.ok && pt1.replacements === 1 && pt1.entry.revision === 2 &&
    pt2.ok && pt2.replacements === 2 && pt2.entry.revision === 3 &&
    casBlocked &&
    r3.content === "hello world\nfinal line" &&
    c.ok && k.ok && k.manifest.files[0].path === "hello.txt" &&
    s.ok && sm.ok && sm.entry.path === "tmp.txt" && sm.content === undefined &&
    sr1.ok && sr1.content === "line-two" &&
    spt.ok && spt.entry.revision === 2 &&
    sg.ok && sg.matches.length === 1 && sg.matches[0].path === "tmp.txt" &&
    sl.entries.length === 1
  ) {
    session.send("ok:" + pt2.entry.handle);
  } else {
    session.send("bad");
  }
}
`
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	a.Mailbox <- session.Message{ID: "m1", Type: "user", From: "user:u1", Text: "go", Channel: "webhook", ReplyTo: "1"}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		gw.mu.Lock()
		n := len(gw.sends)
		gw.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	gw.mu.Lock()
	sends := append([]string(nil), gw.sends...)
	gw.mu.Unlock()
	if len(sends) == 0 {
		t.Fatal("no reply from loop")
	}
	if !strings.HasPrefix(sends[0], "ok:media:") {
		t.Fatalf("files ops across the bridge failed: %s", sends[0])
	}

	// The put landed under the inbound sender's user scope.
	u1ctx := session.WithPersonalIdentity(context.Background(), "u1")
	entries, err := m.List(u1ctx, "user:u1", "proj", "")
	if err != nil || len(entries) != 1 {
		t.Fatalf("bridge write must land in the user scope: %+v err %v", entries, err)
	}
}

// TestFileHandlersPutByHandle: the rollback primitive — a tree entry can be
// recorded from an existing handle; dangling/malformed handles fail the op.
func TestFileHandlersPutByHandle(t *testing.T) {
	m := testFileManager(t)
	h := FileHandlers(m, "main")
	ctx := session.WithPersonalIdentity(context.Background(), "u1")

	// Seed a blob via a normal put, then re-point another path at its handle.
	resp, ok := h["files.put"](ctx, session.Op{Type: "files.put", Project: "p", Path: "orig.txt", Content: "v1"})
	decodeOK(t, resp, ok)
	var seed map[string]any
	if err := json.Unmarshal([]byte(resp), &seed); err != nil {
		t.Fatal(err)
	}
	handle := seed["entry"].(map[string]any)["handle"].(string)

	resp, ok = h["files.put"](ctx, session.Op{Type: "files.put", Project: "p", Path: "rollback.txt", Handle: handle})
	got := decodeOK(t, resp, ok)["entry"].(map[string]any)
	if got["handle"] != handle {
		t.Fatalf("put by handle must record the same handle: %v", got)
	}

	// Dangling and malformed handles fail loudly at put time.
	for _, bad := range []string{"media:" + strings.Repeat("0", 64), "garbage"} {
		resp, ok = h["files.put"](ctx, session.Op{Type: "files.put", Project: "p", Path: "x", Handle: bad})
		if ok {
			t.Fatalf("put with handle %q must fail, got %s", bad, resp)
		}
	}
}
