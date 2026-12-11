package files

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestReadTextAndScratchReadText(t *testing.T) {
	m, _ := testManager(t, time.Hour)
	ctx := context.Background()

	putString(t, m, "user:u1", "proj", "lines.txt", "alpha\nbeta\r\ngamma\ndelta")
	putString(t, m, "user:u1", "proj", "empty.txt", "")
	if _, err := m.Put(ctx, "user:u1", "proj", "bin.dat", bytes.NewReader([]byte{0x00, 0x01, 0x02}), "application/octet-stream"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Put(ctx, "user:u1", "proj", "badutf8.dat", bytes.NewReader([]byte{0xff, 0xfe, 0xfd}), "application/octet-stream"); err != nil {
		t.Fatal(err)
	}

	// Full read preserves CRLF and line endings.
	res, err := m.ReadText(ctx, "user:u1", "proj", "lines.txt", ReadTextOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Content != "alpha\nbeta\r\ngamma\ndelta" || res.TotalLines != 4 || res.StartLine != 1 || res.EndLine != 4 || res.Truncated {
		t.Fatalf("unexpected full read: %+v", res)
	}

	// Line slice via StartLine + EndLine, and StartLine + Limit.
	slice, err := m.ReadText(ctx, "user:u1", "proj", "lines.txt", ReadTextOptions{StartLine: 2, EndLine: 3})
	if err != nil {
		t.Fatal(err)
	}
	if slice.Content != "beta\r\ngamma\n" || slice.StartLine != 2 || slice.EndLine != 3 || slice.TotalLines != 4 || slice.Truncated {
		t.Fatalf("unexpected slice read: %+v", slice)
	}
	limited, err := m.ReadText(ctx, "user:u1", "proj", "lines.txt", ReadTextOptions{StartLine: 3, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if limited.Content != "gamma\ndelta" || limited.StartLine != 3 || limited.EndLine != 4 {
		t.Fatalf("unexpected limit read: %+v", limited)
	}

	// MaxBytes truncation on line boundary and mid-line UTF-8 boundary.
	truncLine, err := m.ReadText(ctx, "user:u1", "proj", "lines.txt", ReadTextOptions{MaxBytes: 8})
	if err != nil {
		t.Fatal(err)
	}
	if truncLine.Content != "alpha\n" || !truncLine.Truncated || truncLine.EndLine != 1 {
		t.Fatalf("expected line-boundary truncation, got %+v", truncLine)
	}

	putString(t, m, "user:u1", "proj", "utf8.txt", "你好世界\nsecond")
	truncRune, err := m.ReadText(ctx, "user:u1", "proj", "utf8.txt", ReadTextOptions{MaxBytes: 7})
	if err != nil {
		t.Fatal(err)
	}
	if truncRune.Content != "你好" || !truncRune.Truncated || truncRune.EndLine != 1 {
		t.Fatalf("expected UTF-8 boundary truncation to '你好', got %+v", truncRune)
	}

	// Empty file & StartLine past EOF.
	emptyRes, err := m.ReadText(ctx, "user:u1", "proj", "empty.txt", ReadTextOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if emptyRes.Content != "" || emptyRes.TotalLines != 0 || emptyRes.StartLine != 0 || emptyRes.EndLine != 0 {
		t.Fatalf("unexpected empty read: %+v", emptyRes)
	}
	pastEOF, err := m.ReadText(ctx, "user:u1", "proj", "lines.txt", ReadTextOptions{StartLine: 10})
	if err != nil {
		t.Fatal(err)
	}
	if pastEOF.Content != "" || pastEOF.TotalLines != 4 || pastEOF.EndLine != 0 {
		t.Fatalf("unexpected past-EOF read: %+v", pastEOF)
	}

	// Invalid range, binary rejection, and missing file.
	if _, err := m.ReadText(ctx, "user:u1", "proj", "lines.txt", ReadTextOptions{StartLine: 3, EndLine: 2}); err == nil {
		t.Fatal("expected end_line < start_line error")
	}
	for _, binPath := range []string{"bin.dat", "badutf8.dat"} {
		if _, err := m.ReadText(ctx, "user:u1", "proj", binPath, ReadTextOptions{}); !errors.Is(err, ErrBinaryFile) {
			t.Fatalf("%s: expected ErrBinaryFile, got %v", binPath, err)
		}
	}
	if _, err := m.ReadText(ctx, "user:u1", "proj", "missing.txt", ReadTextOptions{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// ScratchReadText works for both ScratchPut (Scope=="") and ScratchPutScoped.
	if _, err := m.ScratchPut(ctx, "sess:1", "http.txt", strings.NewReader("fetched\nbody"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ScratchPutScoped(ctx, "user:u1", "sess:1", "scoped.txt", strings.NewReader("scoped\nbody"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"http.txt", "scoped.txt"} {
		sr, err := m.ScratchReadText(ctx, "sess:1", name, ReadTextOptions{StartLine: 2})
		if err != nil || sr.Content != "body" {
			t.Fatalf("ScratchReadText(%s) = (%+v, %v)", name, sr, err)
		}
	}
}

func TestGrepAndScratchGrep(t *testing.T) {
	m, _ := testManager(t, time.Hour)
	ctx := context.Background()

	putString(t, m, "user:u1", "proj", "src/a.go", "package main\n// TODO: first\nfunc main() {}\n")
	putString(t, m, "user:u1", "proj", "src/b.go", "package main\nconst msg = \"todo: second\"\n")
	putString(t, m, "user:u1", "proj", "src2/c.go", "package other\n// TODO: src2\n")
	putString(t, m, "user:u1", "proj", "utf8.txt", "前缀 TODO 匹配\n")
	if _, err := m.Put(ctx, "user:u1", "proj", "img.bin", bytes.NewReader([]byte{0x00, 'T', 'O', 'D', 'O'}), "application/octet-stream"); err != nil {
		t.Fatal(err)
	}
	putString(t, m, "user:u2", "proj", "secret.txt", "TODO: other user\n")

	// Literal grep across all files.
	res, err := m.Grep(ctx, "user:u1", "proj", "TODO", GrepOptions{ContextLines: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Matches) != 3 || res.FilesScanned != 5 || res.FilesMatched != 3 || res.SkippedBinary != 1 || res.Truncated {
		t.Fatalf("unexpected literal grep result: %+v", res)
	}
	// Check UTF-8 rune column on "前缀 TODO 匹配": '前'(1) '缀'(2) ' '(3) 'T'(4).
	var utf8Match *GrepMatch
	for i := range res.Matches {
		if res.Matches[i].Path == "utf8.txt" {
			utf8Match = &res.Matches[i]
		}
	}
	if utf8Match == nil || utf8Match.Column != 4 {
		t.Fatalf("expected utf8.txt column 4, got %+v", utf8Match)
	}
	if res.Matches[0].Path != "src/a.go" || len(res.Matches[0].Before) != 1 || len(res.Matches[0].After) != 1 {
		t.Fatalf("expected context lines on src/a.go match, got %+v", res.Matches[0])
	}

	// Prefix "src/" must not match "src2/c.go"; IgnoreCase + Regex.
	pfxRes, err := m.Grep(ctx, "user:u1", "proj", "todo:\\s+\\w+", GrepOptions{
		Prefix:     "src/",
		Regex:      true,
		IgnoreCase: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pfxRes.Matches) != 2 || pfxRes.Matches[0].Path != "src/a.go" || pfxRes.Matches[1].Path != "src/b.go" {
		t.Fatalf("unexpected prefix regex grep: %+v", pfxRes)
	}

	// MaxMatches truncation.
	truncRes, err := m.Grep(ctx, "user:u1", "proj", "todo", GrepOptions{IgnoreCase: true, MaxMatches: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(truncRes.Matches) != 2 || !truncRes.Truncated {
		t.Fatalf("expected truncated grep with 2 matches, got %+v", truncRes)
	}

	// Invalid patterns.
	if _, err := m.Grep(ctx, "user:u1", "proj", "", GrepOptions{}); !errors.Is(err, ErrInvalidPattern) {
		t.Fatalf("expected ErrInvalidPattern for empty pattern, got %v", err)
	}
	if _, err := m.Grep(ctx, "user:u1", "proj", "[", GrepOptions{Regex: true}); !errors.Is(err, ErrInvalidPattern) {
		t.Fatalf("expected ErrInvalidPattern for bad regex, got %v", err)
	}

	// ScratchGrep & owner isolation.
	if _, err := m.ScratchPut(ctx, "sess:A", "dir/one.txt", strings.NewReader("needle here\n"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ScratchPut(ctx, "sess:B", "dir/two.txt", strings.NewReader("needle secret\n"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	sRes, err := m.ScratchGrep(ctx, "sess:A", "needle", GrepOptions{Prefix: "dir/"})
	if err != nil || len(sRes.Matches) != 1 || sRes.Matches[0].Path != "dir/one.txt" {
		t.Fatalf("ScratchGrep = (%+v, %v)", sRes, err)
	}
}

func TestPatchAndScratchPatch(t *testing.T) {
	m, now := testManager(t, time.Hour)
	ctx := context.Background()

	// Seed an executable script file.
	orig, err := m.PutFile(ctx, "user:u1", "proj", "run.sh", strings.NewReader("#!/bin/sh\necho foo\necho foo\n"), "text/x-sh", true)
	if err != nil {
		t.Fatal(err)
	}

	// Ambiguous match without ReplaceAll fails without changing file/revision.
	if _, err := m.Patch(ctx, "user:u1", "proj", "run.sh", PatchOptions{
		Edits: []PatchEdit{{OldText: "echo foo", NewText: "echo bar"}},
	}); !errors.Is(err, ErrPatchFailed) {
		t.Fatalf("expected ErrPatchFailed on ambiguous match, got %v", err)
	}

	// Atomic multi-edit: if second edit fails, first edit must NOT be persisted.
	if _, err := m.Patch(ctx, "user:u1", "proj", "run.sh", PatchOptions{
		Edits: []PatchEdit{
			{OldText: "echo foo", NewText: "echo bar", ReplaceAll: true},
			{OldText: "nonexistent", NewText: "x"},
		},
	}); !errors.Is(err, ErrPatchFailed) {
		t.Fatalf("expected ErrPatchFailed on missing edit[1], got %v", err)
	}
	afterFail, err := m.ReadText(ctx, "user:u1", "proj", "run.sh", ReadTextOptions{})
	if err != nil || afterFail.Entry.Revision != orig.Revision || !strings.Contains(afterFail.Content, "echo foo") {
		t.Fatalf("failed patch mutated file: %+v err=%v", afterFail, err)
	}

	// Successful multi-edit with ExpectedRevision CAS, preserving Exec and MIME.
	patched, err := m.Patch(ctx, "user:u1", "proj", "run.sh", PatchOptions{
		ExpectedRevision: orig.Revision,
		Edits: []PatchEdit{
			{OldText: "echo foo", NewText: "echo bar", ReplaceAll: true},
			{OldText: "#!/bin/sh\necho bar\n", NewText: "#!/bin/sh\necho baz\n"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if patched.Replacements != 3 || patched.PreviousRevision != 1 || patched.Entry.Revision != 2 || !patched.Entry.Exec || patched.Entry.MIME != "text/x-sh" {
		t.Fatalf("unexpected patch result: %+v", patched)
	}
	readBack, err := m.ReadText(ctx, "user:u1", "proj", "run.sh", ReadTextOptions{})
	if err != nil || readBack.Content != "#!/bin/sh\necho baz\necho bar\n" {
		t.Fatalf("unexpected patched content: %+v err=%v", readBack, err)
	}

	// Stale ExpectedRevision returns ErrConflict.
	if _, err := m.Patch(ctx, "user:u1", "proj", "run.sh", PatchOptions{
		ExpectedRevision: 1,
		Edits:            []PatchEdit{{OldText: "echo bar", NewText: "echo qux"}},
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}

	// Quota enforcement on Patch.
	m.SetScopeMaxBytes(func(_ context.Context, _ string) (int64, error) {
		return 10, nil
	}, nil)
	if _, err := m.Patch(ctx, "user:u1", "proj", "run.sh", PatchOptions{
		Edits: []PatchEdit{{OldText: "echo bar", NewText: "echo much-longer-line"}},
	}); !errors.Is(err, ErrStorageQuota) {
		t.Fatalf("expected ErrStorageQuota, got %v", err)
	}
	m.SetScopeMaxBytes(nil, nil)

	// Binary file patch fails with ErrBinaryFile.
	if _, err := m.Put(ctx, "user:u1", "proj", "bin.dat", bytes.NewReader([]byte{0x00, 'a'}), "application/octet-stream"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Patch(ctx, "user:u1", "proj", "bin.dat", PatchOptions{
		Edits: []PatchEdit{{OldText: "a", NewText: "b"}},
	}); !errors.Is(err, ErrBinaryFile) {
		t.Fatalf("expected ErrBinaryFile, got %v", err)
	}

	// ScratchPutScoped bumps revision on overwrite and ScratchPatch bumps + refreshes TTL.
	s1, err := m.ScratchPutScoped(ctx, "user:u1", "sess:1", "note.txt", strings.NewReader("v1"), "text/plain")
	if err != nil || s1.Revision != 1 {
		t.Fatalf("ScratchPutScoped initial: %+v err=%v", s1, err)
	}
	s2, err := m.ScratchPutScoped(ctx, "user:u1", "sess:1", "note.txt", strings.NewReader("v2 hello"), "text/plain")
	if err != nil || s2.Revision != 2 {
		t.Fatalf("ScratchPutScoped overwrite must bump revision to 2, got %+v err=%v", s2, err)
	}
	*now = now.Add(30 * time.Minute)
	sp, err := m.ScratchPatch(ctx, "user:u1", "sess:1", "note.txt", PatchOptions{
		ExpectedRevision: 2,
		Edits:            []PatchEdit{{OldText: "hello", NewText: "world"}},
	})
	if err != nil || sp.Entry.Revision != 3 || sp.Replacements != 1 {
		t.Fatalf("ScratchPatch = (%+v, %v)", sp, err)
	}
	sRead, err := m.ScratchReadText(ctx, "sess:1", "note.txt", ReadTextOptions{})
	if err != nil || sRead.Content != "v2 world" {
		t.Fatalf("ScratchReadText after patch = (%+v, %v)", sRead, err)
	}
}
