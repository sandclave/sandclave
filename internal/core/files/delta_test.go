package files

import (
	"context"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/core/media"
)

func TestApplyDeltaDeletionCASAndAtomicRollback(t *testing.T) {
	ctx := context.Background()
	m, _ := testManager(t, 0)

	// Seed 4 files in workspace.
	e1, err := m.Put(ctx, "user:u1", "ws", "f1.txt", strings.NewReader("11111"), "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	e2, err := m.Put(ctx, "user:u1", "ws", "f2.txt", strings.NewReader("22222"), "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	e3, err := m.Put(ctx, "user:u1", "ws", "f3.txt", strings.NewReader("33333"), "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	e4, err := m.Put(ctx, "user:u1", "ws", "race.txt", strings.NewReader("v1"), "text/plain")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate concurrent edit on race.txt (rev 1 -> rev 2) while worker ran.
	if _, err := m.Put(ctx, "user:u1", "ws", "race.txt", strings.NewReader("v2-newer"), "text/plain"); err != nil {
		t.Fatal(err)
	}

	// 1. Stale deletion of race.txt must report conflict and preserve v2-newer.
	res, err := m.ApplyDelta(ctx, "user:u1", "ws", DeltaOptions{
		BaseRevisions: map[string]int64{"race.txt": e4.Revision},
		Deleted:       []string{"race.txt"},
	})
	if err != nil {
		t.Fatalf("ApplyDelta delete conflict: %v", err)
	}
	if len(res.Conflicts) != 1 || res.Conflicts[0] != "race.txt" || len(res.Deleted) != 0 {
		t.Fatalf("unexpected conflict result: %+v", res)
	}
	if got, err := m.Get(ctx, "user:u1", "ws", "race.txt"); err != nil || got.Revision != 2 {
		t.Fatalf("expected race.txt rev 2 preserved, got (%+v, %v)", got, err)
	}

	// 2. Hard failure (missing blob handle in file #8) must NOT leave f1..f3 deleted.
	if _, err := m.ApplyDelta(ctx, "user:u1", "ws", DeltaOptions{
		BaseRevisions: map[string]int64{
			"f1.txt": e1.Revision,
			"f2.txt": e2.Revision,
			"f3.txt": e3.Revision,
		},
		Deleted: []string{"f1.txt", "f2.txt", "f3.txt"},
		Added: []DeltaAdd{
			{Path: "missing.txt", Handle: "media:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Size: 10},
		},
	}); err == nil {
		t.Fatal("expected error for missing blob handle")
	}
	for _, p := range []string{"f1.txt", "f2.txt", "f3.txt"} {
		if _, gerr := m.Get(ctx, "user:u1", "ws", p); gerr != nil {
			t.Fatalf("expected %s intact after failed ApplyDelta, got err=%v", p, gerr)
		}
	}

	// 3. Storage-cap breach in a new file must atomically abort without deleting f1..f3.
	bigRef, err := m.blobs.Put(strings.NewReader(strings.Repeat("x", 100)), "text/plain", media.Policy{Allow: []string{"*"}, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	m.SetScopeMaxBytes(func(context.Context, string) (int64, error) { return 50, nil }, nil)
	quotaRes, err := m.ApplyDelta(ctx, "user:u1", "ws", DeltaOptions{
		BaseRevisions: map[string]int64{
			"f1.txt": e1.Revision,
			"f2.txt": e2.Revision,
			"f3.txt": e3.Revision,
		},
		Deleted: []string{"f1.txt", "f2.txt", "f3.txt"},
		Added: []DeltaAdd{
			{Path: "huge.txt", Handle: bigRef.Handle, MIME: "text/plain", Size: bigRef.Size},
		},
	})
	if err != nil {
		t.Fatalf("ApplyDelta quota breach returned hard error: %v", err)
	}
	if len(quotaRes.Deleted) != 0 || len(quotaRes.Changed) != 0 || len(quotaRes.Skipped) != 1 {
		t.Fatalf("expected atomic rollback with 1 skipped file, got %+v", quotaRes)
	}
	for _, p := range []string{"f1.txt", "f2.txt", "f3.txt"} {
		if _, gerr := m.Get(ctx, "user:u1", "ws", p); gerr != nil {
			t.Fatalf("expected %s intact after storage-cap breach, got err=%v", p, gerr)
		}
	}

	// 4. With sufficient quota, atomic delta deletes f1..f2 and adds ok.txt together.
	okRef, err := m.blobs.Put(strings.NewReader("ok"), "text/plain", media.Policy{Allow: []string{"*"}, MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	m.SetScopeMaxBytes(func(context.Context, string) (int64, error) { return 1024, nil }, nil)
	okRes, err := m.ApplyDelta(ctx, "user:u1", "ws", DeltaOptions{
		BaseRevisions: map[string]int64{
			"f1.txt":   e1.Revision,
			"f2.txt":   e2.Revision,
			"race.txt": e4.Revision, // stale rev 1 -> structured conflict while f1/f2/ok.txt commit
		},
		Deleted: []string{"f1.txt", "f2.txt", "race.txt"},
		Added: []DeltaAdd{
			{Path: "ok.txt", Handle: okRef.Handle, MIME: "text/plain", Size: okRef.Size},
		},
	})
	if err != nil {
		t.Fatalf("ApplyDelta ok: %v", err)
	}
	if len(okRes.Deleted) != 2 || len(okRes.Changed) != 1 || len(okRes.Conflicts) != 1 || okRes.Conflicts[0] != "race.txt" {
		t.Fatalf("unexpected okRes: %+v", okRes)
	}
	if _, err := m.Get(ctx, "user:u1", "ws", "f1.txt"); err == nil {
		t.Fatal("expected f1.txt deleted")
	}
	if _, err := m.Get(ctx, "user:u1", "ws", "ok.txt"); err != nil {
		t.Fatalf("expected ok.txt committed: %v", err)
	}
	if got, err := m.Get(ctx, "user:u1", "ws", "race.txt"); err != nil || got.Revision != 2 {
		t.Fatalf("expected race.txt rev 2 untouched, got (%+v, %v)", got, err)
	}
}
