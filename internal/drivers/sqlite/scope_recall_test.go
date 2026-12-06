package sqlite

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/sandclave/sandclave/internal/core/memory"
)

// TestScopedVectorPreFilterPreventsStarvation verifies that when another tenant
// has many closer vectors (> 4*K), querying as the target tenant still returns
// all of the target tenant's top-K items rather than starving behind oversampleK.
func TestScopedVectorPreFilterPreventsStarvation(t *testing.T) {
	h, err := (Provider{}).Open(map[string]any{
		"path": filepath.Join(t.TempDir(), "mem.db"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Wrap in scoped handles the same way runtime does.
	for i := 0; i < 60; i++ {
		key := fmt.Sprintf("user:other|item-%02d", i)
		if err := h.Put("facts", key, map[string]any{"i": i}, memory.PutOpts{
			Vector: []float32{1, 0}, // exact match for query [1, 0]
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.Put("facts", "user:target|hit-1", map[string]any{"hit": 1}, memory.PutOpts{
		Vector: []float32{0.8, 0.2},
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.Put("facts", "user:target|hit-2", map[string]any{"hit": 2}, memory.PutOpts{
		Vector: []float32{0.7, 0.3},
	}); err != nil {
		t.Fatal(err)
	}

	scoped := memory.WrapScoped(h, "user", memory.ModeInteractive, memory.Caller{
		ScopeUUID:    "target",
		PersonalUUID: "target",
	}, memory.PoolScope{})
	it, err := scoped.Query("facts", memory.Query{
		Kind:   "vector",
		Vector: []float32{1, 0},
		K:      2,
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for it.Next() {
		got = append(got, it.Record().Key)
	}
	if err := it.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "hit-1" || got[1] != "hit-2" {
		t.Fatalf("got keys %v; want [hit-1 hit-2]", got)
	}
}
