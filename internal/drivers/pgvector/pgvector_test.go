package pgvector

import (
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/core/memory"
)

func TestProviderMetadata(t *testing.T) {
	var p Provider
	if got := p.Name(); got != "pgvector" {
		t.Fatalf("Name() = %q, want pgvector", got)
	}
	feats := p.Features()
	if len(feats) != 1 || feats[0] != "vector" {
		t.Fatalf("Features() = %v, want [vector]", feats)
	}
	var h *Handle
	if !h.SupportsScopePreFilter() {
		t.Fatal("SupportsScopePreFilter() = false, want true")
	}
}

func TestProviderOpenValidation(t *testing.T) {
	var p Provider
	if _, err := p.Open(map[string]any{}); err == nil || !strings.Contains(err.Error(), "url is required") {
		t.Fatalf("expected missing url error, got %v", err)
	}
	for _, dim := range []any{0, -1, int64(-8), float64(-1.0)} {
		if _, err := p.Open(map[string]any{"url": "postgres://localhost/db", "dim": dim}); err == nil || !strings.Contains(err.Error(), "dim must be positive") {
			t.Fatalf("dim=%v: expected positive dim error, got %v", dim, err)
		}
	}
}

func TestHandleValidationWithoutDatabase(t *testing.T) {
	h := &Handle{dim: 3}
	if err := h.Put("tbl", "k1", map[string]any{"a": 1}, memory.PutOpts{Vector: []float32{1, 2}}); err == nil || !strings.Contains(err.Error(), "has 2 dimensions, backend configured for 3") {
		t.Fatalf("expected dimension mismatch error, got %v", err)
	}
	if _, err := h.Query("tbl", memory.Query{Kind: "prefix"}); err == nil || !strings.Contains(err.Error(), "only vector queries") {
		t.Fatalf("expected non-vector query error, got %v", err)
	}
	if _, err := h.Query("tbl", memory.Query{Kind: "vector"}); err == nil || !strings.Contains(err.Error(), "requires a query vector") {
		t.Fatalf("expected empty vector error, got %v", err)
	}
}
