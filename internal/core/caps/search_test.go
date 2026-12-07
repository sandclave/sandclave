package caps

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/drivers/search"
)

type stubSearchEngine struct {
	last search.Request
}

func (s *stubSearchEngine) Search(_ context.Context, req search.Request) (*search.Result, error) {
	s.last = req
	return &search.Result{
		Query: req.Query,
		Results: []search.WebResult{
			{Title: "Result 1", URL: "https://example.com/1", Snippet: "Snippet 1"},
		},
		TimeCostMs: 12,
	}, nil
}

func TestSearchHandlers(t *testing.T) {
	emptyH := SearchHandlers(nil)
	resp, ok := emptyH["search.engines"](context.Background(), session.Op{})
	if !ok {
		t.Fatalf("search.engines failed on empty set: %s", resp)
	}
	if _, ok := emptyH["search.web"](context.Background(), session.Op{SearchQuery: "golang"}); ok {
		t.Fatal("expected unconfigured search.web to fail cleanly")
	}

	eng := &stubSearchEngine{}
	set := &search.Set{
		Engines: map[string]search.Searcher{"stub": eng},
		Default: "stub",
	}
	h := SearchHandlers(set)
	resp, ok = h["search.engines"](context.Background(), session.Op{})
	if !ok || !strings.Contains(resp, `"stub"`) {
		t.Fatalf("search.engines = (%v, %s)", ok, resp)
	}

	resp, ok = h["search.web"](context.Background(), session.Op{
		SearchQuery: "sandclave playwright",
		Count:       5,
		TimeRange:   "OneWeek",
	})
	if !ok {
		t.Fatalf("search.web failed: %s", resp)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(resp), &out); err != nil {
		t.Fatal(err)
	}
	if out["ok"] != true || out["engine"] != "stub" || eng.last.Count != 5 || eng.last.TimeRange != "OneWeek" {
		t.Fatalf("unexpected search output: %+v (last=%+v)", out, eng.last)
	}

	// Gate enforcement when net.search is omitted.
	gated := Gate(h, "net.search", "bot", map[string]bool{})
	resp, ok = gated["search.web"](context.Background(), session.Op{SearchQuery: "x"})
	if ok || !strings.Contains(resp, "lacks the net.search capability") {
		t.Fatalf("expected Gate refusal, got (%v, %s)", ok, resp)
	}
	_ = errors.New
}
