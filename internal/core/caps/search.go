package caps

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/drivers/search"
)

// SearchHandlers returns the per-agent web search op handler map, gated under
// capability "net.search".
func SearchHandlers(set *search.Set) map[string]session.OpHandler {
	return map[string]session.OpHandler{
		"search.engines": func(_ context.Context, _ session.Op) (string, bool) {
			if set == nil {
				return opOKJSON(map[string]any{"engines": []string{}, "default": ""})
			}
			return opOKJSON(map[string]any{
				"engines": set.Names(),
				"default": set.Default,
			})
		},

		"search.web": func(ctx context.Context, op session.Op) (string, bool) {
			query := strings.TrimSpace(op.SearchQuery)
			if query == "" {
				return opFail(errors.New("search.web: query is required"))
			}
			if set == nil || set.Empty() {
				return opFail(errors.New("search.web: no search engine is configured"))
			}
			used, res, err := set.Search(ctx, strings.TrimSpace(op.Engine), search.Request{
				Query:     query,
				Count:     op.Count,
				TimeRange: strings.TrimSpace(op.TimeRange),
			})
			if err != nil {
				return opFail(fmt.Errorf("search.web (%s): %w", used, err))
			}
			return opOKJSON(map[string]any{
				"ok":           true,
				"query":        res.Query,
				"engine":       used,
				"count":        len(res.Results),
				"results":      res.Results,
				"time_cost_ms": res.TimeCostMs,
			})
		},
	}
}
