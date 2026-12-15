// Package volatile is the volatile memory backend provider: an
// in-process, non-persisted key-value store. It survives loop reloads (the
// registry, not the VM state, owns the map) but is lost on process exit.
// Use it for decaying private buffers that must outlive one loop instance
// but are not worth persisting.
package volatile

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sandclave/sandclave/internal/core/memory"
)

// Provider implements memory.BackendProvider for "volatile".
type Provider struct{}

func (Provider) Name() string { return "volatile" }

func (Provider) Features() []string {
	return []string{"kv", "prefix_scan", "ttl"}
}

func (Provider) Open(cfg map[string]any) (memory.BackendHandle, error) {
	return &Handle{
		tables:     map[string]map[string]*entry{},
		maxEntries: maxEntriesFromConfig(cfg),
	}, nil
}

// maxEntriesFromConfig reads the optional bound. A non-positive or missing
// value means unbounded, which is the historical behaviour; config validation
// refuses a store bound to a volatile backend with neither this nor a TTL.
func maxEntriesFromConfig(cfg map[string]any) int {
	switch v := cfg["max_entries"].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case uint64:
		return int(v)
	case float64:
		return int(v)
	default:
		return 0
	}
}

// orderRef names one insertion in the FIFO order max_entries evicts from. A
// ref may be stale (the key was deleted or overwritten); eviction skips those.
type orderRef struct{ table, key string }

// entry is one stored value with its write time and optional expiry. The
// value is stored both as the raw Go any and its JSON bytes: Put marshals so
// Get/Query return JSON-normalized values (int->float64, etc.), matching the
// sqlite backend's semantics and keeping backends substitutable.
type entry struct {
	raw     []byte
	value   any
	updated time.Time
	seq     uint64
	expires time.Time // zero = no expiry
}

// Handle is an opened volatile backend. All access is mutex-guarded; Query
// snapshots matching keys under the lock so iteration is lock-free.
type Handle struct {
	mu     sync.Mutex
	tables map[string]map[string]*entry
	seq    uint64
	// maxEntries bounds the whole backend (not one table): it is a process
	// memory ceiling, which is what a volatile store needs. 0 = unbounded.
	maxEntries int
	// order is the insertion order evictions take from, oldest first.
	order []orderRef
	// count is the number of live entries across every table. order may hold
	// stale refs, so it is not usable as the count.
	count int
}

func (h *Handle) Close() error { return nil }

func (h *Handle) Put(table, key string, value any, opts memory.PutOpts) error {
	if table == "" {
		return fmt.Errorf("volatile: empty table")
	}
	b, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("volatile: marshal value: %w", err)
	}
	var norm any
	if err := json.Unmarshal(b, &norm); err != nil {
		return fmt.Errorf("volatile: normalize value: %w", err)
	}
	now := time.Now()
	e := &entry{raw: b, value: norm, updated: now}
	if opts.TTL > 0 {
		e.expires = now.Add(opts.TTL)
	}
	h.mu.Lock()
	h.seq++
	e.seq = h.seq
	t, ok := h.tables[table]
	if !ok {
		t = map[string]*entry{}
		h.tables[table] = t
	}
	if _, exists := t[key]; !exists {
		h.order = append(h.order, orderRef{table: table, key: key})
		h.count++
	}
	t[key] = e
	h.evictLocked()
	h.mu.Unlock()
	return nil
}

// evictLocked drops the oldest entries until the backend is within
// maxEntries. Caller holds the lock. Stale order refs — a key deleted or
// expired since it was inserted — are skipped without touching count.
func (h *Handle) evictLocked() {
	if h.maxEntries <= 0 {
		return
	}
	for h.count > h.maxEntries && len(h.order) > 0 {
		ref := h.order[0]
		h.order = h.order[1:]
		t := h.tables[ref.table]
		if t == nil {
			continue
		}
		if _, ok := t[ref.key]; !ok {
			continue
		}
		delete(t, ref.key)
		h.count--
	}
}

func (h *Handle) Get(table, key string) (any, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	t, ok := h.tables[table]
	if !ok {
		return nil, false, nil
	}
	e, ok := t[key]
	if !ok {
		return nil, false, nil
	}
	if !e.expires.IsZero() && time.Now().After(e.expires) {
		delete(t, key)
		h.count--
		return nil, false, nil
	}
	return e.value, true, nil
}

func (h *Handle) Delete(table, key string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if t, ok := h.tables[table]; ok {
		if _, exists := t[key]; exists {
			delete(t, key)
			h.count--
		}
	}
	return nil
}

func (h *Handle) Query(table string, q memory.Query) (memory.Iterator, error) {
	switch q.Kind {
	case "prefix":
		return h.queryPrefix(table, q.Prefix, q.Scopes, q.K)
	case "all":
		return h.queryAll(table, q.Scopes, q.K)
	case "time_range":
		return h.queryTimeRange(table, q.From, q.To, q.Scopes, q.K)
	case "text":
		return nil, fmt.Errorf("text queries are not supported by volatile; use a text-capable backend")
	case "vector":
		return nil, fmt.Errorf("vector queries are not supported by volatile; configure a vector-capable backend")
	default:
		return nil, fmt.Errorf("unsupported query kind %q", q.Kind)
	}
}

// snapshot collects live (non-expired) entries for a table under the lock,
// purging any expired ones it touches. It returns them newest-first.
func (h *Handle) snapshot(table string, scopes []string, limit int, filter func(key string, e *entry) bool) []memory.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	t, ok := h.tables[table]
	if !ok {
		return nil
	}
	var allowScope map[string]bool
	if len(scopes) > 0 {
		allowScope = make(map[string]bool, len(scopes))
		for _, s := range scopes {
			allowScope[s] = true
		}
	}
	now := time.Now()
	var recs []memory.Record
	for k, e := range t {
		if !e.expires.IsZero() && now.After(e.expires) {
			delete(t, k)
			h.count--
			continue
		}
		if allowScope != nil && !allowScope[memory.ScopeOfKey(k)] {
			continue
		}
		if filter != nil && !filter(k, e) {
			continue
		}
		recs = append(recs, memory.Record{Key: k, Value: e.value})
	}
	sortDesc(recs, t)
	if limit > 0 && len(recs) > limit {
		recs = recs[:limit]
	}
	return recs
}

func (h *Handle) queryAll(table string, scopes []string, limit int) (memory.Iterator, error) {
	return &sliceIter{recs: h.snapshot(table, scopes, limit, nil)}, nil
}

func (h *Handle) queryPrefix(table, prefix string, scopes []string, limit int) (memory.Iterator, error) {
	return &sliceIter{recs: h.snapshot(table, scopes, limit, func(key string, _ *entry) bool {
		return strings.HasPrefix(key, prefix)
	})}, nil
}

func (h *Handle) queryTimeRange(table string, from, to time.Time, scopes []string, limit int) (memory.Iterator, error) {
	return &sliceIter{recs: h.snapshot(table, scopes, limit, func(_ string, e *entry) bool {
		return !e.updated.Before(from) && !e.updated.After(to)
	})}, nil
}

// GC drops expired records and, if window > 0, keeps only the most recent
// `window` rows. The manager calls this on its periodic ticker.
func (h *Handle) GC(table string, window int) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	t, ok := h.tables[table]
	if !ok {
		return nil
	}
	now := time.Now()
	for k, e := range t {
		if !e.expires.IsZero() && now.After(e.expires) {
			delete(t, k)
			h.count--
		}
	}
	if window <= 0 {
		return nil
	}
	type ke struct {
		k string
		u time.Time
	}
	byScope := map[string][]ke{}
	for k, e := range t {
		sc := memory.ScopeOfKey(k)
		byScope[sc] = append(byScope[sc], ke{k, e.updated})
	}
	for _, group := range byScope {
		if len(group) <= window {
			continue
		}
		sort.Slice(group, func(i, j int) bool {
			if !group[i].u.Equal(group[j].u) {
				return group[i].u.After(group[j].u)
			}
			return group[i].k > group[j].k
		})
		for i := window; i < len(group); i++ {
			if _, ok := t[group[i].k]; ok {
				delete(t, group[i].k)
				h.count--
			}
		}
	}
	return nil
}

// sortDesc orders recs newest-first by each record's entry.updated, breaking
// same-nanosecond ties with the monotonic write sequence.
func sortDesc(recs []memory.Record, t map[string]*entry) {
	sort.Slice(recs, func(i, j int) bool {
		ei := t[recs[i].Key]
		ej := t[recs[j].Key]
		if !ei.updated.Equal(ej.updated) {
			return ei.updated.After(ej.updated)
		}
		return ei.seq > ej.seq
	})
}

// sliceIter serves a precomputed, snapshotted record slice.
type sliceIter struct {
	recs []memory.Record
	i    int
}

func (it *sliceIter) Next() bool {
	if it.i >= len(it.recs) {
		return false
	}
	it.i++
	return true
}

func (it *sliceIter) Record() memory.Record {
	return it.recs[it.i-1]
}

func (it *sliceIter) Err() error { return nil }
