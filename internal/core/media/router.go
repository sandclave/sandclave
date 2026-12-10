package media

import (
	"context"
	"io"
	"strings"
	"sync"
)

type scopeContextKey struct{}

// WithScope attaches a media/files scope string to ctx.
func WithScope(ctx context.Context, scope string) context.Context {
	if ctx == nil || scope == "" {
		return ctx
	}
	return context.WithValue(ctx, scopeContextKey{}, scope)
}

// ScopeFromContext extracts the scope attached via WithScope, or "".
func ScopeFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if sc, ok := ctx.Value(scopeContextKey{}).(string); ok {
		return sc
	}
	return ""
}

// ScopeStoreResolver resolves a dedicated Store for a given scope, or nil to
// fall back to the default store.
type ScopeStoreResolver interface {
	StoreForScope(scope string) Store
}

// DefaultStoreProvider exposes the underlying default Store wrapped by a router.
type DefaultStoreProvider interface {
	DefaultStore() Store
}

// UnwrapDefault unwraps any DefaultStoreProvider layers so callers asserting
// optional interfaces (Presigner, PutPresigner, BlobOpener, BlobSizer) see the
// concrete default Store.
func UnwrapDefault(st Store) Store {
	for st != nil {
		p, ok := st.(DefaultStoreProvider)
		if !ok {
			return st
		}
		next := p.DefaultStore()
		if next == nil || next == st {
			return st
		}
		st = next
	}
	return nil
}

// ResolveStore selects the Store for scope, falling back to UnwrapDefault(base).
func ResolveStore(base Store, scope string) Store {
	if base == nil {
		return nil
	}
	if scope != "" {
		if r, ok := base.(ScopeStoreResolver); ok {
			if scoped := r.StoreForScope(scope); scoped != nil {
				return scoped
			}
		}
	}
	return UnwrapDefault(base)
}

// CellIDFromScope extracts and validates the virtual cell ID from scopes of
// the form "cell:<id>", "cell:<id>/<rest>", "user:cell:<id>",
// "user:cell:<id>/<rest>", or "agent:cell:<id>/<rest>".
func CellIDFromScope(scope string) string {
	s := strings.TrimSpace(scope)
	var rest string
	switch {
	case strings.HasPrefix(s, "cell:"):
		rest = strings.TrimPrefix(s, "cell:")
	case strings.HasPrefix(s, "user:cell:"):
		rest = strings.TrimPrefix(s, "user:cell:")
	case strings.HasPrefix(s, "agent:cell:"):
		rest = strings.TrimPrefix(s, "agent:cell:")
	default:
		return ""
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	}
	if !isValidCellID(rest) {
		return ""
	}
	return rest
}

func isValidCellID(id string) bool {
	if id == "" || len(id) > 128 || id == "." || id == ".." {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}

// ScopedStoreRouter routes cell-scoped blob operations to per-cell Stores while
// delegating unscoped or unmatched operations to defaultStore.
//
// It intentionally does not implement Presigner, PutPresigner, BlobOpener, or
// BlobSizer directly so callers must resolve via ResolveStore or UnwrapDefault.
type ScopedStoreRouter struct {
	defaultStore Store
	resolve      func(cellID string) (Store, bool)
	mu           sync.Mutex
	cache        map[string]Store
	order        []string
	maxEntries   int
}

// NewScopedStoreRouter constructs a bounded-cache ScopedStoreRouter.
func NewScopedStoreRouter(defaultStore Store, resolve func(cellID string) (Store, bool), maxEntries int) *ScopedStoreRouter {
	if maxEntries <= 0 {
		maxEntries = 512
	}
	return &ScopedStoreRouter{
		defaultStore: defaultStore,
		resolve:      resolve,
		cache:        make(map[string]Store),
		maxEntries:   maxEntries,
	}
}

// DefaultStore returns the underlying default Store.
func (r *ScopedStoreRouter) DefaultStore() Store {
	if r == nil {
		return nil
	}
	return r.defaultStore
}

// StoreForScope returns a cell-specific Store if scope maps to a matched cell
// ID, or nil when the default store should be used.
func (r *ScopedStoreRouter) StoreForScope(scope string) Store {
	if r == nil || r.resolve == nil {
		return nil
	}
	cellID := CellIDFromScope(scope)
	if cellID == "" {
		return nil
	}
	r.mu.Lock()
	if st, ok := r.cache[cellID]; ok {
		r.mu.Unlock()
		return st
	}
	r.mu.Unlock()

	st, ok := r.resolve(cellID)
	if !ok || st == nil {
		return nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.cache[cellID]; ok {
		return existing
	}
	if len(r.cache) >= r.maxEntries && len(r.order) > 0 {
		evict := r.order[0]
		r.order = r.order[1:]
		delete(r.cache, evict)
	}
	r.cache[cellID] = st
	r.order = append(r.order, cellID)
	return st
}

// Put delegates unscoped writes to defaultStore.
func (r *ScopedStoreRouter) Put(rd io.Reader, mime string, pol Policy) (*Ref, error) {
	return r.defaultStore.Put(rd, mime, pol)
}

// ReadAll delegates unscoped reads to defaultStore.
func (r *ScopedStoreRouter) ReadAll(handle string, limit int64) ([]byte, error) {
	return r.defaultStore.ReadAll(handle, limit)
}

// List delegates global blob enumeration to defaultStore.
func (r *ScopedStoreRouter) List() ([]Blob, error) {
	return r.defaultStore.List()
}

// Delete delegates unscoped deletions to defaultStore.
func (r *ScopedStoreRouter) Delete(handle string) error {
	return r.defaultStore.Delete(handle)
}
