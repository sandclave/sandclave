package cells

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sandclave/sandclave/internal/core/storedb"
)

const pgNotifyChannel = "cell_events"

// Event identifies a mutation inside a virtual cell so runtime caches across pods
// can invalidate stale entries immediately.
type Event struct {
	CellID string `json:"cell_id"`
	Kind   string `json:"kind"` // cell | agent | model | channel | safety | memory | plugin
	Name   string `json:"name,omitempty"`
}

// OnEvent registers an in-process listener invoked when local mutations occur
// or cross-pod notifications arrive.
func (s *Store) OnEvent(fn func(Event)) {
	if fn == nil {
		return
	}
	s.evMu.Lock()
	s.listeners = append(s.listeners, fn)
	s.evMu.Unlock()
}

func (s *Store) dispatch(ev Event) {
	s.evMu.RLock()
	fns := append([]func(Event){}, s.listeners...)
	s.evMu.RUnlock()
	for _, fn := range fns {
		fn(ev)
	}
}

func (s *Store) emit(ctx context.Context, ev Event) {
	s.dispatch(ev)
	if s.backend == storedb.BackendPostgres {
		if raw, err := json.Marshal(ev); err == nil {
			_, _ = s.db.Exec(ctx, `SELECT pg_notify(?, ?)`, pgNotifyChannel, string(raw))
		}
	}
}

// Watch listens for PostgreSQL cell_events notifications until ctx is canceled.
// On SQLite this returns immediately because all writes happen in-process.
func (s *Store) Watch(ctx context.Context, onEvent func(Event)) {
	if s.backend != storedb.BackendPostgres {
		return
	}
	parsed, err := storedb.ParseTarget(s.target, storedb.BackendPostgres)
	if err != nil {
		return
	}
	for ctx.Err() == nil {
		conn, err := pgx.Connect(ctx, parsed.Address)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}
		if _, err := conn.Exec(ctx, "LISTEN "+pgNotifyChannel); err != nil {
			_ = conn.Close(context.Background())
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}
		for ctx.Err() == nil {
			n, err := conn.WaitForNotification(ctx)
			if err != nil {
				break
			}
			var ev Event
			if json.Unmarshal([]byte(n.Payload), &ev) == nil && ev.CellID != "" {
				s.dispatch(ev)
				if onEvent != nil {
					onEvent(ev)
				}
			}
		}
		_ = conn.Close(context.Background())
	}
}
