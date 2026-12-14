// Package pgvector implements the pgvector vector backend provider.
// It provides the "vector" feature via PostgreSQL + the pgvector extension.
//
// The connection string is the same as postgres. The provider requires
// the pgvector extension to be installed on the target database. Each logical
// table maps to a vector table named "vec_<table>".
package pgvector

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/sandclave/sandclave/internal/core/memory"
	// pgvector.Vector implements driver.Valuer, returning the vector as a
	// PostgreSQL text literal (e.g. "[1.0,2.0]"). The $n::vector casts below
	// accept that text representation.
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pgvector/pgvector-go"
)

// Provider implements memory.BackendProvider for "pgvector".
type Provider struct{}

func (Provider) Name() string { return "pgvector" }

func (Provider) Features() []string {
	return []string{"vector"}
}

// defaultDim matches the embedding size of OpenAI's text-embedding-ada-002
// family; most self-hosted models are smaller (e.g. nomic-embed-text: 768),
// so dim is configurable per backend.
const defaultDim = 1536

func (Provider) Open(config map[string]any) (memory.BackendHandle, error) {
	url, _ := config["url"].(string)
	if url == "" {
		return nil, fmt.Errorf("pgvector: url is required")
	}
	dim := defaultDim
	switch v := config["dim"].(type) {
	case int:
		dim = v
	case int64:
		dim = int(v)
	case float64:
		dim = int(v)
	}
	if dim <= 0 {
		return nil, fmt.Errorf("pgvector: dim must be positive, got %d", dim)
	}
	db, err := sql.Open("pgx", url)
	if err != nil {
		return nil, fmt.Errorf("pgvector: open: %w", err)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("pgvector: ping: %w", err)
	}
	h := &Handle{db: db, dim: dim}
	if err := h.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("pgvector: migrate: %w", err)
	}
	return h, nil
}

type Handle struct {
	db  *sql.DB
	dim int
}

func (h *Handle) migrate() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Ensure the extension exists, then create a generic vector table.
	_, err := h.db.ExecContext(ctx, `CREATE EXTENSION IF NOT EXISTS vector;`)
	if err != nil {
		return fmt.Errorf("create extension vector: %w (is pgvector installed?)", err)
	}
	// The embedding column width is fixed at create time; changing dim on an
	// existing database requires a manual ALTER TABLE (see the memory docs in Sandclave Studio).
	// Two statements in one Exec, and a Sprintf'd dimension rather than a bind
	// parameter — deliberately. pgx uses the simple protocol only when a
	// statement carries no arguments, and the extended protocol refuses
	// multi-command text, so passing dim as an argument here would break the
	// migration rather than parameterize it.
	_, err = h.db.ExecContext(ctx, fmt.Sprintf(`
		CREATE TABLE IF NOT EXISTS vec_kv (
			table_name TEXT NOT NULL,
			key        TEXT NOT NULL,
			scope      TEXT NOT NULL DEFAULT '',
			value      JSONB NOT NULL,
			embedding  vector(%d),
			updated_at BIGINT NOT NULL,
			expires_at BIGINT,
			PRIMARY KEY (table_name, key)
		);
		ALTER TABLE vec_kv ADD COLUMN IF NOT EXISTS scope TEXT NOT NULL DEFAULT '';
		ALTER TABLE vec_kv ADD COLUMN IF NOT EXISTS expires_at BIGINT;
		CREATE INDEX IF NOT EXISTS idx_vec_kv_table_scope ON vec_kv(table_name, scope);
		CREATE INDEX IF NOT EXISTS idx_vec_kv_table_time ON vec_kv(table_name, updated_at DESC);
		CREATE INDEX IF NOT EXISTS idx_vec_kv_expires ON vec_kv(expires_at) WHERE expires_at IS NOT NULL;
		CREATE INDEX IF NOT EXISTS idx_vec_kv_embedding ON vec_kv USING ivfflat (embedding vector_cosine_ops) WITH (lists = 100);
	`, h.dim))
	if err != nil {
		return err
	}
	return h.backfillScopes(ctx)
}

func (h *Handle) backfillScopes(ctx context.Context) error {
	rows, err := h.db.QueryContext(ctx, `SELECT table_name, key FROM vec_kv WHERE scope = '' AND position('|' in key) > 0`)
	if err != nil {
		return err
	}
	type pair struct{ table, key, scope string }
	var updates []pair
	for rows.Next() {
		var t, k string
		if err := rows.Scan(&t, &k); err != nil {
			_ = rows.Close()
			return err
		}
		if sc := memory.ScopeOfKey(k); sc != "" {
			updates = append(updates, pair{t, k, sc})
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	for _, u := range updates {
		if _, err := h.db.ExecContext(ctx, `UPDATE vec_kv SET scope = $1 WHERE table_name = $2 AND key = $3`, u.scope, u.table, u.key); err != nil {
			return err
		}
	}
	return nil
}

// SupportsScopePreFilter reports that pgvector pre-filters Query.Scopes in SQL
// before applying top-K.
func (h *Handle) SupportsScopePreFilter() bool { return true }

func (h *Handle) Put(table, key string, value any, opts memory.PutOpts) error {
	b, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("marshal value: %w", err)
	}
	now := time.Now().Unix()
	scope := memory.ScopeOfKey(key)
	var expires sql.NullInt64
	if opts.TTL > 0 {
		expires = sql.NullInt64{Int64: now + int64(opts.TTL.Seconds()), Valid: true}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if len(opts.Vector) > 0 {
		if len(opts.Vector) != h.dim {
			return fmt.Errorf("pgvector: embedding has %d dimensions, backend configured for %d (set dim in the backend config to match the embedding model)", len(opts.Vector), h.dim)
		}
		_, err = h.db.ExecContext(ctx,
			`INSERT INTO vec_kv (table_name, key, scope, value, embedding, updated_at, expires_at) VALUES ($1, $2, $3, $4, $5::vector, $6, $7)
			 ON CONFLICT (table_name, key) DO UPDATE SET scope = EXCLUDED.scope, value = EXCLUDED.value, embedding = EXCLUDED.embedding, updated_at = EXCLUDED.updated_at, expires_at = EXCLUDED.expires_at`,
			table, key, scope, b, pgvector.NewVector(opts.Vector), now, expires)
		return err
	}
	// No embedding supplied: upsert the value and keep any existing
	// embedding for the key rather than NULLing it out.
	_, err = h.db.ExecContext(ctx,
		`INSERT INTO vec_kv (table_name, key, scope, value, updated_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6)
		 ON CONFLICT (table_name, key) DO UPDATE SET scope = EXCLUDED.scope, value = EXCLUDED.value, updated_at = EXCLUDED.updated_at, expires_at = EXCLUDED.expires_at`,
		table, key, scope, b, now, expires)
	return err
}

func (h *Handle) Get(table, key string) (any, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var raw []byte
	err := h.db.QueryRowContext(ctx,
		`SELECT value FROM vec_kv WHERE table_name = $1 AND key = $2 AND (expires_at IS NULL OR expires_at > $3)`,
		table, key, time.Now().Unix()).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, true, err
	}
	return v, true, nil
}

func (h *Handle) Delete(table, key string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := h.db.ExecContext(ctx,
		`DELETE FROM vec_kv WHERE table_name = $1 AND key = $2`, table, key)
	return err
}

func (h *Handle) Query(table string, q memory.Query) (memory.Iterator, error) {
	if q.Kind != "vector" {
		return nil, fmt.Errorf("pgvector: only vector queries are supported")
	}
	if len(q.Vector) == 0 {
		return nil, fmt.Errorf("pgvector: vector query requires a query vector")
	}
	k := q.K
	if k <= 0 {
		k = 10
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	now := time.Now().Unix()
	var rows *sql.Rows
	var err error
	if len(q.Scopes) > 0 {
		rows, err = h.db.QueryContext(ctx,
			`SELECT key, value FROM vec_kv
			 WHERE table_name = $1 AND embedding IS NOT NULL
			   AND (expires_at IS NULL OR expires_at > $4)
			   AND scope = ANY($5)
			 ORDER BY embedding <=> $2::vector
			 LIMIT $3`,
			table, pgvector.NewVector(q.Vector), k, now, q.Scopes)
	} else {
		rows, err = h.db.QueryContext(ctx,
			`SELECT key, value FROM vec_kv
			 WHERE table_name = $1 AND embedding IS NOT NULL
			   AND (expires_at IS NULL OR expires_at > $4)
			 ORDER BY embedding <=> $2::vector
			 LIMIT $3`,
			table, pgvector.NewVector(q.Vector), k, now)
	}
	if err != nil {
		return nil, err
	}
	// Drained here, while ctx is alive: the rows are bound to it and would be
	// closed by the deferred cancel before the caller could read them.
	recs, err := memory.DrainRows(rows, scanKV)
	if err != nil {
		return nil, err
	}
	return memory.NewSliceIterator(recs), nil
}

// scanKV reads the (key, JSON value) column pair both PostgreSQL drivers store.
func scanKV(rows *sql.Rows) (memory.Record, error) {
	var key, raw string
	if err := rows.Scan(&key, &raw); err != nil {
		return memory.Record{}, err
	}
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return memory.Record{}, err
	}
	return memory.Record{Key: key, Value: v}, nil
}

func (h *Handle) GC(table string, window int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	now := time.Now().Unix()
	if _, err := h.db.ExecContext(ctx,
		`DELETE FROM vec_kv WHERE table_name = $1 AND expires_at IS NOT NULL AND expires_at <= $2`,
		table, now); err != nil {
		return err
	}
	if window <= 0 {
		return nil
	}
	_, err := h.db.ExecContext(ctx,
		`DELETE FROM vec_kv
		 WHERE table_name = $1 AND key IN (
		   SELECT key FROM (
		     SELECT key,
		            ROW_NUMBER() OVER (PARTITION BY scope ORDER BY updated_at DESC, key DESC) AS rn
		     FROM vec_kv
		     WHERE table_name = $1
		   ) ranked
		   WHERE rn > $2
		 )`, table, window)
	return err
}
func (h *Handle) Close() error { return h.db.Close() }
