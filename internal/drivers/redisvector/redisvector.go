// Package redisvector implements the redisvector vector backend
// provider. It provides the kv, prefix_scan, ttl, and vector features over a
// Redis server (or Sentinel cluster) with the RediSearch module (Redis Stack).
//
// Layout: one hash per record at "<table>:<key>" — the same key convention
// redis uses — with fields value (JSON), scope (TAG), updated_at, and
// embedding (a little-endian float32 blob) when one was supplied. One
// RediSearch index per table, created lazily on first use.
package redisvector

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sandclave/sandclave/internal/core/memory"
	redisdriver "github.com/sandclave/sandclave/internal/drivers/redis"

	"github.com/redis/go-redis/v9"
)

// Provider implements memory.BackendProvider for "redisvector".
type Provider struct{}

func (Provider) Name() string { return "redisvector" }

func (Provider) Features() []string {
	// The value is stored next to the vector, so the kv features come free.
	return []string{"kv", "prefix_scan", "ttl", "vector"}
}

// defaultDim matches the embedding size of OpenAI's text-embedding-ada-002
// family, as pgvector does; most self-hosted models are smaller.
const defaultDim = 1536

const legacyScopeTag = "__legacy__"

func (Provider) Open(config map[string]any) (memory.BackendHandle, error) {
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
		return nil, fmt.Errorf("redisvector: dim must be positive, got %d", dim)
	}
	client, err := redisdriver.OpenClient(config, true)
	if err != nil {
		return nil, fmt.Errorf("redisvector: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("redisvector: ping: %w", err)
	}
	return &Handle{client: client, dim: dim, indexed: map[string]bool{}}, nil
}

// parseOptions builds the client options, pinning RESP2.
func parseOptions(url string) (*redis.Options, error) {
	opts, err := redisdriver.ParseStandardURL(url, true)
	if err != nil {
		return nil, fmt.Errorf("redisvector: %w", err)
	}
	return opts, nil
}

// Handle is an opened Redis (RediSearch) backend.
type Handle struct {
	client redis.UniversalClient
	dim    int

	// mu guards indexed, which records the tables whose RediSearch index has
	// been created so a Put does not reissue FT.CREATE on every write.
	mu      sync.Mutex
	indexed map[string]bool
}

// SupportsScopePreFilter reports that vector queries pre-filter Query.Scopes
// inside RediSearch before applying top-K.
func (h *Handle) SupportsScopePreFilter() bool { return true }

func (h *Handle) Put(table, key string, value any, opts memory.PutOpts) error {
	if len(opts.Vector) > 0 && len(opts.Vector) != h.dim {
		return fmt.Errorf("redisvector: embedding has %d dimensions, backend configured for %d (set dim in the backend config to match the embedding model)", len(opts.Vector), h.dim)
	}
	b, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("marshal value: %w", err)
	}
	if len(opts.Vector) > 0 {
		if err := h.ensureIndex(table); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	fullKey := h.fullKey(table, key)
	scopeVal := scopeTagValue(memory.ScopeOfKey(key))
	nowNano := time.Now().UnixNano()
	// HSET without the embedding field leaves any stored embedding alone, so
	// a value written with no vector keeps the one a previous Put stored —
	// the same behaviour pgvector gets from an ON CONFLICT update.
	args := []any{"HSET", fullKey, "value", b, "scope", scopeVal, "updated_at", nowNano / int64(time.Second)}
	if len(opts.Vector) > 0 {
		args = append(args, "embedding", encodeVector(opts.Vector))
	}
	pipe := h.client.Pipeline()
	pipe.Do(ctx, args...)
	if opts.TTL > 0 {
		pipe.Expire(ctx, fullKey, opts.TTL)
	} else {
		pipe.Persist(ctx, fullKey)
	}
	if table != "" {
		pipe.ZAdd(ctx, windowIndexKey(table), redis.Z{
			Score:  float64(nowNano),
			Member: key,
		})
	}
	_, err = pipe.Exec(ctx)
	return err
}

func (h *Handle) Get(table, key string) (any, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw, err := h.client.HGet(ctx, h.fullKey(table, key), "value").Bytes()
	if err == redis.Nil {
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
	pipe := h.client.Pipeline()
	pipe.Del(ctx, h.fullKey(table, key))
	if table != "" {
		pipe.ZRem(ctx, windowIndexKey(table), key)
	}
	_, err := pipe.Exec(ctx)
	return err
}

func (h *Handle) Query(table string, q memory.Query) (memory.Iterator, error) {
	switch q.Kind {
	case "prefix":
		return h.queryScan(table, q.Prefix, q.Scopes, q.K)
	case "all":
		return h.queryScan(table, "", q.Scopes, q.K)
	case "vector":
		return h.queryVector(table, q)
	default:
		return nil, fmt.Errorf("redisvector: unsupported query kind %q", q.Kind)
	}
}

var globEscaper = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`, `]`, `\]`)

func (h *Handle) queryScan(table, prefix string, scopes []string, limit int) (memory.Iterator, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var allowScope map[string]bool
	if len(scopes) > 0 {
		allowScope = make(map[string]bool, len(scopes))
		for _, s := range scopes {
			allowScope[s] = true
		}
	}
	if table != "" {
		members, err := h.client.ZRevRange(ctx, windowIndexKey(table), 0, -1).Result()
		if err != nil {
			return nil, err
		}
		if len(members) > 0 {
			var keys []string
			for _, k := range members {
				if prefix != "" && !strings.HasPrefix(k, prefix) {
					continue
				}
				if allowScope != nil && !allowScope[memory.ScopeOfKey(k)] {
					continue
				}
				keys = append(keys, h.fullKey(table, k))
			}
			return &keyIter{keys: keys, table: table, handle: h, limit: limit}, nil
		}
	}
	pattern := h.fullKey(table, globEscaper.Replace(prefix)) + "*"
	seen := map[string]bool{}
	var keys []string
	var cursor uint64
	for {
		batch, next, err := h.client.Scan(ctx, cursor, pattern, 256).Result()
		if err != nil {
			return nil, err
		}
		for _, k := range batch {
			if table == "" && (strings.HasPrefix(k, "_af_win:") || strings.HasPrefix(k, "idx:")) {
				continue
			}
			if !seen[k] {
				seen[k] = true
				logical := h.stripTable(k, table)
				if allowScope != nil && !allowScope[memory.ScopeOfKey(logical)] {
					continue
				}
				keys = append(keys, k)
			}
		}
		cursor = next
		if cursor == 0 {
			break
		}
	}
	return &keyIter{keys: keys, table: table, handle: h, limit: limit}, nil
}

func (h *Handle) queryVector(table string, q memory.Query) (memory.Iterator, error) {
	if len(q.Vector) == 0 {
		return nil, fmt.Errorf("redisvector: vector query requires a query vector")
	}
	if len(q.Vector) != h.dim {
		return nil, fmt.Errorf("redisvector: query vector has %d dimensions, backend configured for %d", len(q.Vector), h.dim)
	}
	if table == "" {
		return nil, fmt.Errorf("redisvector: vector queries need a table (the index is per table)")
	}
	if err := h.ensureIndex(table); err != nil {
		return nil, err
	}
	k := q.K
	if k <= 0 {
		k = 10
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	reply, err := h.client.Do(ctx, searchArgs(indexFor(table), k, q.Vector, q.Scopes)...).Result()
	if err != nil {
		return nil, err
	}
	keys, err := searchKeys(reply)
	if err != nil {
		return nil, err
	}
	// NOCONTENT keeps the reply a flat key list, so the values are fetched
	// here rather than parsed out of interleaved field arrays.
	pipe := h.client.Pipeline()
	vals := make([]*redis.StringCmd, len(keys))
	for i, key := range keys {
		vals[i] = pipe.HGet(ctx, key, "value")
	}
	if _, err := pipe.Exec(ctx); err != nil && err != redis.Nil {
		return nil, err
	}
	recs := make([]memory.Record, 0, len(keys))
	for i, key := range keys {
		raw, err := vals[i].Bytes()
		if err == redis.Nil {
			continue // expired between the search and the fetch
		}
		if err != nil {
			return nil, err
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, err
		}
		recs = append(recs, memory.Record{Key: h.stripTable(key, table), Value: v})
	}
	return &sliceIter{recs: recs}, nil
}

// GC prunes stale entries from the companion recency index (expired via TTL)
// and deletes records past the newest `window` entries for `table`.
func (h *Handle) GC(table string, window int) error {
	if table == "" || window <= 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	zkey := windowIndexKey(table)
	members, err := h.client.ZRevRange(ctx, zkey, 0, -1).Result()
	if err != nil || len(members) == 0 {
		return err
	}
	pipe := h.client.Pipeline()
	existsCmds := make([]*redis.IntCmd, len(members))
	for i, k := range members {
		existsCmds[i] = pipe.Exists(ctx, h.fullKey(table, k))
	}
	if _, err := pipe.Exec(ctx); err != nil && err != redis.Nil {
		return err
	}
	seenByScope := map[string]int{}
	var evict []string
	var dead []any
	for i, k := range members {
		if existsCmds[i].Val() > 0 {
			sc := memory.ScopeOfKey(k)
			seenByScope[sc]++
			if seenByScope[sc] > window {
				evict = append(evict, k)
			}
		} else {
			dead = append(dead, k)
		}
	}
	if len(evict) > 0 {
		delKeys := make([]string, len(evict))
		for i, k := range evict {
			delKeys[i] = h.fullKey(table, k)
			dead = append(dead, k)
		}
		if err := h.client.Del(ctx, delKeys...).Err(); err != nil {
			return err
		}
	}
	if len(dead) > 0 {
		return h.client.ZRem(ctx, zkey, dead...).Err()
	}
	return nil
}

func (h *Handle) Close() error { return h.client.Close() }

// ensureIndex creates the table's RediSearch index once, and ensures an older
// pre-existing index gains the scope TAG field.
func (h *Handle) ensureIndex(table string) error {
	if table == "" {
		return fmt.Errorf("redisvector: a table is required")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.indexed[table] {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	idx := indexFor(table)
	err := h.client.Do(ctx, indexArgs(idx, h.fullKey(table, ""), h.dim)...).Err()
	if err != nil {
		if !isIndexExists(err) {
			return fmt.Errorf("redisvector: create index for table %q (needs the RediSearch module, e.g. Redis Stack): %w", table, err)
		}
		alterErr := h.client.Do(ctx, "FT.ALTER", idx, "SCHEMA", "ADD", "scope", "TAG", "SEPARATOR", "\x1f").Err()
		if alterErr != nil && !isDuplicateField(alterErr) {
			return fmt.Errorf("redisvector: alter index for table %q: %w", table, alterErr)
		}
	}
	h.indexed[table] = true
	return nil
}

func isIndexExists(err error) bool {
	return err != nil && strings.Contains(err.Error(), "Index already exists")
}

func isDuplicateField(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "duplicate") || strings.Contains(msg, "already exists")
}

// indexArgs is the FT.CREATE command for one table. Kept pure so the exact
// shape can be asserted in a test without a server.
func indexArgs(index, prefix string, dim int) []any {
	return []any{
		"FT.CREATE", index,
		"ON", "HASH",
		"PREFIX", 1, prefix,
		"SCHEMA",
		"value", "TEXT",
		"scope", "TAG", "SEPARATOR", "\x1f",
		"embedding", "VECTOR", "HNSW", 6,
		"TYPE", "FLOAT32",
		"DIM", dim,
		"DISTANCE_METRIC", "COSINE",
	}
}

// searchArgs is the k-NN query for one table. NOCONTENT returns document keys
// only, which keeps the reply a flat list.
func searchArgs(index string, k int, vec []float32, scopes []string) []any {
	filter := "*"
	if len(scopes) > 0 {
		tags := make([]string, 0, len(scopes))
		for _, s := range scopes {
			tags = append(tags, escapeTag(scopeTagValue(s)))
		}
		filter = "@scope:{" + strings.Join(tags, "|") + "}"
	}
	return []any{
		"FT.SEARCH", index,
		"(" + filter + ")=>[KNN " + strconv.Itoa(k) + " @embedding $vec AS score]",
		"PARAMS", 2, "vec", encodeVector(vec),
		"SORTBY", "score",
		"DIALECT", 2,
		"NOCONTENT",
	}
}

func scopeTagValue(scope string) string {
	if scope == "" {
		return legacyScopeTag
	}
	return scope
}

func escapeTag(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 4)
	for _, r := range s {
		switch r {
		case ',', '.', '<', '>', '{', '}', '[', ']', '"', '\'', ':', ';',
			'!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '-', '+', '=', '~', '|', '/', '\\', ' ':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// searchKeys reads the document keys out of an FT.SEARCH ... NOCONTENT reply,
// which is [total, key, key, ...] under RESP2.
func searchKeys(reply any) ([]string, error) {
	arr, ok := reply.([]any)
	if !ok {
		return nil, fmt.Errorf("redisvector: unexpected search reply %T (expected the flat RESP2 form; is the client negotiating RESP3?)", reply)
	}
	if len(arr) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(arr)-1)
	for _, e := range arr[1:] {
		switch v := e.(type) {
		case string:
			out = append(out, v)
		case []byte:
			out = append(out, string(v))
		default:
			return nil, fmt.Errorf("redisvector: unexpected search reply element %T", e)
		}
	}
	return out, nil
}

// encodeVector packs a float32 slice as the little-endian blob RediSearch
// expects for a FLOAT32 vector field.
func encodeVector(v []float32) []byte {
	b := make([]byte, 4*len(v))
	for i, f := range v {
		binary.LittleEndian.PutUint32(b[i*4:], math.Float32bits(f))
	}
	return b
}

func indexFor(table string) string { return "idx:" + table }

// windowIndexKey sits outside "<table>:*" so FT.CREATE PREFIX 1 "<table>:"
// never indexes the companion window ZSET.
func windowIndexKey(table string) string { return "_af_win:" + table }

// fullKey is redis's key convention: "<table>:<key>", or the bare key
// when there is no table.
func (h *Handle) fullKey(table, key string) string {
	if table == "" {
		return key
	}
	return table + ":" + key
}

// stripTable recovers the logical key from a document id.
func (h *Handle) stripTable(fullKey, table string) string {
	prefix := table + ":"
	if len(fullKey) >= len(prefix) && fullKey[:len(prefix)] == prefix {
		return fullKey[len(prefix):]
	}
	return fullKey
}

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

func (it *sliceIter) Record() memory.Record { return it.recs[it.i-1] }
func (it *sliceIter) Err() error            { return nil }

// keyIter pulls the values behind a set of keys, one at a time, so a prefix
// scan over a large table does not hold every value in memory.
type keyIter struct {
	keys   []string
	table  string
	handle *Handle
	i      int
	limit  int
	used   int
	rec    memory.Record
	err    error
	done   bool
}

func (it *keyIter) Next() bool {
	if it.done || it.err != nil {
		return false
	}
	if it.limit > 0 && it.used >= it.limit {
		it.done = true
		return false
	}
	for it.i < len(it.keys) {
		key := it.keys[it.i]
		it.i++
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		raw, err := it.handle.client.HGet(ctx, key, "value").Bytes()
		cancel()
		if err == redis.Nil {
			continue
		}
		if err != nil {
			it.err = err
			return false
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			it.err = err
			return false
		}
		it.used++
		it.rec = memory.Record{Key: it.handle.stripTable(key, it.table), Value: v}
		return true
	}
	it.done = true
	return false
}

func (it *keyIter) Record() memory.Record { return it.rec }
func (it *keyIter) Err() error            { return it.err }
