// Package redis implements the redis memory backend provider.
// It provides kv, prefix_scan, and ttl features via a Redis server or Redis
// Sentinel cluster.
package redis

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/sandclave/sandclave/internal/core/memory"
)

// Provider implements memory.BackendProvider for "redis".
type Provider struct{}

func (Provider) Name() string { return "redis" }

func (Provider) Features() []string {
	return []string{"kv", "prefix_scan", "ttl"}
}

func (Provider) Open(config map[string]any) (memory.BackendHandle, error) {
	client, err := OpenClient(config, false)
	if err != nil {
		return nil, fmt.Errorf("redis: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("redis: ping: %w", err)
	}
	return &Handle{client: client}, nil
}

// OpenClient constructs a single-node or Sentinel-backed UniversalClient from a
// memory backend config map. When pinRESP2 is true, Protocol=2 is forced so
// RediSearch replies keep the flat RESP2 format.
func OpenClient(config map[string]any, pinRESP2 bool) (redis.UniversalClient, error) {
	rawURL, _ := config["url"].(string)
	rawURL = strings.TrimSpace(rawURL)

	master, _ := config["sentinel_master"].(string)
	master = strings.TrimSpace(master)
	addrs := parseAddrs(config["sentinel_addrs"])

	if rawURL != "" && (strings.HasPrefix(strings.ToLower(rawURL), "redis-sentinel://") || strings.HasPrefix(strings.ToLower(rawURL), "rediss-sentinel://")) {
		fo, err := parseSentinelURL(rawURL, config, pinRESP2)
		if err != nil {
			return nil, err
		}
		return redis.NewFailoverClient(fo), nil
	}

	if master != "" || len(addrs) > 0 {
		if master == "" {
			return nil, fmt.Errorf("sentinel_master is required when sentinel_addrs is set")
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("sentinel_addrs is required when sentinel_master is set")
		}
		fo := buildFailoverOptions(master, addrs, config, pinRESP2)
		return redis.NewFailoverClient(fo), nil
	}

	if rawURL == "" {
		return nil, fmt.Errorf("url is required")
	}
	opts, err := ParseStandardURL(rawURL, pinRESP2)
	if err != nil {
		return nil, err
	}
	applyExtraStandardOptions(opts, config)
	return redis.NewClient(opts), nil
}

// ParseStandardURL parses a standard redis:// or rediss:// URL, optionally
// pinning RESP2.
func ParseStandardURL(rawURL string, pinRESP2 bool) (*redis.Options, error) {
	opts, err := redis.ParseURL(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse url: %w", err)
	}
	if pinRESP2 {
		opts.Protocol = 2
	}
	return opts, nil
}

func parseSentinelURL(rawURL string, config map[string]any, pinRESP2 bool) (*redis.FailoverOptions, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse sentinel url: %w", err)
	}
	master := strings.TrimSpace(u.Query().Get("master"))
	if master == "" {
		master, _ = config["sentinel_master"].(string)
		master = strings.TrimSpace(master)
	}
	if master == "" {
		return nil, fmt.Errorf("sentinel url requires ?master=<name> or sentinel_master")
	}
	var addrs []string
	for _, part := range strings.Split(u.Host, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			addrs = append(addrs, part)
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("sentinel url requires at least one host:port")
	}
	fo := buildFailoverOptions(master, addrs, config, pinRESP2)
	if u.User != nil {
		if un := u.User.Username(); un != "" && fo.Username == "" {
			fo.Username = un
		}
		if pw, ok := u.User.Password(); ok && fo.Password == "" {
			fo.Password = pw
		}
	}
	if pathDB := strings.TrimPrefix(u.Path, "/"); pathDB != "" {
		n, err := strconv.Atoi(pathDB)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid sentinel db %q", pathDB)
		}
		fo.DB = n
	}
	if strings.EqualFold(u.Scheme, "rediss-sentinel") && fo.TLSConfig == nil {
		fo.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return fo, nil
}

func buildFailoverOptions(master string, addrs []string, config map[string]any, pinRESP2 bool) *redis.FailoverOptions {
	fo := &redis.FailoverOptions{
		MasterName:    master,
		SentinelAddrs: addrs,
	}
	if v, _ := config["username"].(string); v != "" {
		fo.Username = v
	}
	if v, _ := config["password"].(string); v != "" {
		fo.Password = v
	}
	if v, _ := config["sentinel_username"].(string); v != "" {
		fo.SentinelUsername = v
	}
	if v, _ := config["sentinel_password"].(string); v != "" {
		fo.SentinelPassword = v
	}
	if db, ok := intConfig(config, "db"); ok && db >= 0 {
		fo.DB = db
	}
	if useTLS, _ := config["tls"].(bool); useTLS {
		fo.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if pinRESP2 {
		fo.Protocol = 2
	}
	return fo
}

func applyExtraStandardOptions(opts *redis.Options, config map[string]any) {
	if opts == nil || config == nil {
		return
	}
	if v, _ := config["username"].(string); v != "" && opts.Username == "" {
		opts.Username = v
	}
	if v, _ := config["password"].(string); v != "" && opts.Password == "" {
		opts.Password = v
	}
	if db, ok := intConfig(config, "db"); ok && db >= 0 {
		opts.DB = db
	}
	if useTLS, _ := config["tls"].(bool); useTLS && opts.TLSConfig == nil {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
}

func parseAddrs(raw any) []string {
	switch v := raw.(type) {
	case []string:
		var out []string
		for _, s := range v {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					out = append(out, s)
				}
			}
		}
		return out
	case string:
		var out []string
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func intConfig(config map[string]any, key string) (int, bool) {
	switch v := config[key].(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	default:
		return 0, false
	}
}

type Handle struct {
	client redis.UniversalClient
}

func (h *Handle) Put(table, key string, value any, opts memory.PutOpts) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	fullKey := h.fullKey(table, key)
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	pipe := h.client.Pipeline()
	if opts.TTL > 0 {
		pipe.Set(ctx, fullKey, b, opts.TTL)
	} else {
		pipe.Set(ctx, fullKey, b, 0)
	}
	if table != "" {
		pipe.ZAdd(ctx, windowIndexKey(table), redis.Z{
			Score:  float64(time.Now().UnixNano()),
			Member: key,
		})
	}
	_, err = pipe.Exec(ctx)
	return err
}

func (h *Handle) Get(table, key string) (any, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	fullKey := h.fullKey(table, key)
	raw, err := h.client.Get(ctx, fullKey).Bytes()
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
		return h.queryPrefix(table, q.Prefix, q.Scopes, q.K)
	case "all":
		return h.queryAll(table, q.Scopes, q.K)
	default:
		return nil, fmt.Errorf("redis: unsupported query kind %q", q.Kind)
	}
}

func (h *Handle) queryPrefix(table, prefix string, scopes []string, limit int) (memory.Iterator, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var allowScope map[string]bool
	if len(scopes) > 0 {
		allowScope = make(map[string]bool, len(scopes))
		for _, s := range scopes {
			allowScope[s] = true
		}
	}
	var vals []string
	if table != "" {
		members, err := h.client.ZRevRange(ctx, windowIndexKey(table), 0, -1).Result()
		if err != nil {
			return nil, err
		}
		for _, k := range members {
			if prefix != "" && !strings.HasPrefix(k, prefix) {
				continue
			}
			if allowScope != nil && !allowScope[memory.ScopeOfKey(k)] {
				continue
			}
			vals = append(vals, k)
		}
		if len(members) > 0 {
			return &sliceIter{keys: vals, handle: h, table: table, limit: limit}, nil
		}
	}
	literal := h.fullKey(table, prefix)
	pattern := strings.NewReplacer("\\", "\\\\", "*", "\\*", "?", "\\?", "[", "\\[", "]", "\\]").Replace(literal) + "*"
	seen := map[string]bool{}
	it := h.client.Scan(ctx, 0, pattern, 256).Iterator()
	for it.Next(ctx) {
		k := it.Val()
		if table == "" && strings.HasPrefix(k, "_af_win:") {
			continue
		}
		if strings.HasPrefix(k, literal) && !seen[k] {
			seen[k] = true
			logical := strings.TrimPrefix(k, h.fullKey(table, ""))
			if allowScope != nil && !allowScope[memory.ScopeOfKey(logical)] {
				continue
			}
			vals = append(vals, logical)
		}
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	return &sliceIter{keys: vals, handle: h, table: table, limit: limit}, nil
}

func (h *Handle) queryAll(table string, scopes []string, limit int) (memory.Iterator, error) {
	return h.queryPrefix(table, "", scopes, limit)
}

// GC prunes stale entries from the companion recency index (keys already expired
// via Redis TTL) and trims excess entries beyond the newest `window` keys.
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

func (h *Handle) fullKey(table, key string) string {
	if table == "" {
		return key
	}
	return table + ":" + key
}

// windowIndexKey sits outside "<table>:*" so prefix/all scans never match it.
func windowIndexKey(table string) string {
	return "_af_win:" + table
}
