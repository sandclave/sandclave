package redis

import (
	"strings"
	"testing"

	goredis "github.com/redis/go-redis/v9"
)

func TestOpenClientValidationAndSentinel(t *testing.T) {
	if _, err := OpenClient(map[string]any{}, false); err == nil || !strings.Contains(err.Error(), "url is required") {
		t.Fatalf("expected url is required error, got %v", err)
	}
	if _, err := OpenClient(map[string]any{"sentinel_master": "mymaster"}, false); err == nil || !strings.Contains(err.Error(), "sentinel_addrs is required") {
		t.Fatalf("expected sentinel_addrs error, got %v", err)
	}
	if _, err := OpenClient(map[string]any{"sentinel_addrs": []any{"127.0.0.1:26379"}}, false); err == nil || !strings.Contains(err.Error(), "sentinel_master is required") {
		t.Fatalf("expected sentinel_master error, got %v", err)
	}

	c, err := OpenClient(map[string]any{
		"sentinel_master":   "mymaster",
		"sentinel_addrs":    []any{"10.0.0.1:26379", "10.0.0.2:26379"},
		"sentinel_password": "spw",
		"password":          "pw",
		"db":                2,
	}, true)
	if err != nil {
		t.Fatalf("sentinel explicit config: %v", err)
	}
	defer c.Close()

	fc, ok := c.(*goredis.Client)
	if !ok {
		t.Fatalf("expected *redis.Client failover client, got %T", c)
	}
	if fc.Options().Protocol != 2 {
		t.Fatalf("Protocol = %d; want 2", fc.Options().Protocol)
	}
	if fc.Options().DB != 2 {
		t.Fatalf("DB = %d; want 2", fc.Options().DB)
	}

	fo, err := parseSentinelURL("redis-sentinel://:secret@10.0.0.1:26379,10.0.0.2:26379/3?master=az-master", nil, true)
	if err != nil {
		t.Fatalf("parseSentinelURL: %v", err)
	}
	if fo.MasterName != "az-master" || len(fo.SentinelAddrs) != 2 || fo.DB != 3 || fo.Password != "secret" || fo.Protocol != 2 {
		t.Fatalf("unexpected FailoverOptions: %+v", fo)
	}
}
