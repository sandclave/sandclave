package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseTrustedProxiesAndValidation(t *testing.T) {
	g := Gateway{TrustedProxies: []string{"127.0.0.1", "10.0.0.0/8", "fd00::/8"}}
	got, err := g.ParseTrustedProxies()
	if err != nil {
		t.Fatalf("ParseTrustedProxies failed: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d prefixes, want 3", len(got))
	}
	if got[0].String() != "127.0.0.1/32" {
		t.Fatalf("got[0] = %s, want 127.0.0.1/32", got[0].String())
	}

	if _, err := (Gateway{TrustedProxies: []string{"not-an-ip"}}).ParseTrustedProxies(); err == nil {
		t.Fatal("expected error for invalid trusted proxy")
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sandclave.yaml")
	if err := os.WriteFile(cfgPath, []byte("version: \"1\"\ngateway:\n  trusted_proxies:\n    - bad-cidr/99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(cfgPath); err == nil {
		t.Fatal("expected Load to reject invalid gateway.trusted_proxies")
	}
}
