package config

import (
	"net/netip"
	"strings"
	"testing"
)

func TestLoadUnifiedNetConfigAndStrictYAML(t *testing.T) {
	const base = `
version: "1"
models:
  default:
    provider: openai
    model: m
    api_key: k
gateway:
  listen: ":0"
net:
  default: allow_public
  deny_cidrs: ["169.254.169.254/32"]
  deny_hosts: ["*.internal"]
  allow_ports: [80, 443]
  channels:
    sandbox:
      allow_ports: [443]
      max_total_bytes: "64MiB"
profiles:
  net:
    github_only:
      default: deny
      allow_hosts: ["api.github.com", "*.githubusercontent.com"]
      allow_ports: [443]
`
	const bot = `
name: bot
loop: plugin:per_chat
net: github_only
`
	const reader = `
name: reader
loop: plugin:per_chat
net:
  allow_hosts: ["docs.example.com"]
  allow_private: true
`
	dir := writeDir(t, map[string]string{
		"system.yaml":          base,
		"profiles/bot.yaml":    bot,
		"profiles/reader.yaml": reader,
	})
	cfg, err := LoadDir(dir, discardLog())
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}

	botHTTP, err := cfg.ResolveAgentNetPolicy(cfg.Agents["bot"].Net, "http")
	if err != nil {
		t.Fatalf("ResolveAgentNetPolicy bot/http: %v", err)
	}
	if err := botHTTP.CheckHostPort("api.github.com", 443); err != nil {
		t.Fatalf("bot should reach api.github.com:443: %v", err)
	}
	if err := botHTTP.CheckHostPort("example.com", 443); err == nil {
		t.Fatal("bot should not reach example.com under github_only profile")
	}
	if err := botHTTP.Check(netip.MustParseAddr("169.254.169.254")); err == nil {
		t.Fatal("metadata IP must stay blocked")
	}

	// Reader tries allow_private: true when global net has allow_private unset (false).
	// Narrowing must NOT allow escalation above global policy.
	readerHTTP, err := cfg.ResolveAgentNetPolicy(cfg.Agents["reader"].Net, "http")
	if err != nil {
		t.Fatalf("ResolveAgentNetPolicy reader/http: %v", err)
	}
	if readerHTTP.AllowPrivate {
		t.Fatal("agent inline net.allow_private: true must not widen global allow_private: false")
	}

	// Sandbox channel narrows ports to 443 and max_total_bytes to 64 MiB.
	readerSBX, err := cfg.ResolveAgentNetPolicy(cfg.Agents["reader"].Net, "sandbox")
	if err != nil {
		t.Fatalf("ResolveAgentNetPolicy reader/sandbox: %v", err)
	}
	if err := readerSBX.CheckHostPort("docs.example.com", 80); err == nil {
		t.Fatal("sandbox channel allow_ports=[443] must block port 80")
	}
	if readerSBX.MaxTotalBytes != 64<<20 {
		t.Fatalf("MaxTotalBytes = %d, want %d", readerSBX.MaxTotalBytes, 64<<20)
	}

	// Unknown key under net: fails KnownFields.
	badKeyDir := writeDir(t, map[string]string{
		"system.yaml":       base + "  bogus_field: 1\n",
		"profiles/bot.yaml": "name: bot\nloop: plugin:per_chat\n",
	})
	if _, err := LoadDir(badKeyDir, discardLog()); err == nil {
		t.Fatal("expected strict YAML failure on unknown net field")
	}

	// Unknown net profile on agent fails validation.
	badRefDir := writeDir(t, map[string]string{
		"system.yaml":       base,
		"profiles/bot.yaml": "name: bot\nloop: plugin:per_chat\nnet: nonexistent\n",
	})
	if _, err := LoadDir(badRefDir, discardLog()); err == nil || !strings.Contains(err.Error(), "unknown net profile") {
		t.Fatalf("expected unknown net profile error, got %v", err)
	}

	// Invalid CIDR fails validation.
	badCIDRDir := writeDir(t, map[string]string{
		"system.yaml":       strings.ReplaceAll(base, "169.254.169.254/32", "not-a-cidr"),
		"profiles/bot.yaml": "name: bot\nloop: plugin:per_chat\n",
	})
	if _, err := LoadDir(badCIDRDir, discardLog()); err == nil {
		t.Fatal("expected invalid CIDR error")
	}
}
