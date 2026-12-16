package config

import (
	"context"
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

func TestNetEgressInheritanceOptOutAndHostedMode(t *testing.T) {
	baseSys := `
net:
  default: allow_public
  egress:
    interface: eth1
    local_addr: 10.0.0.10
    proxy: http://user:pass@10.0.0.2:3128
    bypass_hosts: [internal.local]
  channels:
    http:
      egress: direct
    browser:
      egress:
        proxy: socks5://10.0.0.3:1080
profiles:
  net:
    direct_net:
      egress: direct
tools:
  http:
    - name: direct_tool
      method: GET
      url: https://api.example.com/v1
      egress: direct
search:
  engines:
    github:
      egress: direct
mcp:
  servers:
    remote_mcp:
      url: https://mcp.example.com/sse
      egress:
        proxy: http://10.0.0.9:8080
`
	dir := writeDir(t, map[string]string{
		"system.yaml": baseSys,
		"profiles/bot.yaml": `
name: bot
loop: plugin:per_chat
net:
  egress: direct
`,
		"profiles/inherit_bot.yaml": `
name: inherit_bot
loop: plugin:per_chat
`,
	})
	cfg, err := LoadDir(dir, discardLog())
	if err != nil {
		t.Fatalf("LoadDir self_hosted egress: %v", err)
	}
	basePol, err := cfg.BaseNetPolicy()
	if err != nil {
		t.Fatalf("BaseNetPolicy: %v", err)
	}
	if basePol.Egress.Interface != "eth1" || basePol.Egress.ProxyURL != "http://user:pass@10.0.0.2:3128" {
		t.Fatalf("unexpected BaseNetPolicy egress: %+v", basePol.Egress)
	}

	httpPol, err := cfg.ChannelNetPolicy("http")
	if err != nil || !httpPol.Egress.IsZero() || !httpPol.EgressDirect {
		t.Fatalf("http channel opt-out failed: pol=%+v err=%v", httpPol.Egress, err)
	}
	browserPol, err := cfg.ChannelNetPolicy("browser")
	if err != nil || browserPol.Egress.ProxyURL != "socks5://10.0.0.3:1080" || browserPol.EgressDirect {
		t.Fatalf("browser channel override failed: pol=%+v err=%v", browserPol.Egress, err)
	}
	sbxPol, err := cfg.ResolveAgentNetPolicy(cfg.Agents["inherit_bot"].Net, "sandbox")
	if err != nil || sbxPol.Egress.ProxyURL != "http://user:pass@10.0.0.2:3128" {
		t.Fatalf("inherit_bot should inherit root egress on sandbox: pol=%+v err=%v", sbxPol.Egress, err)
	}
	botSBX, err := cfg.ResolveAgentNetPolicy(cfg.Agents["bot"].Net, "sandbox")
	if err != nil || !botSBX.Egress.IsZero() || !botSBX.EgressDirect {
		t.Fatalf("bot opt-out failed: pol=%+v err=%v", botSBX.Egress, err)
	}
	toolPol, err := cfg.ResolveToolEgressPolicy(basePol, cfg.Tools.HTTP[0].Egress, "tools.http.direct_tool")
	if err != nil || !toolPol.Egress.IsZero() || !toolPol.EgressDirect {
		t.Fatalf("tool opt-out failed: pol=%+v err=%v", toolPol.Egress, err)
	}
	searchPol, err := cfg.ResolveToolEgressPolicy(basePol, cfg.Search.Engines["github"].Egress, "search.engines.github")
	if err != nil || !searchPol.Egress.IsZero() || !searchPol.EgressDirect {
		t.Fatalf("search opt-out failed: pol=%+v err=%v", searchPol.Egress, err)
	}
	mcpPol, err := cfg.ResolveToolEgressPolicy(basePol, cfg.MCP.Servers["remote_mcp"].Egress, "mcp.servers.remote_mcp")
	if err != nil || mcpPol.Egress.ProxyURL != "http://10.0.0.9:8080" {
		t.Fatalf("mcp override failed: pol=%+v err=%v", mcpPol.Egress, err)
	}

	// Unknown field under egress fails strict parsing.
	badEgressField := writeDir(t, map[string]string{
		"system.yaml":       "net:\n  egress:\n    bogus: 1\n",
		"profiles/bot.yaml": "name: bot\nloop: plugin:per_chat\n",
	})
	if _, err := LoadDir(badEgressField, discardLog()); err == nil {
		t.Fatal("expected unknown egress field error")
	}

	// allow_opt_out: false rejects child opt-out.
	noOptOut := writeDir(t, map[string]string{
		"system.yaml":       "net:\n  egress:\n    proxy: http://10.0.0.2:3128\n    allow_opt_out: false\n  channels:\n    http:\n      egress: direct\n",
		"profiles/bot.yaml": "name: bot\nloop: plugin:per_chat\n",
	})
	if _, err := LoadDir(noOptOut, discardLog()); err == nil || !strings.Contains(err.Error(), "opt-out") {
		t.Fatalf("expected opt-out disabled error, got %v", err)
	}

	// hosted mode defaults allow_opt_out to false.
	hostedOptOut := writeDir(t, map[string]string{
		"system.yaml":       "runtime:\n  mode: hosted\nnet:\n  egress:\n    proxy: http://10.0.0.2:3128\n  channels:\n    http:\n      egress: direct\n",
		"profiles/bot.yaml": "name: bot\nloop: plugin:per_chat\n",
	})
	if _, err := LoadDir(hostedOptOut, discardLog()); err == nil || !strings.Contains(err.Error(), "opt-out") {
		t.Fatalf("expected hosted mode opt-out disabled error, got %v", err)
	}

	// allow_opt_out is rejected on non-root.
	nonRootOptOut := writeDir(t, map[string]string{
		"system.yaml":       "net:\n  channels:\n    http:\n      egress:\n        allow_opt_out: true\n",
		"profiles/bot.yaml": "name: bot\nloop: plugin:per_chat\n",
	})
	if _, err := LoadDir(nonRootOptOut, discardLog()); err == nil || !strings.Contains(err.Error(), "top-level") {
		t.Fatalf("expected allow_opt_out non-root error, got %v", err)
	}

	// Deferred ${VAR} proxy secret passes LoadDir and resolves via ResolveEgressSecrets.
	t.Setenv("TEST_EGRESS_PROXY", "http://alice:pw@10.0.0.5:3128")
	secDir := writeDir(t, map[string]string{
		"system.yaml":       "net:\n  egress:\n    proxy: ${TEST_EGRESS_PROXY}\n",
		"profiles/bot.yaml": "name: bot\nloop: plugin:per_chat\n",
	})
	secCfg, err := LoadDir(secDir, discardLog())
	if err != nil {
		t.Fatalf("LoadDir with deferred proxy secret: %v", err)
	}
	if secCfg.Net.Egress.Proxy != "${TEST_EGRESS_PROXY}" {
		t.Fatalf("expected raw ${TEST_EGRESS_PROXY} before ResolveEgressSecrets, got %q", secCfg.Net.Egress.Proxy)
	}
	if err := secCfg.ResolveEgressSecrets(context.Background(), &Resolver{}); err != nil {
		t.Fatalf("ResolveEgressSecrets: %v", err)
	}
	if secCfg.Net.Egress.Proxy != "http://alice:pw@10.0.0.5:3128" {
		t.Fatalf("resolved proxy = %q", secCfg.Net.Egress.Proxy)
	}
}

func TestProfilesEgressAndCellResolution(t *testing.T) {
	t.Setenv("PROXY_PRO_PASS", "pro_pw")
	dir := writeDir(t, map[string]string{
		"system.yaml": `
runtime:
  mode: hosted
  credentials:
    enabled: true
  cells:
    enabled: true
    default_egress_profile: free
    plan_egress_profiles:
      pro: pro
      enterprise: ""
profiles:
  egress:
    free:
      proxy: http://10.0.0.10:3128
    pro:
      proxy: http://user:${PROXY_PRO_PASS}@10.0.0.20:3128
    dedicated_acme:
      proxy: socks5://10.0.0.30:1080
    direct_pool: direct
net:
  default: allow_public
  egress:
    proxy: http://10.0.0.99:3128
`,
		"profiles/bot.yaml": "name: bot\nloop: plugin:per_chat\n",
	})
	cfg, err := LoadDir(dir, discardLog())
	if err != nil {
		t.Fatalf("LoadDir profiles.egress: %v", err)
	}
	if err := cfg.ResolveEgressSecrets(context.Background(), &Resolver{}); err != nil {
		t.Fatalf("ResolveEgressSecrets: %v", err)
	}
	base, err := cfg.BaseNetPolicy()
	if err != nil {
		t.Fatal(err)
	}

	// Default plan ("free") -> profiles.egress.free
	polFree, err := cfg.ResolveCellEgress("", "free", base)
	if err != nil || polFree.Egress.ProxyURL != "http://10.0.0.10:3128" || !polFree.EgressOverride {
		t.Fatalf("ResolveCellEgress(free) = %+v err=%v", polFree, err)
	}
	// Plan "PRO" (case-insensitive) -> profiles.egress.pro with resolved secret
	polPro, err := cfg.ResolveCellEgress("", "PRO", base)
	if err != nil || polPro.Egress.ProxyURL != "http://user:pro_pw@10.0.0.20:3128" {
		t.Fatalf("ResolveCellEgress(PRO) = %+v err=%v", polPro, err)
	}
	// Explicit empty plan mapping ("enterprise: ''") clears default -> root net.egress
	polEnt, err := cfg.ResolveCellEgress("", "enterprise", base)
	if err != nil || polEnt.Egress.ProxyURL != "http://10.0.0.99:3128" || polEnt.EgressOverride {
		t.Fatalf("ResolveCellEgress(enterprise) = %+v err=%v", polEnt, err)
	}
	// Explicit cell override wins over plan
	polCell, err := cfg.ResolveCellEgress("dedicated_acme", "free", base)
	if err != nil || polCell.Egress.ProxyURL != "socks5://10.0.0.30:1080" || !polCell.EgressOverride {
		t.Fatalf("ResolveCellEgress(dedicated_acme) = %+v err=%v", polCell, err)
	}
	// Host-defined direct_pool clears proxy even in hosted mode
	polDirect, err := cfg.ResolveCellEgress("direct_pool", "free", base)
	if err != nil || !polDirect.Egress.IsZero() || !polDirect.EgressOverride || polDirect.EgressDirect {
		t.Fatalf("ResolveCellEgress(direct_pool) = %+v err=%v", polDirect, err)
	}
	// Unknown cell profile fails closed
	polUnknown, err := cfg.ResolveCellEgress("missing", "free", base)
	if err == nil || !polUnknown.DenyAll {
		t.Fatalf("expected fail-closed DenyAll for unknown profile, got %+v err=%v", polUnknown, err)
	}

	// Unknown plan_egress_profiles reference fails LoadDir
	badPlanDir := writeDir(t, map[string]string{
		"system.yaml":       "runtime:\n  cells:\n    plan_egress_profiles:\n      pro: nonexistent\n",
		"profiles/bot.yaml": "name: bot\nloop: plugin:per_chat\n",
	})
	if _, err := LoadDir(badPlanDir, discardLog()); err == nil || !strings.Contains(err.Error(), "plan_egress_profiles") {
		t.Fatalf("expected plan_egress_profiles error, got %v", err)
	}

	// allow_opt_out inside profiles.egress is rejected
	badProfDir := writeDir(t, map[string]string{
		"system.yaml":       "profiles:\n  egress:\n    p1:\n      allow_opt_out: true\n",
		"profiles/bot.yaml": "name: bot\nloop: plugin:per_chat\n",
	})
	if _, err := LoadDir(badProfDir, discardLog()); err == nil || !strings.Contains(err.Error(), "top-level") {
		t.Fatalf("expected top-level allow_opt_out error, got %v", err)
	}
}
