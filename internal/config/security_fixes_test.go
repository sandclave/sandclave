package config

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestNetEgressDNSServersRoundTripAndStrictYAML(t *testing.T) {
	raw := `
proxy: "socks5://10.0.0.2:1080"
proxy_dns: true
dns_servers:
  - "1.1.1.1"
  - "8.8.8.8:53"
`
	var ec NetEgressConfig
	if err := yaml.Unmarshal([]byte(raw), &ec); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	if ec.IsZero() || !ec.HasTransportFields() {
		t.Fatalf("expected non-zero transport egress config, got %+v", ec)
	}
	if len(ec.DNSServers) != 2 || ec.DNSServers[0] != "1.1.1.1" {
		t.Fatalf("unexpected DNSServers: %v", ec.DNSServers)
	}
	if got := ec.toNetguard(); len(got.DNSServers) != 2 {
		t.Fatalf("toNetguard dropped DNSServers: %+v", got)
	}

	bad := `dns_server: ["1.1.1.1"]`
	var ec2 NetEgressConfig
	if err := yaml.Unmarshal([]byte(bad), &ec2); err == nil {
		t.Fatal("expected unknown key dns_server to be rejected")
	}
}

func TestChannelWebhookPrefixValidationAndOverlap(t *testing.T) {
	var c CellsConfig
	if got := c.ChannelPrefix(); got != "/webhook/cell/" {
		t.Fatalf("expected default /webhook/cell/, got %q", got)
	}

	// Reserved path prefix (/admin/cell/) fails validation.
	reserved := &Config{
		Runtime: Runtime{
			Cells: CellsConfig{
				Enabled:               true,
				TelegramWebhookPrefix: "/webhook/tg/",
				ChannelWebhookPrefix:  "/admin/cell/",
			},
		},
		Gateway: Gateway{Listen: "127.0.0.1:8080"},
	}
	if err := validate("test.yaml", reserved); err == nil {
		t.Fatal("expected reserved channel_webhook_prefix /admin/cell/ to fail validation")
	}

	// Overlapping with runtime.cells.telegram_webhook_prefix fails validation.
	overlap := &Config{
		Runtime: Runtime{
			Cells: CellsConfig{
				Enabled:               true,
				TelegramWebhookPrefix: "/webhook/tg/",
				ChannelWebhookPrefix:  "/webhook/tg/sub/",
			},
		},
		Gateway: Gateway{Listen: "127.0.0.1:8080"},
	}
	if err := validate("test.yaml", overlap); err == nil {
		t.Fatal("expected overlapping channel_webhook_prefix to fail validation")
	}

	// Overlapping with a static gateway channel path fails validation.
	chOverlap := &Config{
		Runtime: Runtime{
			Cells: CellsConfig{
				Enabled:               true,
				TelegramWebhookPrefix: "/webhook/tg/",
				ChannelWebhookPrefix:  "/webhook/cell/",
			},
		},
		Gateway: Gateway{
			Listen: "127.0.0.1:8080",
			Channels: []Channel{
				{Name: "hook", Type: "webhook", Agent: "a", Path: "/webhook/cell/custom/", Token: "tok"},
			},
		},
		Agents: map[string]Agent{"a": {Model: "m"}},
		Models: map[string]Model{"m": {Provider: "openai", Model: "gpt-4o"}},
	}
	if err := validate("test.yaml", chOverlap); err == nil {
		t.Fatal("expected channel path colliding with channel_webhook_prefix to fail validation")
	}
}

func TestCellCapabilityAllowedFailClosed(t *testing.T) {
	if !CellCapabilityAllowed("llm.chat", false) || !CellCapabilityAllowed("net.http", false) {
		t.Fatal("expected core capabilities allowed")
	}
	if CellCapabilityAllowed("shell.exec", false) {
		t.Fatal("expected shell.exec denied when sharedShell=false")
	}
	if !CellCapabilityAllowed("shell.exec", true) {
		t.Fatal("expected shell.exec allowed when sharedShell=true")
	}
	for _, blocked := range []string{"net.browser", "net.search", "unknown.cap", "admin.root"} {
		if CellCapabilityAllowed(blocked, true) {
			t.Fatalf("expected %q denied by fail-closed allowlist", blocked)
		}
	}
}
