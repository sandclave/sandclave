package browser

import (
	"context"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/netguard"
)

func TestCheckURLSkipsLocalDNSUnderProxyDNS(t *testing.T) {
	pol := netguard.Policy{
		Egress: netguard.EgressConfig{
			ProxyURL: "http://proxy.internal:3128",
			ProxyDNS: true,
		},
	}
	// A non-existent .invalid hostname would fail local DNS lookup if CheckURL
	// tried to resolve it locally instead of deferring to the upstream proxy.
	if err := CheckURL(context.Background(), pol, "https://nonexistent.invalid/page", false); err != nil {
		t.Fatalf("expected CheckURL to defer DNS to proxy, got: %v", err)
	}
	// Raw private IP literals must still be blocked locally even with ProxyDNS.
	if err := CheckURL(context.Background(), pol, "http://127.0.0.1:8080/", false); err == nil {
		t.Fatal("expected loopback IP literal to remain blocked under ProxyDNS")
	}
}

func TestPlaywrightBackendRefusesWebKitAndRemoteWithEgress(t *testing.T) {
	pol := netguard.Policy{
		Egress: netguard.EgressConfig{ProxyURL: "http://proxy.internal:3128"},
	}

	if _, err := newPlaywrightBackend(config.Browser{Enabled: true, Engine: "webkit"}, pol, nil); err == nil || !strings.Contains(err.Error(), "webkit") {
		t.Fatalf("expected webkit refusal with egress, got: %v", err)
	}
	if _, err := newPlaywrightBackend(config.Browser{WSEndpoint: "ws://127.0.0.1:3000"}, pol, nil); err == nil || !strings.Contains(strings.ToLower(err.Error()), "egress") {
		t.Fatalf("expected remote ws_endpoint refusal with egress, got: %v", err)
	}
	if _, err := newPlaywrightBackend(config.Browser{CDPURL: "http://127.0.0.1:9222"}, pol, nil); err == nil || !strings.Contains(strings.ToLower(err.Error()), "egress") {
		t.Fatalf("expected remote cdp_url refusal with egress, got: %v", err)
	}
}
