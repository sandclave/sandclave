package netguard

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestForcePublicOnlyHardensPolicy(t *testing.T) {
	priv := netip.MustParsePrefix("10.0.0.0/8")
	v4in6 := netip.MustParsePrefix("::ffff:10.0.0.0/104")
	v4in6Broad := netip.MustParsePrefix("::ffff:0.0.0.0/80")
	pub := netip.MustParsePrefix("93.184.216.0/24")

	// Strips private CIDRs and private IP literals without dropping public entries.
	p := Policy{
		AllowPrivate: true,
		EgressDirect: true,
		AllowCIDRs:   []netip.Prefix{priv, v4in6, v4in6Broad, pub},
		AllowHosts:   []string{"127.0.0.1", "::ffff:10.1.2.3", "example.com"},
	}.ForcePublicOnly()
	if p.AllowPrivate {
		t.Fatal("expected AllowPrivate=false")
	}
	if p.EgressDirect {
		t.Fatal("expected EgressDirect=false")
	}
	if p.DenyAll {
		t.Fatal("expected DenyAll=false when public entries remain")
	}
	if len(p.AllowCIDRs) != 1 || p.AllowCIDRs[0] != pub {
		t.Fatalf("expected only public CIDR %v, got %v", pub, p.AllowCIDRs)
	}
	if len(p.AllowHosts) != 1 || p.AllowHosts[0] != "example.com" {
		t.Fatalf("expected only example.com, got %v", p.AllowHosts)
	}

	// Does NOT widen an allowlist that becomes empty after filtering into allow-all.
	onlyPriv := Policy{
		AllowPrivate: true,
		AllowCIDRs:   []netip.Prefix{priv, v4in6},
		AllowHosts:   []string{"127.0.0.1"},
	}.ForcePublicOnly()
	if !onlyPriv.DenyAll {
		t.Fatalf("expected DenyAll=true when all allowlist entries were private, got %+v", onlyPriv)
	}
	if err := onlyPriv.Check(netip.MustParseAddr("93.184.216.34")); err == nil {
		t.Fatal("expected DenyAll policy to reject public IP")
	}

	// Unfiltered empty allowlist stays open for public IPs (not private).
	open := Policy{AllowPrivate: true}.ForcePublicOnly()
	if open.DenyAll {
		t.Fatal("expected open policy to stay non-DenyAll")
	}
	if err := open.Check(netip.MustParseAddr("127.0.0.1")); err == nil {
		t.Fatal("expected loopback IP blocked")
	}
	if err := open.Check(netip.MustParseAddr("::ffff:10.0.0.1")); err == nil {
		t.Fatal("expected IPv4-in-IPv6 private IP blocked")
	}
}

func TestPrefixContainsNonPublicIPv4InIPv6(t *testing.T) {
	if !prefixContainsNonPublic(netip.MustParsePrefix("::ffff:10.0.0.0/104")) {
		t.Fatal("expected ::ffff:10.0.0.0/104 to be non-public")
	}
	if !prefixContainsNonPublic(netip.MustParsePrefix("::ffff:0.0.0.0/80")) {
		t.Fatal("expected broad ::ffff:0.0.0.0/80 (<96 bits) to be non-public")
	}
	if prefixContainsNonPublic(netip.MustParsePrefix("93.184.216.0/24")) {
		t.Fatal("expected 93.184.216.0/24 to be public")
	}
}

func TestSanitizeErrorRedactsInternalsAndPreservesBlocked(t *testing.T) {
	blocked := &BlockedError{Addr: netip.MustParseAddr("127.0.0.1"), Reason: "private address"}
	if got := SanitizeError(blocked); !errors.Is(got, blocked) || !strings.Contains(got.Error(), "refusing to connect") {
		t.Fatalf("expected BlockedError preserved verbatim, got %v", got)
	}

	pe := &ProxyError{
		Op:        "CONNECT",
		ProxyAddr: "10.99.88.77:3128",
		PublicMsg: "egress proxy connection failed",
		Err:       errors.New("dial tcp 10.99.88.77:3128: connection refused"),
	}
	if got := SanitizeError(pe); strings.Contains(got.Error(), "10.99.88.77") || !strings.Contains(got.Error(), "egress proxy") {
		t.Fatalf("ProxyError leaked internal address: %v", got)
	}

	ee := &EgressError{
		PublicMsg: "egress interface error",
		Err:       errors.New("bind eth0-secret-nic: no such device"),
	}
	if got := SanitizeError(ee); strings.Contains(got.Error(), "eth0-secret-nic") || !strings.Contains(got.Error(), "egress interface") {
		t.Fatalf("EgressError leaked NIC name: %v", got)
	}

	opErr := &net.OpError{
		Op:     "dial",
		Net:    "tcp",
		Source: &net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 44444},
		Addr:   &net.TCPAddr{IP: net.ParseIP("93.184.216.34"), Port: 443},
		Err:    errors.New("connection reset by peer"),
	}
	if got := SanitizeError(opErr); strings.Contains(got.Error(), "203.0.113.9") {
		t.Fatalf("OpError leaked Source IP: %v", got)
	}
}

func TestDNSServersDigestAndUsesProxyDNSFor(t *testing.T) {
	p1 := Policy{Egress: EgressConfig{DNSServers: []string{"1.1.1.1:53", "8.8.8.8:53"}}}
	p2 := Policy{Egress: EgressConfig{DNSServers: []string{"8.8.8.8:53", "1.1.1.1:53"}}}
	if p1.Digest() != p2.Digest() {
		t.Fatalf("expected order-independent DNSServers digest: %s vs %s", p1.Digest(), p2.Digest())
	}
	p3 := Policy{Egress: EgressConfig{DNSServers: []string{"9.9.9.9:53"}}}
	if p1.Digest() == p3.Digest() {
		t.Fatal("expected different DNSServers digest")
	}

	px := Policy{Egress: EgressConfig{
		ProxyURL:    "http://proxy.internal:3128",
		ProxyDNS:    true,
		BypassHosts: []string{"bypass.example.com"},
	}}
	if !px.UsesProxyDNSFor("target.example.com") {
		t.Fatal("expected ProxyDNS true for non-bypassed host")
	}
	if px.UsesProxyDNSFor("bypass.example.com") {
		t.Fatal("expected ProxyDNS false for bypassed host")
	}
}
