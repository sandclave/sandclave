package netguard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func mustPrefix(s string) netip.Prefix {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		panic(err)
	}
	return p
}

func TestMatchHost(t *testing.T) {
	pats := []string{"api.github.com", "*.githubusercontent.com."}
	for _, match := range []string{"api.github.com", "API.GITHUB.COM.", "raw.githubusercontent.com", "a.b.githubusercontent.com"} {
		if !MatchHost(match, pats) {
			t.Fatalf("MatchHost(%q) = false, want true", match)
		}
	}
	for _, miss := range []string{"github.com", "githubusercontent.com", "evilgithub.com", ""} {
		if MatchHost(miss, pats) {
			t.Fatalf("MatchHost(%q) = true, want false", miss)
		}
	}
	if !MatchHost("anything.example.org", []string{"*"}) {
		t.Fatal("wildcard * should match any valid host")
	}
}

func TestPolicyCheckHostPortAndCIDRs(t *testing.T) {
	pol := Policy{
		Default:      "deny",
		AllowHosts:   []string{"api.github.com", "*.googleapis.com"},
		DenyHosts:    []string{"blocked.googleapis.com"},
		AllowCIDRs:   []netip.Prefix{mustPrefix("10.20.0.0/24")},
		DenyCIDRs:    []netip.Prefix{mustPrefix("10.20.0.99/32"), mustPrefix("169.254.169.254/32")},
		AllowPorts:   []uint16{443, 8443},
		DenyPorts:    []uint16{8443},
		AllowPrivate: true, // DenyCIDRs must still block 169.254.169.254/32 and 10.20.0.99/32
	}

	if err := pol.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}

	// Host + port rules.
	if err := pol.CheckHostPort("api.github.com", 443); err != nil {
		t.Fatalf("api.github.com:443 must pass, got %v", err)
	}
	if err := pol.CheckHostPort("storage.googleapis.com", 443); err != nil {
		t.Fatalf("storage.googleapis.com:443 must pass, got %v", err)
	}
	if err := pol.CheckHostPort("blocked.googleapis.com", 443); err == nil {
		t.Fatal("DenyHosts must override AllowHosts")
	}
	if err := pol.CheckHostPort("evil.com", 443); err == nil {
		t.Fatal("unlisted host must be blocked under default:deny")
	}
	if err := pol.CheckHostPort("api.github.com", 8443); err == nil {
		t.Fatal("DenyPorts must override AllowPorts")
	}
	if err := pol.CheckHostPort("api.github.com", 80); err == nil {
		t.Fatal("unlisted port must be blocked")
	}

	// Raw public IP is blocked when AllowHosts is active and AllowRawIP is false.
	if err := pol.CheckHostPort("1.1.1.1", 443); err == nil {
		t.Fatal("raw public IP should be blocked when AllowHosts active and AllowRawIP=false")
	}
	// Surgical AllowCIDRs works even for raw IP, unless in DenyCIDRs.
	if err := pol.CheckHostPort("10.20.0.5", 443); err != nil {
		t.Fatalf("10.20.0.5 in AllowCIDRs must pass, got %v", err)
	}
	if err := pol.Check(netip.MustParseAddr("10.20.0.99")); err == nil {
		t.Fatal("DenyCIDRs must override AllowCIDRs")
	}
	if err := pol.Check(netip.MustParseAddr("169.254.169.254")); err == nil {
		t.Fatal("DenyCIDRs must override AllowPrivate")
	}
}

func TestSurgicalAllowCIDRWithoutAllowPrivate(t *testing.T) {
	pol := Policy{
		AllowCIDRs: []netip.Prefix{mustPrefix("10.50.1.10/32")},
	}
	if err := pol.Check(netip.MustParseAddr("10.50.1.10")); err != nil {
		t.Fatalf("surgical AllowCIDRs must permit 10.50.1.10, got %v", err)
	}
	if err := pol.Check(netip.MustParseAddr("10.50.1.11")); err == nil {
		t.Fatal("other private IP 10.50.1.11 must still be blocked")
	}
	if err := pol.Check(netip.MustParseAddr("127.0.0.1")); err == nil {
		t.Fatal("loopback must still be blocked")
	}
	if err := pol.Check(netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Fatalf("public IP must still be allowed, got %v", err)
	}
}

func TestPolicyNarrowMonotonic(t *testing.T) {
	parent := Policy{
		AllowHosts:    []string{"*.github.com", "example.com"},
		DenyHosts:     []string{"gist.github.com"},
		AllowPorts:    []uint16{80, 443},
		DenyCIDRs:     []netip.Prefix{mustPrefix("169.254.169.254/32")},
		AllowPrivate:  false,
		MaxTotalBytes: 1000,
	}

	child := Policy{
		AllowHosts:    []string{"api.github.com", "evil.org"},
		AllowPorts:    []uint16{443, 8080},
		AllowCIDRs:    []netip.Prefix{mustPrefix("10.0.0.0/8")}, // escalation attempt!
		AllowPrivate:  true,                                     // escalation attempt!
		MaxTotalBytes: 500,
	}

	n := parent.Narrow(child)
	if n.DenyAll {
		t.Fatalf("unexpected DenyAll: %+v", n)
	}
	if n.AllowPrivate {
		t.Fatal("Narrow must not allow AllowPrivate escalation")
	}
	if err := n.CheckHostPort("api.github.com", 443); err != nil {
		t.Fatalf("api.github.com:443 must pass, got %v", err)
	}
	if err := n.CheckHostPort("evil.org", 443); err == nil {
		t.Fatal("evil.org was not in parent.AllowHosts and must be blocked")
	}
	if err := n.CheckHostPort("example.com", 443); err == nil {
		t.Fatal("example.com was not in child.AllowHosts and must be blocked")
	}
	if err := n.CheckHostPort("gist.github.com", 443); err == nil {
		t.Fatal("parent DenyHosts must carry through")
	}
	if err := n.CheckHostPort("api.github.com", 80); err == nil {
		t.Fatal("port 80 was not in child.AllowPorts and must be blocked")
	}
	if err := n.CheckHostPort("api.github.com", 8080); err == nil {
		t.Fatal("port 8080 was not in parent.AllowPorts and must be blocked")
	}
	if err := n.Check(netip.MustParseAddr("10.0.0.1")); err == nil {
		t.Fatal("private CIDR in child must be dropped when parent disallows private")
	}
	if n.MaxTotalBytes != 500 {
		t.Fatalf("MaxTotalBytes = %d, want 500", n.MaxTotalBytes)
	}

	// Empty intersection fails closed (DenyAll).
	disjoint := parent.Narrow(Policy{AllowHosts: []string{"only-other.net"}})
	if !disjoint.DenyAll {
		t.Fatalf("expected DenyAll on disjoint AllowHosts, got %+v", disjoint)
	}
	if err := disjoint.CheckHostPort("api.github.com", 443); err == nil {
		t.Fatal("DenyAll policy must block everything")
	}

	disjointPorts := parent.Narrow(Policy{AllowPorts: []uint16{22}})
	if !disjointPorts.DenyAll {
		t.Fatal("expected DenyAll on disjoint AllowPorts")
	}
}

func TestDialContextEnforcesACLAndPort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "http://")
	pol := Policy{
		AllowPrivate: true,
		DenyPorts:    []uint16{8080},
		DenyHosts:    []string{"blocked.example"},
	}
	conn, err := pol.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("expected loopback dial to succeed under AllowPrivate, got %v", err)
	}
	_ = conn.Close()

	if _, err := pol.DialContext(context.Background(), "tcp", "blocked.example:443"); err == nil || !IsBlocked(err) {
		t.Fatalf("expected *BlockedError for blocked host, got %v", err)
	}

	// DenyCIDRs blocks loopback even when AllowPrivate is true.
	polDenyLoopback := Policy{
		AllowPrivate: true,
		DenyCIDRs:    []netip.Prefix{mustPrefix("127.0.0.0/8")},
	}
	if _, err := polDenyLoopback.DialContext(context.Background(), "tcp", addr); err == nil || !IsBlocked(err) {
		t.Fatalf("expected *BlockedError when loopback in DenyCIDRs, got %v", err)
	}
}

func TestPolicyJSONRoundTripAndValidate(t *testing.T) {
	in := Policy{
		Default:       "deny",
		AllowHosts:    []string{"*.github.com"},
		DenyHosts:     []string{"raw.github.com"},
		AllowCIDRs:    []netip.Prefix{mustPrefix("10.1.0.0/16")},
		DenyCIDRs:     []netip.Prefix{mustPrefix("169.254.169.254/32")},
		AllowPorts:    []uint16{443},
		DenyPorts:     []uint16{25},
		AllowUDP:      true,
		AllowPrivate:  false,
		AllowRawIP:    false,
		MaxConns:      32,
		MaxTotalBytes: 1 << 20,
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Policy
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Digest() != in.Digest() {
		t.Fatalf("digest mismatch after JSON round-trip: %s != %s", out.Digest(), in.Digest())
	}
	if err := (Policy{Default: "allow_everything"}).Validate(); err == nil {
		t.Fatal("expected invalid default error")
	}
	if err := (Policy{AllowPorts: []uint16{0}}).Validate(); err == nil {
		t.Fatal("expected invalid port 0 error")
	}
}
