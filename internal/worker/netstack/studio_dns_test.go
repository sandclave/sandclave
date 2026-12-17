package netstack

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/netguard"
)

func TestStudioDNS(t *testing.T) {
	lookup := func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if host != "example.com" {
			t.Errorf("unexpected lookup %s", host)
		}
		return []net.IPAddr{{IP: net.ParseIP("192.168.1.2")}, {IP: net.ParseIP("93.184.216.34")}}, nil
	}
	addr, closeDNS, err := startStudioDNS(t.Context(), Policy{NetGuard: netguard.Policy{AllowHosts: []string{"example.com"}}, LookupIPAddr: lookup}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer closeDNS()
	for _, network := range []string{"tcp4", "udp4"} {
		t.Run(network, func(t *testing.T) {
			r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second*2)
			defer cancel()
			ips, err := r.LookupIP(ctx, "ip4", "example.com.")
			if err != nil || len(ips) != 1 || ips[0].String() != "93.184.216.34" {
				t.Fatalf("resolved %v %v", ips, err)
			}
			if _, err := r.LookupIP(ctx, "ip4", "denied.test."); err == nil {
				t.Error("allowed denied host")
			}
		})
	}
	conn, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	closeDNS()
	if c, err := net.DialTimeout("tcp4", addr, time.Second); err == nil {
		c.Close()
		t.Error("resolver still open")
	}
}

func TestStudioDNSExplicitUpstreamNetguard(t *testing.T) {
	// The configured DNS server is local and trusted to answer queries.
	// Its answers are untrusted, including when a permitted name changes IP.
	upstream, stop, err := startStudioDNS(t.Context(), Policy{
		NetGuard: netguard.Policy{AllowPrivate: true},
		LookupIPAddr: func(ctx context.Context, host string) ([]net.IPAddr, error) {
			switch host {
			case "mixed.example.test":
				return []net.IPAddr{
					{IP: net.ParseIP("93.184.216.34")},
					{IP: net.ParseIP("8.8.8.8")},
					{IP: net.ParseIP("::ffff:192.168.1.1")},
					{IP: net.ParseIP("fd00::1")},
					{IP: net.ParseIP("2606:4700:4700::1111")},
				}, nil
			case "internal.example.test":
				return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}, {IP: net.ParseIP("::1")}}, nil
			default:
				t.Errorf("denied name reached upstream: %q", host)
				return nil, &net.DNSError{IsNotFound: true}
			}
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	parent := netguard.Policy{
		AllowHosts: []string{"*.example.test"},
		DenyCIDRs:  []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")},
	}
	guard := parent.Narrow(netguard.Policy{DenyHosts: []string{"denied.example.test"}})
	addr, cleanup, err := StartStudioDNS(t.Context(), guard, []string{upstream}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	for _, tc := range []struct{ family, host, want string }{
		{"ip4", "mixed.example.test.", "93.184.216.34"},
		{"ip6", "mixed.example.test.", "2606:4700:4700::1111"},
		{"ip4", "internal.example.test.", ""},
		{"ip6", "internal.example.test.", ""},
		{"ip4", "denied.example.test.", ""},
		{"ip4", "outside.test.", ""},
	} {
		t.Run(tc.family+"/"+tc.host, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			ips, err := r.LookupIP(ctx, tc.family, tc.host)
			if tc.want == "" {
				if err == nil || len(ips) != 0 || ctx.Err() != nil {
					t.Fatalf("want refusal, got %v, %v", ips, err)
				}
			} else if err != nil || len(ips) != 1 || ips[0].String() != tc.want {
				t.Fatalf("want only %s, got %v, %v", tc.want, ips, err)
			}
		})
	}
}
