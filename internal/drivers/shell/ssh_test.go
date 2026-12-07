package shell

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/sandclave/sandclave/internal/core/netguard"
)

func TestSSHDialEnforcesNetguardPolicy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// Default zero NetPolicy blocks loopback/private IP before TCP handshake.
	_, err = sshDial(context.Background(), ln.Addr().String(), "ops", SpawnOpts{
		Password: "pw",
	})
	if err == nil || !netguard.IsBlocked(err) {
		t.Fatalf("expected netguard block on loopback sshDial, got %v", err)
	}

	// Host/port ACL blocks disallowed host and port without dialing.
	denyHostPol := netguard.Policy{
		Default:      "deny",
		AllowHosts:   []string{"bastion.example.com"},
		AllowPorts:   []uint16{22},
		AllowPrivate: true,
	}
	_, err = sshDial(context.Background(), "evil.example.com", "ops", SpawnOpts{
		Password:  "pw",
		NetPolicy: &denyHostPol,
	})
	if err == nil || !netguard.IsBlocked(err) {
		t.Fatalf("expected netguard block on unlisted host, got %v", err)
	}

	// Explicit DenyCIDR blocks loopback even when AllowPrivate is true.
	denyCIDRPol := netguard.Policy{
		AllowPrivate: true,
		DenyCIDRs:    []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
	}
	_, err = sshDial(context.Background(), ln.Addr().String(), "ops", SpawnOpts{
		Password:  "pw",
		NetPolicy: &denyCIDRPol,
	})
	if err == nil || !netguard.IsBlocked(err) {
		t.Fatalf("expected netguard block on DenyCIDRs loopback, got %v", err)
	}
}
