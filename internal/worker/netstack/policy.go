// Package netstack implements a pure-Go userspace TCP/IP router backed by
// gvisor.dev/gvisor/pkg/tcpip for Sandclave's isolated sandbox network
// namespaces. All outbound traffic from the sandbox terminates at the virtual
// gateway, is checked against internal/core/netguard before host dials occur,
// filters DNS responses against netguard (preventing DNS rebinding), and enforces
// optional port, UDP, concurrency, and per-job egress byte limits.
package netstack

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"

	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/worker/guestnet"
)

const (
	// Virtual link addresses shared between the host userspace router (.1) and
	// the sandbox guest netns (.2).
	GatewayIPv4   = guestnet.GatewayIPv4
	GuestIPv4     = guestnet.GuestIPv4
	IPv4PrefixLen = guestnet.IPv4PrefixLen

	GatewayIPv6   = "fd00:af::1"
	GuestIPv6     = "fd00:af::2"
	IPv6PrefixLen = 64

	GatewayMAC = tcpip.LinkAddress("\x02\xaf\x00\x00\x00\x01")
	GuestMAC   = tcpip.LinkAddress("\x02\xaf\x00\x00\x00\x02")
	DefaultMTU = 1500

	defaultMaxConns    = 64
	defaultDialTimeout = 15 * time.Second
	defaultIdleTimeout = 2 * time.Minute
	defaultDNSTimeout  = 5 * time.Second
)

// Policy controls outbound traffic forwarded out of a sandbox netns. The zero
// value fails closed against private/loopback/link-local/metadata IP ranges,
// drops non-DNS UDP, filters DNS answers via netguard, and bounds concurrent
// connections to 64.
type Policy struct {
	NetGuard        netguard.Policy
	AllowedPorts    []uint16
	AllowUDP        bool
	MaxConns        int
	MaxEgressBytes  int64
	MaxIngressBytes int64
	MaxTotalBytes   int64
	DialTimeout     time.Duration
	IdleTimeout     time.Duration
	DNSServers      []string

	// Test hooks; left nil in production.
	DialContext  func(ctx context.Context, network, address string) (net.Conn, error)
	LookupIPAddr func(ctx context.Context, host string) ([]net.IPAddr, error)
}

// Stats captures traffic counters observed over a Router's lifetime.
type Stats struct {
	EgressBytes  int64 `json:"egress_bytes"`
	IngressBytes int64 `json:"ingress_bytes"`
	BlockedConns int64 `json:"blocked_conns"`
	BlockedDNS   int64 `json:"blocked_dns"`
	TotalConns   int64 `json:"total_conns"`
}

func (p Policy) withDefaults() Policy {
	if p.NetGuard.MaxConns > 0 && (p.MaxConns <= 0 || p.NetGuard.MaxConns < p.MaxConns) {
		p.MaxConns = p.NetGuard.MaxConns
	}
	if p.MaxConns <= 0 {
		p.MaxConns = defaultMaxConns
	}
	if p.DialTimeout <= 0 {
		p.DialTimeout = defaultDialTimeout
	}
	if p.IdleTimeout <= 0 {
		p.IdleTimeout = defaultIdleTimeout
	}
	if p.NetGuard.MaxEgressBytes > 0 && (p.MaxEgressBytes <= 0 || p.NetGuard.MaxEgressBytes < p.MaxEgressBytes) {
		p.MaxEgressBytes = p.NetGuard.MaxEgressBytes
	}
	if p.NetGuard.MaxIngressBytes > 0 && (p.MaxIngressBytes <= 0 || p.NetGuard.MaxIngressBytes < p.MaxIngressBytes) {
		p.MaxIngressBytes = p.NetGuard.MaxIngressBytes
	}
	if p.NetGuard.MaxTotalBytes > 0 && (p.MaxTotalBytes <= 0 || p.NetGuard.MaxTotalBytes < p.MaxTotalBytes) {
		p.MaxTotalBytes = p.NetGuard.MaxTotalBytes
	}
	return p
}

// CheckDest enforces netguard IP/port rules and AllowedPorts against a destination.
func (p Policy) CheckDest(addr netip.Addr, port uint16) error {
	if !addr.IsValid() {
		return fmt.Errorf("netstack: invalid destination address")
	}
	unmapped := addr.Unmap()
	if err := p.NetGuard.Check(unmapped); err != nil {
		return err
	}
	if err := p.NetGuard.CheckPort(port); err != nil {
		return err
	}
	if len(p.AllowedPorts) > 0 && !slices.Contains(p.AllowedPorts, port) {
		return fmt.Errorf("netstack: destination port %d is not in allowed ports", port)
	}
	return nil
}

func (p Policy) dialDestination(ctx context.Context, dstIP netip.Addr, dstPort uint16, origHost string) (net.Conn, error) {
	if p.DialContext != nil {
		return p.DialContext(ctx, "tcp", net.JoinHostPort(dstIP.Unmap().String(), strconv.Itoa(int(dstPort))))
	}
	return p.NetGuard.DialIPContext(ctx, "tcp", dstIP, dstPort, origHost)
}

func (p Policy) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if p.DialContext != nil {
		return p.DialContext(ctx, network, address)
	}
	return p.NetGuard.DialContext(ctx, network, address)
}

func (p Policy) lookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	if p.LookupIPAddr != nil {
		return p.LookupIPAddr(ctx, host)
	}
	if len(p.DNSServers) == 0 {
		return p.NetGuard.Resolver().LookupIPAddr(ctx, host)
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
			var lastErr error
			for _, srv := range p.DNSServers {
				if _, _, err := net.SplitHostPort(srv); err != nil {
					srv = net.JoinHostPort(srv, "53")
				}
				if host, _, err := net.SplitHostPort(srv); err == nil {
					if ip, perr := netip.ParseAddr(host); perr == nil && ip.IsLoopback() {
						var d net.Dialer
						c, derr := d.DialContext(dctx, network, srv)
						if derr == nil {
							return c, nil
						}
						lastErr = derr
						continue
					}
				}
				c, err := p.NetGuard.BoundDialContext(dctx, network, srv)
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = fmt.Errorf("no DNS servers configured")
			}
			return nil, lastErr
		},
	}
	return r.LookupIPAddr(ctx, host)
}
