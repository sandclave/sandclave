// Package netguard refuses outbound connections to addresses that are not
// public, so an agent cannot use the engine's HTTP paths to reach the host's
// own network — the admin server on loopback, an internal service on RFC1918,
// or a cloud metadata endpoint on link-local.
//
// # Why the check lives in the dialer
//
// The guard is installed as net.Dialer.Control rather than checked when a URL
// is parsed, and that placement is the entire point. Control runs after DNS
// resolution and immediately before connect, so it sees the concrete address
// being dialed. A check at parse time is defeated by DNS rebinding: the name
// is judged once, then resolves to something else by the time the connection
// is made. It also means redirects need no separate handling — every hop opens
// its own connection through the same transport, so every hop is checked by
// construction, including a hop that points somewhere the original URL did
// not.
//
// # What this package does not do
//
// It does not log and it does not count. It returns a *BlockedError and the
// caller decides how to alert, which keeps this package free of dependencies
// on the logging and metrics layers.
//
// It also cannot help against an agent that has been given a shell: a
// container with `network: host` or an SSH handle reaches whatever that
// network reaches, and no dialer of ours is involved.
package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Policy is an outbound-connection ACL policy. The zero value guards against
// non-public/private/metadata IP ranges, allows public unicast IPs, and allows
// all TCP ports; only AllowPrivate, AllowCIDRs, or AllowHosts/DenyHosts/Ports
// alter that baseline.
type Policy struct {
	// Default controls baseline behavior when AllowHosts/AllowCIDRs are empty:
	// "" or "allow_public" allows public destinations; "deny" requires an
	// explicit allow rule (AllowHosts or AllowCIDRs).
	Default string `json:"default,omitempty" yaml:"default,omitempty"`

	// AllowHosts and DenyHosts hold exact hostnames ("api.github.com") or
	// subdomain wildcards ("*.github.com"). DenyHosts takes precedence.
	AllowHosts []string `json:"allow_hosts,omitempty" yaml:"allow_hosts,omitempty"`
	DenyHosts  []string `json:"deny_hosts,omitempty" yaml:"deny_hosts,omitempty"`

	// AllowCIDRs and DenyCIDRs hold IP/CIDR rules (v4 or v6; v4-in-v6 is
	// unmapped before matching). DenyCIDRs always wins — even when AllowPrivate
	// is true. AllowCIDRs permits specific internal addresses without disabling
	// the IANA non-public guard elsewhere.
	AllowCIDRs []netip.Prefix `json:"allow_cidrs,omitempty" yaml:"allow_cidrs,omitempty"`
	DenyCIDRs  []netip.Prefix `json:"deny_cidrs,omitempty" yaml:"deny_cidrs,omitempty"`

	// AllowPorts and DenyPorts restrict destination L4 ports. DenyPorts wins.
	AllowPorts []uint16 `json:"allow_ports,omitempty" yaml:"allow_ports,omitempty"`
	DenyPorts  []uint16 `json:"deny_ports,omitempty" yaml:"deny_ports,omitempty"`

	// AllowUDP permits non-DNS UDP in sandbox netstack routers.
	AllowUDP bool `json:"allow_udp,omitempty" yaml:"allow_udp,omitempty"`

	// AllowPrivate disables the IANA non-public blocklist (DenyCIDRs still
	// applies). See config.NetHTTP.AllowPrivate for why this exists.
	AllowPrivate bool `json:"allow_private,omitempty" yaml:"allow_private,omitempty"`

	// AllowRawIP permits literal IP destinations when AllowHosts is active
	// (default false so raw IP literals cannot bypass domain allowlists).
	AllowRawIP bool `json:"allow_raw_ip,omitempty" yaml:"allow_raw_ip,omitempty"`

	// DenyAll fails closed for every outbound destination (typically set by
	// Narrow when parent and child allowlists have an empty intersection).
	DenyAll bool `json:"deny_all,omitempty" yaml:"deny_all,omitempty"`

	// Transport limits (enforced by netstack and proxy layers when positive).
	MaxConns        int   `json:"max_conns,omitempty" yaml:"max_conns,omitempty"`
	MaxEgressBytes  int64 `json:"max_egress_bytes,omitempty" yaml:"max_egress_bytes,omitempty"`
	MaxIngressBytes int64 `json:"max_ingress_bytes,omitempty" yaml:"max_ingress_bytes,omitempty"`
	MaxTotalBytes   int64 `json:"max_total_bytes,omitempty" yaml:"max_total_bytes,omitempty"`

	// Egress configures outbound interface/source-IP binding and mandatory
	// upstream proxy routing. Never serialized into workerjob JSON payloads so
	// host NIC names and proxy credentials stay on the host.
	Egress EgressConfig `json:"-" yaml:"-"`

	// EgressDirect records an explicit operator-approved opt-out from host-level
	// egress proxy/interface binding (honored by remote workers only when
	// -net-allow-opt-out=true).
	EgressDirect bool `json:"egress_direct,omitempty" yaml:"egress_direct,omitempty"`

	// EgressOverride marks a host-resolved egress assignment (e.g. a
	// host-defined profiles.egress entry applied to a virtual cell) so local
	// sandbox net factories preserve it even when AllowOptOut is false.
	EgressOverride bool `json:"-" yaml:"-"`
}

// BlockedError reports a refused connection. Callers detect it with
// errors.As (or IsBlocked) to count and log the refusal; the message names
// both the address and the rule that fired, so an operator reading a log line
// does not have to work out which range caught it.
type BlockedError struct {
	Addr   netip.Addr
	Reason string
}

func (e *BlockedError) Error() string {
	if !e.Addr.IsValid() {
		return "refusing to connect: " + e.Reason
	}
	return fmt.Sprintf("refusing to connect to %s: %s", e.Addr, e.Reason)
}

// IsBlocked reports whether err, or anything it wraps, is a guard refusal.
// The transport wraps dial errors in *url.Error, so a direct type assertion at
// the call site would miss it.
func IsBlocked(err error) bool {
	var b *BlockedError
	return errors.As(err, &b)
}

// blockedPrefixes is the IANA special-purpose address registry, written out
// explicitly rather than derived from netip's predicates.
//
// IsGlobalUnicast alone is not a sufficient rule: it returns true for
// carrier-grade NAT, the documentation ranges and 240/4, which are routable
// only inside a provider's own network and are exactly what an SSRF wants.
//
// The v6 entries to read twice are the ones that can carry an IPv4 address
// inside them — 2002::/16 (6to4) and 64:ff9b::/96 (NAT64). A check that only
// asked "is this a private v6 range" would let 2002:0a00:0001:: through, which
// is 6to4 wrapping 10.0.0.1.
var blockedPrefixes = []struct {
	prefix netip.Prefix
	reason string
}{
	// IPv4
	{netip.MustParsePrefix("0.0.0.0/8"), "this-network"},
	{netip.MustParsePrefix("10.0.0.0/8"), "private (RFC 1918)"},
	{netip.MustParsePrefix("100.64.0.0/10"), "carrier-grade NAT (RFC 6598)"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local (cloud metadata endpoint)"},
	{netip.MustParsePrefix("172.16.0.0/12"), "private (RFC 1918)"},
	{netip.MustParsePrefix("192.0.0.0/24"), "IETF protocol assignments"},
	{netip.MustParsePrefix("192.0.2.0/24"), "documentation (TEST-NET-1)"},
	{netip.MustParsePrefix("192.88.99.0/24"), "6to4 relay anycast"},
	{netip.MustParsePrefix("192.168.0.0/16"), "private (RFC 1918)"},
	{netip.MustParsePrefix("198.18.0.0/15"), "benchmarking (RFC 2544)"},
	{netip.MustParsePrefix("198.51.100.0/24"), "documentation (TEST-NET-2)"},
	{netip.MustParsePrefix("203.0.113.0/24"), "documentation (TEST-NET-3)"},
	{netip.MustParsePrefix("192.31.196.0/24"), "AS112 anycast"},
	{netip.MustParsePrefix("192.52.193.0/24"), "AMT anycast"},
	{netip.MustParsePrefix("192.175.48.0/24"), "AS112 direct delegation"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved (includes broadcast)"},

	// IPv6
	{netip.MustParsePrefix("::/128"), "unspecified"},
	{netip.MustParsePrefix("::1/128"), "loopback"},
	// IPv4-compatible IPv6: the third prefix that can carry an IPv4 address,
	// after 6to4 and NAT64 below. Deprecated and not translated by modern
	// stacks, so the least dangerous of the three, but it is the same class and
	// costs one line. ::ffff:0:0/96 (v4-mapped) is deliberately not inside it
	// and is handled by Unmap in Check instead.
	{netip.MustParsePrefix("::/96"), "IPv4-compatible (embeds an IPv4 address)"},
	{netip.MustParsePrefix("64:ff9b::/96"), "NAT64 (embeds an IPv4 address)"},
	{netip.MustParsePrefix("64:ff9b:1::/48"), "NAT64 local-use (embeds an IPv4 address)"},
	{netip.MustParsePrefix("100::/64"), "discard-only"},
	{netip.MustParsePrefix("2001::/23"), "IETF protocol assignments (includes Teredo)"},
	// 2001:db8::/32 is NOT inside 2001::/23: a /23 fixes the second group to
	// 0x0000-0x01ff, and 0x0db8 is well outside that. It has to be listed
	// separately, and IsGlobalUnicast does not catch it either.
	{netip.MustParsePrefix("2001:db8::/32"), "documentation"},
	{netip.MustParsePrefix("2002::/16"), "6to4 (embeds an IPv4 address)"},
	{netip.MustParsePrefix("2620:4f:8000::/48"), "AS112 direct delegation"},
	{netip.MustParsePrefix("3fff::/20"), "documentation (RFC 9637)"},
	{netip.MustParsePrefix("5f00::/16"), "SRv6 SIDs"},
	{netip.MustParsePrefix("fc00::/7"), "unique-local (RFC 4193)"},
	{netip.MustParsePrefix("fe80::/10"), "link-local"},
	{netip.MustParsePrefix("ff00::/8"), "multicast"},
}

// Check reports whether an address may be connected to. It is pure, which is
// what makes the whole deny list testable without opening a socket.
//
// Evaluation order (fail-closed):
//  1. DenyAll blocks everything.
//  2. Invalid or zone-scoped addresses are refused.
//  3. Unmap v4-in-v6 so v4 rules apply consistently.
//  4. DenyCIDRs always refuses (even if AllowPrivate or AllowCIDRs is set).
//  5. AllowCIDRs permits matching addresses (unless caught by DenyCIDRs).
//  6. Default == "deny" with empty AllowHosts refuses any IP not in AllowCIDRs.
//  7. IANA non-public blockedPrefixes + !IsGlobalUnicast refuse unless AllowPrivate.
func (p Policy) Check(addr netip.Addr) error {
	if p.DenyAll {
		return p.block(addr, "policy denies all outbound connections")
	}
	if !addr.IsValid() {
		return p.block(addr, "unparseable address")
	}
	// 1. A zone identifier must be refused before anything else, because it
	// defeats everything after it. netip.Prefix.Contains will not match an
	// address that carries a zone, so a zoned address falls through every
	// prefix rule below — and IsGlobalUnicast is true for ULA and the
	// documentation ranges, so the backstop does not catch it either.
	if addr.Zone() != "" {
		return p.block(addr, "scoped address names a local link")
	}
	// 2. Judge by family. Unmapping first is required: a v4-mapped v6 address
	// names the same host as its v4 form, and treating it as v6 would walk it
	// past every v4 rule.
	a := addr.Unmap()

	// 3. Explicit DenyCIDRs always win — even over AllowPrivate or AllowCIDRs.
	for _, prefix := range p.DenyCIDRs {
		if prefix.Masked().Contains(a) {
			return p.block(a, fmt.Sprintf("denied by CIDR %s", prefix.Masked()))
		}
	}

	// 4. Surgical AllowCIDRs permit specific addresses (e.g. a single internal host)
	// without disabling the non-public guard globally.
	if p.MatchesAllowCIDR(a) {
		return nil
	}

	// 5. Under zero-trust default:deny without host rules, only AllowCIDRs are permitted.
	if strings.EqualFold(strings.TrimSpace(p.Default), "deny") && len(p.AllowHosts) == 0 {
		return p.block(a, "denied by default-deny ACL")
	}

	if p.AllowPrivate {
		return nil
	}

	want4 := a.Is4()
	for _, b := range blockedPrefixes {
		if b.prefix.Addr().Is4() != want4 {
			continue
		}
		if b.prefix.Contains(a) {
			return p.block(a, b.reason)
		}
	}
	if !a.IsGlobalUnicast() {
		return p.block(a, "not a global unicast address")
	}
	return nil
}

// block builds the refusal, keeping the constructor in one place.
func (p Policy) block(addr netip.Addr, reason string) error {
	return &BlockedError{Addr: addr, Reason: reason}
}

// DialControl is installed as net.Dialer.Control. It is called after DNS
// resolution and immediately before connect, with the resolved "ip:port", so
// it judges the address and port actually being dialed rather than the name
// that was asked for.
func (p Policy) DialControl(network, address string, _ syscall.RawConn) error {
	if p.DenyAll {
		return p.block(netip.Addr{}, "policy denies all outbound connections")
	}
	// Control also fires for unix sockets, where "address" is a filesystem
	// path rather than an ip:port. No HTTP/SSH/browser path here dials one.
	switch network {
	case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
	default:
		return p.block(netip.Addr{}, fmt.Sprintf("unexpected network %q (address %q)", network, address))
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		// An address this package cannot parse is one it cannot vouch for.
		return p.block(netip.Addr{}, fmt.Sprintf("unparseable dial address %q on %s", address, network))
	}
	if err := p.CheckPort(ap.Port()); err != nil {
		return err
	}
	return p.Check(ap.Addr())
}

// DialContext checks host and port against the ACL before resolving DNS, then
// dials via net.Dialer with Control set to p.DialControl so every resolved IP
// is verified immediately before connect.
func (p Policy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if p.DenyAll {
		return nil, p.block(netip.Addr{}, "policy denies all outbound connections")
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, p.block(netip.Addr{}, fmt.Sprintf("invalid dial address %q: %v", address, err))
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return nil, p.block(netip.Addr{}, fmt.Sprintf("invalid dial port %q", portStr))
	}
	if err := p.CheckHostPort(host, uint16(portNum)); err != nil {
		return nil, err
	}
	return p.dialThroughEgress(ctx, network, host, portStr, uint16(portNum))
}

// Transport returns a guarded transport.
func (p Policy) Transport() *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{DialContext: p.DialContext, Proxy: nil}
	}
	clone := t.Clone()
	clone.Proxy = nil
	clone.DialContext = p.DialContext
	clone.DialTLS = nil
	clone.DialTLSContext = nil
	return clone
}

// InsecureTransport returns Transport with certificate verification disabled.
func (p Policy) InsecureTransport() *http.Transport {
	t := p.Transport()
	if t.TLSClientConfig == nil {
		t.TLSClientConfig = &tls.Config{}
	} else {
		t.TLSClientConfig = t.TLSClientConfig.Clone()
	}
	t.TLSClientConfig.InsecureSkipVerify = true
	return t
}

// Keep unused import check happy if slices moves to acl.go.
var _ = slices.Contains[[]uint16, uint16]

var downloadTransport atomic.Pointer[http.Transport]

func init() {
	downloadTransport.Store((Policy{}).Transport())
}

// ForcePublicOnly returns a copy of p guaranteed to block all private,
// loopback, link-local, metadata, and other non-public IP destinations —
// including any private prefixes in AllowCIDRs and private IP literals in
// AllowHosts — while preserving egress bindings and disallowing direct opt-out.
func (p Policy) ForcePublicOnly() Policy {
	p.AllowPrivate = false
	p.EgressDirect = false
	if len(p.AllowCIDRs) > 0 {
		filtered := make([]netip.Prefix, 0, len(p.AllowCIDRs))
		for _, pfx := range p.AllowCIDRs {
			if !prefixContainsNonPublic(pfx) {
				filtered = append(filtered, pfx)
			}
		}
		p.AllowCIDRs = filtered
	}
	origHosts := len(p.AllowHosts)
	if origHosts > 0 {
		filtered := make([]string, 0, origHosts)
		for _, h := range p.AllowHosts {
			norm := normalizeHost(h)
			if norm == "" {
				continue
			}
			if addr, err := netip.ParseAddr(norm); err == nil {
				u := addr.Unmap()
				if prefixContainsNonPublic(netip.PrefixFrom(u, u.BitLen())) {
					continue
				}
			}
			filtered = append(filtered, h)
		}
		p.AllowHosts = filtered
		if len(p.AllowHosts) == 0 && len(p.AllowCIDRs) == 0 {
			p.DenyAll = true
		}
	} else if p.isDefaultDeny() && len(p.AllowCIDRs) == 0 {
		p.DenyAll = true
	}
	return p
}

// SetDownloadPolicy updates the transport used by Download (for inbound media
// fetches) so runtime egress bindings apply while always keeping private IPs
// blocked.
func SetDownloadPolicy(p Policy) {
	p = p.ForcePublicOnly()
	downloadTransport.Store(p.Transport())
}

// Download uses a separate public-only transport for inbound media. Provider
// transports may carry credentials or permit access to private endpoints.
func Download(req *http.Request, client *http.Client) (*http.Response, error) {
	tr := downloadTransport.Load()
	if tr == nil {
		tr = (Policy{}).Transport()
	}
	c := http.Client{Transport: tr, Timeout: 30 * time.Second}
	if client != nil && client.Timeout > 0 {
		c.Timeout = client.Timeout
	}
	return c.Do(req)
}
