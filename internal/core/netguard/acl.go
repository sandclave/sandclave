package netguard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// AuditEvent describes one ACL decision emitted by an enforcement point.
type AuditEvent struct {
	Agent   string `json:"agent,omitempty"`
	Tenant  string `json:"tenant,omitempty"`
	Channel string `json:"channel,omitempty"`
	Host    string `json:"host,omitempty"`
	IP      string `json:"ip,omitempty"`
	Port    uint16 `json:"port,omitempty"`
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
}

func (p Policy) isDefaultDeny() bool {
	return strings.EqualFold(strings.TrimSpace(p.Default), "deny")
}

// RequiresHostCheck reports whether this policy constrains hostnames (so DNS/SNI/HTTP-Host
// inspection must run in addition to IP checks).
func (p Policy) RequiresHostCheck() bool {
	return p.DenyAll || p.isDefaultDeny() || len(p.AllowHosts) > 0 || len(p.DenyHosts) > 0
}

// Validate checks policy syntax and field invariants.
func (p Policy) Validate() error {
	switch strings.ToLower(strings.TrimSpace(p.Default)) {
	case "", "allow_public", "deny":
	default:
		return fmt.Errorf("netguard: invalid default %q (want allow_public or deny)", p.Default)
	}
	for _, pat := range p.AllowHosts {
		if err := validateHostPattern(pat); err != nil {
			return fmt.Errorf("allow_hosts %q: %w", pat, err)
		}
	}
	for _, pat := range p.DenyHosts {
		if err := validateHostPattern(pat); err != nil {
			return fmt.Errorf("deny_hosts %q: %w", pat, err)
		}
	}
	for _, cidr := range p.AllowCIDRs {
		if !cidr.IsValid() {
			return fmt.Errorf("allow_cidrs contains invalid prefix")
		}
	}
	for _, cidr := range p.DenyCIDRs {
		if !cidr.IsValid() {
			return fmt.Errorf("deny_cidrs contains invalid prefix")
		}
	}
	for _, port := range p.AllowPorts {
		if port == 0 {
			return fmt.Errorf("allow_ports cannot contain port 0")
		}
	}
	for _, port := range p.DenyPorts {
		if port == 0 {
			return fmt.Errorf("deny_ports cannot contain port 0")
		}
	}
	if p.MaxConns < 0 || p.MaxEgressBytes < 0 || p.MaxIngressBytes < 0 || p.MaxTotalBytes < 0 {
		return fmt.Errorf("transport limits must be non-negative")
	}
	if err := p.Egress.Validate(); err != nil {
		return err
	}
	return nil
}

func validateHostPattern(pat string) error {
	s := normalizeHost(pat)
	if s == "" {
		return fmt.Errorf("empty host pattern")
	}
	if s == "*" {
		return nil
	}
	if strings.ContainsAny(s, ",@/\\ \t\r\n\x00") {
		return fmt.Errorf("invalid characters in host pattern %q", pat)
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return nil
	}
	if strings.ContainsRune(s, ':') {
		return fmt.Errorf("unexpected ':' in host pattern %q", pat)
	}
	if strings.Contains(s[1:], "*") {
		return fmt.Errorf("wildcard '*' is only allowed as leading '*.'")
	}
	if strings.HasPrefix(s, "*") && !strings.HasPrefix(s, "*.") {
		return fmt.Errorf("wildcard pattern must be '*' or '*.domain'")
	}
	return nil
}

func normalizeHost(host string) string {
	h := strings.TrimSpace(host)
	h = strings.ToLower(h)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return h
}

// MatchHost reports whether host matches any pattern in patterns.
// Supported patterns: "*" (any host), exact hostnames, and "*.domain.tld"
// (strict subdomain match — does not match bare "domain.tld").
func MatchHost(host string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	for _, raw := range patterns {
		pat := normalizeHost(raw)
		if pat == "" {
			continue
		}
		if pat == "*" || pat == h {
			return true
		}
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:] // ".domain.tld"
			if strings.HasSuffix(h, suffix) && len(h) > len(suffix) {
				return true
			}
		}
	}
	return false
}

// hostPatternSubset reports whether every concrete hostname matching sub also
// matches super.
func hostPatternSubset(sub, super string) bool {
	sub = normalizeHost(sub)
	super = normalizeHost(super)
	if sub == "" || super == "" {
		return false
	}
	if super == "*" || sub == super {
		return true
	}
	if strings.HasPrefix(super, "*.") {
		if strings.HasPrefix(sub, "*.") {
			return strings.HasSuffix(sub, super[1:]) && len(sub) > len(super[1:])
		}
		return MatchHost(sub, []string{super})
	}
	return false
}

// MatchesAllowCIDR reports whether unmapped addr matches any configured AllowCIDRs prefix.
func (p Policy) MatchesAllowCIDR(addr netip.Addr) bool {
	if !addr.IsValid() || len(p.AllowCIDRs) == 0 {
		return false
	}
	a := addr.Unmap()
	for _, prefix := range p.AllowCIDRs {
		if prefix.Masked().Contains(a) {
			return true
		}
	}
	return false
}

// CheckPort checks port against DenyPorts and AllowPorts.
func (p Policy) CheckPort(port uint16) error {
	if p.DenyAll {
		return p.block(netip.Addr{}, "policy denies all outbound connections")
	}
	if slices.Contains(p.DenyPorts, port) {
		return p.block(netip.Addr{}, fmt.Sprintf("port %d is denied by ACL", port))
	}
	if len(p.AllowPorts) > 0 && !slices.Contains(p.AllowPorts, port) {
		return p.block(netip.Addr{}, fmt.Sprintf("port %d is not in allow_ports", port))
	}
	return nil
}

// CheckHost checks a hostname or literal IP string against host and IP ACLs.
// Domains permitted here must still pass Check(resolvedIP) at dial time.
func (p Policy) CheckHost(host string) error {
	if p.DenyAll {
		return p.block(netip.Addr{}, "policy denies all outbound connections")
	}
	h := normalizeHost(host)
	if h == "" {
		return p.block(netip.Addr{}, "empty host")
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		unmapped := addr.Unmap()
		if MatchHost(h, p.DenyHosts) {
			return p.block(unmapped, fmt.Sprintf("host %q is denied by ACL", h))
		}
		if p.isDefaultDeny() || len(p.AllowHosts) > 0 {
			explicitIP := false
			for _, raw := range p.AllowHosts {
				if normalizeHost(raw) == h {
					explicitIP = true
					break
				}
			}
			if !p.AllowRawIP && !p.MatchesAllowCIDR(unmapped) && !explicitIP {
				return p.block(unmapped, "raw IP address blocked when host allowlist is active")
			}
		}
		return p.Check(addr)
	}
	if MatchHost(h, p.DenyHosts) {
		return p.block(netip.Addr{}, fmt.Sprintf("host %q is denied by ACL", h))
	}
	if p.isDefaultDeny() || len(p.AllowHosts) > 0 {
		if !MatchHost(h, p.AllowHosts) {
			return p.block(netip.Addr{}, fmt.Sprintf("host %q is not in allow_hosts", h))
		}
	}
	return nil
}

// CheckHostPort checks both port and host/IP against the ACL.
func (p Policy) CheckHostPort(host string, port uint16) error {
	if err := p.CheckPort(port); err != nil {
		return err
	}
	return p.CheckHost(host)
}

// NarrowHosts returns a copy of p tightened to also require matching hosts
// when hosts is non-empty, leaving all other fields (AllowPrivate, CIDRs,
// ports, limits) intact. An empty slice returns p unchanged.
func (p Policy) NarrowHosts(hosts []string) Policy {
	if len(hosts) == 0 {
		return p
	}
	child := p
	child.AllowHosts = hosts
	return p.Narrow(child)
}

// Narrow returns the monotonic intersection (p ∩ child): the resulting policy
// never permits any host, IP, CIDR, port, protocol, or limit that was refused
// by either p or child.
func (p Policy) Narrow(child Policy) Policy {
	if p.DenyAll || child.DenyAll {
		return Policy{DenyAll: true}
	}

	var out Policy
	if p.isDefaultDeny() || child.isDefaultDeny() {
		out.Default = "deny"
	} else if p.Default != "" {
		out.Default = strings.ToLower(strings.TrimSpace(p.Default))
	} else {
		out.Default = strings.ToLower(strings.TrimSpace(child.Default))
	}

	out.AllowPrivate = p.AllowPrivate && child.AllowPrivate
	out.AllowUDP = p.AllowUDP && child.AllowUDP
	out.AllowRawIP = p.AllowRawIP && child.AllowRawIP

	out.DenyHosts = mergeHostPatterns(p.DenyHosts, child.DenyHosts)
	out.DenyCIDRs = mergePrefixes(p.DenyCIDRs, child.DenyCIDRs)
	out.DenyPorts = mergePorts(p.DenyPorts, child.DenyPorts)

	// Narrow ports.
	var portsEmpty bool
	out.AllowPorts, portsEmpty = intersectPorts(p.AllowPorts, child.AllowPorts)
	if portsEmpty {
		return Policy{DenyAll: true}
	}

	// Narrow hosts.
	var hostsEmpty bool
	out.AllowHosts, hostsEmpty = intersectHosts(p, child)

	// Narrow CIDRs.
	out.AllowCIDRs = intersectAllowCIDRs(p, child)

	if hostsEmpty && len(out.AllowCIDRs) == 0 {
		return Policy{DenyAll: true}
	}
	if hostsEmpty && len(out.AllowCIDRs) > 0 {
		// Only explicit AllowCIDRs remain valid (no domains).
		out.Default = "deny"
		out.AllowHosts = nil
	}

	out.MaxConns = minPosInt(p.MaxConns, child.MaxConns)
	out.MaxEgressBytes = minPosInt64(p.MaxEgressBytes, child.MaxEgressBytes)
	out.MaxIngressBytes = minPosInt64(p.MaxIngressBytes, child.MaxIngressBytes)
	out.MaxTotalBytes = minPosInt64(p.MaxTotalBytes, child.MaxTotalBytes)
	// Never let Narrow() silently strip or replace parent's host egress binding.
	out.Egress = p.Egress.Clone()
	out.EgressDirect = p.EgressDirect
	return out
}

// Digest returns a deterministic short hash of the canonical policy fields.
func (p Policy) Digest() string {
	b, _ := json.Marshal(p)
	h := sha256.New()
	_, _ = h.Write(b)
	if !p.Egress.IsZero() {
		eg := p.Egress.Clone()
		sort.Strings(eg.BypassHosts)
		sort.Strings(eg.DNSServers)
		eb, _ := json.Marshal(struct {
			Interface   string   `json:"interface,omitempty"`
			LocalAddr   string   `json:"local_addr,omitempty"`
			ProxyURL    string   `json:"proxy_url,omitempty"`
			ProxyDNS    bool     `json:"proxy_dns,omitempty"`
			BypassHosts []string `json:"bypass_hosts,omitempty"`
			DNSServers  []string `json:"dns_servers,omitempty"`
		}{
			Interface:   eg.Interface,
			LocalAddr:   eg.LocalAddr,
			ProxyURL:    eg.ProxyURL,
			ProxyDNS:    eg.ProxyDNS,
			BypassHosts: eg.BypassHosts,
			DNSServers:  eg.DNSServers,
		})
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(eb)
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

func mergeHostPatterns(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(a)+len(b))
	var out []string
	for _, list := range [][]string{a, b} {
		for _, raw := range list {
			n := normalizeHost(raw)
			if n == "" {
				continue
			}
			if _, ok := seen[n]; ok {
				continue
			}
			seen[n] = struct{}{}
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func mergePrefixes(a, b []netip.Prefix) []netip.Prefix {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[netip.Prefix]struct{}, len(a)+len(b))
	var out []netip.Prefix
	for _, list := range [][]netip.Prefix{a, b} {
		for _, pfx := range list {
			if !pfx.IsValid() {
				continue
			}
			m := pfx.Masked()
			if _, ok := seen[m]; ok {
				continue
			}
			seen[m] = struct{}{}
			out = append(out, m)
		}
	}
	slices.SortFunc(out, func(x, y netip.Prefix) int {
		return strings.Compare(x.String(), y.String())
	})
	return out
}

func mergePorts(a, b []uint16) []uint16 {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[uint16]struct{}, len(a)+len(b))
	var out []uint16
	for _, list := range [][]uint16{a, b} {
		for _, port := range list {
			if port == 0 {
				continue
			}
			if _, ok := seen[port]; ok {
				continue
			}
			seen[port] = struct{}{}
			out = append(out, port)
		}
	}
	slices.Sort(out)
	return out
}

func intersectPorts(a, b []uint16) (out []uint16, impossible bool) {
	aNorm := mergePorts(a, nil)
	bNorm := mergePorts(b, nil)
	if len(aNorm) == 0 {
		return bNorm, false
	}
	if len(bNorm) == 0 {
		return aNorm, false
	}
	bSet := make(map[uint16]bool, len(bNorm))
	for _, port := range bNorm {
		bSet[port] = true
	}
	for _, port := range aNorm {
		if bSet[port] {
			out = append(out, port)
		}
	}
	if len(out) == 0 {
		return nil, true
	}
	return out, false
}

func intersectHosts(p, c Policy) (hosts []string, impossible bool) {
	pNoDomains := p.isDefaultDeny() && len(p.AllowHosts) == 0
	cNoDomains := c.isDefaultDeny() && len(c.AllowHosts) == 0
	if pNoDomains || cNoDomains {
		return nil, true
	}
	pAll := !p.isDefaultDeny() && len(p.AllowHosts) == 0
	cAll := !c.isDefaultDeny() && len(c.AllowHosts) == 0
	if pAll && cAll {
		return nil, false
	}
	if pAll {
		return mergeHostPatterns(c.AllowHosts, nil), false
	}
	if cAll {
		return mergeHostPatterns(p.AllowHosts, nil), false
	}

	seen := map[string]struct{}{}
	add := func(pat string) {
		n := normalizeHost(pat)
		if n == "" {
			return
		}
		if _, ok := seen[n]; ok {
			return
		}
		seen[n] = struct{}{}
		hosts = append(hosts, n)
	}
	for _, ph := range p.AllowHosts {
		for _, ch := range c.AllowHosts {
			if hostPatternSubset(ph, ch) {
				add(ph)
			} else if hostPatternSubset(ch, ph) {
				add(ch)
			}
		}
	}
	sort.Strings(hosts)
	if len(hosts) == 0 {
		return nil, true
	}
	return hosts, false
}

func intersectAllowCIDRs(p, c Policy) []netip.Prefix {
	pList := mergePrefixes(p.AllowCIDRs, nil)
	cList := mergePrefixes(c.AllowCIDRs, nil)

	switch {
	case len(pList) > 0 && len(cList) > 0:
		var out []netip.Prefix
		for _, ap := range pList {
			for _, cp := range cList {
				if !ap.Overlaps(cp) {
					continue
				}
				if ap.Bits() >= cp.Bits() {
					out = append(out, ap)
				} else {
					out = append(out, cp)
				}
			}
		}
		return mergePrefixes(out, nil)

	case len(pList) == 0 && len(cList) > 0:
		if p.isDefaultDeny() {
			return nil
		}
		if p.AllowPrivate {
			return cList
		}
		// Without parent AllowPrivate or parent AllowCIDRs, child may only
		// narrow to public prefixes (not private/loopback ranges).
		var out []netip.Prefix
		for _, cp := range cList {
			if prefixContainsNonPublic(cp) {
				continue
			}
			out = append(out, cp)
		}
		return out

	case len(pList) > 0 && len(cList) == 0:
		if c.isDefaultDeny() {
			return nil
		}
		return pList

	default:
		return nil
	}
}

func prefixContainsNonPublic(pfx netip.Prefix) bool {
	if !pfx.IsValid() {
		return true
	}
	m := pfx.Masked()
	if m.Addr().Is4In6() {
		if m.Bits() < 96 {
			return true
		}
		m = netip.PrefixFrom(m.Addr().Unmap(), m.Bits()-96).Masked()
	}
	a := m.Addr().Unmap()
	if !a.IsGlobalUnicast() {
		return true
	}
	for _, b := range blockedPrefixes {
		if b.prefix.Overlaps(m) {
			return true
		}
	}
	return false
}

func minPosInt(a, b int) int {
	if a <= 0 {
		return b
	}
	if b <= 0 || a < b {
		return a
	}
	return b
}

func minPosInt64(a, b int64) int64 {
	if a <= 0 {
		return b
	}
	if b <= 0 || a < b {
		return a
	}
	return b
}
