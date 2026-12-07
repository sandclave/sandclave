package netstack

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// handleDNS parses a single DNS wire query from the sandbox, resolves the name
// upstream, strips any address disallowed by netguard.Policy, and returns the
// encoded wire reply. If upstream returned addresses and every single one is
// disallowed by netguard, handleDNS responds with REFUSED and counts it.
func (r *Router) handleDNS(ctx context.Context, reqWire []byte) []byte {
	var p dnsmessage.Parser
	hdr, err := p.Start(reqWire)
	if err != nil {
		return buildDNSError(hdr, dnsmessage.Question{}, dnsmessage.RCodeFormatError)
	}
	if hdr.Response || hdr.OpCode != 0 {
		return buildDNSError(hdr, dnsmessage.Question{}, dnsmessage.RCodeNotImplemented)
	}
	q, err := p.Question()
	if err != nil {
		return buildDNSError(hdr, dnsmessage.Question{}, dnsmessage.RCodeFormatError)
	}
	if q.Class != dnsmessage.ClassINET || (q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA) {
		return buildDNSError(hdr, q, dnsmessage.RCodeNotImplemented)
	}

	host := strings.TrimSuffix(q.Name.String(), ".")
	if host == "" {
		return buildDNSError(hdr, q, dnsmessage.RCodeNameError)
	}

	// Check host ACL before resolution (and support literal IP queries cleanly).
	if err := r.policy.NetGuard.CheckHost(host); err != nil {
		r.blockedDNS.Add(1)
		r.log.Warn("netstack blocked DNS query by ACL", "host", host, "err", err)
		return buildDNSError(hdr, q, dnsmessage.RCodeRefused)
	}
	if lit, err := netip.ParseAddr(host); err == nil {
		lit = lit.Unmap()
		if r.policy.NetGuard.Check(lit) != nil {
			r.blockedDNS.Add(1)
			r.log.Warn("netstack blocked literal DNS query", "host", host, "addr", lit.String())
			return buildDNSError(hdr, q, dnsmessage.RCodeRefused)
		}
		var v4s []netip.Addr
		var v6s []netip.Addr
		if lit.Is4() {
			v4s = append(v4s, lit)
		} else if lit.Is6() {
			v6s = append(v6s, lit)
		}
		return buildDNSAnswer(hdr, q, v4s, v6s)
	}

	lookupCtx, cancel := context.WithTimeout(ctx, defaultDNSTimeout)
	defer cancel()

	ips, err := r.policy.lookupIPAddr(lookupCtx, host)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return buildDNSError(hdr, q, dnsmessage.RCodeNameError)
		}
		return buildDNSError(hdr, q, dnsmessage.RCodeServerFailure)
	}

	var v4s, v6s []netip.Addr
	totalValid := 0
	for _, entry := range ips {
		addr, ok := netip.AddrFromSlice(entry.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		totalValid++
		if err := r.policy.NetGuard.Check(addr); err != nil {
			r.log.Warn("netstack stripped disallowed DNS answer", "host", host, "addr", addr.String(), "err", err)
			continue
		}
		r.recordDNSLease(addr, host)
		if addr.Is4() {
			v4s = append(v4s, addr)
		} else if addr.Is6() {
			v6s = append(v6s, addr)
		}
	}

	if totalValid > 0 && len(v4s) == 0 && len(v6s) == 0 {
		r.blockedDNS.Add(1)
		r.log.Warn("netstack refused DNS response: all resolved addresses blocked", "host", host)
		return buildDNSError(hdr, q, dnsmessage.RCodeRefused)
	}
	return buildDNSAnswer(hdr, q, v4s, v6s)
}

func buildDNSError(req dnsmessage.Header, q dnsmessage.Question, code dnsmessage.RCode) []byte {
	resp := dnsmessage.NewBuilder(make([]byte, 0, 128), dnsmessage.Header{
		ID:                 req.ID,
		Response:           true,
		RecursionDesired:   req.RecursionDesired,
		RecursionAvailable: true,
		RCode:              code,
	})
	if q.Name.Length > 0 {
		if err := resp.StartQuestions(); err == nil {
			_ = resp.Question(q)
		}
	}
	out, err := resp.Finish()
	if err != nil {
		return nil
	}
	return out
}

func buildDNSAnswer(req dnsmessage.Header, q dnsmessage.Question, v4s, v6s []netip.Addr) []byte {
	resp := dnsmessage.NewBuilder(make([]byte, 0, 512), dnsmessage.Header{
		ID:                 req.ID,
		Response:           true,
		RecursionDesired:   req.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	if err := resp.StartQuestions(); err != nil {
		return nil
	}
	if err := resp.Question(q); err != nil {
		return nil
	}
	if err := resp.StartAnswers(); err != nil {
		return nil
	}

	hdr := dnsmessage.ResourceHeader{
		Name:  q.Name,
		Type:  q.Type,
		Class: dnsmessage.ClassINET,
		TTL:   60,
	}
	switch q.Type {
	case dnsmessage.TypeA:
		for _, ip := range v4s {
			_ = resp.AResource(hdr, dnsmessage.AResource{A: ip.As4()})
		}
	case dnsmessage.TypeAAAA:
		for _, ip := range v6s {
			_ = resp.AAAAResource(hdr, dnsmessage.AAAAResource{AAAA: ip.As16()})
		}
	}
	out, err := resp.Finish()
	if err != nil {
		return nil
	}
	return out
}
