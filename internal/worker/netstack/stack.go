package netstack

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"

	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const gatewayNICID tcpip.NICID = 1

// Router terminates guest network frames on a gVisor tcpip.Stack and relays
// permitted TCP and DNS/UDP flows to the host network through netguard.Policy.
type Router struct {
	stack  *stack.Stack
	policy Policy
	log    *slog.Logger

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	wg        sync.WaitGroup
	sem       chan struct{}

	mu     sync.Mutex
	active map[io.Closer]struct{}

	dnsMu     sync.RWMutex
	dnsLeases map[netip.Addr]map[string]time.Time

	trafficMu    sync.Mutex
	egressBytes  atomic.Int64
	ingressBytes atomic.Int64
	blockedConns atomic.Int64
	blockedDNS   atomic.Int64
	totalConns   atomic.Int64
}

// New attaches a userspace TCP/IP router to linkEP and starts intercepting
// outbound flows from the guest netns. The caller retains ownership of any
// underlying file descriptor wrapped by linkEP and must close it only after
// Router.Close returns.
func New(linkEP stack.LinkEndpoint, policy Policy, log *slog.Logger) (*Router, error) {
	if linkEP == nil {
		return nil, fmt.Errorf("netstack: link endpoint is required")
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	policy = policy.withDefaults()

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
			arp.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
			icmp.NewProtocol4,
			icmp.NewProtocol6,
		},
	})

	if tcperr := s.CreateNIC(gatewayNICID, linkEP); tcperr != nil {
		s.Close()
		s.Wait()
		return nil, fmt.Errorf("netstack: create nic: %s", tcperr)
	}

	gw4 := netip.MustParseAddr(GatewayIPv4).As4()
	if tcperr := s.AddProtocolAddress(gatewayNICID, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4Slice(gw4[:]),
			PrefixLen: IPv4PrefixLen,
		},
	}, stack.AddressProperties{}); tcperr != nil {
		s.Close()
		s.Wait()
		return nil, fmt.Errorf("netstack: add ipv4 address: %s", tcperr)
	}

	gw6 := netip.MustParseAddr(GatewayIPv6).As16()
	if tcperr := s.AddProtocolAddress(gatewayNICID, tcpip.ProtocolAddress{
		Protocol: ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom16Slice(gw6[:]),
			PrefixLen: IPv6PrefixLen,
		},
	}, stack.AddressProperties{}); tcperr != nil {
		s.Close()
		s.Wait()
		return nil, fmt.Errorf("netstack: add ipv6 address: %s", tcperr)
	}

	// Promiscuous + spoofing allow the router stack to terminate packets
	// addressed to arbitrary remote internet hosts rather than only GatewayIPv4.
	if tcperr := s.SetPromiscuousMode(gatewayNICID, true); tcperr != nil {
		s.Close()
		s.Wait()
		return nil, fmt.Errorf("netstack: promiscuous mode: %s", tcperr)
	}
	if tcperr := s.SetSpoofing(gatewayNICID, true); tcperr != nil {
		s.Close()
		s.Wait()
		return nil, fmt.Errorf("netstack: spoofing mode: %s", tcperr)
	}

	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: gatewayNICID},
		{Destination: header.IPv6EmptySubnet, NIC: gatewayNICID},
	})

	ctx, cancel := context.WithCancel(context.Background())
	r := &Router{
		stack:     s,
		policy:    policy,
		log:       log.With("module", "netstack"),
		ctx:       ctx,
		cancel:    cancel,
		sem:       make(chan struct{}, policy.MaxConns),
		active:    make(map[io.Closer]struct{}),
		dnsLeases: make(map[netip.Addr]map[string]time.Time),
	}

	tcpFwd := tcp.NewForwarder(s, 0, policy.MaxConns*2, r.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, r.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return r, nil
}

// Stats returns a point-in-time snapshot of traffic and block counters.
func (r *Router) Stats() Stats {
	return Stats{
		EgressBytes:  r.egressBytes.Load(),
		IngressBytes: r.ingressBytes.Load(),
		BlockedConns: r.blockedConns.Load(),
		BlockedDNS:   r.blockedDNS.Load(),
		TotalConns:   r.totalConns.Load(),
	}
}

// Close cancels all active flows, shuts down the netstack, and waits for
// forwarding goroutines to exit. It is safe to call more than once.
func (r *Router) Close() error {
	r.closeOnce.Do(func() {
		r.cancel()
		r.closeActive()
		r.stack.Close()
		r.stack.Wait()
		r.wg.Wait()
	})
	return nil
}

func (r *Router) track(c io.Closer) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		return false
	}
	r.active[c] = struct{}{}
	return true
}

func (r *Router) untrack(c io.Closer) {
	r.mu.Lock()
	delete(r.active, c)
	r.mu.Unlock()
}

func (r *Router) closeActive() {
	r.mu.Lock()
	items := make([]io.Closer, 0, len(r.active))
	for c := range r.active {
		items = append(items, c)
	}
	r.active = map[io.Closer]struct{}{}
	r.mu.Unlock()
	for _, c := range items {
		_ = c.Close()
	}
}

func tcpipAddrToNetip(a tcpip.Address) netip.Addr {
	addr, ok := netip.AddrFromSlice(a.AsSlice())
	if !ok {
		return netip.Addr{}
	}
	return addr.Unmap()
}

func (r *Router) bandwidthExhausted() bool {
	egress := r.egressBytes.Load()
	ingress := r.ingressBytes.Load()
	if r.policy.MaxEgressBytes > 0 && egress >= r.policy.MaxEgressBytes {
		return true
	}
	if r.policy.MaxIngressBytes > 0 && ingress >= r.policy.MaxIngressBytes {
		return true
	}
	if r.policy.MaxTotalBytes > 0 && egress+ingress >= r.policy.MaxTotalBytes {
		return true
	}
	return false
}

func (r *Router) egressExhausted() bool {
	if r.policy.MaxEgressBytes > 0 && r.egressBytes.Load() >= r.policy.MaxEgressBytes {
		return true
	}
	if r.policy.MaxTotalBytes > 0 && r.egressBytes.Load()+r.ingressBytes.Load() >= r.policy.MaxTotalBytes {
		return true
	}
	return false
}

func (r *Router) reserveDirection(want int64, isEgress bool) int64 {
	if want <= 0 {
		return 0
	}
	r.trafficMu.Lock()
	defer r.trafficMu.Unlock()
	eg := r.egressBytes.Load()
	in := r.ingressBytes.Load()
	grant := want
	if isEgress && r.policy.MaxEgressBytes > 0 {
		rem := r.policy.MaxEgressBytes - eg
		if rem <= 0 {
			return 0
		}
		if grant > rem {
			grant = rem
		}
	}
	if !isEgress && r.policy.MaxIngressBytes > 0 {
		rem := r.policy.MaxIngressBytes - in
		if rem <= 0 {
			return 0
		}
		if grant > rem {
			grant = rem
		}
	}
	if r.policy.MaxTotalBytes > 0 {
		rem := r.policy.MaxTotalBytes - (eg + in)
		if rem <= 0 {
			return 0
		}
		if grant > rem {
			grant = rem
		}
	}
	if isEgress {
		r.egressBytes.Add(grant)
	} else {
		r.ingressBytes.Add(grant)
	}
	return grant
}

// reserveEgress atomically reserves up to want bytes against MaxEgressBytes and MaxTotalBytes.
func (r *Router) reserveEgress(want int64) int64 {
	return r.reserveDirection(want, true)
}

// reserveIngress atomically reserves up to want bytes against MaxIngressBytes and MaxTotalBytes.
func (r *Router) reserveIngress(want int64) int64 {
	return r.reserveDirection(want, false)
}

const dnsLeaseTTL = 5 * time.Minute

func normalizeLeaseHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

func (r *Router) recordDNSLease(addr netip.Addr, host string) {
	norm := normalizeLeaseHost(host)
	if !addr.IsValid() || norm == "" {
		return
	}
	unmapped := addr.Unmap()
	r.dnsMu.Lock()
	if r.dnsLeases == nil {
		r.dnsLeases = make(map[netip.Addr]map[string]time.Time)
	}
	if len(r.dnsLeases) > 4096 {
		now := time.Now()
		for k, hosts := range r.dnsLeases {
			for h, exp := range hosts {
				if now.After(exp) {
					delete(hosts, h)
				}
			}
			if len(hosts) == 0 {
				delete(r.dnsLeases, k)
			}
		}
	}
	hosts := r.dnsLeases[unmapped]
	if hosts == nil {
		hosts = make(map[string]time.Time)
		r.dnsLeases[unmapped] = hosts
	}
	hosts[norm] = time.Now().Add(dnsLeaseTTL)
	r.dnsMu.Unlock()
}

func (r *Router) hasValidDNSLease(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	unmapped := addr.Unmap()
	now := time.Now()
	r.dnsMu.RLock()
	hosts := r.dnsLeases[unmapped]
	valid := false
	for _, exp := range hosts {
		if !now.After(exp) {
			valid = true
			break
		}
	}
	r.dnsMu.RUnlock()
	return valid
}

func (r *Router) leasedHost(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	unmapped := addr.Unmap()
	now := time.Now()
	r.dnsMu.RLock()
	defer r.dnsMu.RUnlock()
	for h, exp := range r.dnsLeases[unmapped] {
		if !now.After(exp) {
			return h
		}
	}
	return ""
}

func (r *Router) hasValidDNSLeaseForHost(addr netip.Addr, host string) bool {
	norm := normalizeLeaseHost(host)
	if !addr.IsValid() || norm == "" {
		return false
	}
	unmapped := addr.Unmap()
	now := time.Now()
	r.dnsMu.RLock()
	hosts := r.dnsLeases[unmapped]
	exp, ok := hosts[norm]
	r.dnsMu.RUnlock()
	return ok && !now.After(exp)
}

func (r *Router) handleTCP(req *tcp.ForwarderRequest) {
	id := req.ID()
	dstAddr := tcpipAddrToNetip(id.LocalAddress)
	dstPort := id.LocalPort

	if err := r.policy.CheckDest(dstAddr, dstPort); err != nil {
		r.blockedConns.Add(1)
		r.log.Warn("netstack blocked tcp destination", "dst", dstAddr.String(), "port", dstPort, "err", err)
		req.Complete(true)
		return
	}
	if r.policy.NetGuard.RequiresHostCheck() && !r.policy.NetGuard.AllowRawIP && !r.policy.NetGuard.MatchesAllowCIDR(dstAddr) {
		if !r.hasValidDNSLease(dstAddr) {
			r.blockedConns.Add(1)
			r.log.Warn("netstack blocked raw IP without approved DNS lease", "dst", dstAddr.String(), "port", dstPort)
			req.Complete(true)
			return
		}
	}
	if r.bandwidthExhausted() {
		r.blockedConns.Add(1)
		r.log.Warn("netstack blocked tcp: bandwidth cap exhausted", "dst", dstAddr.String(), "port", dstPort,
			"max_egress_bytes", r.policy.MaxEgressBytes, "max_ingress_bytes", r.policy.MaxIngressBytes, "max_total_bytes", r.policy.MaxTotalBytes)
		req.Complete(true)
		return
	}
	select {
	case r.sem <- struct{}{}:
	default:
		r.blockedConns.Add(1)
		r.log.Warn("netstack blocked tcp: max concurrent connections reached", "max_conns", r.policy.MaxConns)
		req.Complete(true)
		return
	}

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer func() { <-r.sem }()

		if r.ctx.Err() != nil {
			req.Complete(true)
			return
		}

		if !r.policy.NetGuard.RequiresHostCheck() {
			dialCtx, cancelDial := context.WithTimeout(r.ctx, r.policy.DialTimeout)
			upstream, dialErr := r.policy.dialDestination(dialCtx, dstAddr, dstPort, r.leasedHost(dstAddr))
			cancelDial()
			if dialErr != nil {
				req.Complete(true)
				return
			}

			var wq waiter.Queue
			ep, tcperr := req.CreateEndpoint(&wq)
			if tcperr != nil {
				_ = upstream.Close()
				req.Complete(true)
				return
			}
			req.Complete(false)

			guest := gonet.NewTCPConn(&wq, ep)
			if !r.track(guest) || !r.track(upstream) {
				r.untrack(guest)
				r.untrack(upstream)
				_ = guest.Close()
				_ = upstream.Close()
				return
			}
			defer func() {
				r.untrack(guest)
				r.untrack(upstream)
				_ = guest.Close()
				_ = upstream.Close()
			}()

			r.relayTCP(guest, upstream, nil)
			return
		}

		// When host ACLs are active, accept the guest endpoint first so we can
		// inspect TLS SNI or HTTP Host header before dialing upstream.
		var wq waiter.Queue
		ep, tcperr := req.CreateEndpoint(&wq)
		if tcperr != nil {
			req.Complete(true)
			return
		}
		req.Complete(false)

		guest := gonet.NewTCPConn(&wq, ep)
		if !r.track(guest) {
			r.untrack(guest)
			_ = guest.Close()
			return
		}
		defer func() {
			r.untrack(guest)
			_ = guest.Close()
		}()

		// TCP segmentation must not change the host decision.
		var peekBuf [65536]byte
		_ = guest.SetReadDeadline(time.Now().Add(2 * time.Second))
		var peeked []byte
		for {
			n, err := guest.Read(peekBuf[len(peeked):])
			peeked = peekBuf[:len(peeked)+n]
			tls := len(peeked) > 0 && peeked[0] == 0x16
			if (tls && len(peeked) >= 5 && len(peeked) >= 5+int(binary.BigEndian.Uint16(peeked[3:5]))) || (!tls && (bytes.Contains(peeked, []byte("\r\n\r\n")) || bytes.Contains(peeked, []byte("\n\n")))) {
				break
			}
			if err != nil || n == 0 || len(peeked) == len(peekBuf) {
				r.blockedConns.Add(1)
				return
			}
		}
		_ = guest.SetReadDeadline(time.Time{})
		reqHost, kind, httpRes, ok := extractRequestedHost(peeked)
		if !ok || r.policy.NetGuard.CheckHost(reqHost) != nil {
			r.blockedConns.Add(1)
			return
		}
		if !r.policy.NetGuard.AllowRawIP && !r.policy.NetGuard.MatchesAllowCIDR(dstAddr) && !r.hasValidDNSLeaseForHost(dstAddr, reqHost) {
			r.blockedConns.Add(1)
			return
		}

		dialCtx, cancelDial := context.WithTimeout(r.ctx, r.policy.DialTimeout)
		upstream, dialErr := r.policy.dialDestination(dialCtx, dstAddr, dstPort, reqHost)
		cancelDial()
		if dialErr != nil {
			return
		}
		if !r.track(upstream) {
			r.untrack(upstream)
			_ = upstream.Close()
			return
		}
		defer func() {
			r.untrack(upstream)
			_ = upstream.Close()
		}()

		if kind == peekHTTP {
			r.relayHTTPOnce(guest, upstream, httpRes)
		} else {
			r.relayTCP(guest, upstream, peeked)
		}
	}()
}

func (r *Router) relayHTTPOnce(guest *gonet.TCPConn, upstream net.Conn, res httpPeekResult) {
	r.totalConns.Add(1)
	if !r.writeInitialEgress(upstream, res.headers) {
		return
	}

	var copyWG sync.WaitGroup
	copyWG.Add(2)

	// Guest -> upstream: forward only Request 1 body (CONNECT falls back to full tunnel).
	go func() {
		defer copyWG.Done()
		if bytes.HasPrefix(res.headers, []byte("CONNECT ")) {
			if len(res.extra) > 0 && !r.writeInitialEgress(upstream, res.extra) {
				return
			}
			r.copyEgress(upstream, guest)
		} else {
			switch res.bodyMode {
			case httpBodyContentLength:
				r.forwardFixedHTTPBody(upstream, guest, res.extra, res.contentLen)
			case httpBodyChunked:
				r.forwardChunkedHTTPBody(upstream, guest, res.extra)
			}
		}
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			_ = upstream.Close()
		}
	}()

	// Upstream -> guest.
	go func() {
		defer copyWG.Done()
		r.copyIngress(guest, upstream)
		_ = guest.CloseWrite()
	}()

	copyWG.Wait()
}

func (r *Router) writeInitialEgress(upstream net.Conn, data []byte) bool {
	if len(data) == 0 {
		return true
	}
	allowed := r.reserveEgress(int64(len(data)))
	if allowed <= 0 {
		if r.bandwidthExhausted() {
			r.closeActive()
		}
		return false
	}
	if _, werr := upstream.Write(data[:allowed]); werr != nil {
		return false
	}
	if allowed < int64(len(data)) {
		if r.bandwidthExhausted() {
			r.closeActive()
		}
		return false
	}
	return true
}

func (r *Router) forwardFixedHTTPBody(dst, src net.Conn, extra []byte, rem int64) {
	if rem > 0 && len(extra) > 0 {
		n := int64(len(extra))
		if n > rem {
			n = rem
		}
		if !r.writeInitialEgress(dst, extra[:n]) {
			return
		}
		rem -= n
	}
	buf := make([]byte, 32<<10)
	for rem > 0 {
		maxRead := len(buf)
		if rem < int64(maxRead) {
			maxRead = int(rem)
		}
		if r.policy.MaxEgressBytes > 0 {
			capRem := r.policy.MaxEgressBytes - r.egressBytes.Load()
			if capRem <= 0 {
				_ = dst.Close()
				return
			}
			if capRem < int64(maxRead) {
				maxRead = int(capRem)
			}
		}
		n, err := src.Read(buf[:maxRead])
		if n > 0 {
			if !r.writeInitialEgress(dst, buf[:n]) {
				return
			}
			rem -= int64(n)
		}
		if err != nil {
			return
		}
	}
}

func (r *Router) forwardChunkedHTTPBody(dst, src net.Conn, extra []byte) {
	br := bufio.NewReader(io.MultiReader(bytes.NewReader(extra), src))
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			if !r.writeInitialEgress(dst, line) {
				return
			}
			sz, ok := parseChunkSizeLine(bytes.TrimSuffix(line, []byte("\n")))
			if !ok {
				return
			}
			if sz == 0 {
				// Forward optional trailers until terminating CRLF.
				for {
					trLine, terr := br.ReadBytes('\n')
					if len(trLine) > 0 && !r.writeInitialEgress(dst, trLine) {
						return
					}
					if bytes.Equal(trLine, []byte("\r\n")) || bytes.Equal(trLine, []byte("\n")) || terr != nil {
						return
					}
				}
			}
			// Forward chunk data + CRLF.
			rem := sz + 2
			buf := make([]byte, 32<<10)
			for rem > 0 {
				chunk := len(buf)
				if rem < int64(chunk) {
					chunk = int(rem)
				}
				n, rerr := io.ReadFull(br, buf[:chunk])
				if n > 0 && !r.writeInitialEgress(dst, buf[:n]) {
					return
				}
				rem -= int64(n)
				if rerr != nil {
					return
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (r *Router) relayTCP(guest *gonet.TCPConn, upstream net.Conn, initialEgress []byte) {
	r.totalConns.Add(1)

	if len(initialEgress) > 0 {
		allowed := r.reserveEgress(int64(len(initialEgress)))
		if allowed <= 0 {
			if r.bandwidthExhausted() {
				r.closeActive()
			}
			return
		}
		if _, werr := upstream.Write(initialEgress[:allowed]); werr != nil {
			return
		}
		if allowed < int64(len(initialEgress)) {
			if r.bandwidthExhausted() {
				r.closeActive()
			}
			return
		}
	}

	var copyWG sync.WaitGroup
	copyWG.Add(2)

	// Guest -> upstream (egress, capped).
	go func() {
		defer copyWG.Done()
		r.copyEgress(upstream, guest)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			_ = upstream.Close()
		}
	}()

	// Upstream -> guest (ingress, capped when configured).
	go func() {
		defer copyWG.Done()
		r.copyIngress(guest, upstream)
		_ = guest.CloseWrite()
	}()

	copyWG.Wait()
}

func (r *Router) copyEgress(dst, src net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		maxChunk := len(buf)
		if r.policy.MaxEgressBytes > 0 {
			rem := r.policy.MaxEgressBytes - r.egressBytes.Load()
			if rem <= 0 {
				r.log.Warn("netstack closing flow: egress cap reached", "max_egress_bytes", r.policy.MaxEgressBytes)
				_ = dst.Close()
				_ = src.Close()
				return
			}
			if rem < int64(maxChunk) {
				maxChunk = int(rem)
			}
		}
		if r.policy.MaxTotalBytes > 0 {
			rem := r.policy.MaxTotalBytes - (r.egressBytes.Load() + r.ingressBytes.Load())
			if rem <= 0 {
				r.log.Warn("netstack closing active flows: total bandwidth cap reached", "max_total_bytes", r.policy.MaxTotalBytes)
				r.closeActive()
				_ = dst.Close()
				_ = src.Close()
				return
			}
			if rem < int64(maxChunk) {
				maxChunk = int(rem)
			}
		}
		nr, rerr := src.Read(buf[:maxChunk])
		if nr > 0 {
			allowed := r.reserveEgress(int64(nr))
			if allowed <= 0 {
				r.log.Warn("netstack closing flow: egress/total cap reached")
				if r.bandwidthExhausted() {
					r.closeActive()
				}
				_ = dst.Close()
				_ = src.Close()
				return
			}
			if _, werr := dst.Write(buf[:allowed]); werr != nil {
				return
			}
			if allowed < int64(nr) {
				r.log.Warn("netstack closing flow: egress/total cap reached mid-chunk")
				if r.bandwidthExhausted() {
					r.closeActive()
				}
				_ = dst.Close()
				_ = src.Close()
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func (r *Router) copyIngress(dst, src net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		maxChunk := len(buf)
		if r.policy.MaxIngressBytes > 0 {
			rem := r.policy.MaxIngressBytes - r.ingressBytes.Load()
			if rem <= 0 {
				r.log.Warn("netstack closing flow: ingress cap reached", "max_ingress_bytes", r.policy.MaxIngressBytes)
				_ = dst.Close()
				_ = src.Close()
				return
			}
			if rem < int64(maxChunk) {
				maxChunk = int(rem)
			}
		}
		if r.policy.MaxTotalBytes > 0 {
			rem := r.policy.MaxTotalBytes - (r.egressBytes.Load() + r.ingressBytes.Load())
			if rem <= 0 {
				r.log.Warn("netstack closing active flows: total bandwidth cap reached", "max_total_bytes", r.policy.MaxTotalBytes)
				r.closeActive()
				_ = dst.Close()
				_ = src.Close()
				return
			}
			if rem < int64(maxChunk) {
				maxChunk = int(rem)
			}
		}
		nr, rerr := src.Read(buf[:maxChunk])
		if nr > 0 {
			allowed := r.reserveIngress(int64(nr))
			if allowed <= 0 {
				r.log.Warn("netstack closing flow: ingress/total cap reached")
				if r.bandwidthExhausted() {
					r.closeActive()
				}
				_ = dst.Close()
				_ = src.Close()
				return
			}
			if _, werr := dst.Write(buf[:allowed]); werr != nil {
				return
			}
			if allowed < int64(nr) {
				r.log.Warn("netstack closing flow: ingress/total cap reached mid-chunk")
				if r.bandwidthExhausted() {
					r.closeActive()
				}
				_ = dst.Close()
				_ = src.Close()
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func (r *Router) handleUDP(req *udp.ForwarderRequest) bool {
	id := req.ID()
	dstAddr := tcpipAddrToNetip(id.LocalAddress)
	dstPort := id.LocalPort

	if dstPort == 53 {
		if slices.Contains(r.policy.NetGuard.DenyPorts, 53) {
			r.blockedConns.Add(1)
			return true
		}
		select {
		case r.sem <- struct{}{}:
			return r.serveDNSUDP(req)
		default:
			r.blockedConns.Add(1)
			return true
		}
	}

	if r.policy.NetGuard.RequiresHostCheck() && !r.hasValidDNSLease(dstAddr) {
		r.blockedConns.Add(1)
		return true
	}
	if !r.policy.AllowUDP || strings.TrimSpace(r.policy.NetGuard.Egress.ProxyURL) != "" {
		r.blockedConns.Add(1)
		r.log.Warn("netstack dropped non-DNS udp flow", "dst", dstAddr.String(), "port", dstPort)
		return true
	}
	if err := r.policy.CheckDest(dstAddr, dstPort); err != nil {
		r.blockedConns.Add(1)
		r.log.Warn("netstack blocked udp destination", "dst", dstAddr.String(), "port", dstPort, "err", err)
		return true
	}
	if r.bandwidthExhausted() {
		r.blockedConns.Add(1)
		return true
	}
	select {
	case r.sem <- struct{}{}:
	default:
		r.blockedConns.Add(1)
		return true
	}

	var wq waiter.Queue
	ep, tcperr := req.CreateEndpoint(&wq)
	if tcperr != nil {
		<-r.sem
		return false
	}
	guest := gonet.NewUDPConn(&wq, ep)

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer func() { <-r.sem }()

		dialCtx, cancelDial := context.WithTimeout(r.ctx, r.policy.DialTimeout)
		target := net.JoinHostPort(dstAddr.String(), strconv.Itoa(int(dstPort)))
		upstream, err := r.policy.dialContext(dialCtx, "udp", target)
		cancelDial()
		if err != nil {
			_ = guest.Close()
			return
		}
		if !r.track(guest) || !r.track(upstream) {
			r.untrack(guest)
			r.untrack(upstream)
			_ = guest.Close()
			_ = upstream.Close()
			return
		}
		defer func() {
			r.untrack(guest)
			r.untrack(upstream)
			_ = guest.Close()
			_ = upstream.Close()
		}()

		r.totalConns.Add(1)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			buf := make([]byte, 64<<10)
			for {
				_ = guest.SetReadDeadline(time.Now().Add(r.policy.IdleTimeout))
				n, rerr := guest.Read(buf)
				if n > 0 {
					allowed := r.reserveEgress(int64(n))
					if allowed < int64(n) {
						_ = guest.Close()
						_ = upstream.Close()
						return
					}
					if _, werr := upstream.Write(buf[:n]); werr != nil {
						return
					}
				}
				if rerr != nil {
					_ = upstream.Close()
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, 64<<10)
			for {
				_ = upstream.SetReadDeadline(time.Now().Add(r.policy.IdleTimeout))
				n, rerr := upstream.Read(buf)
				if n > 0 {
					allowed := r.reserveIngress(int64(n))
					if allowed < int64(n) {
						if r.bandwidthExhausted() {
							r.closeActive()
						}
						_ = guest.Close()
						_ = upstream.Close()
						return
					}
					if _, werr := guest.Write(buf[:n]); werr != nil {
						return
					}
				}
				if rerr != nil {
					_ = guest.Close()
					return
				}
			}
		}()
		wg.Wait()
	}()
	return true
}

func (r *Router) serveDNSUDP(req *udp.ForwarderRequest) bool {
	var wq waiter.Queue
	ep, tcperr := req.CreateEndpoint(&wq)
	if tcperr != nil {
		<-r.sem
		return false
	}
	conn := gonet.NewUDPConn(&wq, ep)
	if !r.track(conn) {
		<-r.sem
		_ = conn.Close()
		return true
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer func() { <-r.sem }()
		defer func() {
			r.untrack(conn)
			_ = conn.Close()
		}()
		buf := make([]byte, 4096)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(defaultDNSTimeout))
			n, rerr := conn.Read(buf)
			if n > 0 {
				if r.reserveEgress(int64(n)) < int64(n) {
					r.blockedDNS.Add(1)
					return
				}
				resp := r.handleDNS(r.ctx, buf[:n])
				if len(resp) > 0 {
					if r.reserveIngress(int64(len(resp))) < int64(len(resp)) {
						r.blockedDNS.Add(1)
						return
					}
					_, _ = conn.Write(resp)
				}
			}
			if rerr != nil {
				return
			}
		}
	}()
	return true
}
