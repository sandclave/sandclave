package netstack

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type testPair struct {
	guest  *stack.Stack
	router *Router
}

func newTestPair(t *testing.T, policy Policy) *testPair {
	t.Helper()

	guestEP := channel.New(256, DefaultMTU, GuestMAC)
	routerEP := channel.New(256, DefaultMTU, GatewayMAC)

	router, err := New(routerEP, policy, nil)
	if err != nil {
		t.Fatalf("netstack.New: %v", err)
	}

	guest := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})
	const guestNICID tcpip.NICID = 1
	if tcperr := guest.CreateNIC(guestNICID, guestEP); tcperr != nil {
		t.Fatalf("guest.CreateNIC: %s", tcperr)
	}
	guestV4 := netip.MustParseAddr(GuestIPv4).As4()
	if tcperr := guest.AddProtocolAddress(guestNICID, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom4Slice(guestV4[:]),
			PrefixLen: IPv4PrefixLen,
		},
	}, stack.AddressProperties{}); tcperr != nil {
		t.Fatalf("guest add v4: %s", tcperr)
	}
	guestV6 := netip.MustParseAddr(GuestIPv6).As16()
	if tcperr := guest.AddProtocolAddress(guestNICID, tcpip.ProtocolAddress{
		Protocol: ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFrom16Slice(guestV6[:]),
			PrefixLen: IPv6PrefixLen,
		},
	}, stack.AddressProperties{}); tcperr != nil {
		t.Fatalf("guest add v6: %s", tcperr)
	}
	gw4 := netip.MustParseAddr(GatewayIPv4).As4()
	gw6 := netip.MustParseAddr(GatewayIPv6).As16()
	guest.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, Gateway: tcpip.AddrFrom4Slice(gw4[:]), NIC: guestNICID},
		{Destination: header.IPv6EmptySubnet, Gateway: tcpip.AddrFrom16Slice(gw6[:]), NIC: guestNICID},
	})

	bridgeCtx, cancelBridge := context.WithCancel(context.Background())
	var bridgeWG sync.WaitGroup
	bridge := func(src, dst *channel.Endpoint) {
		defer bridgeWG.Done()
		for {
			pkt := src.ReadContext(bridgeCtx)
			if pkt == nil {
				return
			}
			in := pkt.CloneToInbound()
			proto := pkt.NetworkProtocolNumber
			pkt.DecRef()
			dst.InjectInbound(proto, in)
			in.DecRef()
		}
	}
	bridgeWG.Add(2)
	go bridge(guestEP, routerEP)
	go bridge(routerEP, guestEP)

	t.Cleanup(func() {
		cancelBridge()
		guestEP.Close()
		routerEP.Close()
		guest.Close()
		guest.Wait()
		_ = router.Close()
		bridgeWG.Wait()
	})

	return &testPair{guest: guest, router: router}
}

func dialGuestTCP(ctx context.Context, guest *stack.Stack, ipStr string, port uint16) (*gonet.TCPConn, error) {
	addr := netip.MustParseAddr(ipStr)
	var proto tcpip.NetworkProtocolNumber
	var tAddr tcpip.Address
	if addr.Is4() {
		a4 := addr.As4()
		tAddr = tcpip.AddrFrom4Slice(a4[:])
		proto = ipv4.ProtocolNumber
	} else {
		a16 := addr.As16()
		tAddr = tcpip.AddrFrom16Slice(a16[:])
		proto = ipv6.ProtocolNumber
	}
	return gonet.DialContextTCP(ctx, guest, tcpip.FullAddress{NIC: 1, Addr: tAddr, Port: port}, proto)
}

func TestPublicTCPAllowedAndCounted(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	var dialedTarget string
	pair := newTestPair(t, Policy{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			dialedTarget = address
			return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn, err := dialGuestTCP(ctx, pair.guest, "93.184.216.34", 80)
	if err != nil {
		t.Fatalf("dialGuestTCP: %v", err)
	}
	payload := []byte("hello-sandclave-netstack")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = conn.CloseWrite()

	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo = %q, want %q", got, payload)
	}
	if dialedTarget != "93.184.216.34:80" {
		t.Fatalf("dialedTarget = %q, want 93.184.216.34:80", dialedTarget)
	}

	// Wait briefly for relay goroutine to finish recording stats.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		st := pair.router.Stats()
		if st.EgressBytes == int64(len(payload)) && st.IngressBytes == int64(len(payload)) && st.TotalConns == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := pair.router.Stats()
	t.Fatalf("unexpected stats: %+v (want egress=%d ingress=%d conns=1)", st, len(payload), len(payload))
}

func TestNetGuardBlocksPrivateAndMetadata(t *testing.T) {
	var dials atomic.Int64
	pair := newTestPair(t, Policy{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("upstream dial should not run for blocked addresses")
		},
	})

	blocked := []struct {
		ip        string
		port      uint16
		isMartian bool // 127.0.0.1 is dropped at guest/router IPv4 layer as martian before TCP forwarder
	}{
		{"127.0.0.1", 80, true},
		{"10.0.0.1", 80, false},
		{"192.168.1.1", 443, false},
		{"169.254.169.254", 80, false},
		{"100.64.0.1", 80, false},
		{"64:ff9b::10.0.0.1", 80, false},
	}

	var expectedForwarderBlocks int64
	for _, tc := range blocked {
		if !tc.isMartian {
			expectedForwarderBlocks++
		}
		if err := pair.router.policy.CheckDest(netip.MustParseAddr(tc.ip), tc.port); err == nil {
			t.Fatalf("CheckDest(%s:%d) = nil, want netguard error", tc.ip, tc.port)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		conn, err := dialGuestTCP(ctx, pair.guest, tc.ip, tc.port)
		cancel()
		if err == nil {
			_ = conn.Close()
			t.Fatalf("expected connection to %s:%d to be blocked, but it succeeded", tc.ip, tc.port)
		}
	}

	if got := dials.Load(); got != 0 {
		t.Fatalf("upstream DialContext was invoked %d times for blocked destinations, want 0", got)
	}
	if st := pair.router.Stats(); st.BlockedConns != expectedForwarderBlocks {
		t.Fatalf("BlockedConns = %d, want %d", st.BlockedConns, expectedForwarderBlocks)
	}
}

func TestDNSFilteringAndTransparentIntercept(t *testing.T) {
	pair := newTestPair(t, Policy{
		LookupIPAddr: func(_ context.Context, host string) ([]net.IPAddr, error) {
			switch host {
			case "public.example":
				return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
			case "metadata.internal":
				return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
			case "mixed.example":
				return []net.IPAddr{
					{IP: net.ParseIP("10.0.0.5")},
					{IP: net.ParseIP("93.184.216.34")},
				}, nil
			default:
				return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
			}
		},
	})

	queryDNS := func(serverIP, name string) (dnsmessage.Header, []net.IP) {
		t.Helper()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4242, RecursionDesired: true})
		if err := b.StartQuestions(); err != nil {
			t.Fatal(err)
		}
		if err := b.Question(dnsmessage.Question{
			Name:  dnsmessage.MustNewName(name + "."),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}); err != nil {
			t.Fatal(err)
		}
		wire, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}

		ip4 := netip.MustParseAddr(serverIP).As4()
		conn, err := gonet.DialUDP(pair.guest, nil, &tcpip.FullAddress{
			NIC:  1,
			Addr: tcpip.AddrFrom4Slice(ip4[:]),
			Port: 53,
		}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatalf("DialUDP(%s:53): %v", serverIP, err)
		}
		defer conn.Close()

		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write(wire); err != nil {
			t.Fatalf("DNS write: %v", err)
		}
		buf := make([]byte, 2048)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("DNS read: %v", err)
		}

		var p dnsmessage.Parser
		hdr, err := p.Start(buf[:n])
		if err != nil {
			t.Fatalf("DNS parse header: %v", err)
		}
		if err := p.SkipAllQuestions(); err != nil {
			t.Fatalf("DNS skip questions: %v", err)
		}
		var out []net.IP
		for {
			ah, err := p.AnswerHeader()
			if errors.Is(err, dnsmessage.ErrSectionDone) {
				break
			}
			if err != nil {
				t.Fatalf("DNS answer header: %v", err)
			}
			if ah.Type == dnsmessage.TypeA {
				ar, err := p.AResource()
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, net.IP(ar.A[:]))
			} else {
				_ = p.SkipAnswer()
			}
		}
		return hdr, out
	}

	// 1. Query gateway IP:53 for public host.
	hdr, ips := queryDNS(GatewayIPv4, "public.example")
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("public.example = rcode %v ips %v", hdr.RCode, ips)
	}

	// 2. Transparent intercept of hardcoded 8.8.8.8:53 for metadata host -> REFUSED.
	hdr, ips = queryDNS("8.8.8.8", "metadata.internal")
	if hdr.RCode != dnsmessage.RCodeRefused || len(ips) != 0 {
		t.Fatalf("metadata.internal = rcode %v ips %v, want RCodeRefused", hdr.RCode, ips)
	}

	// 3. Mixed private + public -> strips 10.0.0.5, returns only 93.184.216.34.
	hdr, ips = queryDNS(GatewayIPv4, "mixed.example")
	if hdr.RCode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("mixed.example = rcode %v ips %v, want [93.184.216.34]", hdr.RCode, ips)
	}

	if st := pair.router.Stats(); st.BlockedDNS != 1 {
		t.Fatalf("BlockedDNS = %d, want 1", st.BlockedDNS)
	}
}

func TestNonDNSUDPDroppedByDefault(t *testing.T) {
	var dials atomic.Int64
	pair := newTestPair(t, Policy{
		AllowUDP: false,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("udp dial must not occur when AllowUDP=false")
		},
	})

	ip4 := netip.MustParseAddr("93.184.216.34").As4()
	conn, err := gonet.DialUDP(pair.guest, nil, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4Slice(ip4[:]),
		Port: 9999,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("udp-flood-probe")); err != nil {
		t.Fatalf("Write: %v", err)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if pair.router.Stats().BlockedConns >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if dials.Load() != 0 {
		t.Fatalf("upstream UDP dial ran %d times, want 0", dials.Load())
	}
	if st := pair.router.Stats(); st.BlockedConns < 1 {
		t.Fatalf("BlockedConns = %d, want >= 1", st.BlockedConns)
	}
}

func TestMaxEgressBytesEnforced(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	const limit int64 = 4096
	pair := newTestPair(t, Policy{
		MaxEgressBytes: limit,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn, err := dialGuestTCP(ctx, pair.guest, "93.184.216.34", 443)
	if err != nil {
		t.Fatalf("dialGuestTCP: %v", err)
	}

	blob := []byte(strings.Repeat("A", 32*1024))
	_, _ = conn.Write(blob)
	_ = conn.Close()

	// Wait for router to finish forwarding chunk and hit cap.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if pair.router.Stats().EgressBytes == limit {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := pair.router.Stats()
	if st.EgressBytes > limit || st.EgressBytes == 0 {
		t.Fatalf("EgressBytes = %d, want (0, %d]", st.EgressBytes, limit)
	}

	// Subsequent connection after exhaustion must be refused.
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	if c2, err := dialGuestTCP(ctx2, pair.guest, "93.184.216.34", 443); err == nil {
		_ = c2.Close()
		t.Fatal("expected dial after egress budget exhaustion to fail")
	}
}

func TestAllowedPorts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	pair := newTestPair(t, Policy{
		AllowedPorts: []uint16{443},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c443, err := dialGuestTCP(ctx, pair.guest, "93.184.216.34", 443)
	if err != nil {
		t.Fatalf("port 443 unexpectedly failed: %v", err)
	}
	_ = c443.Close()

	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	if c22, err := dialGuestTCP(ctx2, pair.guest, "93.184.216.34", 22); err == nil {
		_ = c22.Close()
		t.Fatal("expected port 22 to be blocked when AllowedPorts=[443]")
	}
}

func TestMaxIngressAndTotalBytesEnforced(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf) // consume request probe
				_, _ = conn.Write(bytes.Repeat([]byte("R"), 32*1024))
			}(c)
		}
	}()

	const limit int64 = 4096
	pair := newTestPair(t, Policy{
		MaxIngressBytes: limit,
		MaxTotalBytes:   limit + 128,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn, err := dialGuestTCP(ctx, pair.guest, "93.184.216.34", 443)
	if err != nil {
		t.Fatalf("dialGuestTCP: %v", err)
	}
	_, _ = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	got, _ := io.ReadAll(conn)
	_ = conn.Close()

	if int64(len(got)) > limit {
		t.Fatalf("guest read %d bytes > MaxIngressBytes %d", len(got), limit)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if pair.router.Stats().IngressBytes > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := pair.router.Stats()
	if st.IngressBytes == 0 || st.IngressBytes > limit {
		t.Fatalf("IngressBytes = %d, want (0, %d]", st.IngressBytes, limit)
	}
	if st.EgressBytes+st.IngressBytes > limit+128 {
		t.Fatalf("total bytes %d exceeded MaxTotalBytes %d", st.EgressBytes+st.IngressBytes, limit+128)
	}
}
