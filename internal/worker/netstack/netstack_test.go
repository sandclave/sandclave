package netstack

import (
	"bytes"
	"context"
	"encoding/binary"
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

	"github.com/sandclave/sandclave/internal/core/netguard"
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

func buildTestClientHello(serverName string) []byte {
	nameBytes := []byte(serverName)
	var sniExt []byte
	// server_name list length (2) + name_type(1=0) + name_len(2) + name
	listLen := 1 + 2 + len(nameBytes)
	sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(listLen))
	sniExt = append(sniExt, 0x00)
	sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(len(nameBytes)))
	sniExt = append(sniExt, nameBytes...)

	var exts []byte
	exts = binary.BigEndian.AppendUint16(exts, 0x0000) // ext type server_name
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniExt)))
	exts = append(exts, sniExt...)

	var body []byte
	body = append(body, 0x03, 0x03)             // TLS 1.2 legacy version
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0x00)                   // session id len = 0
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher suites
	body = append(body, 0x01, 0x00)             // compression methods
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	var hs []byte
	hs = append(hs, 0x01) // ClientHello
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	var rec []byte
	rec = append(rec, 0x16, 0x03, 0x01) // Handshake record TLS 1.0
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func TestPeekHelpers(t *testing.T) {
	hello := buildTestClientHello("api.github.com")
	if sni, ok := parseTLSSNI(hello); !ok || sni != "api.github.com" {
		t.Fatalf("parseTLSSNI = (%q, %v), want api.github.com", sni, ok)
	}
	req := []byte("GET /v1/foo HTTP/1.1\r\nHost: evil.example.com:8080\r\n\r\n")
	if host, ok := parseHTTPHost(req); !ok || host != "evil.example.com" {
		t.Fatalf("parseHTTPHost = (%q, %v), want evil.example.com", host, ok)
	}
}

func TestHostACLBlocksDisallowedDNSSNIAndRawIP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
				n, _ := conn.Read(buf)
				if n > 0 {
					_, _ = conn.Write([]byte("OK:" + string(buf[:n])))
				}
			}(c)
		}
	}()

	var dials atomic.Int64
	pair := newTestPair(t, Policy{
		NetGuard: netguard.Policy{
			Default:    "deny",
			AllowHosts: []string{"allowed.example"},
			AllowPorts: []uint16{80, 443},
		},
		LookupIPAddr: func(_ context.Context, host string) ([]net.IPAddr, error) {
			switch host {
			case "allowed.example":
				return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
			case "denied.example":
				t.Fatalf("upstream DNS lookup must not run for denied host %q", host)
			}
			return nil, &net.DNSError{Err: "not found", IsNotFound: true}
		},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
		},
	})

	queryDNS := func(name string) dnsmessage.RCode {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1111, RecursionDesired: true})
		_ = b.StartQuestions()
		_ = b.Question(dnsmessage.Question{
			Name:  dnsmessage.MustNewName(name + "."),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		})
		wire, _ := b.Finish()
		gw4 := netip.MustParseAddr(GatewayIPv4).As4()
		c, err := gonet.DialUDP(pair.guest, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4Slice(gw4[:]), Port: 53}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write(wire)
		buf := make([]byte, 1024)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		var p dnsmessage.Parser
		hdr, _ := p.Start(buf[:n])
		return hdr.RCode
	}

	// 1. Disallowed DNS lookup returns REFUSED without hitting upstream LookupIPAddr.
	if rc := queryDNS("denied.example"); rc != dnsmessage.RCodeRefused {
		t.Fatalf("denied.example DNS RCode = %v, want RCodeRefused", rc)
	}

	// 2. Raw IP connection BEFORE DNS resolution is blocked when AllowRawIP=false.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	if c, err := dialGuestTCP(ctx, pair.guest, "93.184.216.34", 443); err == nil {
		_ = c.Close()
		cancel()
		t.Fatal("expected raw IP without DNS lease to be blocked")
	}
	cancel()

	// 3. Resolving allowed.example grants a DNS lease for 93.184.216.34.
	if rc := queryDNS("allowed.example"); rc != dnsmessage.RCodeSuccess {
		t.Fatalf("allowed.example DNS RCode = %v, want RCodeSuccess", rc)
	}

	// 4. Co-hosting bypass attempt: connect to leased IP 93.184.216.34 with mismatched TLS SNI -> blocked BEFORE upstream dial!
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	cBadSNI, err := dialGuestTCP(ctx2, pair.guest, "93.184.216.34", 443)
	if err != nil {
		t.Fatalf("accepting guest conn for peek: %v", err)
	}
	_, _ = cBadSNI.Write(buildTestClientHello("evil-cdn-tenant.example"))
	buf := make([]byte, 128)
	_ = cBadSNI.SetReadDeadline(time.Now().Add(time.Second))
	if n, rerr := cBadSNI.Read(buf); n > 0 || rerr == nil {
		t.Fatalf("expected mismatched SNI connection to be closed, got n=%d rerr=%v", n, rerr)
	}
	_ = cBadSNI.Close()
	if dials.Load() != 0 {
		t.Fatalf("mismatched SNI must be rejected before dialing upstream (dials=%d)", dials.Load())
	}

	// 5. Plaintext HTTP request with Host: evil-cdn-tenant.example -> blocked BEFORE upstream dial!
	ctx3, cancel3 := context.WithTimeout(context.Background(), time.Second)
	defer cancel3()
	cBadHost, err := dialGuestTCP(ctx3, pair.guest, "93.184.216.34", 80)
	if err != nil {
		t.Fatalf("accepting guest conn for HTTP peek: %v", err)
	}
	_, _ = cBadHost.Write([]byte("GET / HTTP/1.1\r\nHost: evil-cdn-tenant.example\r\n\r\n"))
	_ = cBadHost.SetReadDeadline(time.Now().Add(time.Second))
	if n, rerr := cBadHost.Read(buf); n > 0 || rerr == nil {
		t.Fatalf("expected mismatched HTTP Host connection to be closed, got n=%d rerr=%v", n, rerr)
	}
	_ = cBadHost.Close()
	if dials.Load() != 0 {
		t.Fatalf("mismatched HTTP Host must be rejected before dialing upstream (dials=%d)", dials.Load())
	}

	// 6. Plaintext HTTP request with matching Host: allowed.example -> relays peeked bytes and succeeds!
	ctx4, cancel4 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel4()
	cGood, err := dialGuestTCP(ctx4, pair.guest, "93.184.216.34", 80)
	if err != nil {
		t.Fatalf("dialGuestTCP allowed: %v", err)
	}
	reqBytes := []byte("GET / HTTP/1.1\r\nHost: allowed.example\r\n\r\n")
	if _, err := cGood.Write(reqBytes); err != nil {
		t.Fatal(err)
	}
	_ = cGood.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := cGood.Read(buf)
	_ = cGood.Close()
	if err != nil || !strings.HasPrefix(string(buf[:n]), "OK:GET / HTTP/1.1") {
		t.Fatalf("expected echoed HTTP response, got n=%d err=%v body=%q", n, err, string(buf[:n]))
	}
	if dials.Load() != 1 {
		t.Fatalf("expected 1 upstream dial for matching host, got %d", dials.Load())
	}

	// 7. HTTP smuggling bypasses must be rejected by parseHTTPHostAndFrame.
	for _, bad := range []string{
		"GET / HTTP/1.1\r\nHost: allowed.example\r\nHost: evil.example\r\n\r\n",
		"GET / HTTP/1.1\nHost: allowed.example\n\n",
		"GET http://evil.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
	} {
		if _, ok := parseHTTPHost([]byte(bad)); ok {
			t.Fatalf("expected malformed/smuggled HTTP request to be rejected: %q", bad)
		}
	}
	res, ok := parseHTTPHostAndFrame([]byte("GET / HTTP/1.1\r\nHost: allowed.example\r\nConnection: keep-alive\r\n\r\n"))
	if !ok || !bytes.Contains(res.headers, []byte("Connection: close\r\n")) || bytes.Contains(res.headers, []byte("keep-alive")) {
		t.Fatalf("expected rewritten Connection: close header, ok=%v hdrs=%q", ok, res.headers)
	}
}

func TestNetstackRoutesThroughProxyAndDropsUDP(t *testing.T) {
	// Origin server that echoes whatever it reads.
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	go func() {
		for {
			c, err := origin.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, "from-origin")
			}(c)
		}
	}()

	// Minimal HTTP CONNECT proxy.
	px, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer px.Close()
	var pxHits atomic.Int64
	go func() {
		for {
			c, err := px.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if strings.HasPrefix(string(buf[:n]), "CONNECT ") {
					pxHits.Add(1)
					up, derr := net.Dial("tcp", origin.Addr().String())
					if derr != nil {
						return
					}
					defer up.Close()
					_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
					_, _ = io.Copy(conn, up)
				}
			}(c)
		}
	}()

	pol := Policy{
		AllowUDP: true,
		NetGuard: netguard.Policy{
			Default:      "deny",
			AllowHosts:   []string{"allowed.example"},
			AllowPrivate: true,
			AllowUDP:     true,
			Egress: netguard.EgressConfig{
				ProxyURL: "http://" + px.Addr().String(),
			},
		},
	}.withDefaults()

	c, err := pol.dialDestination(context.Background(), netip.MustParseAddr("127.0.0.1"), 443, "allowed.example")
	if err != nil {
		t.Fatalf("dialDestination via proxy failed: %v", err)
	}
	got, _ := io.ReadAll(c)
	_ = c.Close()
	if string(got) != "from-origin" || pxHits.Load() != 1 {
		t.Fatalf("expected proxy-routed origin payload, got=%q hits=%d", got, pxHits.Load())
	}

	// Non-DNS UDP must be blocked when ProxyURL is set, even if AllowUDP=true.
	udpPol := Policy{
		AllowUDP: true,
		NetGuard: netguard.Policy{
			Default:  "allow_public",
			AllowUDP: true,
			Egress: netguard.EgressConfig{
				ProxyURL: "http://" + px.Addr().String(),
			},
		},
	}.withDefaults()
	pair := newTestPair(t, udpPol)
	dst := netip.MustParseAddr("93.184.216.34").As4()
	udpConn, err := gonet.DialUDP(pair.guest, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4Slice(dst[:]), Port: 9999}, ipv4.ProtocolNumber)
	if err == nil {
		_, _ = udpConn.Write([]byte("ping"))
		_ = udpConn.Close()
	}
	deadline := time.Now().Add(time.Second)
	for pair.router.Stats().BlockedConns == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if pair.router.Stats().BlockedConns == 0 {
		t.Fatal("expected non-DNS UDP to be blocked when upstream proxy is configured")
	}
}
