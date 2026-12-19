package netguard

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/proxy"
)

// EgressConfig configures how outbound connections allowed by Policy leave the
// host: optional NIC binding, optional source IP binding, and optional
// mandatory upstream proxy (HTTP/HTTPS CONNECT or SOCKS5).
//
// Security invariant: EgressConfig MUST NOT be JSON-serialized into remote
// worker job payloads (Policy.Egress uses `json:"-"`), because it may carry
// host NIC names, internal proxy addresses, or proxy credentials.
type EgressConfig struct {
	Interface   string
	LocalAddr   string
	ProxyURL    string
	ProxyDNS    bool
	BypassHosts []string
	DNSServers  []string
}

// IsZero reports whether no egress transport binding, proxy, or DNS override is configured.
func (e EgressConfig) IsZero() bool {
	return strings.TrimSpace(e.Interface) == "" &&
		strings.TrimSpace(e.LocalAddr) == "" &&
		strings.TrimSpace(e.ProxyURL) == "" &&
		!e.ProxyDNS &&
		len(e.BypassHosts) == 0 &&
		len(e.DNSServers) == 0
}

// HasTransport reports whether NIC binding, source IP binding, or proxy URL is set.
func (e EgressConfig) HasTransport() bool {
	return strings.TrimSpace(e.Interface) != "" ||
		strings.TrimSpace(e.LocalAddr) != "" ||
		strings.TrimSpace(e.ProxyURL) != ""
}

// HasBind reports whether interface or local source IP binding is configured.
func (e EgressConfig) HasBind() bool {
	return strings.TrimSpace(e.Interface) != "" || strings.TrimSpace(e.LocalAddr) != ""
}

// Clone returns a deep copy of EgressConfig.
func (e EgressConfig) Clone() EgressConfig {
	out := e
	if len(e.BypassHosts) > 0 {
		out.BypassHosts = append([]string(nil), e.BypassHosts...)
	}
	if len(e.DNSServers) > 0 {
		out.DNSServers = append([]string(nil), e.DNSServers...)
	}
	return out
}

// ProxyError reports a failure communicating with an operator-configured
// upstream egress proxy. Error() keeps redacted details for host logs;
// SanitizeError returns PublicMsg without leaking proxyAddr or internal IPs.
type ProxyError struct {
	Op         string
	ProxyAddr  string
	StatusCode int
	PublicMsg  string
	Err        error
}

func (e *ProxyError) Error() string {
	if e.StatusCode > 0 {
		return fmt.Sprintf("netguard proxy %s %s refused with HTTP %d", e.Op, e.ProxyAddr, e.StatusCode)
	}
	if e.Err != nil {
		return fmt.Sprintf("netguard proxy %s %s: %v", e.Op, e.ProxyAddr, e.Err)
	}
	return fmt.Sprintf("netguard proxy %s %s failed", e.Op, e.ProxyAddr)
}

func (e *ProxyError) Unwrap() error { return e.Err }

func (e *ProxyError) Timeout() bool {
	if e.Err == nil {
		return false
	}
	if errors.Is(e.Err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(e.Err, &ne) && ne.Timeout()
}

// EgressError reports a host egress socket-binding error (interface/local_addr).
// SanitizeError returns PublicMsg without exposing host NIC names or local IPs.
type EgressError struct {
	PublicMsg string
	Err       error
}

func (e *EgressError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return e.PublicMsg
}

func (e *EgressError) Unwrap() error { return e.Err }

// SanitizeError strips host-internal egress details (proxy host:port, NIC names,
// and bound local socket IPs) from err before returning it to untrusted callers
// such as virtual-cell scripts or cell admin API responses. *BlockedError values
// are preserved verbatim.
func SanitizeError(err error) error {
	if err == nil {
		return nil
	}
	var be *BlockedError
	if errors.As(err, &be) {
		return err
	}
	var pe *ProxyError
	if errors.As(err, &pe) {
		if pe.Timeout() {
			return errors.New("outbound egress proxy connection timed out")
		}
		if pe.PublicMsg != "" {
			return errors.New(pe.PublicMsg)
		}
		return errors.New("outbound egress proxy connection failed")
	}
	var ee *EgressError
	if errors.As(err, &ee) {
		if ee.PublicMsg != "" {
			return errors.New(ee.PublicMsg)
		}
		return errors.New("outbound egress binding failed")
	}
	var uerr *url.Error
	if errors.As(err, &uerr) && uerr.Err != nil {
		var opErr *net.OpError
		if errors.As(uerr.Err, &opErr) && opErr.Source != nil {
			cp := *opErr
			cp.Source = nil
			ucp := *uerr
			ucp.Err = &cp
			return &ucp
		}
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Source != nil {
		cp := *opErr
		cp.Source = nil
		return &cp
	}
	return err
}

// parseDNSServerAddr validates an IP or ip:port DNS server address without zone ID.
func parseDNSServerAddr(raw string) (string, netip.Addr, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", netip.Addr{}, errors.New("empty DNS server entry")
	}
	host := s
	port := "53"
	if h, p, err := net.SplitHostPort(s); err == nil {
		host = h
		port = p
		n, perr := strconv.ParseUint(p, 10, 16)
		if perr != nil || n == 0 {
			return "", netip.Addr{}, fmt.Errorf("invalid port %q", p)
		}
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return "", netip.Addr{}, fmt.Errorf("must be an IPv4 or IPv6 address (with optional :port) without zone")
	}
	return net.JoinHostPort(addr.String(), port), addr, nil
}

// RedactProxyURL returns raw with any password replaced by "REDACTED" so proxy
// credentials never appear in logs or error messages.
func RedactProxyURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return "<redacted-proxy-url>"
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			u.User = url.UserPassword(u.User.Username(), "REDACTED")
		}
	}
	return u.String()
}

// Validate checks EgressConfig syntax and safety invariants without requiring
// the target interface or proxy to be reachable at validation time.
func (e EgressConfig) Validate() error {
	iface := strings.TrimSpace(e.Interface)
	if iface != "" {
		if strings.ContainsAny(iface, " \t\r\n\x00/") {
			return fmt.Errorf("netguard: invalid interface name %q", iface)
		}
		if err := validateInterfaceName(iface); err != nil {
			return err
		}
	}
	if la := strings.TrimSpace(e.LocalAddr); la != "" {
		addr, err := netip.ParseAddr(la)
		if err != nil || addr.Zone() != "" {
			return fmt.Errorf("netguard: invalid local_addr %q (must be an IPv4 or IPv6 address without zone)", la)
		}
	}
	if rawProxy := strings.TrimSpace(e.ProxyURL); rawProxy != "" {
		u, err := url.Parse(rawProxy)
		if err != nil {
			return fmt.Errorf("netguard: invalid proxy URL %q: %w", RedactProxyURL(rawProxy), err)
		}
		scheme := strings.ToLower(u.Scheme)
		switch scheme {
		case "http", "https", "socks5":
		case "socks5h":
			if !e.ProxyDNS {
				return fmt.Errorf("netguard: proxy scheme socks5h:// delegates DNS to the proxy; set proxy_dns: true explicitly or use socks5:// for local anti-SSRF DNS")
			}
		default:
			return fmt.Errorf("netguard: unsupported proxy scheme %q (want http, https, socks5, or socks5h)", u.Scheme)
		}
		if strings.TrimSpace(u.Hostname()) == "" {
			return fmt.Errorf("netguard: proxy URL %q must include a host", RedactProxyURL(rawProxy))
		}
		if p := u.Port(); p != "" {
			n, perr := strconv.ParseUint(p, 10, 16)
			if perr != nil || n == 0 {
				return fmt.Errorf("netguard: invalid proxy port %q in %q", p, RedactProxyURL(rawProxy))
			}
		}
	}
	for _, pat := range e.BypassHosts {
		if err := validateHostPattern(pat); err != nil {
			return fmt.Errorf("netguard: bypass_hosts %q: %w", pat, err)
		}
	}
	for _, srv := range e.DNSServers {
		if _, _, err := parseDNSServerAddr(srv); err != nil {
			return fmt.Errorf("netguard: dns_servers %q: %w", srv, err)
		}
	}
	return nil
}

// UsesProxyDNSFor reports whether connections to host delegate DNS resolution
// to the configured upstream proxy (bypassing local DNS lookups).
func (p Policy) UsesProxyDNSFor(host string) bool {
	return p.useProxyFor(host) && p.Egress.ProxyDNS
}

func (p Policy) useProxyFor(host string) bool {
	if strings.TrimSpace(p.Egress.ProxyURL) == "" {
		return false
	}
	if len(p.Egress.BypassHosts) > 0 && MatchHost(host, p.Egress.BypassHosts) {
		return false
	}
	return true
}

func (p Policy) localAddrForNetwork(network string) (net.Addr, string, error) {
	la := strings.TrimSpace(p.Egress.LocalAddr)
	if la == "" {
		return nil, network, nil
	}
	addr, err := netip.ParseAddr(la)
	if err != nil || addr.Zone() != "" {
		return nil, "", &EgressError{PublicMsg: "outbound egress source address is invalid", Err: fmt.Errorf("netguard: invalid local_addr %q", la)}
	}
	isV4 := addr.Unmap().Is4()
	effNet := network
	switch network {
	case "tcp":
		if isV4 {
			effNet = "tcp4"
		} else {
			effNet = "tcp6"
		}
	case "udp":
		if isV4 {
			effNet = "udp4"
		} else {
			effNet = "udp6"
		}
	case "tcp4", "udp4":
		if !isV4 {
			return nil, "", &EgressError{PublicMsg: "outbound egress source address family mismatch", Err: fmt.Errorf("netguard: IPv6 local_addr %s cannot dial %s", la, network)}
		}
	case "tcp6", "udp6":
		if isV4 {
			return nil, "", &EgressError{PublicMsg: "outbound egress source address family mismatch", Err: fmt.Errorf("netguard: IPv4 local_addr %s cannot dial %s", la, network)}
		}
	}
	ip := net.IP(addr.AsSlice())
	if strings.HasPrefix(effNet, "udp") {
		return &net.UDPAddr{IP: ip}, effNet, nil
	}
	return &net.TCPAddr{IP: ip}, effNet, nil
}

func (p Policy) boundDialer(network string, checkControl func(string, string, syscall.RawConn) error, resolver *net.Resolver) (*net.Dialer, string, error) {
	localAddr, effNet, err := p.localAddrForNetwork(network)
	if err != nil {
		return nil, "", err
	}
	iface := strings.TrimSpace(p.Egress.Interface)
	if localAddr == nil && iface != "" {
		if ifAddr, rerr := resolveInterfaceBindAddr(iface, effNet); rerr != nil {
			return nil, "", rerr
		} else if ifAddr != nil {
			localAddr = ifAddr
		}
	}
	var ctrl func(string, string, syscall.RawConn) error
	if iface != "" || checkControl != nil {
		ctrl = func(netw, addr string, rawConn syscall.RawConn) error {
			if iface != "" {
				if err := bindSocketToInterface(iface, netw, rawConn); err != nil {
					return err
				}
			}
			if checkControl != nil {
				return checkControl(netw, addr, rawConn)
			}
			return nil
		}
	}
	return &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		LocalAddr: localAddr,
		Control:   ctrl,
		Resolver:  resolver,
	}, effNet, nil
}

// Resolver returns a net.Resolver that honors Egress.DNSServers (when configured)
// and binds non-loopback DNS queries to the configured interface or local source
// address. When neither DNSServers nor a bind is set, it returns net.DefaultResolver.
func (p Policy) Resolver() *net.Resolver {
	if len(p.Egress.DNSServers) > 0 {
		servers := append([]string(nil), p.Egress.DNSServers...)
		return &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var lastErr error
				for _, raw := range servers {
					addr, ip, err := parseDNSServerAddr(raw)
					if err != nil {
						lastErr = err
						continue
					}
					if ip.IsLoopback() {
						var d net.Dialer
						c, derr := d.DialContext(ctx, network, addr)
						if derr == nil {
							return c, nil
						}
						lastErr = derr
						continue
					}
					c, derr := p.BoundDialContext(ctx, network, addr)
					if derr == nil {
						return c, nil
					}
					lastErr = derr
				}
				if lastErr == nil {
					lastErr = errors.New("netguard: no DNS servers configured")
				}
				return nil, lastErr
			},
		}
	}
	if !p.Egress.HasBind() {
		return net.DefaultResolver
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if host, _, err := net.SplitHostPort(address); err == nil {
				if ip, perr := netip.ParseAddr(host); perr == nil && ip.IsLoopback() {
					var d net.Dialer
					return d.DialContext(ctx, network, address)
				}
			}
			return p.BoundDialContext(ctx, network, address)
		},
	}
}

// BoundDialContext dials address using Policy's configured Interface and
// LocalAddr bindings without applying destination IP ACLs (used for dialing the
// operator-configured proxy hop or DNS resolver).
func (p Policy) BoundDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d, effNet, err := p.boundDialer(network, nil, nil)
	if err != nil {
		return nil, err
	}
	return d.DialContext(ctx, effNet, address)
}

func ipNetworkFor(network string) string {
	switch network {
	case "tcp4", "udp4":
		return "ip4"
	case "tcp6", "udp6":
		return "ip6"
	default:
		return "ip"
	}
}

func isTCPNetwork(network string) bool {
	switch network {
	case "tcp", "tcp4", "tcp6":
		return true
	default:
		return false
	}
}

func (p Policy) resolveAndFilterTargetIPs(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")); err == nil {
		if err := p.Check(addr); err != nil {
			return nil, err
		}
		return []netip.Addr{addr.Unmap()}, nil
	}
	ips, err := p.Resolver().LookupNetIP(ctx, ipNetworkFor(network), host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("netguard: no IP addresses resolved for %q", host)
	}
	var allowed []netip.Addr
	var firstBlock error
	for _, ip := range ips {
		if err := p.Check(ip); err != nil {
			if firstBlock == nil {
				firstBlock = err
			}
			continue
		}
		allowed = append(allowed, ip.Unmap())
	}
	if len(allowed) == 0 {
		if firstBlock != nil {
			return nil, firstBlock
		}
		return nil, p.block(netip.Addr{}, fmt.Sprintf("no permitted IPs resolved for %q", host))
	}
	return allowed, nil
}

func (p Policy) dialThroughEgress(ctx context.Context, network, host, portStr string, portNum uint16) (net.Conn, error) {
	if p.useProxyFor(host) {
		if !isTCPNetwork(network) {
			return nil, p.block(netip.Addr{}, fmt.Sprintf("non-TCP network %q is not permitted when an upstream proxy is configured", network))
		}
		if !p.Egress.ProxyDNS {
			ips, err := p.resolveAndFilterTargetIPs(ctx, network, host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range ips {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				conn, derr := p.dialProxyTarget(ctx, network, net.JoinHostPort(ip.String(), portStr))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			return nil, lastErr
		}
		return p.dialProxyTarget(ctx, network, net.JoinHostPort(host, portStr))
	}

	d, effNet, err := p.boundDialer(network, p.DialControl, p.Resolver())
	if err != nil {
		return nil, err
	}
	return d.DialContext(ctx, effNet, net.JoinHostPort(host, strconv.FormatUint(uint64(portNum), 10)))
}

// DialIPContext dials a pre-resolved destination IP (with optional origHost for
// BypassHosts matching or ProxyDNS forwarding), enforcing Policy IP/port ACLs
// and routing through Egress (interface/local_addr/proxy).
func (p Policy) DialIPContext(ctx context.Context, network string, dstIP netip.Addr, dstPort uint16, origHost string) (net.Conn, error) {
	if p.DenyAll {
		return nil, p.block(netip.Addr{}, "policy denies all outbound connections")
	}
	if err := p.CheckPort(dstPort); err != nil {
		return nil, err
	}
	if err := p.Check(dstIP); err != nil {
		return nil, err
	}
	portStr := strconv.FormatUint(uint64(dstPort), 10)
	bypassed := false
	if strings.TrimSpace(p.Egress.ProxyURL) == "" {
		bypassed = true
	} else if len(p.Egress.BypassHosts) > 0 {
		if (origHost != "" && MatchHost(origHost, p.Egress.BypassHosts)) || MatchHost(dstIP.Unmap().String(), p.Egress.BypassHosts) {
			bypassed = true
		}
	}
	if !bypassed {
		if !isTCPNetwork(network) {
			return nil, p.block(dstIP, fmt.Sprintf("non-TCP network %q is not permitted when an upstream proxy is configured", network))
		}
		target := net.JoinHostPort(dstIP.Unmap().String(), portStr)
		if p.Egress.ProxyDNS && strings.TrimSpace(origHost) != "" {
			target = net.JoinHostPort(origHost, portStr)
		}
		return p.dialProxyTarget(ctx, network, target)
	}
	d, effNet, err := p.boundDialer(network, p.DialControl, p.Resolver())
	if err != nil {
		return nil, err
	}
	return d.DialContext(ctx, effNet, net.JoinHostPort(dstIP.Unmap().String(), portStr))
}

func (p Policy) dialProxyTarget(ctx context.Context, network, target string) (net.Conn, error) {
	rawProxy := strings.TrimSpace(p.Egress.ProxyURL)
	u, err := url.Parse(rawProxy)
	if err != nil {
		return nil, fmt.Errorf("netguard proxy %s: %w", RedactProxyURL(rawProxy), err)
	}
	scheme := strings.ToLower(u.Scheme)
	proxyHost := u.Hostname()
	proxyPort := u.Port()
	if proxyPort == "" {
		switch scheme {
		case "http":
			proxyPort = "80"
		case "https":
			proxyPort = "443"
		case "socks5", "socks5h":
			proxyPort = "1080"
		}
	}
	proxyAddr := net.JoinHostPort(proxyHost, proxyPort)

	switch scheme {
	case "http", "https":
		return p.dialHTTPConnectProxy(ctx, scheme == "https", proxyHost, proxyAddr, u.User, target)
	case "socks5", "socks5h":
		return p.dialSOCKS5Proxy(ctx, network, proxyAddr, u.User, target)
	default:
		return nil, fmt.Errorf("netguard: unsupported proxy scheme %q", u.Scheme)
	}
}

func (p Policy) dialHTTPConnectProxy(ctx context.Context, useTLS bool, proxyHost, proxyAddr string, user *url.Userinfo, target string) (net.Conn, error) {
	conn, err := p.BoundDialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, &ProxyError{Op: "dial", ProxyAddr: proxyAddr, PublicMsg: "outbound egress proxy connection failed", Err: err}
	}
	if useTLS {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: proxyHost,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, &ProxyError{Op: "tls", ProxyAddr: proxyAddr, PublicMsg: "outbound egress proxy tls handshake failed", Err: err}
		}
		conn = tlsConn
	}

	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	cleanupOnErr := func() {
		stopCancel()
		_ = conn.Close()
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	}

	var reqBuf strings.Builder
	reqBuf.WriteString("CONNECT ")
	reqBuf.WriteString(target)
	reqBuf.WriteString(" HTTP/1.1\r\nHost: ")
	reqBuf.WriteString(target)
	reqBuf.WriteString("\r\n")
	if user != nil {
		pw, _ := user.Password()
		creds := base64.StdEncoding.EncodeToString([]byte(user.Username() + ":" + pw))
		reqBuf.WriteString("Proxy-Authorization: Basic ")
		reqBuf.WriteString(creds)
		reqBuf.WriteString("\r\n")
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		cleanupOnErr()
		return nil, &ProxyError{Op: "CONNECT write", ProxyAddr: proxyAddr, PublicMsg: "outbound egress proxy connection failed", Err: err}
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		cleanupOnErr()
		return nil, &ProxyError{Op: "CONNECT read", ProxyAddr: proxyAddr, PublicMsg: "outbound egress proxy connection failed", Err: err}
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cleanupOnErr()
		return nil, &ProxyError{
			Op:         "CONNECT",
			ProxyAddr:  proxyAddr,
			StatusCode: resp.StatusCode,
			PublicMsg:  fmt.Sprintf("outbound egress proxy refused connection (HTTP %d)", resp.StatusCode),
		}
	}

	if !stopCancel() {
		_ = conn.Close()
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		return nil, errors.New("outbound egress proxy CONNECT canceled")
	}
	_ = conn.SetDeadline(time.Time{})

	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func (p Policy) dialSOCKS5Proxy(ctx context.Context, network, proxyAddr string, user *url.Userinfo, target string) (net.Conn, error) {
	var auth *proxy.Auth
	if user != nil {
		pw, _ := user.Password()
		auth = &proxy.Auth{
			User:     user.Username(),
			Password: pw,
		}
	}
	base := &contextProxyDialer{dial: p.BoundDialContext}
	dialer, err := proxy.SOCKS5("tcp", proxyAddr, auth, base)
	if err != nil {
		return nil, &ProxyError{Op: "socks5", ProxyAddr: proxyAddr, PublicMsg: "outbound egress proxy connection failed", Err: err}
	}
	if cd, ok := dialer.(proxy.ContextDialer); ok {
		conn, err := cd.DialContext(ctx, network, target)
		if err != nil {
			return nil, &ProxyError{Op: "socks5 dial", ProxyAddr: proxyAddr, PublicMsg: "outbound egress proxy connection failed", Err: err}
		}
		return conn, nil
	}
	conn, err := dialer.Dial(network, target)
	if err != nil {
		return nil, &ProxyError{Op: "socks5 dial", ProxyAddr: proxyAddr, PublicMsg: "outbound egress proxy connection failed", Err: err}
	}
	return conn, nil
}

type contextProxyDialer struct {
	dial func(ctx context.Context, network, address string) (net.Conn, error)
}

func (d *contextProxyDialer) Dial(network, address string) (net.Conn, error) {
	return d.dial(context.Background(), network, address)
}

func (d *contextProxyDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.dial(ctx, network, address)
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}
