package netguard

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type testConnectProxy struct {
	ln           net.Listener
	tlsCfg       *tls.Config
	wantUser     string
	wantPass     string
	dialTarget   func(target string) (net.Conn, error)
	hits         atomic.Int64
	lastTarget   atomic.Value
	earlyPayload []byte
}

func startTestConnectProxy(t *testing.T, useTLS bool, wantUser, wantPass string, dialTarget func(string) (net.Conn, error)) *testConnectProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &testConnectProxy{
		ln:         ln,
		wantUser:   wantUser,
		wantPass:   wantPass,
		dialTarget: dialTarget,
	}
	if useTLS {
		p.tlsCfg = selfSignedTLSConfig(t, "127.0.0.1")
	}
	t.Cleanup(func() { _ = ln.Close() })
	go p.serve()
	return p
}

func (p *testConnectProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handleConn(c)
	}
}

func (p *testConnectProxy) handleConn(c net.Conn) {
	defer c.Close()
	if p.tlsCfg != nil {
		tc := tls.Server(c, p.tlsCfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		c = tc
	}
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	p.hits.Add(1)
	if p.wantUser != "" || p.wantPass != "" {
		ok := false
		if hdr := req.Header.Get("Proxy-Authorization"); strings.HasPrefix(hdr, "Basic ") {
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(hdr, "Basic ")); err == nil {
				ok = string(raw) == p.wantUser+":"+p.wantPass
			}
		}
		if !ok {
			_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
			return
		}
	}
	if req.Method != http.MethodConnect {
		_, _ = io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
		return
	}
	p.lastTarget.Store(req.Host)
	up, err := p.dialTarget(req.Host)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	if len(p.earlyPayload) > 0 {
		_, _ = c.Write(p.earlyPayload)
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, br)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(c, up)
		done <- struct{}{}
	}()
	<-done
}

func startTestSOCKS5Proxy(t *testing.T, wantUser, wantPass string, dialTarget func(target string) (net.Conn, error)) (addr string, hits *atomic.Int64, lastTarget *atomic.Value) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var hitCount atomic.Int64
	var last atomic.Value

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 5 {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				hitCount.Add(1)
				if wantUser != "" {
					_, _ = conn.Write([]byte{5, 2}) // user/pass
					ver := make([]byte, 2)
					if _, err := io.ReadFull(conn, ver); err != nil || ver[0] != 1 {
						return
					}
					u := make([]byte, ver[1])
					if _, err := io.ReadFull(conn, u); err != nil {
						return
					}
					plen := make([]byte, 1)
					if _, err := io.ReadFull(conn, plen); err != nil {
						return
					}
					pw := make([]byte, plen[0])
					if _, err := io.ReadFull(conn, pw); err != nil {
						return
					}
					if string(u) != wantUser || string(pw) != wantPass {
						_, _ = conn.Write([]byte{1, 1})
						return
					}
					_, _ = conn.Write([]byte{1, 0})
				} else {
					_, _ = conn.Write([]byte{5, 0})
				}

				req := make([]byte, 4)
				if _, err := io.ReadFull(conn, req); err != nil || req[0] != 5 || req[1] != 1 {
					return
				}
				var host string
				switch req[3] {
				case 1:
					b := make([]byte, 4)
					if _, err := io.ReadFull(conn, b); err != nil {
						return
					}
					host = net.IP(b).String()
				case 3:
					l := make([]byte, 1)
					if _, err := io.ReadFull(conn, l); err != nil {
						return
					}
					b := make([]byte, l[0])
					if _, err := io.ReadFull(conn, b); err != nil {
						return
					}
					host = string(b)
				case 4:
					b := make([]byte, 16)
					if _, err := io.ReadFull(conn, b); err != nil {
						return
					}
					host = net.IP(b).String()
				default:
					return
				}
				pb := make([]byte, 2)
				if _, err := io.ReadFull(conn, pb); err != nil {
					return
				}
				port := int(pb[0])<<8 | int(pb[1])
				target := net.JoinHostPort(host, strconvItoa(port))
				last.Store(target)
				up, err := dialTarget(target)
				if err != nil {
					_, _ = conn.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, conn); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), &hitCount, &last
}

func strconvItoa(n int) string {
	return netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(n)).String()[len("0.0.0.0:"):]
}

func selfSignedTLSConfig(t *testing.T, dnsOrIP string) *tls.Config {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsOrIP},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(dnsOrIP); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{dnsOrIP}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
}

func TestEgressHTTPAndHTTPSConnectProxy(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "via-origin:"+r.Host)
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "http://")

	// HTTP proxy with Basic auth
	px := startTestConnectProxy(t, false, "alice", "s3cr3t", func(_ string) (net.Conn, error) {
		return net.Dial("tcp", originAddr)
	})
	pol := Policy{
		AllowPrivate: true,
		Egress: EgressConfig{
			ProxyURL: "http://alice:s3cr3t@" + px.ln.Addr().String(),
		},
	}
	client := &http.Client{Transport: pol.Transport(), Timeout: 5 * time.Second}
	resp, err := client.Get(origin.URL + "/hello")
	if err != nil {
		t.Fatalf("http via CONNECT proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "via-origin:") {
		t.Fatalf("unexpected body %q", body)
	}
	if px.hits.Load() != 1 {
		t.Fatalf("proxy hits = %d, want 1", px.hits.Load())
	}

	// Wrong credentials must fail and NOT leak password in error
	badPol := pol
	badPol.Egress.ProxyURL = "http://alice:wrongpass@" + px.ln.Addr().String()
	_, err = (&http.Client{Transport: badPol.Transport(), Timeout: 5 * time.Second}).Get(origin.URL + "/")
	if err == nil {
		t.Fatal("expected 407 failure with bad proxy credentials")
	}
	if strings.Contains(err.Error(), "wrongpass") {
		t.Fatalf("proxy password leaked in error: %v", err)
	}

	// HTTPS proxy (InsecureSkipVerify not needed on Proxy if we dial raw DialContext? Here verify TLS handshake error is clean, and RedactProxyURL works)
	httpsPx := startTestConnectProxy(t, true, "", "", func(_ string) (net.Conn, error) {
		return net.Dial("tcp", originAddr)
	})
	httpsPol := Policy{
		AllowPrivate: true,
		Egress: EgressConfig{
			ProxyURL: "https://" + httpsPx.ln.Addr().String(),
		},
	}
	if _, err := httpsPol.DialContext(context.Background(), "tcp", originAddr); err == nil {
		t.Fatal("expected x509 error for untrusted self-signed HTTPS proxy cert")
	}
}

func TestEgressSOCKS5Proxy(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "socks-ok")
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "http://")

	pxAddr, hits, _ := startTestSOCKS5Proxy(t, "bob", "pw123", func(_ string) (net.Conn, error) {
		return net.Dial("tcp", originAddr)
	})

	pol := Policy{
		AllowPrivate: true,
		Egress: EgressConfig{
			ProxyURL: "socks5://bob:pw123@" + pxAddr,
		},
	}
	resp, err := (&http.Client{Transport: pol.Transport(), Timeout: 5 * time.Second}).Get(origin.URL)
	if err != nil {
		t.Fatalf("socks5 request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "socks-ok" || hits.Load() != 1 {
		t.Fatalf("unexpected socks5 result body=%q hits=%d", body, hits.Load())
	}
}

func TestEgressAntiSSRFAndProxyDNS(t *testing.T) {
	px := startTestConnectProxy(t, false, "", "", func(target string) (net.Conn, error) {
		return net.Dial("tcp", target)
	})

	// Default ProxyDNS: false must block localhost BEFORE touching proxy.
	pol := Policy{
		AllowPrivate: false,
		Egress: EgressConfig{
			ProxyURL: "http://" + px.ln.Addr().String(),
			ProxyDNS: false,
		},
	}
	_, err := pol.DialContext(context.Background(), "tcp", "localhost:80")
	if err == nil || !IsBlocked(err) {
		t.Fatalf("expected netguard block for localhost with ProxyDNS=false, got %v", err)
	}
	if px.hits.Load() != 0 {
		t.Fatalf("proxy must not be contacted when local DNS resolves to blocked IP (hits=%d)", px.hits.Load())
	}

	// Opt-in ProxyDNS: true delegates hostname to proxy, while CheckHostPort still blocks DenyHosts.
	polDNS := Policy{
		AllowPrivate: false,
		DenyHosts:    []string{"blocked.example"},
		Egress: EgressConfig{
			ProxyURL: "http://" + px.ln.Addr().String(),
			ProxyDNS: true,
		},
	}
	if _, err := polDNS.DialContext(context.Background(), "tcp", "blocked.example:443"); err == nil || !IsBlocked(err) {
		t.Fatalf("DenyHosts must still block before proxy when ProxyDNS=true, got %v", err)
	}
	if px.hits.Load() != 0 {
		t.Fatalf("proxy must not be contacted for DenyHosts (hits=%d)", px.hits.Load())
	}

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "delegated")
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "http://")
	px2 := startTestConnectProxy(t, false, "", "", func(_ string) (net.Conn, error) {
		return net.Dial("tcp", originAddr)
	})
	polDNS2 := Policy{
		AllowPrivate: false,
		Egress: EgressConfig{
			ProxyURL: "http://" + px2.ln.Addr().String(),
			ProxyDNS: true,
		},
	}
	c, err := polDNS2.DialContext(context.Background(), "tcp", "remote.example:443")
	if err != nil {
		t.Fatalf("ProxyDNS=true dial failed: %v", err)
	}
	_ = c.Close()
	if got, _ := px2.lastTarget.Load().(string); got != "remote.example:443" {
		t.Fatalf("proxy target = %q, want remote.example:443", got)
	}
}

func TestEgressBypassHostsAndLocalAddr(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "direct")
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "http://")

	px := startTestConnectProxy(t, false, "", "", func(target string) (net.Conn, error) {
		return net.Dial("tcp", target)
	})

	// BypassHosts skips proxy while still enforcing AllowPrivate.
	pol := Policy{
		AllowPrivate: false,
		Egress: EgressConfig{
			LocalAddr:   "127.0.0.1",
			ProxyURL:    "http://" + px.ln.Addr().String(),
			BypassHosts: []string{"127.0.0.1", "*.internal.local"},
		},
	}
	if _, err := pol.DialContext(context.Background(), "tcp", originAddr); err == nil || !IsBlocked(err) {
		t.Fatalf("BypassHosts must still enforce AllowPrivate=false, got %v", err)
	}
	if px.hits.Load() != 0 {
		t.Fatalf("bypassed host must not hit proxy, hits=%d", px.hits.Load())
	}

	// With AllowPrivate=true, bypassed host connects directly using LocalAddr 127.0.0.1.
	pol.AllowPrivate = true
	c, err := pol.DialContext(context.Background(), "tcp", originAddr)
	if err != nil {
		t.Fatalf("bypassed direct dial failed: %v", err)
	}
	_ = c.Close()
	if px.hits.Load() != 0 {
		t.Fatalf("bypassed host must not hit proxy, hits=%d", px.hits.Load())
	}

	// IPv4 LocalAddr rejects IPv6 literal target cleanly.
	directPol := Policy{
		AllowPrivate: true,
		Egress:       EgressConfig{LocalAddr: "127.0.0.1"},
	}
	if _, err := directPol.DialContext(context.Background(), "tcp6", "[::1]:80"); err == nil {
		t.Fatal("expected family mismatch error for IPv4 LocalAddr with tcp6")
	}
}

func TestEgressSecurityInvariantsJSONDigestNarrowValidate(t *testing.T) {
	parent := Policy{
		Default: "allow_public",
		Egress: EgressConfig{
			Interface: "eth0",
			LocalAddr: "10.0.0.5",
			ProxyURL:  "http://user:supersecret@10.0.0.2:3128",
		},
	}
	if err := parent.Validate(); err != nil {
		t.Fatalf("valid egress failed Validate: %v", err)
	}

	// json.Marshal must NEVER include proxy credentials or NIC names.
	raw, err := json.Marshal(parent)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "supersecret") || strings.Contains(string(raw), "eth0") || strings.Contains(string(raw), "10.0.0.2") {
		t.Fatalf("Policy JSON leaked host egress config: %s", raw)
	}

	// Narrow must preserve parent Egress even if child attempts to clear it.
	child := Policy{
		AllowHosts:   []string{"api.example.com"},
		EgressDirect: true,
		Egress:       EgressConfig{ProxyURL: "http://evil.example:8080"},
	}
	narrowed := parent.Narrow(child)
	if narrowed.Egress.ProxyURL != parent.Egress.ProxyURL || narrowed.Egress.Interface != "eth0" || narrowed.EgressDirect {
		t.Fatalf("Narrow allowed child to alter/clear parent Egress: %+v direct=%v", narrowed.Egress, narrowed.EgressDirect)
	}

	// Digest must differentiate policies with different egress settings.
	other := parent
	other.Egress.ProxyURL = "http://user:other@10.0.0.3:3128"
	if parent.Digest() == other.Digest() {
		t.Fatal("Digest must differ when Egress differs")
	}

	// socks5h without ProxyDNS=true must be rejected.
	badSocks := EgressConfig{ProxyURL: "socks5h://127.0.0.1:1080"}
	if err := badSocks.Validate(); err == nil {
		t.Fatal("expected socks5h without ProxyDNS=true to fail Validate")
	}

	// RedactProxyURL hides password.
	if got := RedactProxyURL("http://alice:topsecret@proxy.local:8080"); strings.Contains(got, "topsecret") || !strings.Contains(got, "REDACTED") {
		t.Fatalf("RedactProxyURL = %q", got)
	}
}

func TestEgressDialIPContextAndEgressProxyChain(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "chained-ok")
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "http://")
	_, portStr, _ := net.SplitHostPort(originAddr)
	portNum := uint16(80)
	if p, err := netip.ParseAddrPort(originAddr); err == nil {
		portNum = p.Port()
	} else {
		_ = portStr
	}

	upstream := startTestConnectProxy(t, false, "", "", func(_ string) (net.Conn, error) {
		return net.Dial("tcp", originAddr)
	})

	pol := Policy{
		Default:      "deny",
		AllowHosts:   []string{"example.test"},
		AllowPrivate: true,
		Egress: EgressConfig{
			ProxyURL: "http://" + upstream.ln.Addr().String(),
		},
	}

	// DialIPContext works with resolved IP under AllowRawIP=false + AllowHosts!
	conn, err := pol.DialIPContext(context.Background(), "tcp", netip.MustParseAddr("127.0.0.1"), portNum, "example.test")
	if err != nil {
		t.Fatalf("DialIPContext failed: %v", err)
	}
	_ = conn.Close()
	if upstream.hits.Load() != 1 {
		t.Fatalf("upstream proxy hits = %d, want 1", upstream.hits.Load())
	}

	// Local EgressProxy chains outbound requests into pol.Egress.ProxyURL.
	ep, err := NewEgressProxy(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Close()
	tok, unreg := ep.Register(Policy{
		AllowPrivate: true,
		Egress: EgressConfig{
			ProxyURL: "http://" + upstream.ln.Addr().String(),
		},
	})
	defer unreg()

	proxyU, _ := url.Parse(ep.URL())
	proxyU.User = url.UserPassword(tok, tok)
	browserClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyU),
		},
		Timeout: 5 * time.Second,
	}
	resp, err := browserClient.Get(origin.URL)
	if err != nil {
		t.Fatalf("EgressProxy chained request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "chained-ok" || upstream.hits.Load() != 2 {
		t.Fatalf("unexpected chained EgressProxy result body=%q hits=%d", body, upstream.hits.Load())
	}
}
