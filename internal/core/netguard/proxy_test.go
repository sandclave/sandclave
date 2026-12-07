package netguard

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestEgressProxyAuthCONNECTAndHTTP(t *testing.T) {
	proxy, err := NewEgressProxy(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	// Target backend (HTTP + raw echo on loopback).
	var seenProxyAuth string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenProxyAuth = r.Header.Get("Proxy-Authorization")
		_, _ = w.Write([]byte("hello-from-backend"))
	}))
	defer backend.Close()
	backendURL, _ := url.Parse(backend.URL)

	// 1. Unauthenticated request receives 407.
	proxyURL, _ := url.Parse(proxy.URL())
	unauthClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := unauthClient.Get(backend.URL)
	if err != nil {
		t.Fatalf("unauth GET failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("unauth status = %d, want 407", resp.StatusCode)
	}

	// 2. Policy A blocks loopback/private IPs; CONNECT and plain HTTP both get 403.
	tokStrict, unregStrict := proxy.Register(Policy{AllowPrivate: false})
	defer unregStrict()

	strictProxyURL, _ := url.Parse(proxy.URL())
	strictProxyURL.User = url.UserPassword(tokStrict, tokStrict)
	strictClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(strictProxyURL)}}

	respBlocked, err := strictClient.Get(backend.URL)
	if err != nil {
		t.Fatalf("strict HTTP GET returned transport err: %v", err)
	}
	respBlocked.Body.Close()
	if respBlocked.StatusCode != http.StatusForbidden {
		t.Fatalf("strict HTTP status = %d, want 403", respBlocked.StatusCode)
	}

	// Raw CONNECT test against strict token -> 403.
	conn, err := net.Dial("tcp", proxy.Addr())
	if err != nil {
		t.Fatal(err)
	}
	authHdr := base64.StdEncoding.EncodeToString([]byte(tokStrict + ":" + tokStrict))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", backendURL.Host, backendURL.Host, authHdr)
	connectResp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	connectResp.Body.Close()
	if connectResp.StatusCode != http.StatusForbidden {
		t.Fatalf("strict CONNECT status = %d, want 403", connectResp.StatusCode)
	}

	// 3. Policy B permits 127.0.0.1 surgically (but still blocks other private IPs).
	tokPerm, unregPerm := proxy.Register(Policy{
		AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		AllowRawIP: true,
	})
	defer unregPerm()

	permProxyURL, _ := url.Parse(proxy.URL())
	permProxyURL.User = url.UserPassword(tokPerm, tokPerm)
	permClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(permProxyURL)}}

	okResp, err := permClient.Get(backend.URL + "/ok")
	if err != nil {
		t.Fatalf("permitted HTTP GET failed: %v", err)
	}
	body, _ := io.ReadAll(okResp.Body)
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK || string(body) != "hello-from-backend" {
		t.Fatalf("permitted HTTP = (%d, %q)", okResp.StatusCode, string(body))
	}
	if seenProxyAuth != "" {
		t.Fatalf("Proxy-Authorization leaked upstream: %q", seenProxyAuth)
	}

	// 4. CONNECT tunnel works when permitted and relays HTTP traffic through it.
	conn2, err := net.Dial("tcp", proxy.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	authPerm := base64.StdEncoding.EncodeToString([]byte(tokPerm + ":" + tokPerm))
	fmt.Fprintf(conn2, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", backendURL.Host, backendURL.Host, authPerm)
	br := bufio.NewReader(conn2)
	cResp2, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	cResp2.Body.Close()
	if cResp2.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", cResp2.StatusCode)
	}
	fmt.Fprintf(conn2, "GET /tunnel HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", backendURL.Host)
	tResp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	tbody, _ := io.ReadAll(tResp.Body)
	tResp.Body.Close()
	if tResp.StatusCode != http.StatusOK || !strings.Contains(string(tbody), "hello-from-backend") {
		t.Fatalf("tunneled GET = (%d, %q)", tResp.StatusCode, string(tbody))
	}

	// 5. Unregister immediately revokes token -> 407.
	unregPerm()
	revokedResp, err := permClient.Get(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	revokedResp.Body.Close()
	if revokedResp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("revoked token status = %d, want 407", revokedResp.StatusCode)
	}
}
