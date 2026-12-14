package netguard

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// EgressProxy is a loopback HTTP / HTTPS CONNECT proxy enforcing per-session
// netguard.Policy ACLs at TCP dial time. Because outbound dials run inside Go's
// net.Dialer with DialControl, external processes routed through it (such as
// Playwright browser contexts) cannot bypass the guard via DNS rebinding.
const (
	maxProxyConns       = 128
	maxProxyBodyBytes   = 64 << 20
	proxyIdleTimeout    = 60 * time.Second
	maxCachedTransports = 64
)

type EgressProxy struct {
	ln  net.Listener
	srv *http.Server
	log *slog.Logger
	sem chan struct{}

	mu             sync.RWMutex
	policies       map[string]Policy
	transports     map[string]*http.Transport
	transportOrder []string
	closed         bool
	closeOnce      sync.Once
}

// NewEgressProxy starts an authenticated loopback proxy bound to 127.0.0.1:0.
func NewEgressProxy(log *slog.Logger) (*EgressProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("netguard proxy listen: %w", err)
	}
	p := &EgressProxy{
		ln:         ln,
		log:        log,
		sem:        make(chan struct{}, maxProxyConns),
		policies:   make(map[string]Policy),
		transports: make(map[string]*http.Transport),
	}
	p.srv = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       proxyIdleTimeout,
	}
	go func() {
		if err := p.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && p.log != nil {
			p.log.Warn("netguard egress proxy serve error", "err", err)
		}
	}()
	return p, nil
}

// Addr returns the listener's host:port ("127.0.0.1:<port>").
func (p *EgressProxy) Addr() string {
	if p == nil || p.ln == nil {
		return ""
	}
	return p.ln.Addr().String()
}

// URL returns the proxy URL ("http://127.0.0.1:<port>").
func (p *EgressProxy) URL() string {
	addr := p.Addr()
	if addr == "" {
		return ""
	}
	return "http://" + addr
}

// Register binds policy to a freshly minted proxy token and returns both the
// token (used as both Basic auth username & password) and an unregister func.
func (p *EgressProxy) Register(pol Policy) (string, func()) {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	token := hex.EncodeToString(raw[:])

	p.mu.Lock()
	if p.policies != nil && !p.closed {
		p.policies[token] = pol
	}
	p.mu.Unlock()

	var once sync.Once
	return token, func() {
		once.Do(func() {
			p.mu.Lock()
			delete(p.policies, token)
			p.mu.Unlock()
		})
	}
}

// Close shuts down the proxy server and closes idle upstream connections.
func (p *EgressProxy) Close() error {
	if p == nil {
		return nil
	}
	var closeErr error
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		for _, tr := range p.transports {
			tr.CloseIdleConnections()
		}
		p.policies = nil
		p.transports = nil
		p.mu.Unlock()

		if p.srv != nil {
			closeErr = p.srv.Close()
		} else if p.ln != nil {
			closeErr = p.ln.Close()
		}
	})
	return closeErr
}

func (p *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	default:
		http.Error(w, "proxy connection limit reached", http.StatusServiceUnavailable)
		return
	}
	pol, ok := p.authenticate(r)
	if !ok {
		w.Header().Set("Proxy-Authenticate", `Basic realm="sandclave-egress"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r, pol)
		return
	}
	p.handleHTTP(w, r, pol)
}

func (p *EgressProxy) authenticate(r *http.Request) (Policy, bool) {
	hdr := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if len(hdr) < 6 || !strings.EqualFold(hdr[:6], "Basic ") {
		return Policy{}, false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr[6:]))
	if err != nil {
		return Policy{}, false
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok || user == "" {
		return Policy{}, false
	}
	if subtle.ConstantTimeCompare([]byte(user), []byte(pass)) != 1 {
		return Policy{}, false
	}

	p.mu.RLock()
	pol, found := p.policies[user]
	p.mu.RUnlock()
	return pol, found
}

func (p *EgressProxy) handleConnect(w http.ResponseWriter, r *http.Request, pol Policy) {
	target := strings.TrimSpace(r.Host)
	if target == "" {
		target = strings.TrimSpace(r.URL.Host)
	}
	if target == "" {
		http.Error(w, "missing CONNECT target", http.StatusBadRequest)
		return
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		stripped := strings.TrimSuffix(strings.TrimPrefix(target, "["), "]")
		target = net.JoinHostPort(stripped, "443")
	}

	upstream, err := pol.DialContext(r.Context(), "tcp", target)
	if err != nil {
		if p.log != nil {
			p.log.Warn("netguard proxy CONNECT refused", "target", target, "err", err)
		}
		if IsBlocked(err) {
			http.Error(w, err.Error(), http.StatusForbidden)
		} else {
			http.Error(w, err.Error(), http.StatusBadGateway)
		}
		return
	}

	rc := http.NewResponseController(w)
	clientConn, bufRW, err := rc.Hijack()
	if err != nil {
		_ = upstream.Close()
		http.Error(w, "proxy hijack failed", http.StatusInternalServerError)
		return
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = upstream.Close()
		_ = clientConn.Close()
		return
	}

	// Drain any already-buffered bytes from the client before raw splice.
	if bufRW != nil && bufRW.Reader.Buffered() > 0 {
		buffered := make([]byte, bufRW.Reader.Buffered())
		if n, rerr := io.ReadFull(bufRW.Reader, buffered); n > 0 && rerr == nil {
			if _, werr := upstream.Write(buffered); werr != nil {
				_ = upstream.Close()
				_ = clientConn.Close()
				return
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyWithIdleLimit(upstream, clientConn, maxProxyBodyBytes, proxyIdleTimeout)
		if tc, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		} else {
			_ = upstream.Close()
		}
	}()
	go func() {
		defer wg.Done()
		copyWithIdleLimit(clientConn, upstream, maxProxyBodyBytes, proxyIdleTimeout)
		if tc, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		} else {
			_ = clientConn.Close()
		}
	}()
	wg.Wait()
	_ = upstream.Close()
	_ = clientConn.Close()
}

func (p *EgressProxy) handleHTTP(w http.ResponseWriter, r *http.Request, pol Policy) {
	if r.URL == nil || (r.URL.Scheme != "http" && r.URL.Scheme != "https") {
		http.Error(w, "proxy supports http and https URLs only", http.StatusBadRequest)
		return
	}
	port := urlEffectivePort(r.URL)
	if err := pol.CheckHostPort(r.URL.Hostname(), port); err != nil {
		if p.log != nil {
			p.log.Warn("netguard proxy HTTP refused", "url", r.URL.String(), "err", err)
		}
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	outReq := r.Clone(r.Context())
	outReq.Host = outReq.URL.Host
	outReq.RequestURI = ""
	if outReq.Body != nil {
		outReq.Body = struct {
			io.Reader
			io.Closer
		}{io.LimitReader(outReq.Body, maxProxyBodyBytes), outReq.Body}
	}
	stripHopHeaders(outReq.Header)
	outReq.Header.Del("Proxy-Authorization")

	tr := p.transportFor(pol)
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		if IsBlocked(err) {
			http.Error(w, err.Error(), http.StatusForbidden)
		} else {
			http.Error(w, err.Error(), http.StatusBadGateway)
		}
		return
	}
	defer resp.Body.Close()

	stripHopHeaders(resp.Header)
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, maxProxyBodyBytes))
}

func copyWithIdleLimit(dst net.Conn, src net.Conn, maxBytes int64, idle time.Duration) {
	buf := make([]byte, 32*1024)
	var total int64
	for total < maxBytes {
		toRead := len(buf)
		if rem := maxBytes - total; rem < int64(toRead) {
			toRead = int(rem)
		}
		_ = src.SetReadDeadline(time.Now().Add(idle))
		n, err := src.Read(buf[:toRead])
		if n > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(idle))
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
			total += int64(n)
		}
		if err != nil {
			return
		}
	}
}

func (p *EgressProxy) transportFor(pol Policy) *http.Transport {
	key := pol.Digest()
	p.mu.RLock()
	tr := p.transports[key]
	p.mu.RUnlock()
	if tr != nil {
		return tr
	}

	built := pol.Transport()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.transports == nil {
		return built
	}
	if existing := p.transports[key]; existing != nil {
		built.CloseIdleConnections()
		return existing
	}
	for len(p.transportOrder) >= maxCachedTransports {
		oldest := p.transportOrder[0]
		p.transportOrder = p.transportOrder[1:]
		if oldTr, ok := p.transports[oldest]; ok {
			delete(p.transports, oldest)
			oldTr.CloseIdleConnections()
		}
	}
	p.transports[key] = built
	p.transportOrder = append(p.transportOrder, key)
	return built
}

func urlEffectivePort(u *url.URL) uint16 {
	if u == nil {
		return 0
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.ParseUint(p, 10, 16); err == nil {
			return uint16(n)
		}
		return 0
	}
	if strings.EqualFold(u.Scheme, "https") {
		return 443
	}
	return 80
}

var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"TE",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func stripHopHeaders(h http.Header) {
	if h == nil {
		return
	}
	for _, connVal := range h.Values("Connection") {
		for _, f := range strings.Split(connVal, ",") {
			if name := strings.TrimSpace(f); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}
