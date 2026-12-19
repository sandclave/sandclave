// Package hosthttp provides a single audited outbound HTTP client shared by
// capability handlers (http.request) and declarative HTTP tools (tools.http).
// Every request goes through netguard.Policy at dial time, optional host
// allowlists (checked initially and on every redirect hop), and host-side
// credential injection so raw secrets never enter VM memory.
package hosthttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/session"
)

const (
	// MaxBodyBytes caps how much of an HTTP response is buffered in memory.
	MaxBodyBytes = 10 * 1024 * 1024

	// DefaultTimeout and MaxTimeout bound a single HTTP request.
	DefaultTimeout = 30 * time.Second
	MaxTimeout     = 120 * time.Second
)

var secretHeaderRe = regexp.MustCompile(`(?i)authorization|token|api[_-]?key|secret|password`)

// Client executes outbound HTTP requests under NetGuard, optional host/cred
// allowlists, and per-tenant credential injection.
type Client struct {
	log    *slog.Logger
	creds  *credentials.Store
	policy netguard.Policy
	base   *http.Client
}

// New constructs a hosthttp Client. A nil logger falls back to slog.Default().
func New(log *slog.Logger, creds *credentials.Store, policy netguard.Policy) *Client {
	if log == nil {
		log = slog.Default()
	}
	return &Client{
		log:    log.With("module", "hosthttp"),
		creds:  creds,
		policy: policy,
		base:   &http.Client{Timeout: 0, Transport: policy.Transport()},
	}
}

// Request describes one outbound HTTP call initiated from a loop or extension.
type Request struct {
	Method      string
	URL         string
	Headers     map[string]string
	QueryParams map[string]string
	Body        string
	JSON        any
	AuthService string
	// AuthBucket overrides session.CredentialUUIDFromCtx when non-empty (e.g. cells.CredBucket(cellID)).
	AuthBucket         string
	Timeout            time.Duration
	MaxBodyBytes       int64
	IdempotencyKey     string
	AllowedHosts       []string
	AllowedCredentials []string
	// RequireCredentialAllowlist refuses any AuthService when AllowedCredentials is empty.
	RequireCredentialAllowlist bool
}

// Response is the bounded HTTP response handed back to the caller.
type Response struct {
	OK          bool              `json:"ok"`
	Status      int               `json:"status"`
	Headers     map[string]string `json:"headers"`
	Body        string            `json:"body"`
	BodyBytes   []byte            `json:"-"`
	ContentType string            `json:"-"`
	Truncated   bool              `json:"truncated,omitempty"`
}

// HostAllowed reports whether hostname satisfies patterns (exact case-insensitive
// match or "*.domain.com" subdomain wildcard). Empty patterns allow all hosts.
func HostAllowed(hostname string, patterns []string) bool {
	if len(patterns) == 0 {
		return true
	}
	return netguard.MatchHost(hostname, patterns)
}

func effectiveURLPort(u *url.URL) uint16 {
	if u == nil {
		return 0
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.ParseUint(p, 10, 16); err == nil {
			return uint16(n)
		}
		return 0
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return 80
	case "https":
		return 443
	default:
		return 0
	}
}

func stringInSet(target string, set []string) bool {
	for _, item := range set {
		if item == target {
			return true
		}
	}
	return false
}

// Do executes req using the shared NetGuard transport, resolving any declared
// credential on the host without exposing its secret value to callers.
func (c *Client) Do(ctx context.Context, reqSpec Request) (*Response, error) {
	rawURL := strings.TrimSpace(reqSpec.URL)
	if rawURL == "" {
		return nil, errors.New("url is required")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("bad url: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("scheme must be http or https (got %q)", parsed.Scheme)
	}
	if !HostAllowed(parsed.Hostname(), reqSpec.AllowedHosts) {
		metrics.Inc("sandclave_http_private_blocked")
		metrics.Inc("sandclave_net_egress_blocked")
		return nil, fmt.Errorf("host %q is not in allowed_hosts", parsed.Hostname())
	}
	effectivePolicy := c.policy.NarrowHosts(reqSpec.AllowedHosts)
	if err := effectivePolicy.CheckHostPort(parsed.Hostname(), effectiveURLPort(parsed)); err != nil {
		metrics.Inc("sandclave_http_private_blocked")
		metrics.Inc("sandclave_net_egress_blocked")
		c.log.Warn("http.request refused by the address guard",
			"agent", session.OwnerFromCtx(ctx), "url", rawURL, "err", err.Error())
		return nil, err
	}

	if len(reqSpec.QueryParams) > 0 {
		q := parsed.Query()
		for k, v := range reqSpec.QueryParams {
			q.Set(k, v)
		}
		parsed.RawQuery = q.Encode()
	}

	method := strings.ToUpper(strings.TrimSpace(reqSpec.Method))
	if method == "" {
		method = http.MethodGet
	}

	headers := make(map[string]string, len(reqSpec.Headers)+3)
	for k, v := range reqSpec.Headers {
		headers[k] = v
	}
	if reqSpec.IdempotencyKey != "" && !hasHeaderFold(headers, "Idempotency-Key") {
		headers["Idempotency-Key"] = reqSpec.IdempotencyKey
	}

	var credHeader, credValue string
	authSvc := strings.TrimSpace(reqSpec.AuthService)
	if authSvc != "" {
		if reqSpec.RequireCredentialAllowlist && !stringInSet(authSvc, reqSpec.AllowedCredentials) {
			return nil, fmt.Errorf("credential %q is not permitted", authSvc)
		}
		if len(reqSpec.AllowedCredentials) > 0 && !stringInSet(authSvc, reqSpec.AllowedCredentials) {
			return nil, fmt.Errorf("credential %q is not permitted", authSvc)
		}
		if c.creds == nil {
			return nil, fmt.Errorf("auth=%q but credentials are not enabled", authSvc)
		}
		bucket := strings.TrimSpace(reqSpec.AuthBucket)
		if bucket == "" {
			bucket = session.CredentialUUIDFromCtx(ctx)
		}
		if bucket == "" {
			return nil, fmt.Errorf("auth=%q but no user in context", authSvc)
		}
		cred, ok, err := c.creds.Get(ctx, bucket, authSvc)
		if err != nil {
			return nil, fmt.Errorf("resolve auth %q: %w", authSvc, err)
		}
		if !ok {
			return nil, fmt.Errorf("no credential for service %q", authSvc)
		}
		if len(cred.AllowedHosts) > 0 && !netguard.MatchHost(parsed.Hostname(), cred.AllowedHosts) {
			return nil, fmt.Errorf("credential %q is not allowed for host %q", authSvc, parsed.Hostname())
		}
		header := cred.Header
		if header == "" {
			header = "Authorization"
		}
		deleteHeaderFold(headers, header)
		if cred.Scheme != "" {
			headers[header] = cred.Scheme + " " + cred.Value
		} else {
			headers[header] = cred.Value
		}
		credHeader = header
		credValue = cred.Value
	}

	var bodyReader io.Reader
	if !isNilJSON(reqSpec.JSON) {
		b, err := json.Marshal(reqSpec.JSON)
		if err != nil {
			return nil, fmt.Errorf("marshal json body: %w", err)
		}
		bodyReader = bytes.NewReader(b)
		if !hasHeaderFold(headers, "Content-Type") {
			headers["Content-Type"] = "application/json"
		}
	} else if reqSpec.Body != "" {
		bodyReader = strings.NewReader(reqSpec.Body)
	}

	req, err := http.NewRequestWithContext(ctx, method, parsed.String(), bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	timeout := reqSpec.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if timeout > MaxTimeout {
		timeout = MaxTimeout
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req = req.WithContext(callCtx)

	httpClient := *c.base
	initialHost := strings.ToLower(parsed.Host)
	httpClient.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if r.URL.Scheme != "http" && r.URL.Scheme != "https" {
			return fmt.Errorf("redirect scheme must be http or https (got %q)", r.URL.Scheme)
		}
		if !HostAllowed(r.URL.Hostname(), reqSpec.AllowedHosts) {
			return fmt.Errorf("redirect host %q is not in allowed_hosts", r.URL.Hostname())
		}
		if err := effectivePolicy.CheckHostPort(r.URL.Hostname(), effectiveURLPort(r.URL)); err != nil {
			return fmt.Errorf("redirect host %q refused by ACL: %w", r.URL.Hostname(), err)
		}
		if strings.ToLower(r.URL.Host) != initialHost || r.URL.Scheme != parsed.Scheme {
			if credHeader != "" {
				r.Header.Del(credHeader)
			}
			r.Header.Del("Authorization")
			r.Header.Del("Proxy-Authorization")
			r.Header.Del("Cookie")
			for k := range r.Header {
				if secretHeaderRe.MatchString(k) {
					r.Header.Del(k)
				}
			}
		}
		return nil
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		if netguard.IsBlocked(err) {
			metrics.Inc("sandclave_http_private_blocked")
			metrics.Inc("sandclave_net_egress_blocked")
			c.log.Warn("http.request refused by the address guard",
				"agent", session.OwnerFromCtx(ctx), "url", rawURL, "err", err.Error())
		} else if pe := (*netguard.ProxyError)(nil); errors.As(err, &pe) {
			c.log.Warn("http.request egress proxy failure",
				"agent", session.OwnerFromCtx(ctx), "url", rawURL, "err", err.Error())
		} else if ee := (*netguard.EgressError)(nil); errors.As(err, &ee) {
			c.log.Warn("http.request egress binding failure",
				"agent", session.OwnerFromCtx(ctx), "url", rawURL, "err", err.Error())
		}
		return nil, redactErr(netguard.SanitizeError(err), headers, credValue)
	}
	defer resp.Body.Close()

	maxBytes := int64(MaxBodyBytes)
	if reqSpec.MaxBodyBytes > 0 && reqSpec.MaxBodyBytes < maxBytes {
		maxBytes = reqSpec.MaxBodyBytes
	}
	lr := io.LimitReader(resp.Body, maxBytes+1)
	bodyBytes, err := io.ReadAll(lr)
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	truncated := false
	if int64(len(bodyBytes)) > maxBytes {
		bodyBytes = bodyBytes[:maxBytes]
		truncated = true
		c.log.Warn("http.response truncated", "url", rawURL, "cap", maxBytes)
	}

	respHeaders := make(map[string]string, len(resp.Header))
	for k := range resp.Header {
		respHeaders[k] = strings.Join(resp.Header[k], ", ")
	}
	return &Response{
		OK:          true,
		Status:      resp.StatusCode,
		Headers:     respHeaders,
		Body:        string(bodyBytes),
		BodyBytes:   bodyBytes,
		ContentType: resp.Header.Get("Content-Type"),
		Truncated:   truncated,
	}, nil
}

func hasHeaderFold(headers map[string]string, key string) bool {
	for k := range headers {
		if strings.EqualFold(k, key) {
			return true
		}
	}
	return false
}

func deleteHeaderFold(headers map[string]string, key string) {
	for k := range headers {
		if strings.EqualFold(k, key) {
			delete(headers, k)
		}
	}
}

func isNilJSON(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Map, reflect.Slice, reflect.Pointer, reflect.Interface:
		return rv.IsNil()
	default:
		return false
	}
}

// redactErr scrubs any sensitive header value from err before it can reach
// callers, traces, or logs.
func redactErr(err error, headers map[string]string, extraSecrets ...string) error {
	msg := err.Error()
	for k, v := range headers {
		if v == "" || !secretHeaderRe.MatchString(k) {
			continue
		}
		if strings.Contains(msg, v) {
			msg = strings.ReplaceAll(msg, v, "***")
		}
	}
	for _, s := range extraSecrets {
		if s != "" && strings.Contains(msg, s) {
			msg = strings.ReplaceAll(msg, s, "***")
		}
	}
	if msg == err.Error() {
		return err
	}
	return fmt.Errorf("%s", msg)
}
