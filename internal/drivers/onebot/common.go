// Package onebot implements native OneBot v11 and OneBot v12 channel drivers.
//
// Both protocols support three communication modes:
//   - "ws" (default): Forward WebSocket client connecting to api_base.
//   - "ws_reverse": Reverse WebSocket server mounted on the shared httpd listener.
//   - "webhook": HTTP POST event webhook mounted on the shared httpd listener,
//     with outbound actions sent over HTTP POST to api_base.
package onebot

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
)

const (
	callTimeout           = 15 * time.Second
	uploadTimeout         = 60 * time.Second
	defaultMaxMediaBytes  = 8 << 20
	maxOutboundMediaBytes = 25 << 20
	maxTextRunes          = 4000
	wsReadLimit           = 16 << 20
	maxWebhookBodyBytes   = 4 << 20
)

// wsConn wraps a single WebSocket connection with serialized writes and
// echo-correlated request/response tracking.
type wsConn struct {
	conn *websocket.Conn

	writeMu   sync.Mutex
	mu        sync.Mutex
	closed    bool
	pending   map[string]chan json.RawMessage
	closeOnce sync.Once
	done      chan struct{}
}

func newWSConn(conn *websocket.Conn) *wsConn {
	return &wsConn{
		conn:    conn,
		pending: make(map[string]chan json.RawMessage),
		done:    make(chan struct{}),
	}
}

const wsReadIdle = 90 * time.Second

func (c *wsConn) startKeepalive() {
	_ = c.conn.SetReadDeadline(time.Now().Add(wsReadIdle))
	c.conn.SetPongHandler(func(string) error {
		_ = c.conn.SetReadDeadline(time.Now().Add(wsReadIdle))
		return nil
	})
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-c.done:
				return
			case <-ticker.C:
				c.writeMu.Lock()
				_ = c.conn.SetWriteDeadline(time.Now().Add(callTimeout))
				err := c.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(callTimeout))
				c.writeMu.Unlock()
				if err != nil {
					c.close()
					return
				}
			}
		}
	}()
}

func (c *wsConn) close() {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		pending := c.pending
		c.pending = make(map[string]chan json.RawMessage)
		c.mu.Unlock()
		for _, ch := range pending {
			close(ch)
		}
		close(c.done)
		_ = c.conn.Close()
	})
}

func (c *wsConn) writeJSON(v any) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(callTimeout))
	return c.conn.WriteJSON(v)
}

func (c *wsConn) call(ctx context.Context, req any, echo string) (json.RawMessage, error) {
	ch := make(chan json.RawMessage, 1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, errors.New("websocket connection closed")
	}
	c.pending[echo] = ch
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		delete(c.pending, echo)
		c.mu.Unlock()
	}()

	if err := c.writeJSON(req); err != nil {
		return nil, err
	}

	select {
	case raw, ok := <-ch:
		if !ok {
			return nil, errors.New("websocket connection closed while awaiting response")
		}
		return raw, nil
	case <-c.done:
		return nil, errors.New("websocket connection closed")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *wsConn) dispatchResponse(echo string, raw json.RawMessage) bool {
	if echo == "" {
		return false
	}
	c.mu.Lock()
	ch, ok := c.pending[echo]
	if ok {
		delete(c.pending, echo)
	}
	c.mu.Unlock()
	if !ok {
		return false
	}
	cp := append(json.RawMessage(nil), raw...)
	select {
	case ch <- cp:
	default:
	}
	return true
}

// extractEcho extracts a string echo value from a raw JSON frame, returning ""
// if absent or non-string.
func extractEcho(raw json.RawMessage) string {
	var env struct {
		Echo json.RawMessage `json:"echo"`
	}
	if json.Unmarshal(raw, &env) != nil || len(env.Echo) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(env.Echo, &s) == nil {
		return s
	}
	return ""
}

// wsHub tracks active API-capable WebSocket connections (one in forward WS
// mode, or one/more in reverse WS mode keyed by bot self identity).
type wsHub struct {
	mu     sync.RWMutex
	latest *wsConn
	bySelf map[string]*wsConn
}

func newWSHub() *wsHub {
	return &wsHub{
		bySelf: make(map[string]*wsConn),
	}
}

func (h *wsHub) register(selfKey string, c *wsConn) {
	h.mu.Lock()
	h.latest = c
	if selfKey != "" {
		h.bySelf[selfKey] = c
	}
	h.mu.Unlock()
}

func (h *wsHub) bindSelf(selfKey string, c *wsConn) {
	if selfKey == "" || c == nil {
		return
	}
	h.mu.Lock()
	h.bySelf[selfKey] = c
	if h.latest == nil {
		h.latest = c
	}
	h.mu.Unlock()
}

func (h *wsHub) unregister(c *wsConn) {
	h.mu.Lock()
	if h.latest == c {
		h.latest = nil
	}
	for k, v := range h.bySelf {
		if v == c {
			delete(h.bySelf, k)
		}
	}
	if h.latest == nil {
		for _, v := range h.bySelf {
			h.latest = v
			break
		}
	}
	h.mu.Unlock()
}

func (h *wsHub) pick(selfKey string) *wsConn {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if selfKey != "" {
		if c := h.bySelf[selfKey]; c != nil {
			return c
		}
	}
	return h.latest
}

func (h *wsHub) closeAll() {
	h.mu.Lock()
	seen := make(map[*wsConn]bool)
	var list []*wsConn
	if h.latest != nil {
		seen[h.latest] = true
		list = append(list, h.latest)
		h.latest = nil
	}
	for k, c := range h.bySelf {
		delete(h.bySelf, k)
		if c != nil && !seen[c] {
			seen[c] = true
			list = append(list, c)
		}
	}
	h.mu.Unlock()
	for _, c := range list {
		c.close()
	}
}

type dedup struct {
	mu    sync.Mutex
	max   int
	ttl   time.Duration
	items map[string]time.Time
	order []string
}

func newDedup(max int, ttl time.Duration) *dedup {
	return &dedup{max: max, ttl: ttl, items: make(map[string]time.Time)}
}

func (d *dedup) add(id string) bool {
	if id == "" {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if exp, ok := d.items[id]; ok && now.Before(exp) {
		return false
	}
	for len(d.order) >= d.max {
		old := d.order[0]
		d.order = d.order[1:]
		if exp, ok := d.items[old]; ok && now.After(exp) {
			delete(d.items, old)
		} else if len(d.items) >= d.max {
			delete(d.items, old)
		}
	}
	d.items[id] = now.Add(d.ttl)
	d.order = append(d.order, id)
	return true
}

// verifyAccessToken validates an incoming OneBot access_token from either the
// Authorization header ("Bearer <tok>", plus "Token <tok>" when allowTokenScheme
// is true for OneBot 11) or the ?access_token=<tok> query parameter.
// An empty expected token disables token verification.
func verifyAccessToken(r *http.Request, expected string, allowTokenScheme bool) bool {
	if expected == "" {
		return true
	}
	if auth := r.Header.Get("Authorization"); auth != "" {
		if tok, ok := cutAuthScheme(auth, "Bearer"); ok {
			if subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1 {
				return true
			}
		}
		if allowTokenScheme {
			if tok, ok := cutAuthScheme(auth, "Token"); ok {
				if subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1 {
					return true
				}
			}
		}
	}
	if q := r.URL.Query().Get("access_token"); q != "" {
		return subtle.ConstantTimeCompare([]byte(q), []byte(expected)) == 1
	}
	return false
}

func cutAuthScheme(header, scheme string) (string, bool) {
	if len(header) <= len(scheme)+1 {
		return "", false
	}
	if !strings.EqualFold(header[:len(scheme)], scheme) || header[len(scheme)] != ' ' {
		return "", false
	}
	return header[len(scheme)+1:], true
}

// verifyHMACSHA1 validates a OneBot 11 X-Signature header ("sha1=<hex>").
func verifyHMACSHA1(body []byte, secret, sigHeader string) bool {
	if secret == "" {
		return true
	}
	sigHeader = strings.TrimSpace(sigHeader)
	if !strings.HasPrefix(strings.ToLower(sigHeader), "sha1=") {
		return false
	}
	gotHex := strings.TrimSpace(sigHeader[5:])
	got, err := hex.DecodeString(gotHex)
	if err != nil || len(got) != sha1.Size {
		return false
	}
	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write(body)
	want := mac.Sum(nil)
	return hmac.Equal(got, want)
}

func isWSURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return u.Scheme == "ws" || u.Scheme == "wss"
}

func httpToWSURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid endpoint URL %q", raw)
	}
	switch u.Scheme {
	case "ws", "wss":
		return u.String(), nil
	case "http":
		u.Scheme = "ws"
		return u.String(), nil
	case "https":
		u.Scheme = "wss"
		return u.String(), nil
	default:
		return "", fmt.Errorf("unsupported URL scheme %q (use ws, wss, http or https)", u.Scheme)
	}
}

// mountPath registers both /prefix/ and /prefix (without trailing slash) on
// httpd.Server so reverse-WS clients or webhooks omitting a trailing slash do
// not receive a 301 redirect from Go's ServeMux.
func mountPath(srv *httpd.Server, path string, fn http.HandlerFunc) {
	if srv == nil || path == "" {
		return
	}
	srv.Handle(path, fn)
	if path != "/" && strings.HasSuffix(path, "/") {
		srv.Handle(strings.TrimSuffix(path, "/"), fn)
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func splitText(s string, maxRunes int) []string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return []string{s}
	}
	var out []string
	var cur strings.Builder
	count := 0
	for _, r := range s {
		if count >= maxRunes {
			out = append(out, cur.String())
			cur.Reset()
			count = 0
		}
		cur.WriteRune(r)
		count++
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func mimeFromName(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".png"):
		return "image/png"
	case strings.HasSuffix(lower, ".jpg"), strings.HasSuffix(lower, ".jpeg"):
		return "image/jpeg"
	case strings.HasSuffix(lower, ".gif"):
		return "image/gif"
	case strings.HasSuffix(lower, ".webp"):
		return "image/webp"
	case strings.HasSuffix(lower, ".pdf"):
		return "application/pdf"
	case strings.HasSuffix(lower, ".mp3"):
		return "audio/mpeg"
	case strings.HasSuffix(lower, ".wav"):
		return "audio/wav"
	case strings.HasSuffix(lower, ".ogg"):
		return "audio/ogg"
	case strings.HasSuffix(lower, ".silk"):
		return "audio/silk"
	case strings.HasSuffix(lower, ".amr"):
		return "audio/amr"
	case strings.HasSuffix(lower, ".mp4"):
		return "video/mp4"
	default:
		return "application/octet-stream"
	}
}

func defaultExtForType(typ string) string {
	switch typ {
	case "image":
		return "image.png"
	case "audio", "voice", "record":
		return "audio.ogg"
	case "video":
		return "video.mp4"
	default:
		return "attachment.bin"
	}
}

func sniffActiveMedia(head []byte, ct string) bool {
	lower := strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
	if lower == "text/html" || lower == "image/svg+xml" || strings.Contains(lower, "xml") || strings.Contains(lower, "javascript") {
		return true
	}
	sniff := strings.ToLower(strings.TrimSpace(strings.Split(http.DetectContentType(head), ";")[0]))
	if sniff == "text/html" || sniff == "image/svg+xml" || strings.Contains(sniff, "xml") || strings.Contains(sniff, "javascript") {
		return true
	}
	if bytes.Contains(bytes.ToLower(head), []byte("<svg")) {
		return true
	}
	return false
}

func isSafePassiveHintMIME(m string) bool {
	lower := strings.ToLower(strings.TrimSpace(strings.Split(m, ";")[0]))
	switch lower {
	case "image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp",
		"audio/mpeg", "audio/ogg", "audio/wav", "audio/mp4", "audio/aac", "audio/flac", "audio/amr",
		"video/mp4", "video/webm", "video/quicktime",
		"application/pdf", "text/plain":
		return true
	}
	return false
}

func resolveSafeMediaMIME(head []byte, headerCT, hintMIME, filename string) (string, bool) {
	if sniffActiveMedia(head, headerCT) || sniffActiveMedia(head, hintMIME) {
		return "", false
	}
	detected := strings.ToLower(strings.TrimSpace(strings.Split(http.DetectContentType(head), ";")[0]))
	if detected != "" && detected != "application/octet-stream" && detected != "text/plain" {
		return detected, true
	}
	if isSafePassiveHintMIME(hintMIME) {
		return strings.ToLower(strings.TrimSpace(strings.Split(hintMIME, ";")[0])), true
	}
	if isSafePassiveHintMIME(headerCT) {
		return strings.ToLower(strings.TrimSpace(strings.Split(headerCT, ";")[0])), true
	}
	if filename != "" {
		if byName := mimeFromName(filename); isSafePassiveHintMIME(byName) {
			return byName, true
		}
	}
	if detected != "" {
		return detected, true
	}
	return "application/octet-stream", true
}

func downloadMediaToStore(ctx context.Context, client *http.Client, rawURL, filename, hintMIME string, store media.Store, pol media.Policy) (media.Part, bool) {
	if store == nil || !pol.Enabled() || rawURL == "" {
		return media.Part{}, false
	}
	reqCtx, cancel := context.WithTimeout(ctx, uploadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return media.Part{}, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return media.Part{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return media.Part{}, false
	}
	limit := pol.MaxBytes
	if limit <= 0 {
		limit = defaultMaxMediaBytes
	}
	if resp.ContentLength > limit {
		metrics.Inc("sandclave_media_unsupported")
		return media.Part{}, false
	}
	head, err := io.ReadAll(io.LimitReader(resp.Body, 512))
	if err != nil || len(head) == 0 {
		return media.Part{}, false
	}
	headerCT := strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0])
	ct, safe := resolveSafeMediaMIME(head, headerCT, hintMIME, filename)
	if !safe || !pol.Allows(ct) {
		metrics.Inc("sandclave_media_unsupported")
		return media.Part{}, false
	}
	remLimit := limit + 1 - int64(len(head))
	if remLimit < 0 {
		remLimit = 0
	}
	ref, err := store.Put(io.MultiReader(bytes.NewReader(head), io.LimitReader(resp.Body, remLimit)), ct, pol)
	if err != nil {
		return media.Part{}, false
	}
	metrics.Add("sandclave_media_bytes", ref.Size)
	if filename == "" {
		filename = defaultNameFromMIME(ct)
	}
	return media.Part{
		Type:   media.Classify(ct),
		MIME:   ct,
		Handle: ref.Handle,
		Name:   filename,
	}, true
}

func putMediaBytesToStore(raw []byte, filename, hintMIME string, store media.Store, pol media.Policy) (media.Part, bool) {
	if store == nil || !pol.Enabled() || len(raw) == 0 {
		return media.Part{}, false
	}
	head := raw
	if len(head) > 512 {
		head = head[:512]
	}
	ct, safe := resolveSafeMediaMIME(head, "", hintMIME, filename)
	if !safe || !pol.Allows(ct) {
		metrics.Inc("sandclave_media_unsupported")
		return media.Part{}, false
	}
	limit := pol.MaxBytes
	if limit <= 0 {
		limit = defaultMaxMediaBytes
	}
	if int64(len(raw)) > limit {
		metrics.Inc("sandclave_media_unsupported")
		return media.Part{}, false
	}
	ref, err := store.Put(bytes.NewReader(raw), ct, pol)
	if err != nil {
		return media.Part{}, false
	}
	metrics.Add("sandclave_media_bytes", ref.Size)
	if filename == "" {
		filename = defaultNameFromMIME(ct)
	}
	return media.Part{
		Type:   media.Classify(ct),
		MIME:   ct,
		Handle: ref.Handle,
		Name:   filename,
	}, true
}

func defaultNameFromMIME(ct string) string {
	exts, _ := mime.ExtensionsByType(ct)
	if len(exts) > 0 {
		return "attachment" + exts[0]
	}
	return "attachment"
}

func materializeOutboundBytes(ctx context.Context, att media.Part, mediaSvc *media.Service, store media.Store, scope string, httpClient *http.Client) ([]byte, string, error) {
	name := att.Name
	if name == "" {
		name = defaultExtForType(att.Type)
	}
	if scope == "" {
		scope = media.ScopeMaintenance
	}
	if mediaSvc != nil {
		blob, err := mediaSvc.MaterializeBytes(ctx, scope, att, media.TargetSpec{
			MaxBytes:      maxOutboundMediaBytes,
			AllowURLFetch: true,
			HTTPClient:    httpClient,
		})
		if err != nil {
			return nil, "", fmt.Errorf("onebot: media %q: %w", name, err)
		}
		if blob.Name != "" {
			name = blob.Name
		}
		return blob.Bytes, name, nil
	}
	switch {
	case att.Handle != "" && store != nil:
		b, err := store.ReadAll(att.Handle, maxOutboundMediaBytes)
		if err != nil {
			return nil, "", fmt.Errorf("onebot: read handle %q: %w", att.Handle, err)
		}
		return b, name, nil
	case att.Data != "":
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(att.Data))
		if err != nil {
			return nil, "", fmt.Errorf("onebot: decode base64: %w", err)
		}
		return b, name, nil
	default:
		return nil, "", fmt.Errorf("onebot: attachment %q has no resolvable content", name)
	}
}

func scrubSecrets(msg string, secrets ...string) string {
	for _, s := range secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "***")
		}
	}
	return msg
}
