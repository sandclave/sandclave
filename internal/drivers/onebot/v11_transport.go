package onebot

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

func (d *V11Driver) runForwardWS(ctx context.Context) {
	delay := d.retryBase
	for ctx.Err() == nil {
		started := time.Now()
		err := d.connectForwardWS(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > time.Minute {
			delay = d.retryBase
		}
		d.log.Warn("onebot11 forward ws disconnected; reconnecting", "err", err, "in", delay)
		jitter := time.Duration(rand.Int64N(int64(delay)/4 + 1))
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay + jitter):
		}
		delay = minDuration(delay*2, 60*d.retryBase)
	}
}

func (d *V11Driver) connectForwardWS(ctx context.Context) error {
	wsURL, err := httpToWSURL(d.apiBase)
	if err != nil {
		return err
	}
	hdr := http.Header{}
	if d.token != "" {
		hdr.Set("Authorization", "Bearer "+d.token)
	}
	dialer := websocket.Dialer{HandshakeTimeout: callTimeout}
	if d.client != nil {
		if tr, ok := d.client.Transport.(*http.Transport); ok && tr.DialContext != nil {
			dialer.NetDialContext = tr.DialContext
		}
	}
	conn, _, err := dialer.DialContext(ctx, wsURL, hdr)
	if err != nil {
		return err
	}
	conn.SetReadLimit(wsReadLimit)
	wc := newWSConn(conn)
	wc.startKeepalive()
	d.hub.register("", wc)
	defer func() {
		d.hub.unregister(wc)
		wc.close()
	}()

	stopWatch := context.AfterFunc(ctx, wc.close)
	defer stopWatch()

	evCh := make(chan json.RawMessage, 256)
	evDone := make(chan struct{})
	go func() {
		defer close(evDone)
		for raw := range evCh {
			d.handleEvent(raw)
		}
	}()
	// LIFO defers: unregister & wc.close() run AFTER evCh closes if deferred after,
	// so combine teardown into one defer with wc.close() first.
	defer func() {
		d.hub.unregister(wc)
		wc.close()
		close(evCh)
		<-evDone
	}()

	for {
		_ = conn.SetReadDeadline(time.Now().Add(wsReadIdle))
		_, data, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		d.dispatchWSFrame(wc, evCh, "", true, true, data)
	}
}

var v11Upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "" },
}

func (d *V11Driver) handleReverseWS(w http.ResponseWriter, r *http.Request) {
	if !verifyAccessToken(r, d.token, true) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	role := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Client-Role")))
	if role == "" {
		trimmed := strings.TrimSuffix(r.URL.Path, "/")
		switch {
		case strings.HasSuffix(trimmed, "/event"):
			role = "event"
		case strings.HasSuffix(trimmed, "/api"):
			role = "api"
		default:
			role = "universal"
		}
	}
	allowEvents := role == "universal" || role == "event"
	allowAPI := role == "universal" || role == "api"

	selfID := strings.TrimSpace(r.Header.Get("X-Self-ID"))
	if id, err := strconv.ParseInt(selfID, 10, 64); err == nil && id != 0 {
		d.rememberSelf("", id)
	}

	conn, err := v11Upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(wsReadLimit)
	wc := newWSConn(conn)
	wc.startKeepalive()
	if allowAPI {
		d.hub.register(selfID, wc)
	}
	var evCh chan json.RawMessage
	var evDone chan struct{}
	if allowEvents {
		evCh = make(chan json.RawMessage, 256)
		evDone = make(chan struct{})
		go func() {
			defer close(evDone)
			for raw := range evCh {
				d.handleEvent(raw)
			}
		}()
	}
	defer func() {
		if allowAPI {
			d.hub.unregister(wc)
		}
		wc.close()
		if evCh != nil {
			close(evCh)
			<-evDone
		}
	}()

	for {
		_ = conn.SetReadDeadline(time.Now().Add(wsReadIdle))
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		d.dispatchWSFrame(wc, evCh, selfID, allowEvents, allowAPI, data)
	}
}

func (d *V11Driver) dispatchWSFrame(wc *wsConn, evCh chan<- json.RawMessage, selfKey string, allowEvents, allowAPI bool, raw json.RawMessage) {
	if allowAPI {
		if echo := extractEcho(raw); echo != "" {
			if wc.dispatchResponse(echo, raw) {
				return
			}
		}
	}
	if !allowEvents {
		return
	}
	var probe struct {
		PostType string `json:"post_type"`
		SelfID   int64  `json:"self_id"`
	}
	if json.Unmarshal(raw, &probe) != nil || probe.PostType == "" {
		return
	}
	if probe.SelfID != 0 {
		sk := strconv.FormatInt(probe.SelfID, 10)
		d.rememberSelf("", probe.SelfID)
		if allowAPI && selfKey == "" {
			d.hub.bindSelf(sk, wc)
		}
	}
	cp := append(json.RawMessage(nil), raw...)
	select {
	case evCh <- cp:
	default:
		d.log.Warn("onebot11 event queue full; dropping event")
	}
}

func (d *V11Driver) handleWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxWebhookBodyBytes))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	if d.secret != "" {
		if !verifyHMACSHA1(body, d.secret, r.Header.Get("X-Signature")) {
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}
	}
	if d.token != "" {
		if !verifyAccessToken(r, d.token, true) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	if sid := strings.TrimSpace(r.Header.Get("X-Self-ID")); sid != "" {
		if id, err := strconv.ParseInt(sid, 10, 64); err == nil && id != 0 {
			d.rememberSelf("", id)
		}
	}

	d.handleEvent(body)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{}`))
}

// TestV11Credentials verifies connectivity and retrieves bot login/version info
// from a OneBot 11 HTTP or WebSocket endpoint.
func TestV11Credentials(ctx context.Context, apiBase, token string, client *http.Client) (V11BotInfo, error) {
	base := strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if base == "" {
		return V11BotInfo{}, fmt.Errorf("onebot11 endpoint URL (api_base) is required")
	}
	if client == nil {
		client = &http.Client{Timeout: callTimeout}
	}
	reqCtx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()

	var login struct {
		UserID   int64  `json:"user_id"`
		Nickname string `json:"nickname"`
	}
	var version struct {
		AppName         string `json:"app_name"`
		AppVersion      string `json:"app_version"`
		ProtocolVersion string `json:"protocol_version"`
	}

	if isWSURL(base) {
		wsURL, err := httpToWSURL(base)
		if err != nil {
			return V11BotInfo{}, err
		}
		hdr := http.Header{}
		if token != "" {
			hdr.Set("Authorization", "Bearer "+token)
		}
		dialer := websocket.Dialer{HandshakeTimeout: callTimeout}
		if tr, ok := client.Transport.(*http.Transport); ok {
			dialer.NetDialContext = tr.DialContext
		}
		conn, _, err := dialer.DialContext(reqCtx, wsURL, hdr)
		if err != nil {
			return V11BotInfo{}, fmt.Errorf("onebot11 ws connect: %s", scrubSecrets(err.Error(), token))
		}
		defer conn.Close()
		conn.SetReadLimit(wsReadLimit)
		wc := newWSConn(conn)
		defer wc.close()
		stopWatch := context.AfterFunc(reqCtx, wc.close)
		defer stopWatch()

		go func() {
			defer wc.close()
			for {
				_ = conn.SetReadDeadline(time.Now().Add(callTimeout))
				_, data, err := conn.ReadMessage()
				if err != nil {
					return
				}
				if echo := extractEcho(data); echo != "" {
					wc.dispatchResponse(echo, data)
				}
			}
		}()

		if err := v11CallWS(reqCtx, wc, "get_login_info", nil, &login); err != nil {
			return V11BotInfo{}, fmt.Errorf("%s", scrubSecrets(err.Error(), token))
		}
		_ = v11CallWS(reqCtx, wc, "get_version_info", nil, &version)
	} else {
		if err := v11CallHTTP(reqCtx, client, base, token, "get_login_info", nil, &login); err != nil {
			return V11BotInfo{}, fmt.Errorf("%s", scrubSecrets(err.Error(), token))
		}
		_ = v11CallHTTP(reqCtx, client, base, token, "get_version_info", nil, &version)
	}

	return V11BotInfo{
		UserID:          login.UserID,
		Nickname:        login.Nickname,
		AppName:         version.AppName,
		AppVersion:      version.AppVersion,
		ProtocolVersion: version.ProtocolVersion,
		APIBase:         base,
	}, nil
}
