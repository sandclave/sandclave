package onebot

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

func (d *V12Driver) runForwardWS(ctx context.Context) {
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
		d.log.Warn("onebot12 forward ws disconnected; reconnecting", "err", err, "in", delay)
		jitter := time.Duration(rand.Int64N(int64(delay)/4 + 1))
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay + jitter):
		}
		delay = minDuration(delay*2, 60*d.retryBase)
	}
}

func (d *V12Driver) connectForwardWS(ctx context.Context) error {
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
			d.handleEvent(wc, raw)
		}
	}()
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
		d.dispatchWSFrame(wc, evCh, data)
	}
}

func negotiateOneBot12Subprotocol(r *http.Request) http.Header {
	for _, proto := range websocket.Subprotocols(r) {
		p := strings.TrimSpace(proto)
		if p == "12" || strings.HasPrefix(p, "12.") {
			return http.Header{"Sec-WebSocket-Protocol": {p}}
		}
	}
	return nil
}

var v12Upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "" },
}

func (d *V12Driver) handleReverseWS(w http.ResponseWriter, r *http.Request) {
	if !verifyAccessToken(r, d.token, false) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	respHdr := negotiateOneBot12Subprotocol(r)
	conn, err := v12Upgrader.Upgrade(w, r, respHdr)
	if err != nil {
		return
	}
	conn.SetReadLimit(wsReadLimit)
	wc := newWSConn(conn)
	wc.startKeepalive()
	d.hub.register("", wc)
	evCh := make(chan json.RawMessage, 256)
	evDone := make(chan struct{})
	go func() {
		defer close(evDone)
		for raw := range evCh {
			d.handleEvent(wc, raw)
		}
	}()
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
			return
		}
		d.dispatchWSFrame(wc, evCh, data)
	}
}

func (d *V12Driver) dispatchWSFrame(wc *wsConn, evCh chan<- json.RawMessage, raw json.RawMessage) {
	if echo := extractEcho(raw); echo != "" {
		if wc.dispatchResponse(echo, raw) {
			return
		}
	}
	var probe struct {
		Type string  `json:"type"`
		Self V12Self `json:"self"`
	}
	if json.Unmarshal(raw, &probe) != nil || probe.Type == "" {
		return
	}
	if sk := probe.Self.Key(); sk != "" {
		d.rememberSelf("", probe.Self)
		d.hub.bindSelf(sk, wc)
	}
	cp := append(json.RawMessage(nil), raw...)
	select {
	case evCh <- cp:
	default:
		d.log.Warn("onebot12 event queue full; dropping event")
	}
}

func (d *V12Driver) handleWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if !verifyAccessToken(r, d.token, false) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if ver := strings.TrimSpace(r.Header.Get("X-OneBot-Version")); ver != "" && ver != "12" {
		http.Error(w, "unsupported X-OneBot-Version", http.StatusBadRequest)
		return
	}
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if ct == "application/msgpack" {
		http.Error(w, "only application/json is supported", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxWebhookBodyBytes))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	d.handleEvent(nil, body)
	w.WriteHeader(http.StatusNoContent)
}

// TestV12Credentials verifies connectivity and retrieves implementation version
// and status from a OneBot 12 HTTP or WebSocket endpoint.
func TestV12Credentials(ctx context.Context, apiBase, token string, client *http.Client) (V12BotInfo, error) {
	base := strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if base == "" {
		return V12BotInfo{}, fmt.Errorf("onebot12 endpoint URL (api_base) is required")
	}
	if client == nil {
		client = &http.Client{Timeout: callTimeout}
	}
	reqCtx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()

	var version struct {
		Impl          string `json:"impl"`
		Version       string `json:"version"`
		OneBotVersion string `json:"onebot_version"`
	}
	var status struct {
		Good bool           `json:"good"`
		Bots []V12BotStatus `json:"bots"`
	}

	if isWSURL(base) {
		wsURL, err := httpToWSURL(base)
		if err != nil {
			return V12BotInfo{}, err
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
			return V12BotInfo{}, fmt.Errorf("onebot12 ws connect: %s", scrubSecrets(err.Error(), token))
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

		if err := v12CallWS(reqCtx, wc, V12Self{}, "get_version", nil, &version); err != nil {
			return V12BotInfo{}, fmt.Errorf("%s", scrubSecrets(err.Error(), token))
		}
		_ = v12CallWS(reqCtx, wc, V12Self{}, "get_status", nil, &status)
	} else {
		if err := v12CallHTTP(reqCtx, client, base, token, V12Self{}, "get_version", nil, &version); err != nil {
			return V12BotInfo{}, fmt.Errorf("%s", scrubSecrets(err.Error(), token))
		}
		_ = v12CallHTTP(reqCtx, client, base, token, V12Self{}, "get_status", nil, &status)
	}

	return V12BotInfo{
		Impl:          version.Impl,
		Version:       version.Version,
		OneBotVersion: version.OneBotVersion,
		Good:          status.Good,
		Bots:          status.Bots,
		APIBase:       base,
	}, nil
}
