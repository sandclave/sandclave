package discord

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"runtime"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// Gateway v10 opcodes.
const (
	opDispatch       = 0
	opHeartbeat      = 1
	opIdentify       = 2
	opResume         = 6
	opReconnect      = 7
	opInvalidSession = 9
	opHello          = 10
	opHeartbeatACK   = 11
)

var (
	closeNonResumable = map[int]bool{4007: true, 4009: true}
	closeFatal        = map[int]bool{4004: true, 4010: true, 4011: true, 4012: true, 4013: true, 4014: true}
)

var (
	errReconnect      = errors.New("discord gateway asked for reconnect")
	errInvalidSession = errors.New("discord gateway invalidated session")
	errZombie         = errors.New("discord gateway heartbeat not acknowledged")
)

type gatewayFrame struct {
	Op int             `json:"op"`
	D  json.RawMessage `json:"d,omitempty"`
	S  int64           `json:"s,omitempty"`
	T  string          `json:"t,omitempty"`
}

func (d *Driver) runGateway(ctx context.Context) {
	delay := d.retryBase
	for ctx.Err() == nil {
		started := time.Now()
		err := d.connect(ctx)
		if ctx.Err() != nil {
			return
		}
		var ce *websocket.CloseError
		switch {
		case errors.As(err, &ce) && closeFatal[ce.Code]:
			d.log.Error("discord gateway closed fatally; check bot token and intents", "code", ce.Code, "reason", ce.Text)
			return
		case errors.As(err, &ce) && closeNonResumable[ce.Code], errors.Is(err, errInvalidSession):
			d.resetSession()
		}
		if time.Since(started) > time.Minute {
			delay = d.retryBase
		}
		d.log.Warn("discord gateway disconnected; reconnecting", "err", err, "in", delay)
		jitter := time.Duration(rand.Int64N(int64(delay)/4 + 1))
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay + jitter):
		}
		delay = minDuration(delay*2, 60*d.retryBase)
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func (d *Driver) resetSession() {
	d.gwMu.Lock()
	d.sessionID = ""
	d.resumeGatewayURL = ""
	d.seq = 0
	d.gwMu.Unlock()
}

func (d *Driver) gatewayEndpoint(ctx context.Context) (string, error) {
	if d.wsURL != "" {
		return d.wsURL, nil
	}
	d.gwMu.Lock()
	sessID := d.sessionID
	resumeURL := d.resumeGatewayURL
	d.gwMu.Unlock()
	if sessID != "" && resumeURL != "" {
		return appendGatewayQuery(resumeURL), nil
	}
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var out struct {
		URL string `json:"url"`
	}
	if err := d.call(cctx, http.MethodGet, "/gateway/bot", nil, &out); err != nil {
		return "", err
	}
	if out.URL == "" {
		return "", errors.New("discord: /gateway/bot returned empty url")
	}
	return appendGatewayQuery(out.URL), nil
}

func appendGatewayQuery(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	q.Set("v", "10")
	q.Set("encoding", "json")
	u.RawQuery = q.Encode()
	return u.String()
}

func (d *Driver) connect(ctx context.Context) error {
	addr, err := d.gatewayEndpoint(ctx)
	if err != nil {
		return fmt.Errorf("gateway lookup: %w", err)
	}
	dialer := websocket.Dialer{HandshakeTimeout: callTimeout}
	if d.client != nil {
		if tr, ok := d.client.Transport.(*http.Transport); ok && tr.DialContext != nil {
			dialer.NetDialContext = tr.DialContext
		}
	}
	conn, _, err := dialer.DialContext(ctx, addr, nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetReadLimit(16 << 20)

	// Read op 10 Hello.
	var helloFrame gatewayFrame
	_ = conn.SetReadDeadline(time.Now().Add(callTimeout))
	if err := conn.ReadJSON(&helloFrame); err != nil {
		return fmt.Errorf("read hello: %w", err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	if helloFrame.Op != opHello {
		return fmt.Errorf("expected hello op 10, got %d", helloFrame.Op)
	}
	var hello struct {
		HeartbeatInterval int64 `json:"heartbeat_interval"`
	}
	if err := json.Unmarshal(helloFrame.D, &hello); err != nil || hello.HeartbeatInterval <= 0 {
		return fmt.Errorf("bad hello payload")
	}
	hbInterval := time.Duration(hello.HeartbeatInterval) * time.Millisecond

	var writeMu sync.Mutex
	sendJSON := func(v any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(callTimeout))
		return conn.WriteJSON(v)
	}

	// Send Identify or Resume.
	d.gwMu.Lock()
	sessID, seq := d.sessionID, d.seq
	d.gwMu.Unlock()
	if sessID != "" {
		err = sendJSON(map[string]any{
			"op": opResume,
			"d": map[string]any{
				"token":      d.token,
				"session_id": sessID,
				"seq":        seq,
			},
		})
	} else {
		err = sendJSON(map[string]any{
			"op": opIdentify,
			"d": map[string]any{
				"token":   d.token,
				"intents": d.intents(),
				"properties": map[string]string{
					"os":      runtime.GOOS,
					"browser": "sandclave",
					"device":  "sandclave",
				},
			},
		})
	}
	if err != nil {
		return fmt.Errorf("handshake send: %w", err)
	}

	connCtx, cancelConn := context.WithCancel(ctx)
	defer cancelConn()
	go func() {
		<-connCtx.Done()
		_ = conn.Close()
	}()

	var ackMu sync.Mutex
	waitingAck := false
	errCh := make(chan error, 1)
	go func() {
		defer cancelConn()
		ticker := time.NewTicker(hbInterval)
		defer ticker.Stop()
		for {
			select {
			case <-connCtx.Done():
				return
			case <-ticker.C:
				ackMu.Lock()
				unacked := waitingAck
				waitingAck = true
				ackMu.Unlock()
				if unacked {
					select {
					case errCh <- errZombie:
					default:
					}
					return
				}
				d.gwMu.Lock()
				curSeq := d.seq
				d.gwMu.Unlock()
				var seqArg any
				if curSeq > 0 {
					seqArg = curSeq
				}
				if err := sendJSON(map[string]any{"op": opHeartbeat, "d": seqArg}); err != nil {
					select {
					case errCh <- err:
					default:
					}
					return
				}
			}
		}
	}()

	for {
		select {
		case herr := <-errCh:
			return herr
		default:
		}
		var frame gatewayFrame
		_ = conn.SetReadDeadline(time.Now().Add(2*hbInterval + callTimeout))
		if err := conn.ReadJSON(&frame); err != nil {
			select {
			case herr := <-errCh:
				return herr
			default:
				return err
			}
		}
		if frame.S > 0 {
			d.gwMu.Lock()
			d.seq = frame.S
			d.gwMu.Unlock()
		}
		switch frame.Op {
		case opHeartbeat:
			d.gwMu.Lock()
			curSeq := d.seq
			d.gwMu.Unlock()
			var seqArg any
			if curSeq > 0 {
				seqArg = curSeq
			}
			_ = sendJSON(map[string]any{"op": opHeartbeat, "d": seqArg})
		case opHeartbeatACK:
			ackMu.Lock()
			waitingAck = false
			ackMu.Unlock()
		case opReconnect:
			return errReconnect
		case opInvalidSession:
			var resumable bool
			_ = json.Unmarshal(frame.D, &resumable)
			if !resumable {
				d.resetSession()
			}
			return errInvalidSession
		case opDispatch:
			d.handleDispatch(frame.T, frame.D)
		}
	}
}

func (d *Driver) handleDispatch(eventType string, raw json.RawMessage) {
	switch eventType {
	case "READY":
		var ready struct {
			SessionID        string `json:"session_id"`
			ResumeGatewayURL string `json:"resume_gateway_url"`
			User             struct {
				ID       string `json:"id"`
				Username string `json:"username"`
			} `json:"user"`
		}
		if json.Unmarshal(raw, &ready) == nil {
			d.gwMu.Lock()
			d.sessionID = ready.SessionID
			if ready.ResumeGatewayURL != "" {
				d.resumeGatewayURL = ready.ResumeGatewayURL
			}
			d.botID = ready.User.ID
			d.botName = ready.User.Username
			d.gwMu.Unlock()
			d.log.Info("discord gateway ready", "bot_id", ready.User.ID, "username", ready.User.Username)
		}
	case "RESUMED":
		d.log.Info("discord gateway resumed")
	case "MESSAGE_CREATE":
		var m gwMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			d.log.Warn("discord: bad MESSAGE_CREATE json", "err", err)
			return
		}
		d.handleMessage(m)
	}
}
