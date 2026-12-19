package slack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

type socketEnvelope struct {
	EnvelopeID             string          `json:"envelope_id"`
	Type                   string          `json:"type"`
	AcceptsResponsePayload bool            `json:"accepts_response_payload"`
	Payload                json.RawMessage `json:"payload"`
	Reason                 string          `json:"reason"`
}

func (d *Driver) runSocket(ctx context.Context) {
	delay := d.retryBase
	for ctx.Err() == nil {
		started := time.Now()
		err := d.connectSocket(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > time.Minute {
			delay = d.retryBase
		}
		d.log.Warn("slack socket mode disconnected; reconnecting", "err", err, "in", delay)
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

func (d *Driver) openSocketURL(ctx context.Context) (string, error) {
	if d.wsURL != "" {
		return d.wsURL, nil
	}
	if d.appToken == "" {
		return "", errors.New("slack: socket mode requires app_token")
	}
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var out struct {
		URL string `json:"url"`
	}
	if err := d.callToken(cctx, d.appToken, "apps.connections.open", nil, &out); err != nil {
		return "", err
	}
	if out.URL == "" {
		return "", errors.New("slack: apps.connections.open returned empty url")
	}
	return out.URL, nil
}

func (d *Driver) connectSocket(ctx context.Context) error {
	addr, err := d.openSocketURL(ctx)
	if err != nil {
		return err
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
	const wsReadIdle = 90 * time.Second
	_ = conn.SetReadDeadline(time.Now().Add(wsReadIdle))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(wsReadIdle))
		return nil
	})

	connCtx, cancelConn := context.WithCancel(ctx)
	defer cancelConn()
	go func() {
		<-connCtx.Done()
		_ = conn.Close()
	}()

	var writeMu sync.Mutex
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-connCtx.Done():
				return
			case <-ticker.C:
				writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(callTimeout))
				err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(callTimeout))
				writeMu.Unlock()
				if err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()
	ack := func(id string) error {
		if id == "" {
			return nil
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(callTimeout))
		return conn.WriteJSON(map[string]string{"envelope_id": id})
	}

	for {
		var env socketEnvelope
		_ = conn.SetReadDeadline(time.Now().Add(wsReadIdle))
		if err := conn.ReadJSON(&env); err != nil {
			return err
		}
		switch env.Type {
		case "hello":
			d.log.Info("slack socket mode connected")
		case "disconnect":
			return fmt.Errorf("slack socket disconnect requested: %s", env.Reason)
		case "events_api":
			if err := ack(env.EnvelopeID); err != nil {
				return err
			}
			d.handleEventCallback(env.Payload)
		default:
			if env.EnvelopeID != "" {
				_ = ack(env.EnvelopeID)
			}
		}
	}
}
