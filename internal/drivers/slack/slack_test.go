package slack

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/router"
)

type captureSink struct {
	mu  sync.Mutex
	got []router.Inbound
}

func (s *captureSink) Submit(in router.Inbound) {
	s.mu.Lock()
	s.got = append(s.got, in)
	s.mu.Unlock()
}

func (s *captureSink) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.got)
}

func discardLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestSlackSocketModeAndDeliverUpload(t *testing.T) {
	sink := &captureSink{}
	var ackedID string
	var postedText string
	var completedFileID string

	var apiSrv *httptest.Server
	apiSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth.test":
			_, _ = w.Write([]byte(`{"ok":true,"team":"Acme","team_id":"T1","user":"sandclave","user_id":"U_BOT"}`))
		case "/chat.postMessage":
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			postedText, _ = req["text"].(string)
			_, _ = w.Write([]byte(`{"ok":true,"ts":"1700.9"}`))
		case "/files.getUploadURLExternal":
			_, _ = w.Write([]byte(`{"ok":true,"upload_url":"` + apiSrv.URL + `/upload-bin","file_id":"F_99"}`))
		case "/upload-bin":
			w.WriteHeader(http.StatusOK)
		case "/files.completeUploadExternal":
			var req struct {
				Files []struct {
					ID string `json:"id"`
				} `json:"files"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if len(req.Files) == 1 {
				completedFileID = req.Files[0].ID
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	upgrader := websocket.Upgrader{}
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.WriteJSON(map[string]any{"type": "hello"})
		time.Sleep(30 * time.Millisecond)

		_ = conn.WriteJSON(map[string]any{
			"envelope_id": "env-1",
			"type":        "events_api",
			"payload": map[string]any{
				"type":     "event_callback",
				"event_id": "Ev1",
				"event": map[string]any{
					"type":         "app_mention",
					"user":         "U_HUMAN",
					"channel":      "C_ENG",
					"channel_type": "channel",
					"text":         "<@U_BOT> deploy staging",
					"ts":           "1700.1",
				},
			},
		})
		var ack struct {
			EnvelopeID string `json:"envelope_id"`
		}
		if err := conn.ReadJSON(&ack); err == nil {
			ackedID = ack.EnvelopeID
		}
		time.Sleep(100 * time.Millisecond)
	}))
	defer wsSrv.Close()

	d := New("sl", "coder", Options{
		BotToken: "xoxb-1",
		AppToken: "xapp-1",
		APIBase:  apiSrv.URL,
	}, sink, nil, nil, media.Policy{}, discardLog())
	d.wsURL = "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	d.retryBase = 20 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for sink.len() == 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if sink.len() != 1 {
		t.Fatalf("expected 1 inbound message, got %d", sink.len())
	}
	if ackedID != "env-1" {
		t.Fatalf("expected ack envelope_id=env-1, got %q", ackedID)
	}
	msg := sink.got[0].Message
	if msg.From != "user:slack:U_HUMAN" || msg.ReplyTo != "C_ENG:1700.1" || msg.Text != "deploy staging" {
		t.Fatalf("unexpected slack inbound: %+v", msg)
	}

	err := d.Deliver("C_ENG:1700.1", "done", []media.Part{
		{Type: "file", MIME: "text/plain", Name: "report.txt", Data: base64.StdEncoding.EncodeToString([]byte("ok"))},
	})
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if postedText != "done" || completedFileID != "F_99" {
		t.Fatalf("deliver mismatch text=%q file=%q", postedText, completedFileID)
	}
}

func TestSlackEventsHMACAndTestCredentials(t *testing.T) {
	sink := &captureSink{}
	fixedNow := time.Unix(1700000000, 0)
	secret := "slack-sign-secret"
	d := New("sl-ev", "coder", Options{
		BotToken:      "xoxb-1",
		SigningSecret: secret,
		Mode:          "events",
	}, sink, nil, nil, media.Policy{}, discardLog())
	d.nowFunc = func() time.Time { return fixedNow }

	signReq := func(ts int64, body []byte) *http.Request {
		tsStr := strconv.FormatInt(ts, 10)
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write([]byte("v0:" + tsStr + ":"))
		_, _ = mac.Write(body)
		sig := "v0=" + hex.EncodeToString(mac.Sum(nil))
		req := httptest.NewRequest(http.MethodPost, "/webhook/slack/", bytes.NewReader(body))
		req.Header.Set("X-Slack-Request-Timestamp", tsStr)
		req.Header.Set("X-Slack-Signature", sig)
		return req
	}

	// Stale timestamp (>5m) -> 401.
	rec := httptest.NewRecorder()
	d.handleEvents(rec, signReq(fixedNow.Unix()-400, []byte(`{"type":"url_verification","challenge":"abc"}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale timestamp status = %d, want 401", rec.Code)
	}

	// Valid URL verification challenge -> 200.
	rec = httptest.NewRecorder()
	d.handleEvents(rec, signReq(fixedNow.Unix(), []byte(`{"type":"url_verification","challenge":"ch-xyz"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ch-xyz") {
		t.Fatalf("url_verification got %d %s", rec.Code, rec.Body.String())
	}

	// Valid DM event_callback -> submitted cleanly.
	evBody, _ := json.Marshal(map[string]any{
		"type":       "event_callback",
		"event_id":   "EvDM1",
		"event_time": fixedNow.Unix(),
		"event": map[string]any{
			"type":         "message",
			"user":         "U_ALICE",
			"channel":      "D_DM1",
			"channel_type": "im",
			"text":         "hello slack",
			"ts":           "1700.2",
		},
	})
	rec = httptest.NewRecorder()
	d.handleEvents(rec, signReq(fixedNow.Unix(), evBody))
	if rec.Code != http.StatusOK || sink.len() != 1 || sink.got[0].Message.ReplyTo != "D_DM1" {
		t.Fatalf("dm dispatch failed status=%d got=%+v", rec.Code, sink.got)
	}

	// TestCredentials scrubs bot token from errors.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if tok != "xoxb-good" {
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_auth ` + tok + `"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"team":"Acme","team_id":"T1","user":"af","user_id":"U1","bot_id":"B1"}`))
	}))
	defer srv.Close()

	info, err := TestCredentials(context.Background(), "xoxb-good", srv.URL, srv.Client())
	if err != nil || info.Team != "Acme" || info.UserID != "U1" {
		t.Fatalf("TestCredentials valid: info=%+v err=%v", info, err)
	}
	if _, err := TestCredentials(context.Background(), "xoxb-secret-leak", srv.URL, srv.Client()); err == nil || strings.Contains(err.Error(), "xoxb-secret-leak") {
		t.Fatalf("expected scrubbed error, got %v", err)
	}
}
