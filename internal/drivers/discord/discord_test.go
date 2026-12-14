package discord

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

func TestDiscordGatewayScenesAndDeliver(t *testing.T) {
	sink := &captureSink{}
	var deliveredContent string
	var deliveredFile bool
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/channels/c-1/typing":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/channels/c-1/messages":
			if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
				_ = r.ParseMultipartForm(4 << 20)
				deliveredContent = r.FormValue("payload_json")
				if _, _, err := r.FormFile("files[0]"); err == nil {
					deliveredFile = true
				}
			} else {
				b, _ := io.ReadAll(r.Body)
				deliveredContent = string(b)
			}
			_, _ = w.Write([]byte(`{"id":"m-out-1"}`))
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
		_ = conn.WriteJSON(map[string]any{"op": opHello, "d": map[string]any{"heartbeat_interval": 2000}})
		var ident map[string]any
		if err := conn.ReadJSON(&ident); err != nil {
			return
		}
		_ = conn.WriteJSON(map[string]any{
			"op": opDispatch,
			"s":  1,
			"t":  "READY",
			"d":  map[string]any{"session_id": "sess-1", "user": map[string]any{"id": "bot-99", "username": "agentbot"}},
		})
		// 1. DM message (accepted)
		_ = conn.WriteJSON(map[string]any{
			"op": opDispatch, "s": 2, "t": "MESSAGE_CREATE",
			"d": map[string]any{
				"id": "m-dm", "channel_id": "c-1", "content": "hi dm",
				"author": map[string]any{"id": "u-1", "username": "alice"},
			},
		})
		// 2. Unmentioned guild message without guild_all (ignored)
		_ = conn.WriteJSON(map[string]any{
			"op": opDispatch, "s": 3, "t": "MESSAGE_CREATE",
			"d": map[string]any{
				"id": "m-ignore", "channel_id": "c-2", "guild_id": "g-1", "content": "chatter",
				"author": map[string]any{"id": "u-2", "username": "bob"},
			},
		})
		// 3. Mentioned guild message (accepted, <@bot-99> stripped)
		_ = conn.WriteJSON(map[string]any{
			"op": opDispatch, "s": 4, "t": "MESSAGE_CREATE",
			"d": map[string]any{
				"id": "m-guild", "channel_id": "c-3", "guild_id": "g-1", "content": "<@!bot-99> summarize",
				"mentions": []map[string]any{{"id": "bot-99", "username": "agentbot"}},
				"author":   map[string]any{"id": "u-2", "username": "bob"},
			},
		})
		time.Sleep(100 * time.Millisecond)
	}))
	defer wsSrv.Close()

	d := New("dc", "coder", Options{Token: "tok-1", APIBase: apiSrv.URL}, sink, nil, nil, media.Policy{}, discardLog())
	d.wsURL = "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	d.retryBase = 20 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for sink.len() < 2 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if sink.len() != 2 {
		t.Fatalf("expected 2 inbound messages (dm + mentioned guild), got %d", sink.len())
	}
	if sink.got[0].Message.From != "user:discord:u-1" || sink.got[0].Message.ReplyTo != "channel:c-1" {
		t.Fatalf("unexpected DM inbound: %+v", sink.got[0].Message)
	}
	if sink.got[1].Message.Text != "summarize" {
		t.Fatalf("expected stripped mention text 'summarize', got %q", sink.got[1].Message.Text)
	}

	err := d.Deliver("channel:c-1", "hello", []media.Part{
		{Type: "file", MIME: "text/plain", Name: "note.txt", Data: base64.StdEncoding.EncodeToString([]byte("hi"))},
	})
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if !deliveredFile || !strings.Contains(deliveredContent, "hello") {
		t.Fatalf("unexpected deliver state file=%v payload=%s", deliveredFile, deliveredContent)
	}
}

func TestDiscordInteractionsEd25519(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sink := &captureSink{}
	d := New("dc-ix", "coder", Options{
		Token:     "tok",
		PublicKey: hex.EncodeToString(pub),
		Mode:      "interactions",
	}, sink, nil, nil, media.Policy{}, discardLog())

	signReq := func(ts string, body []byte, badSig bool) *http.Request {
		msg := append([]byte(ts), body...)
		sig := ed25519.Sign(priv, msg)
		if badSig {
			sig[0] ^= 0xff
		}
		req := httptest.NewRequest(http.MethodPost, "/webhook/discord/", bytes.NewReader(body))
		req.Header.Set("X-Signature-Timestamp", ts)
		req.Header.Set("X-Signature-Ed25519", hex.EncodeToString(sig))
		return req
	}

	nowTS := strconv.FormatInt(time.Now().Unix(), 10)
	// Invalid signature -> 401.
	rec := httptest.NewRecorder()
	d.handleInteractions(rec, signReq(nowTS, []byte(`{"type":1}`), true))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad sig status = %d, want 401", rec.Code)
	}

	// Valid PING -> 200 {"type":1}.
	rec = httptest.NewRecorder()
	d.handleInteractions(rec, signReq(nowTS, []byte(`{"type":1}`), false))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"type":1`) {
		t.Fatalf("ping got %d %s", rec.Code, rec.Body.String())
	}

	// Valid slash command -> 200 {"type":5} and submitted to sink.
	cmdBody, _ := json.Marshal(map[string]any{
		"id":         "ix-1",
		"type":       2,
		"channel_id": "ch-9",
		"guild_id":   "g-9",
		"member":     map[string]any{"user": map[string]any{"id": "u-77", "username": "carol"}},
		"data":       map[string]any{"name": "ask", "options": []map[string]any{{"name": "q", "value": "status"}}},
	})
	rec = httptest.NewRecorder()
	d.handleInteractions(rec, signReq(nowTS, cmdBody, false))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"type":5`) {
		t.Fatalf("slash got %d %s", rec.Code, rec.Body.String())
	}
	if sink.len() != 1 || sink.got[0].Message.Text != "/ask q=status" || sink.got[0].Message.From != "user:discord:u-77" {
		t.Fatalf("unexpected interaction dispatch: %+v", sink.got)
	}
}

func TestDiscordTestCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bot secret-ok" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"401: Unauthorized"}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"12345","username":"AgentBot","discriminator":"0"}`))
	}))
	defer srv.Close()

	info, err := TestCredentials(context.Background(), "secret-ok", srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("TestCredentials: %v", err)
	}
	if info.BotID != "12345" || info.Username != "AgentBot" {
		t.Fatalf("unexpected BotInfo: %+v", info)
	}
	if _, err := TestCredentials(context.Background(), "bad-tok-xyz", srv.URL, srv.Client()); err == nil || strings.Contains(err.Error(), "bad-tok-xyz") {
		t.Fatalf("expected scrubbed error, got %v", err)
	}
}
