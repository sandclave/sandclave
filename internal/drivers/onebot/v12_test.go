package onebot

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
)

func TestV12ForwardWSInboundMediaAndUploadDeliver(t *testing.T) {
	sink := &captureSink{}
	mstore := newMemMediaStore()
	pol := media.Policy{Allow: []string{"image/*"}, MaxBytes: 1 << 20}

	var mu sync.Mutex
	var actions []map[string]any
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ob12-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		// 1. Channel message without mention -> dropped in default scenes.
		_ = conn.WriteJSON(map[string]any{
			"id":          "ev-1",
			"time":        1700001001.5,
			"type":        "message",
			"detail_type": "channel",
			"sub_type":    "",
			"self":        map[string]any{"platform": "discord", "user_id": "bot-1"},
			"message_id":  "m-1",
			"guild_id":    "g-1",
			"channel_id":  "c-1",
			"user_id":     "u-1",
			"message":     []map[string]any{{"type": "text", "data": map[string]any{"text": "noise"}}},
			"alt_message": "noise",
		})
		// 2. Channel message WITH mention + image -> accepted.
		_ = conn.WriteJSON(map[string]any{
			"id":          "ev-2",
			"time":        1700001002.25,
			"type":        "message",
			"detail_type": "channel",
			"sub_type":    "",
			"self":        map[string]any{"platform": "discord", "user_id": "bot-1"},
			"message_id":  "m-2",
			"guild_id":    "g-1",
			"channel_id":  "c-1",
			"user_id":     "u-2",
			"message": []map[string]any{
				{"type": "mention", "data": map[string]any{"user_id": "bot-1"}},
				{"type": "text", "data": map[string]any{"text": " check this"}},
				{"type": "image", "data": map[string]any{"file_id": "file-in-1"}},
			},
			"alt_message": "@bot check this",
		})
		// 3. Duplicate event id -> dropped.
		_ = conn.WriteJSON(map[string]any{
			"id":          "ev-2",
			"time":        1700001002.25,
			"type":        "message",
			"detail_type": "channel",
			"self":        map[string]any{"platform": "discord", "user_id": "bot-1"},
			"message_id":  "m-2",
			"guild_id":    "g-1",
			"channel_id":  "c-1",
			"user_id":     "u-2",
			"message":     []map[string]any{{"type": "mention", "data": map[string]any{"user_id": "bot-1"}}},
		})

		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var req map[string]any
			if json.Unmarshal(raw, &req) != nil {
				continue
			}
			mu.Lock()
			actions = append(actions, req)
			mu.Unlock()

			switch req["action"] {
			case "get_file":
				params, _ := req["params"].(map[string]any)
				if params["type"] == "url" {
					_ = conn.WriteJSON(map[string]any{
						"status":  "failed",
						"retcode": 10002,
						"message": "url not supported",
						"echo":    req["echo"],
					})
				} else {
					_ = conn.WriteJSON(map[string]any{
						"status":  "ok",
						"retcode": 0,
						"data": map[string]any{
							"name": "shot.png",
							"data": base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\nfake")),
						},
						"echo": req["echo"],
					})
				}
			case "upload_file":
				_ = conn.WriteJSON(map[string]any{
					"status":  "ok",
					"retcode": 0,
					"data":    map[string]any{"file_id": "uploaded-1"},
					"echo":    req["echo"],
				})
			case "send_message":
				_ = conn.WriteJSON(map[string]any{
					"status":  "ok",
					"retcode": 0,
					"data":    map[string]any{"message_id": "out-1", "time": 1700001003},
					"echo":    req["echo"],
				})
			}
		}
	}))
	defer wsSrv.Close()

	d := NewV12("ob12", "assistant", V12Options{
		Mode:    "ws",
		APIBase: "ws" + strings.TrimPrefix(wsSrv.URL, "http"),
		Token:   "ob12-tok",
	}, sink, nil, mstore, pol, discardLog())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = d.Start(ctx)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && sink.len() == 0 {
		time.Sleep(15 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)

	items := sink.items()
	if len(items) != 1 {
		t.Fatalf("got %d inbound messages, want 1: %+v", len(items), items)
	}
	msg := items[0].Message
	if msg.ReplyTo != "channel:g-1:c-1" || msg.Text != "check this" || msg.From != "user:onebot12:discord:u-2" {
		t.Fatalf("unexpected v12 inbound message: %+v", msg)
	}
	if len(msg.Attachments) != 1 || msg.Attachments[0].Type != "image" {
		t.Fatalf("expected 1 ingested image attachment, got %+v", msg.Attachments)
	}

	err := d.Deliver("channel:g-1:c-1", "done", []media.Part{{
		Type: "image",
		MIME: "image/png",
		Name: "out.png",
		Data: base64.StdEncoding.EncodeToString([]byte("out-bytes")),
	}})
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	var sawUpload, sawSend bool
	for _, a := range actions {
		if a["action"] == "upload_file" {
			sawUpload = true
		}
		if a["action"] == "send_message" {
			sawSend = true
			self, _ := a["self"].(map[string]any)
			if self["platform"] != "discord" || self["user_id"] != "bot-1" {
				t.Fatalf("expected remembered self in send_message, got %+v", self)
			}
		}
	}
	if !sawUpload || !sawSend {
		t.Fatalf("expected upload_file and send_message, got actions: %+v", actions)
	}
}

func TestV12ReverseWSAndWebhookAndTestCredentials(t *testing.T) {
	sink := &captureSink{}
	srv := httpd.New("127.0.0.1:0", discardLog())
	dRev := NewV12("ob12-rev", "assistant", V12Options{
		Mode:   "ws_reverse",
		Path:   "/ws/ob12/",
		Token:  "v12-tok",
		Scenes: []string{"private"},
	}, sink, srv, nil, media.Policy{}, discardLog())
	_ = dRev.Start(context.Background())

	var gotAction string
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hook-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotAction, _ = req["action"].(string)
		switch gotAction {
		case "get_version":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":  "ok",
				"retcode": 0,
				"data":    map[string]any{"impl": "go-ob12", "version": "1.2.3", "onebot_version": "12"},
			})
		case "get_status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":  "ok",
				"retcode": 0,
				"data": map[string]any{
					"good": true,
					"bots": []map[string]any{{"self": map[string]any{"platform": "qq", "user_id": "100"}, "online": true}},
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":  "ok",
				"retcode": 0,
				"data":    map[string]any{"message_id": "m-9", "time": 1700001010},
			})
		}
	}))
	defer apiSrv.Close()

	dHook := NewV12("ob12-hook", "assistant", V12Options{
		Mode:    "webhook",
		APIBase: apiSrv.URL,
		Path:    "/webhook/ob12/",
		Token:   "hook-tok",
	}, sink, srv, nil, media.Policy{}, discardLog())
	_ = dHook.Start(context.Background())

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Reverse WS subprotocol negotiation + auth.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/ob12/"
	dialer := websocket.Dialer{Subprotocols: []string{"12.demo"}}
	conn, resp, err := dialer.Dial(wsURL, http.Header{"Authorization": {"Bearer v12-tok"}})
	if err != nil {
		t.Fatalf("dial v12 reverse ws: %v", err)
	}
	defer conn.Close()
	if gotProto := resp.Header.Get("Sec-WebSocket-Protocol"); gotProto != "12.demo" {
		t.Fatalf("expected negotiated subprotocol 12.demo, got %q", gotProto)
	}
	_ = conn.WriteJSON(map[string]any{
		"id":          "ev-rev-1",
		"time":        1700001020,
		"type":        "message",
		"detail_type": "private",
		"self":        map[string]any{"platform": "qq", "user_id": "555"},
		"message_id":  "m-rev-1",
		"user_id":     "777",
		"message":     []map[string]any{},
		"alt_message": "fallback text",
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && sink.len() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if sink.len() != 1 || sink.items()[0].Message.Text != "fallback text" {
		t.Fatalf("unexpected v12 reverse ws inbound: %+v", sink.items())
	}

	// Webhook rejects msgpack with 415, accepts JSON with 204.
	reqMsgpack, _ := http.NewRequest(http.MethodPost, ts.URL+"/webhook/ob12/", bytes.NewReader([]byte{0x80}))
	reqMsgpack.Header.Set("Content-Type", "application/msgpack")
	reqMsgpack.Header.Set("Authorization", "Bearer hook-tok")
	resMP, err := http.DefaultClient.Do(reqMsgpack)
	if err != nil || resMP.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for msgpack, got err=%v status=%v", err, resMP)
	}
	resMP.Body.Close()

	// mention_all alone should be dropped in default group scene.
	evAllOnly := []byte(`{"id":"ev-hk-all","time":1700001029,"type":"message","detail_type":"group","self":{"platform":"qq","user_id":"100"},"message_id":"m-hk-all","group_id":"grp-9","user_id":"u-9","message":[{"type":"mention_all","data":{}},{"type":"text","data":{"text":" everyone"}}]}`)
	reqAll, _ := http.NewRequest(http.MethodPost, ts.URL+"/webhook/ob12", bytes.NewReader(evAllOnly))
	reqAll.Header.Set("Content-Type", "application/json")
	reqAll.Header.Set("X-OneBot-Version", "12")
	reqAll.Header.Set("Authorization", "Bearer hook-tok")
	resAll, err := http.DefaultClient.Do(reqAll)
	if err != nil || resAll.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 for v12 webhook, got err=%v status=%v", err, resAll)
	}
	resAll.Body.Close()
	if sink.len() != 1 {
		t.Fatalf("expected mention_all-only event to be dropped, sink.len() = %d", sink.len())
	}

	// Direct mention in group scene -> accepted.
	evJSON := []byte(`{"id":"ev-hk-1","time":1700001030,"type":"message","detail_type":"group","self":{"platform":"qq","user_id":"100"},"message_id":"m-hk-1","group_id":"grp-9","user_id":"u-9","message":[{"type":"mention","data":{"user_id":"100"}},{"type":"text","data":{"text":" hello"}}]}`)
	reqJSON, _ := http.NewRequest(http.MethodPost, ts.URL+"/webhook/ob12", bytes.NewReader(evJSON))
	reqJSON.Header.Set("Content-Type", "application/json")
	reqJSON.Header.Set("X-OneBot-Version", "12")
	reqJSON.Header.Set("Authorization", "Bearer hook-tok")
	resJSON, err := http.DefaultClient.Do(reqJSON)
	if err != nil || resJSON.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 for v12 webhook, got err=%v status=%v", err, resJSON)
	}
	resJSON.Body.Close()
	if sink.len() != 2 || sink.items()[1].Message.Text != "hello" {
		t.Fatalf("expected direct mention webhook message, got %+v", sink.items())
	}

	if err := dHook.Deliver("group:grp-9", "ack", nil); err != nil {
		t.Fatalf("Deliver via HTTP: %v", err)
	}
	if gotAction != "send_message" {
		t.Fatalf("expected send_message, got %q", gotAction)
	}

	info, err := TestV12Credentials(context.Background(), apiSrv.URL, "hook-tok", nil)
	if err != nil {
		t.Fatalf("TestV12Credentials: %v", err)
	}
	if info.Impl != "go-ob12" || info.Version != "1.2.3" || !info.Good || len(info.Bots) != 1 {
		t.Fatalf("unexpected TestV12Credentials info: %+v", info)
	}
}
