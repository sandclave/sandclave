package onebot

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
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

func (s *captureSink) items() []router.Inbound {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]router.Inbound, len(s.got))
	copy(out, s.got)
	return out
}

func discardLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type memMediaStore struct {
	mu    sync.Mutex
	seq   int
	blobs map[string][]byte
}

func newMemMediaStore() *memMediaStore {
	return &memMediaStore{blobs: make(map[string][]byte)}
}

func (m *memMediaStore) Put(r io.Reader, mime string, pol media.Policy) (*media.Ref, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	h := fmt.Sprintf("media:test-%d", m.seq)
	m.blobs[h] = b
	return &media.Ref{Handle: h, MIME: mime, Size: int64(len(b))}, nil
}

func (m *memMediaStore) List() ([]media.Blob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]media.Blob, 0, len(m.blobs))
	for h, b := range m.blobs {
		out = append(out, media.Blob{Handle: h, Size: int64(len(b))})
	}
	return out, nil
}

func (m *memMediaStore) ReadAll(handle string, maxBytes int64) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.blobs[handle]
	if !ok {
		return nil, fmt.Errorf("missing handle %s", handle)
	}
	return append([]byte(nil), b...), nil
}

func (m *memMediaStore) Open(handle string) (io.ReadCloser, media.Ref, error) {
	b, err := m.ReadAll(handle, 0)
	if err != nil {
		return nil, media.Ref{}, err
	}
	return io.NopCloser(bytes.NewReader(b)), media.Ref{Handle: handle, Size: int64(len(b))}, nil
}

func (m *memMediaStore) Stat(handle string) (media.Ref, error) {
	b, err := m.ReadAll(handle, 0)
	if err != nil {
		return media.Ref{}, err
	}
	return media.Ref{Handle: handle, Size: int64(len(b))}, nil
}

func (m *memMediaStore) Delete(handle string) error {
	m.mu.Lock()
	delete(m.blobs, handle)
	m.mu.Unlock()
	return nil
}

func TestParseCQCodeAndUnescape(t *testing.T) {
	raw := "hi &amp; [CQ:at,qq=1001] [CQ:image,file=a&#44;b&#91;1&#93;.png,url=https://img.test/a.png] bye"
	segs := parseCQCode(raw)
	if len(segs) != 5 {
		t.Fatalf("got %d segments, want 5: %+v", len(segs), segs)
	}
	if segs[0].Type != "text" || segStr(segs[0].Data, "text") != "hi & " {
		t.Fatalf("seg[0] = %+v", segs[0])
	}
	if segs[1].Type != "at" || segStr(segs[1].Data, "qq") != "1001" {
		t.Fatalf("seg[1] = %+v", segs[1])
	}
	if segs[3].Type != "image" || segStr(segs[3].Data, "file") != "a,b[1].png" {
		t.Fatalf("seg[3] = %+v", segs[3])
	}
}

func TestV11ForwardWSInboundAndDeliver(t *testing.T) {
	sink := &captureSink{}
	mstore := newMemMediaStore()
	pol := media.Policy{Allow: []string{"image/*"}, MaxBytes: 1 << 20}

	imgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte("png-bytes"))
	}))
	defer imgSrv.Close()

	var mu sync.Mutex
	var gotAction map[string]any
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-11" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		// 1. Group message WITHOUT @mention -> must be dropped in default scenes.
		_ = conn.WriteJSON(map[string]any{
			"time":         1700000001,
			"self_id":      10001,
			"post_type":    "message",
			"message_type": "group",
			"message_id":   5001,
			"user_id":      20001,
			"group_id":     30001,
			"message":      "[CQ:text,text=ignored]",
			"raw_message":  "ignored",
		})
		// 2. Group message WITH @mention via CQ code + image -> accepted.
		_ = conn.WriteJSON(map[string]any{
			"time":         1700000002,
			"self_id":      10001,
			"post_type":    "message",
			"message_type": "group",
			"message_id":   5002,
			"user_id":      20002,
			"group_id":     30001,
			"message":      fmt.Sprintf("[CQ:at,qq=10001] hello [CQ:image,url=%s/pic.png]", imgSrv.URL),
			"sender":       map[string]any{"nickname": "Alice", "card": "AliceCard"},
		})
		// 3. Duplicate message_id -> ignored.
		_ = conn.WriteJSON(map[string]any{
			"time":         1700000002,
			"self_id":      10001,
			"post_type":    "message",
			"message_type": "group",
			"message_id":   5002,
			"user_id":      20002,
			"group_id":     30001,
			"message":      "[CQ:at,qq=10001] dup",
		})
		// 4. Self-authored message -> ignored.
		_ = conn.WriteJSON(map[string]any{
			"time":         1700000003,
			"self_id":      10001,
			"post_type":    "message",
			"message_type": "private",
			"message_id":   5003,
			"user_id":      10001,
			"message":      "self",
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
			gotAction = req
			mu.Unlock()
			_ = conn.WriteJSON(map[string]any{
				"status":  "ok",
				"retcode": 0,
				"data":    map[string]any{"message_id": 9901},
				"echo":    req["echo"],
			})
		}
	}))
	defer wsSrv.Close()

	d := NewV11("ob11", "assistant", V11Options{
		Mode:    "ws",
		APIBase: "ws" + strings.TrimPrefix(wsSrv.URL, "http"),
		Token:   "tok-11",
	}, sink, nil, mstore, pol, discardLog())
	if _, err := d.mediaClient.Get(imgSrv.URL); err == nil {
		t.Fatal("default media transport allowed loopback")
	}
	d.mediaClient = imgSrv.Client()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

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
	if msg.ReplyTo != "group:30001" || msg.Text != "hello" || msg.From != "user:onebot11:20002" {
		t.Fatalf("unexpected inbound message: %+v", msg)
	}
	if len(msg.Attachments) != 1 || msg.Attachments[0].Type != "image" {
		t.Fatalf("expected 1 image attachment, got %+v", msg.Attachments)
	}

	err := d.Deliver("group:30001", "pong", []media.Part{{
		Type: "image",
		MIME: "image/png",
		Data: base64.StdEncoding.EncodeToString([]byte("reply-img")),
	}})
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	mu.Lock()
	act := gotAction
	mu.Unlock()
	if act == nil || act["action"] != "send_group_msg" {
		t.Fatalf("unexpected delivered action: %+v", act)
	}
}

func TestV11ReverseWSAuthAndDelivery(t *testing.T) {
	sink := &captureSink{}
	srv := httpd.New("127.0.0.1:0", discardLog())
	d := NewV11("ob11-rev", "assistant", V11Options{
		Mode:   "ws_reverse",
		Path:   "/ws/onebot11/rev/",
		Token:  "rev-secret",
		Scenes: []string{"private"},
	}, sink, srv, nil, media.Policy{}, discardLog())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = d.Start(ctx)

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/onebot11/rev"

	// Unauthorized without token -> 401.
	_, resp, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got err=%v resp=%v", err, resp)
	}

	// Authorized with Bearer token and no trailing slash.
	hdr := http.Header{
		"Authorization": {"Bearer rev-secret"},
		"X-Client-Role": {"Universal"},
		"X-Self-ID":     {"8888"},
	}
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("dial reverse ws: %v", err)
	}
	defer conn.Close()

	var mu sync.Mutex
	var gotAction map[string]any
	done := make(chan struct{})
	go func() {
		defer close(done)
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
			gotAction = req
			mu.Unlock()
			_ = conn.WriteJSON(map[string]any{
				"status":  "ok",
				"retcode": 0,
				"data":    map[string]any{"message_id": 12},
				"echo":    req["echo"],
			})
		}
	}()

	_ = conn.WriteJSON(map[string]any{
		"time":         1700000010,
		"self_id":      8888,
		"post_type":    "message",
		"message_type": "private",
		"message_id":   7001,
		"user_id":      4242,
		"message":      []map[string]any{{"type": "text", "data": map[string]any{"text": "ping"}}},
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && sink.len() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if sink.len() != 1 || sink.items()[0].Message.ReplyTo != "private:4242" {
		t.Fatalf("unexpected reverse ws inbound: %+v", sink.items())
	}

	if err := d.Deliver("private:4242", "hello back", nil); err != nil {
		t.Fatalf("Deliver over reverse ws: %v", err)
	}
	mu.Lock()
	act := gotAction
	mu.Unlock()
	if act == nil || act["action"] != "send_private_msg" {
		t.Fatalf("unexpected reverse ws action: %+v", act)
	}
}

func TestV11WebhookHMACAndTestCredentials(t *testing.T) {
	sink := &captureSink{}
	var gotHTTPAction string
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer api-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/get_login_info":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":  "ok",
				"retcode": 0,
				"data":    map[string]any{"user_id": 12345, "nickname": "NapCatBot"},
			})
		case "/get_version_info":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":  "ok",
				"retcode": 0,
				"data":    map[string]any{"app_name": "NapCat", "app_version": "4.0", "protocol_version": "v11"},
			})
		case "/send_private_msg":
			gotHTTPAction = r.URL.Path
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":  "ok",
				"retcode": 0,
				"data":    map[string]any{"message_id": 1},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	srv := httpd.New("127.0.0.1:0", discardLog())
	d := NewV11("ob11-hook", "assistant", V11Options{
		Mode:    "webhook",
		APIBase: apiSrv.URL,
		Path:    "/webhook/ob11/",
		Token:   "api-tok",
		Secret:  "hmac-key",
	}, sink, srv, nil, media.Policy{}, discardLog())
	_ = d.Start(context.Background())

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	payload := []byte(`{"time":1700000020,"self_id":12345,"post_type":"message","message_type":"private","message_id":8001,"user_id":9001,"message":[{"type":"text","data":{"text":"hi"}}]}`)

	// Missing signature -> 401.
	resp, err := http.Post(ts.URL+"/webhook/ob11/", "application/json", bytes.NewReader(payload))
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on missing signature, got err=%v status=%v", err, resp)
	}
	resp.Body.Close()

	// Valid HMAC-SHA1 signature + Bearer token -> 200.
	mac := hmac.New(sha1.New, []byte("hmac-key"))
	mac.Write(payload)
	sig := "sha1=" + hex.EncodeToString(mac.Sum(nil))
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/webhook/ob11", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Signature", sig)
	req.Header.Set("Authorization", "Bearer api-tok")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid webhook, got err=%v status=%v", err, resp)
	}
	resp.Body.Close()

	if sink.len() != 1 || sink.items()[0].Message.Text != "hi" {
		t.Fatalf("unexpected webhook inbound: %+v", sink.items())
	}
	if err := d.Deliver("private:9001", "ok", nil); err != nil {
		t.Fatalf("Deliver via HTTP: %v", err)
	}
	if gotHTTPAction != "/send_private_msg" {
		t.Fatalf("expected /send_private_msg, got %q", gotHTTPAction)
	}

	info, err := TestV11Credentials(context.Background(), apiSrv.URL, "api-tok", nil)
	if err != nil {
		t.Fatalf("TestV11Credentials HTTP: %v", err)
	}
	if info.UserID != 12345 || info.Nickname != "NapCatBot" || info.AppName != "NapCat" {
		t.Fatalf("unexpected TestV11Credentials info: %+v", info)
	}

	// Secret scrubbing on error.
	if _, err := TestV11Credentials(context.Background(), apiSrv.URL, "super-secret-tok", nil); err == nil || strings.Contains(err.Error(), "super-secret-tok") {
		t.Fatalf("expected scrubbed error, got: %v", err)
	}
}
