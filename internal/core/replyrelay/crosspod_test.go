package replyrelay_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/chatreq"
	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/replyrelay"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
	"github.com/sandclave/sandclave/internal/drivers/webhook"
)

type captureSink struct {
	ch chan router.Inbound
}

func (s *captureSink) Submit(in router.Inbound) { s.ch <- in }

type mockStudioRouter struct {
	deliver func(agent, key string, msg session.Message) error
	busyFn  func(sessionID string) (bool, bool)
}

func (m *mockStudioRouter) Deliver(agent, key string, msg session.Message) error {
	return m.deliver(agent, key, msg)
}
func (m *mockStudioRouter) StopSession(string) {}
func (m *mockStudioRouter) SessionBusy(sessionID string) (bool, bool) {
	if m.busyFn != nil {
		return m.busyFn(sessionID)
	}
	return false, false
}

func TestCrossPodRelay_WebhookSyncAsync_ChatReq_And_StudioTrace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	dbPath := filepath.Join(t.TempDir(), "cluster.db")

	relayA, err := replyrelay.Open(dbPath, "pod-a", log)
	if err != nil {
		t.Fatal(err)
	}
	defer relayA.Close()
	relayA.SetPollInterval(15 * time.Millisecond)

	relayB, err := replyrelay.Open(dbPath, "pod-b", log)
	if err != nil {
		t.Fatal(err)
	}
	defer relayB.Close()
	relayB.SetPollInterval(15 * time.Millisecond)

	gwA := gateway.NewRegistry(log)
	gwA.SetRelay("pod-a", relayA.Publish)
	gwB := gateway.NewRegistry(log)
	gwB.SetRelay("pod-b", relayB.Publish)

	// Start relay receiver on Pod A.
	var brokerA *studio.Broker
	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		relayA.Start(ctx, func(ev replyrelay.Event) {
			if ev.Kind == replyrelay.KindStudioTrace {
				if brokerA != nil {
					var tev session.TraceEvent
					if json.Unmarshal([]byte(ev.Payload), &tev) == nil {
						brokerA.HandleRemoteTrace(tev)
					}
				}
				return
			}
			_ = gwA.DeliverLocalEvent(ev.Channel, ev.ReplyTo, ev.Kind, ev.Payload)
		})
	}()
	defer func() {
		cancel()
		<-relayDone
	}()

	t.Run("SyncWebhookAcrossPods", func(t *testing.T) {
		srvA := httpd.New("127.0.0.1:0", log)
		sinkA := &captureSink{ch: make(chan router.Inbound, 4)}
		whA := webhook.New("hook", "/wh/", "a1", sinkA, srvA, nil, media.Policy{}, webhook.Options{Timeout: 5 * time.Second}, netguard.Policy{AllowPrivate: true}, log)
		whA.SetOriginOwner("pod-a")
		gwA.Register(whA)

		// Pod B also has webhook channel registered without the pending HTTP connection.
		srvB := httpd.New("127.0.0.1:0", log)
		sinkB := &captureSink{ch: make(chan router.Inbound, 4)}
		whB := webhook.New("hook", "/wh/", "a1", sinkB, srvB, nil, media.Policy{}, webhook.Options{Timeout: 5 * time.Second}, netguard.Policy{AllowPrivate: true}, log)
		whB.SetOriginOwner("pod-b")
		gwB.Register(whB)

		ts := httptest.NewServer(srvA.Handler())
		defer ts.Close()

		respCh := make(chan string, 1)
		errCh := make(chan error, 1)
		go func() {
			resp, err := http.Post(ts.URL+"/wh/", "application/json", strings.NewReader(`{"from":"alice","text":"ping"}`))
			if err != nil {
				errCh <- err
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			respCh <- string(b)
		}()

		in := <-sinkA.ch
		if in.Message.OriginOwner != "pod-a" {
			t.Fatalf("OriginOwner = %q, want pod-a", in.Message.OriginOwner)
		}

		// Session runs on Pod B: records OriginOwner and sends via Pod B's gateway.
		gwB.RecordOrigin(in.Message.Channel, in.Message.ReplyTo, in.Message.OriginOwner)
		if err := gwB.Send(in.Message.Channel, in.Message.ReplyTo, "pong-from-pod-b", nil); err != nil {
			t.Fatalf("gwB.Send failed: %v", err)
		}

		select {
		case err := <-errCh:
			t.Fatal(err)
		case body := <-respCh:
			if body != "pong-from-pod-b" {
				t.Fatalf("HTTP response = %q, want pong-from-pod-b", body)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for cross-pod sync webhook reply")
		}
	})

	t.Run("AsyncWebhookAcrossPods", func(t *testing.T) {
		srvA := httpd.New("127.0.0.1:0", log)
		sinkA := &captureSink{ch: make(chan router.Inbound, 4)}
		whA := webhook.New("hook", "/wh/", "a1", sinkA, srvA, nil, media.Policy{}, webhook.Options{Async: true}, netguard.Policy{AllowPrivate: true}, log)
		if err := whA.SetStore(dbPath); err != nil {
			t.Fatal(err)
		}
		defer whA.Close()

		srvB := httpd.New("127.0.0.1:0", log)
		sinkB := &captureSink{ch: make(chan router.Inbound, 4)}
		whB := webhook.New("hook", "/wh/", "a1", sinkB, srvB, nil, media.Policy{}, webhook.Options{Async: true}, netguard.Policy{AllowPrivate: true}, log)
		if err := whB.SetStore(dbPath); err != nil {
			t.Fatal(err)
		}
		defer whB.Close()

		// POST hits Pod A.
		tsA := httptest.NewServer(srvA.Handler())
		defer tsA.Close()
		tsB := httptest.NewServer(srvB.Handler())
		defer tsB.Close()

		resp, err := http.Post(tsA.URL+"/wh/", "application/json", strings.NewReader(`{"from":"bob","text":"async"}`))
		if err != nil {
			t.Fatal(err)
		}
		var queued struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&queued)
		resp.Body.Close()
		if !strings.HasPrefix(queued.ID, "wh-") {
			t.Fatalf("expected wh- uuid id, got %q", queued.ID)
		}

		// Session on Pod B finishes job and delivers to whB directly into shared DB.
		in := <-sinkA.ch
		if err := whB.Deliver(in.Message.ReplyTo, "async-done-pod-b", nil); err != nil {
			t.Fatalf("whB.Deliver failed: %v", err)
		}

		// Poll result hits Pod B (or any pod).
		r2, err := http.Get(tsB.URL + "/wh/result/" + queued.ID)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r2.Body)
		r2.Body.Close()
		if r2.StatusCode != http.StatusOK || string(b) != "async-done-pod-b" {
			t.Fatalf("async poll status=%d body=%q", r2.StatusCode, string(b))
		}
	})

	t.Run("ChatReqSharedAcrossPods", func(t *testing.T) {
		regA := chatreq.NewRegistry()
		if err := regA.SetStore(dbPath); err != nil {
			t.Fatal(err)
		}
		defer regA.Close()
		regB := chatreq.NewRegistry()
		if err := regB.SetStore(dbPath); err != nil {
			t.Fatal(err)
		}
		defer regB.Close()

		ref := regA.Add(&chatreq.Request{
			Model: "gpt-test",
			Messages: []session.ChatMessage{{
				Role: "user", Content: "cross-pod",
			}},
		})
		got, ok := regB.Get(ref)
		if !ok || got == nil || len(got.Messages) != 1 || got.Messages[0].Content != "cross-pod" {
			t.Fatalf("regB.Get(%s) = %+v ok=%v", ref, got, ok)
		}
	})

	t.Run("StudioTraceAndReplyAcrossPods", func(t *testing.T) {
		rtrA := &mockStudioRouter{
			deliver: func(agent, key string, msg session.Message) error {
				// Simulate Pod B executing the turn remotely after receiving msg via sessionhub.
				go func() {
					time.Sleep(30 * time.Millisecond)
					gwB.RecordOrigin(msg.Channel, msg.ReplyTo, msg.OriginOwner)
					_ = gwB.Send(msg.Channel, msg.ReplyTo, "studio-remote-reply", nil)
					_ = relayB.PublishJSON(context.Background(), msg.OriginOwner, studio.ChannelName, agent+"|"+key, replyrelay.KindStudioTrace, session.TraceEvent{
						Agent:       agent,
						SessionID:   agent + "|" + key,
						OriginOwner: msg.OriginOwner,
						Turn:        msg.ID,
						Kind:        "turn.end",
						OK:          true,
					})
				}()
				return nil
			},
			// Pod A does not host the session locally -> live is always false!
			busyFn: func(string) (bool, bool) { return false, false },
		}
		brokerA = studio.NewBroker(rtrA, nil, studio.Config{ChatTimeout: 3 * time.Second}, log)
		brokerA.SetRelay("pod-a", nil)
		gwA.Register(brokerA)

		var sawReply bool
		res, err := brokerA.Chat(ctx, studio.ChatRequest{
			Agent:   "demo",
			Thread:  "th1",
			Text:    "hello studio",
			Timeout: 3 * time.Second,
		}, func(ev studio.ChatEvent) {
			if ev.Type == "reply" && ev.Reply != nil && ev.Reply.Text == "studio-remote-reply" {
				sawReply = true
			}
		})
		if err != nil {
			t.Fatalf("studio remote Chat failed: %v", err)
		}
		if !sawReply || len(res.Replies) != 1 || res.Replies[0].Text != "studio-remote-reply" {
			t.Fatalf("studio Chat result = %+v sawReply=%v", res, sawReply)
		}
	})
}

var _ = bytes.NewReader
