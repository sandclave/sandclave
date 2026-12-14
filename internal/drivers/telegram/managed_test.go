package telegram

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
)

type managedCaptureSink struct {
	mu   sync.Mutex
	msgs []router.Inbound
}

func (s *managedCaptureSink) Submit(in router.Inbound) {
	s.mu.Lock()
	s.msgs = append(s.msgs, in)
	s.mu.Unlock()
}

func (s *managedCaptureSink) list() []router.Inbound {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]router.Inbound(nil), s.msgs...)
}

func TestManagedDriverMultiplexesInboundAndOutbound(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cellStore, err := cells.Open("sqlite://" + filepath.Join(tmp, "cells.db"))
	if err != nil {
		t.Fatalf("cells.Open: %v", err)
	}
	t.Cleanup(func() { _ = cellStore.Close() })
	credStore, err := credentials.Open("sqlite://"+filepath.Join(tmp, "creds.db"), "master-secret", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("credentials.Open: %v", err)
	}
	t.Cleanup(func() { _ = credStore.Close() })

	if _, err := cellStore.CreateCell(ctx, cells.Cell{ID: "cell-a"}); err != nil {
		t.Fatalf("CreateCell A: %v", err)
	}
	if _, err := cellStore.CreateCell(ctx, cells.Cell{ID: "cell-b"}); err != nil {
		t.Fatalf("CreateCell B: %v", err)
	}

	var apiMu sync.Mutex
	var delivered []string
	tgAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiMu.Lock()
		delivered = append(delivered, r.URL.Path)
		apiMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":1}}`))
	}))
	defer tgAPI.Close()

	_ = credStore.Put(ctx, cells.SystemCredBucket("cell-a"), "tg:bot-a:token", "api_key", "111:TOKEN_A", "", "")
	_ = credStore.Put(ctx, cells.SystemCredBucket("cell-a"), "tg:bot-a:wh", "api_key", "sec-a", "", "")
	_ = credStore.Put(ctx, cells.SystemCredBucket("cell-b"), "tg:bot-b:token", "api_key", "222:TOKEN_B", "", "")
	_ = credStore.Put(ctx, cells.SystemCredBucket("cell-b"), "tg:bot-b:wh", "api_key", "sec-b", "", "")

	cfgJSON, _ := cells.MarshalJSONConfig(ManagedBotConfig{BotID: 1, BotUsername: "bot"})
	if _, err := cellStore.PutChannel(ctx, cells.ChannelRecord{
		CellID: "cell-a", ID: "bot-a", Name: "tg-a", Type: "telegram", Agent: "echo",
		WebhookPathKey: "path-a", SecretService: "tg:bot-a:token", WebhookSecretService: "tg:bot-a:wh", ConfigJSON: cfgJSON,
	}); err != nil {
		t.Fatalf("PutChannel A: %v", err)
	}
	if _, err := cellStore.PutChannel(ctx, cells.ChannelRecord{
		CellID: "cell-b", ID: "bot-b", Name: "tg-b", Type: "telegram", Agent: "echo",
		WebhookPathKey: "path-b", SecretService: "tg:bot-b:token", WebhookSecretService: "tg:bot-b:wh", ConfigJSON: cfgJSON,
	}); err != nil {
		t.Fatalf("PutChannel B: %v", err)
	}

	srv := httpd.New(":0", slog.New(slog.NewTextHandler(io.Discard, nil)))
	sink := &managedCaptureSink{}
	managed := NewManaged("/webhook/tg/", cellStore, credStore, sink, srv, nil, nil, "https://api.example.com", slog.New(slog.NewTextHandler(io.Discard, nil)))
	managed.SetAPIBase(tgAPI.URL)
	managed.SetHTTPClient(tgAPI.Client())

	gw := gateway.NewRegistry(slog.New(slog.NewTextHandler(io.Discard, nil)))
	gw.RegisterPrefix("tgm:", managed)

	body, _ := json.Marshal(update{
		UpdateID: 42,
		Message: &tgMessage{
			MessageID: 9,
			Text:      "hello bot",
			From: struct {
				ID        int64  `json:"id"`
				IsBot     bool   `json:"is_bot"`
				Username  string `json:"username"`
				FirstName string `json:"first_name"`
			}{ID: 777, Username: "alice", FirstName: "Alice"},
			Chat: struct {
				ID    int64  `json:"id"`
				Type  string `json:"type"`
				Title string `json:"title"`
			}{ID: 777, Type: "private"},
		},
	})

	// Missing secret -> 401
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/webhook/tg/path-a", strings.NewReader(string(body)))
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing secret got %d, want 401", rec.Code)
	}

	// Wrong secret -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/webhook/tg/path-a", strings.NewReader(string(body)))
	req.Header.Set(secretTokenHeader, "wrong")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong secret got %d, want 403", rec.Code)
	}

	// Valid secret on path-a routes to cell:cell-a/echo with cell:cell-a provenance
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/webhook/tg/path-a", strings.NewReader(string(body)))
	req.Header.Set(secretTokenHeader, "sec-a")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid webhook got %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	msgs := sink.list()
	if len(msgs) != 1 {
		t.Fatalf("got %d inbound msgs, want 1", len(msgs))
	}
	if msgs[0].Agent != "cell:cell-a/echo" || msgs[0].Channel != "tgm:cell-a:bot-a" {
		t.Fatalf("unexpected inbound route: agent=%q channel=%q", msgs[0].Agent, msgs[0].Channel)
	}
	if msgs[0].Message.Provenance == nil || msgs[0].Message.Provenance.UserUUID == nil || *msgs[0].Message.Provenance.UserUUID != "cell:cell-a" {
		t.Fatalf("unexpected provenance: %+v", msgs[0].Message.Provenance)
	}

	// Outbound delivery via PrefixDriver uses the right bot token
	if err := gw.Send("tgm:cell-a:bot-a", "777", "reply A", nil); err != nil {
		t.Fatalf("gw.Send A: %v", err)
	}
	if err := gw.Send("tgm:cell-b:bot-b", "888", "reply B", nil); err != nil {
		t.Fatalf("gw.Send B: %v", err)
	}
	apiMu.Lock()
	paths := append([]string(nil), delivered...)
	apiMu.Unlock()
	if len(paths) != 2 || paths[0] != "/bot111:TOKEN_A/sendMessage" || paths[1] != "/bot222:TOKEN_B/sendMessage" {
		t.Fatalf("unexpected outbound Bot API paths: %v", paths)
	}

	// Suspending cell-a invalidates webhook and blocks outbound
	if _, err := cellStore.UpdateCell(ctx, cells.Cell{ID: "cell-a", Status: cells.StatusSuspended}); err != nil {
		t.Fatalf("suspend: %v", err)
	}
	managed.Invalidate("cell-a", "")
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/webhook/tg/path-a", strings.NewReader(string(body)))
	req.Header.Set(secretTokenHeader, "sec-a")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("suspended webhook got %d, want 503", rec.Code)
	}
	if err := gw.Send("tgm:cell-a:bot-a", "777", "blocked", nil); err == nil {
		t.Fatal("expected suspended outbound send error")
	}
}
