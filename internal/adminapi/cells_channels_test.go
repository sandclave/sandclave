package adminapi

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

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/studio"
)

func TestCellGenericChannelsCRUDAuthValidationAndAntiExfil(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	cellStore, err := cells.Open("sqlite://" + filepath.Join(tmp, "cells.db"))
	if err != nil {
		t.Fatalf("cells.Open: %v", err)
	}
	t.Cleanup(func() { _ = cellStore.Close() })

	credStore, err := credentials.Open("sqlite://"+filepath.Join(tmp, "creds.db"), "test-master-key", log)
	if err != nil {
		t.Fatalf("credentials.Open: %v", err)
	}
	t.Cleanup(func() { _ = credStore.Close() })

	if _, err := cellStore.CreateCell(ctx, cells.Cell{ID: "c1", Status: cells.StatusActive, MaxChannels: 20}); err != nil {
		t.Fatal(err)
	}
	if _, err := cellStore.PutAgent(ctx, cells.AgentRecord{
		CellID: "c1", Name: "bot", AgentYAML: "model: default\n",
	}); err != nil {
		t.Fatal(err)
	}

	ui := New(Deps{
		Cfg:       &config.Config{},
		Creds:     credStore,
		Cells:     cellStore,
		CellsCfg:  config.CellsConfig{Enabled: true},
		PublicURL: "https://api.example.com",
		NetPolicy: netguard.Policy{AllowPrivate: true},
		CellNetPolicy: func(context.Context, string) netguard.Policy {
			return netguard.Policy{
				AllowPrivate: true,
				Egress:       netguard.EgressConfig{Interface: "secret-nic0"},
			}
		},
	})
	mux := ui.API()

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req = req.WithContext(metrics.WithCellID(req.Context(), "c1"))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}

	// Reject anonymous webhook.
	if w := doReq(http.MethodPost, "/admin/api/studio/channels", map[string]any{
		"channel": studio.ChannelDraft{Name: "wh-anon", Type: "webhook", Agent: "bot"},
	}); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for anonymous webhook, got %d %s", w.Code, w.Body.String())
	}

	// Reject chat auth: none and auth: user_token.
	for _, badAuth := range []string{"none", "user_token"} {
		if w := doReq(http.MethodPost, "/admin/api/studio/channels", map[string]any{
			"channel": studio.ChannelDraft{Name: "chat-bad", Type: "chat", Agents: []string{"bot"}, Auth: badAuth},
		}); w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for chat auth=%s, got %d %s", badAuth, w.Code, w.Body.String())
		}
	}

	// Reject ${ENV} and cred: references.
	for _, ref := range []string{"${HOST_SECRET}", "cred:host-bot"} {
		if w := doReq(http.MethodPost, "/admin/api/studio/channels", map[string]any{
			"channel": studio.ChannelDraft{Name: "wh-ref", Type: "webhook", Agent: "bot", Token: ref},
		}); w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for ref %s, got %d %s", ref, w.Code, w.Body.String())
		}
	}

	// Create valid webhook, github, chat, discord, slack, qq, feishu, wecom, onebot11, onebot12, email.
	validDrafts := []studio.ChannelDraft{
		{Name: "wh1", Type: "webhook", Agent: "bot", Token: "tok-wh", Path: "/hijack/path/"},
		{Name: "gh1", Type: "github", Agent: "bot", Secret: "sec-gh"},
		{Name: "chat1", Type: "chat", Agents: []string{"bot"}, Auth: "key", Keys: []string{"sk-1"}, Protocols: []string{"openai"}},
		{Name: "dc1", Type: "discord", Agent: "bot", Mode: "gateway", Token: "tok-dc"},
		{Name: "sl1", Type: "slack", Agent: "bot", Mode: "socket", Token: "xoxb-1", AppToken: "xapp-1"},
		{Name: "qq1", Type: "qq", Agent: "bot", Mode: "websocket", AppID: "123", Secret: "sec-qq"},
		{Name: "fs1", Type: "feishu", Agent: "bot", Mode: "websocket", AppID: "cli_1", Secret: "sec-fs"},
		{Name: "wc1", Type: "wecom", Agent: "bot", CorpID: "ww1", AgentID: 1001, Secret: "sec-wc", Token: "tok-wc", EncryptKey: "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI"},
		{Name: "ob11", Type: "onebot11", Agent: "bot", Mode: "ws_reverse", Token: "tok-ob11"},
		{Name: "ob12", Type: "onebot12", Agent: "bot", Mode: "webhook", APIBase: "https://ob12.example.com", Token: "tok-ob12"},
		{Name: "em1", Type: "email", Agent: "bot", IMAPHost: "imap.example.com", SMTPHost: "smtp.example.com", Username: "u@example.com", Password: "pw1"},
	}
	for _, d := range validDrafts {
		w := doReq(http.MethodPost, "/admin/api/studio/channels", map[string]any{"channel": d})
		if w.Code != http.StatusOK {
			t.Fatalf("create %s (%s) failed: %d %s", d.Name, d.Type, w.Code, w.Body.String())
		}
	}

	// Verify server ignored client-supplied /hijack/path/ and assigned /webhook/cell/...
	wList := doReq(http.MethodGet, "/admin/api/studio/channels", nil)
	if wList.Code != http.StatusOK {
		t.Fatalf("list failed: %d %s", wList.Code, wList.Body.String())
	}
	var listResp channelResponse
	if err := json.Unmarshal(wList.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	var whView *studio.ChannelView
	qqIdx := -1
	for i := range listResp.Channels {
		c := &listResp.Channels[i]
		if c.Name == "wh1" {
			whView = c
		}
		if c.Name == "qq1" {
			qqIdx = c.Index
		}
	}
	if whView == nil || !strings.HasPrefix(whView.Path, "/webhook/cell/") || strings.Contains(whView.Path, "hijack") {
		t.Fatalf("expected server-assigned /webhook/cell/ path, got %+v", whView)
	}
	if !whView.HasToken {
		t.Fatal("expected HasToken=true on wh1")
	}

	// Anti-exfil on channel test: changing api_base while reusing stored secret must fail 400.
	if w := doReq(http.MethodPost, "/admin/api/studio/channels/qq/test", map[string]any{
		"index":    qqIdx,
		"api_base": "https://evil.example.com",
	}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "re-enter") {
		t.Fatalf("expected anti-exfil 400 on qq test endpoint change, got %d %s", w.Code, w.Body.String())
	}

	// SSRF blocking on cell channel test (even when host NetPolicy has AllowPrivate: true).
	if w := doReq(http.MethodPost, "/admin/api/studio/channels/discord/test", map[string]any{
		"token":    "tok-test",
		"api_base": "http://127.0.0.1:19999",
	}); w.Code != http.StatusBadRequest || !strings.Contains(strings.ToLower(w.Body.String()), "refusing to connect") {
		t.Fatalf("expected SSRF block on cell discord test, got %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(wList.Body.String(), "tok-wh") || strings.Contains(wList.Body.String(), "sec-gh") {
		t.Fatal("channel list leaked raw secrets")
	}
}
