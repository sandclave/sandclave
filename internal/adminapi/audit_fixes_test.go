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
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
	"github.com/sandclave/sandclave/internal/drivers/llm"
	"github.com/sandclave/sandclave/internal/drivers/telegram"
)

func TestModelKeySourceAndOptionsValidation(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	creds, err := credentials.Open("sqlite://"+filepath.Join(t.TempDir(), "creds.db"), "master-key", log)
	if err != nil {
		t.Fatal(err)
	}
	defer creds.Close()

	mgr := llm.NewManager(map[string]config.Model{}, log)
	ui := New(Deps{Models: mgr, Creds: creds})

	// Legacy "engine" normalizes to "config".
	rec := do(t, ui.API(), http.MethodPut, "/admin/api/models/m1", map[string]any{
		"provider": "openai", "model": "gpt-4o", "key_source": "engine",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put engine model = %d: %s", rec.Code, rec.Body.String())
	}
	m1, err := mgr.Get("m1")
	if err != nil || m1.KeySource != "config" {
		t.Fatalf("expected normalized KeySource=config, got %+v err=%v", m1, err)
	}

	// "user" model rejects an engine api_key and unsupported stream:false on anthropic.
	badUser := do(t, ui.API(), http.MethodPut, "/admin/api/models/u1", map[string]any{
		"provider": "openai", "model": "gpt-4o", "key_source": "user", "api_key": "sk-bad",
	})
	if badUser.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for user model with api_key, got %d", badUser.Code)
	}
	f := false
	badAnthropic := do(t, ui.API(), http.MethodPut, "/admin/api/models/a1", map[string]any{
		"provider": "anthropic", "model": "claude-sonnet-4-5", "stream": &f,
	})
	if badAnthropic.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for anthropic stream=false, got %d", badAnthropic.Code)
	}
}

func TestManagedTelegramMediaAndCellSafetyAndMemoryValidation(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	cellStore, err := cells.Open("sqlite://" + filepath.Join(tmp, "cells.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer cellStore.Close()

	credStore, err := credentials.Open("sqlite://"+filepath.Join(tmp, "creds.db"), "master-key", log)
	if err != nil {
		t.Fatal(err)
	}
	defer credStore.Close()

	mgr := llm.NewManager(map[string]config.Model{
		"chat-shared":   {Provider: "openai", Model: "gpt-4o"},
		"rerank-shared": {Provider: "rerank", Model: "bge-reranker"},
	}, log)
	httpSrv := httpd.New(":0", log)
	managedTG := telegram.NewManaged("/webhook/tg/", cellStore, credStore, routerSinkFunc(func(router.Inbound) {}), httpSrv, nil, nil, "https://edge.example.com", log)

	const mgrToken = "mgr-tok"
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bot" + mgrToken + "/getMe":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"id": 1, "username": "mgr_bot", "can_manage_bots": true}})
		case "/bot" + mgrToken + "/getManagedBotToken":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": "child-tok"})
		case "/bot" + mgrToken + "/sendMessage":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 1}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
		}
	}))
	defer apiSrv.Close()
	managedTG.SetAPIBase(apiSrv.URL)

	tgMgr := telegram.NewManager(telegram.ManagerOptions{
		Token: mgrToken, Mode: "webhook", WebhookPath: "/webhook/tg-manager/",
		WebhookSecret: "sec", PublicURL: "https://edge.example.com", WebhookPrefix: "/webhook/tg/", APIBase: apiSrv.URL,
	}, cellStore, credStore, managedTG, httpSrv, log)
	if err := tgMgr.Start(ctx); err != nil {
		t.Fatal(err)
	}

	ui := New(Deps{
		Creds: credStore, Cells: cellStore, Models: mgr,
		CellsCfg:        config.CellsConfig{Enabled: true, SharedModels: []string{"chat-shared", "rerank-shared"}},
		PublicURL:       "https://edge.example.com",
		TelegramManager: tgMgr,
		TestTelegramToken: func(context.Context, string, string) (telegram.BotInfo, error) {
			return telegram.BotInfo{BotID: 55, Username: "child_bot"}, nil
		},
		RegisterTelegramWebhook: func(context.Context, string, string, string) error { return nil },
	})
	authMW := metrics.NewAdminServer("", "root-secret", metrics.NewRegistry(), log)
	authMW.SetCellAuth(func(actx context.Context, rawToken string) (string, bool, bool) {
		v, _ := cellStore.VerifyToken(actx, rawToken)
		return v.CellID, v.Suspended, v.Valid
	})
	authMW.Mount("/admin/api/", ui.API(), true)
	h := authMW.Handler()

	doReq := func(method, path, tok string, body any) *httptest.ResponseRecorder {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, r)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	cRes := doReq(http.MethodPost, "/admin/api/cells", "root-secret", map[string]any{"id": "c1", "seed_starter_agent": true})
	var cOut struct{ Token string }
	_ = json.Unmarshal(cRes.Body.Bytes(), &cOut)
	tok := cOut.Token

	// Init Managed Telegram with media_allow + media_max_bytes and complete webhook.
	initRes := doReq(http.MethodPost, "/admin/api/studio/channels/telegram/managed/init", tok, map[string]any{
		"name": "mg", "agent": "assistant", "media_allow": []string{"image/*"}, "media_max_bytes": 4096,
	})
	if initRes.Code != http.StatusOK {
		t.Fatalf("init: %d %s", initRes.Code, initRes.Body.String())
	}
	var initOut struct {
		ClaimID string `json:"claim_id"`
	}
	_ = json.Unmarshal(initRes.Body.Bytes(), &initOut)

	for _, upd := range []map[string]any{
		{"update_id": 1, "message": map[string]any{"message_id": 1, "text": "/start newbot_" + initOut.ClaimID, "from": map[string]any{"id": 77}, "chat": map[string]any{"id": 77, "type": "private"}}},
		{"update_id": 2, "managed_bot": map[string]any{"user": map[string]any{"id": 77}, "bot": map[string]any{"id": 999, "is_bot": true, "username": "mg_bot"}}},
	} {
		b, _ := json.Marshal(upd)
		req := httptest.NewRequest(http.MethodPost, "/webhook/tg-manager/", bytes.NewReader(b))
		req.Header.Set("X-Telegram-Bot-Api-Secret-Token", "sec")
		rec := httptest.NewRecorder()
		httpSrv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("webhook %d: %s", rec.Code, rec.Body.String())
		}
	}

	// Verify media_enabled is true on /admin/api/state and clear_secret_token rotates secret.
	stRes := doReq(http.MethodGet, "/admin/api/state", tok, nil)
	if !strings.Contains(stRes.Body.String(), `"media_enabled":true`) {
		t.Fatalf("expected media_enabled:true on state, got %s", stRes.Body.String())
	}
	recs, _ := cellStore.ListChannels(ctx, "c1")
	oldSec, _, _ := credStore.Get(ctx, cells.SystemCredBucket("c1"), recs[0].WebhookSecretService)
	updCh := doReq(http.MethodPut, "/admin/api/studio/channels/0", tok, map[string]any{
		"channel": studio.ChannelDraft{Name: "mg", Type: "telegram", Agent: "assistant", ClearSecretTok: true, MediaAllow: []string{"image/*"}, MediaMaxBytes: 4096},
	})
	if updCh.Code != http.StatusOK {
		t.Fatalf("clear_secret_token update failed: %d %s", updCh.Code, updCh.Body.String())
	}
	newSec, _, _ := credStore.Get(ctx, cells.SystemCredBucket("c1"), recs[0].WebhookSecretService)
	if newSec.Value == "" || newSec.Value == oldSec.Value {
		t.Fatalf("expected clear_secret_token to rotate stored webhook secret")
	}

	// Verify cellMemoryList exposes shared rerank model in RerankModels.
	memRes := doReq(http.MethodGet, "/admin/api/studio/memory", tok, nil)
	if !strings.Contains(memRes.Body.String(), `"rerank_models":["rerank-shared"]`) {
		t.Fatalf("expected rerank-shared in rerank_models, got %s", memRes.Body.String())
	}

	// Verify cell model rejects key_source=user.
	badCellModel := doReq(http.MethodPut, "/admin/api/models/um", tok, map[string]any{
		"provider": "openai", "model": "gpt-4o", "key_source": "user",
	})
	if badCellModel.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for key_source=user in virtual cell, got %d", badCellModel.Code)
	}
}
