package telegram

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
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/core/router"
)

func TestManagerEndToEndFlowAndSelfHeal(t *testing.T) {
	ctx := context.Background()
	st, err := cells.Open("sqlite://" + filepath.Join(t.TempDir(), "cells.db"))
	if err != nil {
		t.Fatalf("cells.Open: %v", err)
	}
	defer st.Close()
	creds, err := credentials.Open("sqlite://"+filepath.Join(t.TempDir(), "creds.db"), "test-master-key", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("creds.Open: %v", err)
	}
	defer creds.Close()

	if _, err := st.CreateCell(ctx, cells.Cell{ID: "acme-1"}); err != nil {
		t.Fatalf("CreateCell: %v", err)
	}

	const mgrToken = "mgr-token-secret"
	var childToken atomic.Value
	childToken.Store("child-token-v1")

	var mu sync.Mutex
	var managerMessages []map[string]any
	var childSentTexts []string
	var childWebhooks []map[string]any

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bot" + mgrToken + "/getMe":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"result": map[string]any{
					"id":              9001,
					"username":        "af_cloud_mgr_bot",
					"first_name":      "Sandclave Manager",
					"can_manage_bots": true,
				},
			})
		case "/bot" + mgrToken + "/sendMessage":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			managerMessages = append(managerMessages, body)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 1}})
		case "/bot" + mgrToken + "/getManagedBotToken":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": childToken.Load().(string)})
		case "/bot" + mgrToken + "/replaceManagedBotToken":
			childToken.Store("child-token-v2")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": "child-token-v2"})
		default:
			if strings.HasSuffix(r.URL.Path, "/setWebhook") {
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				mu.Lock()
				childWebhooks = append(childWebhooks, body)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
				return
			}
			if strings.HasSuffix(r.URL.Path, "/sendMessage") {
				wantPrefix := "/bot" + childToken.Load().(string) + "/"
				if !strings.HasPrefix(r.URL.Path, wantPrefix) {
					w.WriteHeader(http.StatusUnauthorized)
					_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "description": "Unauthorized"})
					return
				}
				txt := r.FormValue("text")
				if txt == "" {
					var body map[string]any
					_ = json.NewDecoder(r.Body).Decode(&body)
					if s, ok := body["text"].(string); ok {
						txt = s
					}
				}
				mu.Lock()
				childSentTexts = append(childSentTexts, txt)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 2}})
				return
			}
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	var sinkRecs []router.Inbound
	sink := &testSinkFunc{fn: func(in router.Inbound) { sinkRecs = append(sinkRecs, in) }}

	managed := NewManaged("/webhook/tg/", st, creds, sink, nil, nil, nil, "https://edge.example.com", nil)
	managed.SetAPIBase(apiSrv.URL)
	managed.SetHTTPClient(apiSrv.Client())

	mgr := NewManager(ManagerOptions{
		Token:         mgrToken,
		Mode:          "webhook",
		WebhookPath:   "/webhook/tg-manager/",
		WebhookSecret: "mgr-wh-secret",
		PublicURL:     "https://edge.example.com",
		WebhookPrefix: "/webhook/tg/",
		APIBase:       apiSrv.URL,
	}, st, creds, managed, nil, nil)
	if err := mgr.Start(ctx); err != nil {
		t.Fatalf("mgr.Start: %v", err)
	}

	// Step 1: InitClaim uses /start flow on first bot.
	claim, link, flow, mgrUser, err := mgr.InitClaim(ctx, InitClaimInput{
		CellID:            "acme-1",
		ChannelName:       "support",
		Agent:             "assistant",
		SuggestedUsername: "acme_support_bot",
		SuggestedName:     "Acme Support",
	})
	if err != nil {
		t.Fatalf("InitClaim: %v", err)
	}
	if flow != "start_button" || mgrUser != "af_cloud_mgr_bot" || !strings.Contains(link, "start=newbot_"+claim.ID) {
		t.Fatalf("unexpected InitClaim result: flow=%q mgr=%q link=%q", flow, mgrUser, link)
	}

	// Step 2: Simulate Telegram /start newbot_<claim> webhook POST.
	postMgr := func(payload map[string]any) {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/webhook/tg-manager/", bytes.NewReader(b))
		req.Header.Set(secretTokenHeader, "mgr-wh-secret")
		rec := httptest.NewRecorder()
		mgr.handleWebhook(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("mgr webhook status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	postMgr(map[string]any{
		"update_id": 100,
		"message": map[string]any{
			"message_id": 1,
			"text":       "/start newbot_" + claim.ID,
			"from":       map[string]any{"id": 777001, "username": "alice"},
			"chat":       map[string]any{"id": 777001, "type": "private"},
		},
	})
	mu.Lock()
	if len(managerMessages) != 1 || managerMessages[0]["reply_markup"] == nil {
		mu.Unlock()
		t.Fatalf("expected request_managed_bot keyboard reply, got %+v", managerMessages)
	}
	mu.Unlock()

	// Step 3: Simulate Telegram ManagedBotUpdated webhook -> provisions channel & registers child webhook.
	postMgr(map[string]any{
		"update_id": 101,
		"managed_bot": map[string]any{
			"user": map[string]any{"id": 777001, "username": "alice"},
			"bot":  map[string]any{"id": 888999, "is_bot": true, "username": "acme_support_bot", "first_name": "Acme Support"},
		},
	})
	gotClaim, err := st.GetTelegramClaim(ctx, claim.ID)
	if err != nil || gotClaim.Status != cells.ClaimStatusReady || gotClaim.ResultChannelID == "" {
		t.Fatalf("expected ready claim, got %+v err=%v", gotClaim, err)
	}
	chName := cells.ChannelName("acme-1", gotClaim.ResultChannelID)

	// Verify second InitClaim on same cell skips /start and uses direct t.me/newbot link.
	_, link2, flow2, _, err := mgr.InitClaim(ctx, InitClaimInput{
		CellID:      "acme-1",
		ChannelName: "sales",
		Agent:       "assistant",
	})
	if err != nil || flow2 != "direct_newbot" || !strings.HasPrefix(link2, "https://t.me/newbot/af_cloud_mgr_bot/") {
		t.Fatalf("expected direct_newbot link2, got flow=%q link=%q err=%v", flow2, link2, err)
	}

	// Step 4: Deliver outbound message -> simulate upstream token rotation (401 on v1) -> auto self-heal via getManagedBotToken -> retry succeeds!
	childToken.Store("child-token-v1-revoked")
	if err := managed.DeliverFor(chName, "777001", "hello before heal", nil); err != nil {
		t.Fatalf("expected self-heal on 401 to succeed, got err: %v", err)
	}
	mu.Lock()
	if len(childSentTexts) != 1 || childSentTexts[0] != "hello before heal" {
		mu.Unlock()
		t.Fatalf("unexpected childSentTexts: %+v", childSentTexts)
	}
	if len(childWebhooks) < 2 {
		mu.Unlock()
		t.Fatalf("expected child setWebhook on provision + self-heal, got %d", len(childWebhooks))
	}
	mu.Unlock()

	// Step 5: Explicit token rotation calls replaceManagedBotToken.
	chRec, err := st.GetChannel(ctx, "acme-1", gotClaim.ResultChannelID)
	if err != nil {
		t.Fatalf("GetChannel: %v", err)
	}
	if _, err := mgr.RotateChannelToken(ctx, "acme-1", chRec); err != nil {
		t.Fatalf("RotateChannelToken: %v", err)
	}
	if err := managed.DeliverFor(chName, "777001", "hello v2", nil); err != nil {
		t.Fatalf("DeliverFor after rotate: %v", err)
	}
	mu.Lock()
	if len(childSentTexts) != 2 || childSentTexts[1] != "hello v2" {
		mu.Unlock()
		t.Fatalf("unexpected childSentTexts after rotate: %+v", childSentTexts)
	}
	mu.Unlock()
}

type testSinkFunc struct {
	fn func(router.Inbound)
}

func (s *testSinkFunc) Submit(in router.Inbound) { s.fn(in) }
