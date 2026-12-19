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
	"sync/atomic"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/credentials"
)

func TestManagerRunPollingUsesGuardedClientAndRotateUsesPerCellClient(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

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

	if _, err := st.CreateCell(context.Background(), cells.Cell{ID: "acme-rot"}); err != nil {
		t.Fatalf("CreateCell: %v", err)
	}

	var mgrClientHits atomic.Int32
	mgrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mgrClientHits.Add(1)
		switch r.URL.Path {
		case "/botmgr-tok/getMe":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": map[string]any{"id": 1, "username": "mgr_bot", "can_manage_bots": true},
			})
		case "/botmgr-tok/getUpdates":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": []any{}})
		case "/botmgr-tok/replaceManagedBotToken":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": "rotated-child-tok"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
		}
	}))
	defer mgrSrv.Close()

	var cellClientHits atomic.Int32
	cellRT := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cellClientHits.Add(1)
		switch req.URL.Path {
		case "/botrotated-child-tok/getMe":
			return jsonResp(`{"ok":true,"result":{"id":42,"username":"child_bot","can_read_all_group_messages":true}}`, req), nil
		case "/botrotated-child-tok/setWebhook":
			return jsonResp(`{"ok":true,"result":true}`, req), nil
		default:
			return jsonResp(`{"ok":true,"result":true}`, req), nil
		}
	})

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	managed := NewManaged("/webhook/tg/", st, creds, nil, nil, nil, nil, "https://api.example.com", log)
	managed.SetClientResolver(func(_ context.Context, cellID string) *http.Client {
		if cellID == "acme-rot" {
			return &http.Client{Transport: cellRT}
		}
		return nil
	})
	mgr := NewManager(ManagerOptions{
		Token:         "mgr-tok",
		Mode:          "polling",
		APIBase:       mgrSrv.URL,
		PublicURL:     "https://api.example.com",
		WebhookPrefix: "/webhook/tg/",
	}, st, creds, managed, nil, log)
	mgr.client = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		// Copy into mgrSrv using its default transport while verifying mgr.client is used.
		return mgrSrv.Client().Transport.RoundTrip(req)
	})}

	// RunPolling must use the cloned m.client (not http.DefaultClient).
	_ = mgr.RunPolling(ctx)
	if mgrClientHits.Load() == 0 {
		t.Fatal("expected RunPolling to route through manager's HTTP client")
	}

	// RotateChannelToken must use the per-cell client resolver for child bot getMe/setWebhook.
	rec := cells.ChannelRecord{
		ID:                   "ch-1",
		CellID:               "acme-rot",
		Name:                 "bot",
		Type:                 "telegram",
		Agent:                "a",
		Source:               cells.ChannelSourceManaged,
		TelegramBotID:        42,
		WebhookPathKey:       "key-rot",
		SecretService:        "tg:ch-1:token",
		WebhookSecretService: "tg:ch-1:wh",
		ConfigJSON:           `{"bot_id":42,"bot_username":"child_bot","api_base":"` + mgrSrv.URL + `"}`,
	}
	if _, err := st.PutChannel(context.Background(), rec); err != nil {
		t.Fatalf("PutChannel: %v", err)
	}
	if _, err := mgr.RotateChannelToken(context.Background(), "acme-rot", rec); err != nil {
		t.Fatalf("RotateChannelToken: %v", err)
	}
	if cellClientHits.Load() != 1 {
		t.Fatalf("expected child bot setWebhook via per-cell client (1 hit), got %d hits", cellClientHits.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResp(body string, req *http.Request) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}
