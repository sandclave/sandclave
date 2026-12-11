package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/workerqueue"
)

func TestWorkerAdminEndpoints(t *testing.T) {
	// 503 when WorkerQueue is nil.
	nilUI := New(Deps{})
	rec := httptest.NewRecorder()
	nilUI.API().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/api/workers", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil queue status = %d, want 503", rec.Code)
	}

	wq, err := workerqueue.Open(filepath.Join(t.TempDir(), "wq.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer wq.Close()
	ui := New(Deps{WorkerQueue: wq})
	api := ui.API()

	// Create token -> plaintext returned once.
	body := bytes.NewBufferString(`{"name":"hk-pool","labels":["hk","gpu"]}`)
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admin/api/worker-tokens", body))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		OK    bool                  `json:"ok"`
		Token string                `json:"token"`
		Info  workerqueue.TokenInfo `json:"info"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Token, "afw_") || created.Info.ID == "" || created.Info.Name != "hk-pool" {
		t.Fatalf("unexpected created token: %+v", created)
	}

	// List tokens -> does not leak plaintext token or hash.
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/api/worker-tokens", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list tokens status = %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), created.Token) || strings.Contains(rec.Body.String(), "token_hash") {
		t.Fatalf("list tokens leaked secret material: %s", rec.Body.String())
	}

	// Poll once to register a worker, then list workers.
	_, _ = wq.Poll(context.Background(), workerqueue.PollRequest{
		WorkerID:    "wrk-1",
		Name:        "hk-node-01",
		Labels:      []string{"hk", "gpu"},
		Provider:    "gvisor",
		Concurrency: 8,
		ActiveJobs:  1,
		LeaseTTL:    30 * time.Second,
	})
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/api/workers", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list workers status = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "hk-node-01") {
		t.Fatalf("expected hk-node-01 in workers list: %s", rec.Body.String())
	}

	// Revoke token.
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/admin/api/worker-tokens/"+created.Info.ID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete token status = %d: %s", rec.Code, rec.Body.String())
	}
	auth, err := wq.AuthenticateToken(context.Background(), created.Token)
	if err != nil || auth != nil {
		t.Fatalf("revoked token still authenticated: %+v err=%v", auth, err)
	}
}

func TestWorkerAdminEndpointsHideSweptRows(t *testing.T) {
	wq, err := workerqueue.Open(filepath.Join(t.TempDir(), "wq-admin-sweep.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer wq.Close()
	ui := New(Deps{WorkerQueue: wq})
	api := ui.API()
	ctx := context.Background()

	_, activeTok, err := wq.MintToken(ctx, "active-pool", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, revokedTok, err := wq.MintToken(ctx, "stale-pool", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := wq.RevokeToken(ctx, revokedTok.ID); err != nil {
		t.Fatal(err)
	}

	if _, err := wq.Poll(ctx, workerqueue.PollRequest{
		WorkerID: "wrk-stale", Name: "stale-node", Provider: "gvisor", Concurrency: 2,
	}); err != nil {
		t.Fatal(err)
	}

	future := time.Now().Add(time.Minute)
	if n, err := wq.SweepStaleWorkers(ctx, future); err != nil || n != 1 {
		t.Fatalf("SweepStaleWorkers = %d err=%v, want 1", n, err)
	}
	if n, err := wq.SweepRevokedTokens(ctx, future); err != nil || n != 1 {
		t.Fatalf("SweepRevokedTokens = %d err=%v, want 1", n, err)
	}

	// Register an active worker after the sweep.
	if _, err := wq.Poll(ctx, workerqueue.PollRequest{
		WorkerID: "wrk-live", Name: "live-node", Provider: "gvisor", Concurrency: 4,
	}); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/api/workers", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list workers status = %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "stale-node") || !strings.Contains(body, "live-node") {
		t.Fatalf("unexpected workers response after sweep: %s", body)
	}

	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/api/worker-tokens", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list tokens status = %d", rec.Code)
	}
	body = rec.Body.String()
	if strings.Contains(body, revokedTok.ID) || !strings.Contains(body, activeTok.ID) {
		t.Fatalf("unexpected tokens response after sweep: %s", body)
	}
}
