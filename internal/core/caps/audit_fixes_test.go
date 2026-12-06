package caps

import (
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

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/accounting"
	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/drivers/llm"
)

func TestFileScratchPutAuthorizesCrossScopeHandleAndListGrants(t *testing.T) {
	blobs, err := media.Open(filepath.Join(t.TempDir(), "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := runtime.OpenSQLite(filepath.Join(t.TempDir(), "rt.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close() })

	cat := media.NewCatalog(runtime.MediaKV(rt))
	mediaSvc := media.NewService(media.ServiceOptions{
		Primary:      blobs,
		Catalog:      cat,
		EnforceScope: true,
	})
	fm := files.New(blobs, rt, time.Hour, 1<<20, slog.New(slog.NewTextHandler(io.Discard, nil)))
	fh := FileHandlersWithMedia(fm, "main", mediaSvc)

	ctxA := session.WithPersonalIdentity(context.Background(), "u_a")
	ctxB := session.WithPersonalIdentity(context.Background(), "u_b")

	// User A uploads a file and receives a handle granted to user:u_a.
	resp, ok := fh["files.put"](ctxA, session.Op{Type: "files.put", Project: "p", Path: "secret.txt", Content: "top-secret"})
	putOut := decodeOK(t, resp, ok)
	handle := putOut["entry"].(map[string]any)["handle"].(string)

	// Record it directly in mediaSvc only for u_a so u_b cannot pass Authorize.
	if err := mediaSvc.Grant(ctxA, "user:u_a", handle, "files"); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if _, ok := fh["files.scratch.put"](ctxB, session.Op{
		Type: "files.scratch.put", Owner: "sess:s_b", Path: "stolen.txt", Handle: handle,
	}); ok {
		t.Fatal("expected files.scratch.put by u_b using u_a handle to fail Authorize")
	}

	// HTTP save_to also grants the scratch handle under the session scope.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("saved-via-http"))
	}))
	defer srv.Close()

	hh := HTTPHandlersWithMedia(slog.New(slog.NewTextHandler(io.Discard, nil)), nil, netguard.Policy{AllowPrivate: true}, fm, "main", mediaSvc)
	ctxTurn := session.WithSessionKey(ctxA, "s_turn")
	hresp, hok := hh["http.request"](ctxTurn, session.Op{
		Type: "http.request", Method: "GET", URL: srv.URL, SaveTo: "dl.txt", Owner: "sess:s_turn",
	})
	hmap := decodeOK(t, hresp, hok)
	savedHandle := hmap["saved"].(map[string]any)["handle"].(string)
	if err := mediaSvc.Authorize(ctxTurn, "user:u_a", savedHandle); err != nil {
		t.Fatalf("expected save_to handle to be authorized for acting scope: %v", err)
	}
}

func TestStreamOpenReservesMicroUSDQuota(t *testing.T) {
	dir := t.TempDir()
	ledger, err := runtime.OpenSQLite(filepath.Join(dir, "runtime.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.Close() })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: {\"choices\":[{\"delta\":{}}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\ndata: [DONE]\n\n")
	}))
	defer srv.Close()

	mgr := llm.NewManager(map[string]config.Model{
		"default": {Provider: "openai", Model: "m", BaseURL: srv.URL},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	quota := accounting.New(ledger, nil, 0)
	// Daily cap of 5 micro-USD, with an estimate of 50 micro-USD per call -> must deny before provider call.
	quota.SetMicroLimit(func(userID string) (int64, error) {
		if userID == "cell:c1" {
			return 5, nil
		}
		return 0, nil
	}, 0)

	h := MeteredLLMHandlers(mgr, nil, Metering{
		Quota: quota,
		Agent: "cell:c1/bot",
		EstimateCostMicro: func(model string, inTok, cachedTok, outTok int) int64 {
			return 50
		},
	})

	ctx := session.WithPersonalIdentity(context.Background(), "cell:c1")
	resp, ok := h["llm.stream.open"](ctx, session.Op{
		Type: "llm.stream.open", Model: "default", MaxTokens: 10,
		Messages: []session.ChatMessage{{Role: "user", Content: "hello"}},
	})
	if ok || !strings.Contains(strings.ToLower(resp), "quota") && !strings.Contains(strings.ToLower(resp), "cap") && !strings.Contains(strings.ToLower(resp), "limit") {
		t.Fatalf("expected micro-USD quota denial on llm.stream.open, got ok=%v resp=%s", ok, resp)
	}
	var parsed map[string]any
	_ = json.Unmarshal([]byte(resp), &parsed)
}
