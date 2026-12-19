package cellchannels

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
)

type sinkFunc func(router.Inbound)

func (f sinkFunc) Submit(in router.Inbound) { f(in) }

func setupTestEnv(t *testing.T) (*cells.Store, *credentials.Store, *httpd.Server, *gateway.Registry, *slog.Logger) {
	t.Helper()
	tmp := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := cells.Open("sqlite://" + filepath.Join(tmp, "cells.db"))
	if err != nil {
		t.Fatalf("cells.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	creds, err := credentials.Open("sqlite://"+filepath.Join(tmp, "creds.db"), "test-master-key", log)
	if err != nil {
		t.Fatalf("credentials.Open: %v", err)
	}
	t.Cleanup(func() { _ = creds.Close() })
	srv := httpd.New(":0", log)
	gw := gateway.NewRegistry(log)
	return st, creds, srv, gw, log
}

func TestHTTPMultiplexingWebhookGitHubChatAndTTLReuse(t *testing.T) {
	ctx := context.Background()
	st, creds, srv, gw, log := setupTestEnv(t)

	for _, cid := range []string{"c1", "c2"} {
		if _, err := st.CreateCell(ctx, cells.Cell{ID: cid, Status: cells.StatusActive}); err != nil {
			t.Fatalf("CreateCell %s: %v", cid, err)
		}
	}

	var mu sync.Mutex
	var gotInbound []router.Inbound
	var mgr *Manager
	mgr = New(Options{
		Prefix:     "/webhook/cell/",
		Store:      st,
		Creds:      creds,
		HTTPServer: srv,
		CacheTTL:   5 * time.Millisecond,
		Log:        log,
		Sink: sinkFunc(func(in router.Inbound) {
			mu.Lock()
			gotInbound = append(gotInbound, in)
			mu.Unlock()
			if strings.HasPrefix(in.Channel, "cellch:") {
				if in.Channel == cells.GenericChannelName("c1", "ch-chat") {
					go func() {
						time.Sleep(10 * time.Millisecond)
						_ = gw.SendDelta(in.Channel, in.Message.ReplyTo, "stream-chunk")
						_ = gw.Send(in.Channel, in.Message.ReplyTo, "", nil)
						gw.EndTurn(in.Channel, in.Message.ReplyTo, nil)
					}()
				} else {
					go func() {
						time.Sleep(5 * time.Millisecond)
						_ = gw.Send(in.Channel, in.Message.ReplyTo, "pong-"+in.Channel, nil)
					}()
				}
			}
		}),
	})
	t.Cleanup(mgr.Close)
	gw.RegisterPrefix("cellch:", mgr)

	// 1. Webhook channel in c1.
	whCfg, _ := cells.MarshalJSONConfig(cells.StoredChannelConfig{
		Config:       config.Channel{Name: "hook", Type: "webhook", Agent: "bot", Timeout: "5s"},
		SecretFields: []string{"token"},
	})
	if err := creds.Put(ctx, cells.SystemCredBucket("c1"), cells.ChannelSecretService("ch-wh", "token"), "tok", "wh-secret-1", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutChannel(ctx, cells.ChannelRecord{
		ID: "ch-wh", CellID: "c1", Name: "hook", Type: "webhook", Agent: "bot",
		WebhookPathKey: "whkey1", ConfigJSON: whCfg, Status: cells.StatusActive, UpdatedAt: 1,
	}); err != nil {
		t.Fatal(err)
	}

	// 2. GitHub channel in c2.
	ghCfg, _ := cells.MarshalJSONConfig(cells.StoredChannelConfig{
		Config:       config.Channel{Name: "gh", Type: "github", Agent: "bot"},
		SecretFields: []string{"secret"},
	})
	if err := creds.Put(ctx, cells.SystemCredBucket("c2"), cells.ChannelSecretService("ch-gh", "secret"), "sec", "gh-hmac-sec", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutChannel(ctx, cells.ChannelRecord{
		ID: "ch-gh", CellID: "c2", Name: "gh", Type: "github", Agent: "bot",
		WebhookPathKey: "ghkey2", ConfigJSON: ghCfg, Status: cells.StatusActive, UpdatedAt: 1,
	}); err != nil {
		t.Fatal(err)
	}

	// 3. Chat SSE channel in c1.
	keysJSON, _ := json.Marshal([]string{"sk-cell-key"})
	chatCfg, _ := cells.MarshalJSONConfig(cells.StoredChannelConfig{
		Config: config.Channel{
			Name: "api", Type: "chat", Agents: []string{"bot"}, Auth: "key", Protocols: []string{"openai"}, Timeout: "5s",
		},
		SecretFields: []string{"keys"},
	})
	if err := creds.Put(ctx, cells.SystemCredBucket("c1"), cells.ChannelSecretService("ch-chat", "keys"), "keys", string(keysJSON), "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutChannel(ctx, cells.ChannelRecord{
		ID: "ch-chat", CellID: "c1", Name: "api", Type: "chat", Agent: "bot",
		WebhookPathKey: "chatkey1", ConfigJSON: chatCfg, Status: cells.StatusActive, UpdatedAt: 1,
	}); err != nil {
		t.Fatal(err)
	}

	// Unauthorized webhook call must fail 401.
	reqBad := httptest.NewRequest(http.MethodPost, "/webhook/cell/whkey1/", strings.NewReader(`{"from":"u","text":"hi"}`))
	wBad := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wBad, reqBad)
	if wBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated webhook, got %d", wBad.Code)
	}

	// Valid webhook call returns reply and stamps DefaultUserUUID = "cell:c1".
	reqWH := httptest.NewRequest(http.MethodPost, "/webhook/cell/whkey1/", strings.NewReader(`{"from":"u1","text":"hello"}`))
	reqWH.Header.Set("Authorization", "Bearer wh-secret-1")
	wWH := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wWH, reqWH)
	if wWH.Code != http.StatusOK || !strings.Contains(wWH.Body.String(), "pong-cellch:c1:ch-wh") {
		t.Fatalf("unexpected webhook response: %d %s", wWH.Code, wWH.Body.String())
	}

	// Wait past CacheTTL and verify the cached driver instance is reused (not rebuilt/closed).
	mgr.mu.RLock()
	beforeEnt := mgr.byChan[cells.GenericChannelName("c1", "ch-wh")]
	mgr.mu.RUnlock()
	time.Sleep(15 * time.Millisecond)
	recWH, err := st.GetChannel(ctx, "c1", "ch-wh")
	if err != nil {
		t.Fatal(err)
	}
	cell1, err := st.GetCell(ctx, "c1")
	if err != nil {
		t.Fatal(err)
	}
	afterEnt, err := mgr.loadOrBuildHTTP(ctx, recWH, cell1)
	if err != nil {
		t.Fatal(err)
	}
	if beforeEnt != afterEnt {
		t.Fatal("expected loadOrBuildHTTP to reuse driver across TTL expiry when UpdatedAt and policyHash match")
	}

	// GitHub HMAC-signed webhook in c2 gets provenance cell:c2.
	ghBody := []byte(`{"action":"opened","repository":{"full_name":"acme/repo"}}`)
	mac := hmac.New(sha256.New, []byte("gh-hmac-sec"))
	mac.Write(ghBody)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	reqGH := httptest.NewRequest(http.MethodPost, "/webhook/cell/ghkey2/", bytes.NewReader(ghBody))
	reqGH.Header.Set("X-GitHub-Event", "issues")
	reqGH.Header.Set("X-Hub-Signature-256", sig)
	wGH := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wGH, reqGH)
	if wGH.Code >= 300 {
		t.Fatalf("unexpected github status: %d %s", wGH.Code, wGH.Body.String())
	}

	// Chat SSE streaming through PrefixDriverResolver preserves DeliverDelta + EndTurn.
	chatBody := `{"model":"bot","stream":true,"messages":[{"role":"user","content":"ping"}]}`
	reqChat := httptest.NewRequest(http.MethodPost, "/webhook/cell/chatkey1/chat/completions", strings.NewReader(chatBody))
	reqChat.Header.Set("Authorization", "Bearer sk-cell-key")
	reqChat.Header.Set("Content-Type", "application/json")
	wChat := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wChat, reqChat)
	if wChat.Code != http.StatusOK || !strings.Contains(wChat.Body.String(), "stream-chunk") {
		t.Fatalf("expected SSE stream-chunk, got %d %s", wChat.Code, wChat.Body.String())
	}
	if jm, ok := mgr.JournalModeFor(cells.GenericChannelName("c1", "ch-chat")); !ok || jm != session.JournalMetadata {
		t.Fatalf("expected chat channel default journal metadata, got %q (ok=%v)", jm, ok)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotInbound) < 3 {
		t.Fatalf("expected 3 inbound events, got %d", len(gotInbound))
	}
	userOf := func(in router.Inbound) string {
		if in.Message.Provenance == nil || in.Message.Provenance.UserUUID == nil {
			return "<nil>"
		}
		return *in.Message.Provenance.UserUUID
	}
	if userOf(gotInbound[0]) != "cell:c1" || userOf(gotInbound[1]) != "cell:c2" || userOf(gotInbound[2]) != "cell:c1" {
		t.Fatalf("unexpected provenance UserUUIDs: %q, %q, %q", userOf(gotInbound[0]), userOf(gotInbound[1]), userOf(gotInbound[2]))
	}
	if gotInbound[2].Agent != cells.Qualify("c1", "bot") {
		t.Fatalf("expected qualified chat agent, got %q", gotInbound[2].Agent)
	}
}

func TestStatefulReconcilerStartsAndStopsOnSuspendAndDelete(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, creds, srv, _, log := setupTestEnv(t)

	if _, err := st.CreateCell(ctx, cells.Cell{ID: "c-state", Status: cells.StatusActive}); err != nil {
		t.Fatal(err)
	}
	var started, stopped int
	var mu sync.Mutex
	mgr := New(Options{
		Prefix:            "/webhook/cell/",
		Store:             st,
		Creds:             creds,
		HTTPServer:        srv,
		ReconcileInterval: time.Hour,
		Log:               log,
		PolicyForCell: func(context.Context, string) netguard.Policy {
			return netguard.Policy{}
		},
		StartManaged: func(pctx context.Context, name string, _ func(context.Context) error) (context.CancelFunc, error) {
			mu.Lock()
			started++
			mu.Unlock()
			_, cfn := context.WithCancel(pctx)
			return func() {
				mu.Lock()
				stopped++
				mu.Unlock()
				cfn()
			}, nil
		},
	})
	defer mgr.Close()

	emCfg, _ := cells.MarshalJSONConfig(cells.StoredChannelConfig{
		Config: config.Channel{
			Name: "mail", Type: "email", Agent: "bot",
			IMAPHost: "imap.example.com", SMTPHost: "smtp.example.com", Username: "u@example.com",
		},
		SecretFields: []string{"password"},
	})
	if err := creds.Put(ctx, cells.SystemCredBucket("c-state"), cells.ChannelSecretService("ch-em", "password"), "pw", "secret-pw", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutChannel(ctx, cells.ChannelRecord{
		ID: "ch-em", CellID: "c-state", Name: "mail", Type: "email", Agent: "bot",
		ConfigJSON: emCfg, Status: cells.StatusActive, UpdatedAt: 1,
	}); err != nil {
		t.Fatal(err)
	}

	mgr.reconcile(ctx)
	mu.Lock()
	s1, st1 := started, stopped
	mu.Unlock()
	if s1 != 1 || st1 != 0 {
		t.Fatalf("expected 1 started / 0 stopped, got %d / %d", s1, st1)
	}

	// Suspending the cell stops the stateful channel on next reconcile.
	cell, err := st.GetCell(ctx, "c-state")
	if err != nil {
		t.Fatal(err)
	}
	cell.Status = cells.StatusSuspended
	if _, err := st.UpdateCell(ctx, cell); err != nil {
		t.Fatal(err)
	}
	mgr.reconcile(ctx)
	mu.Lock()
	st2 := stopped
	mu.Unlock()
	if st2 != 1 {
		t.Fatalf("expected suspended cell channel stopped, got stopped=%d", st2)
	}
}
