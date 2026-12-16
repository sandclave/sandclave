package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/tools"
	"github.com/sandclave/sandclave/internal/drivers/llm"
)

func TestBuildCellAgentDefBlocksOSEnvAndInjectsCellAuth(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Setenv("SANDCLAVE_HOST_SECRET_LEAK", "host_master_token_do_not_leak")

	creds, err := credentials.Open(filepath.Join(t.TempDir(), "creds.db"), "test-master-key", log)
	if err != nil {
		t.Fatalf("credentials.Open: %v", err)
	}
	defer creds.Close()

	// Seed credentials across isolated buckets: cell:c1, cell_sys:c1, cell:c2, and personal user.
	if err := creds.Put(ctx, cells.CredBucket("c1"), "stripe", "api_key", "sk_cell1_stripe", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := creds.Put(ctx, cells.CredBucket("c1"), "custom", "api_key", "raw_custom_c1", "X-API-Key", ""); err != nil {
		t.Fatal(err)
	}
	if err := creds.Put(ctx, cells.CredBucket("c1"), "other", "api_key", "sk_cell1_other", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := creds.Put(ctx, cells.SystemCredBucket("c1"), "model:default", "api_key", "sk_sys_c1", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := creds.Put(ctx, cells.CredBucket("c2"), "stripe", "api_key", "sk_cell2_stripe", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := creds.Put(ctx, "u_personal", "stripe", "api_key", "sk_personal_stripe", "", ""); err != nil {
		t.Fatal(err)
	}

	var gotAuth, gotAPIKey string
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		gotAuth = r.Header.Get("Authorization")
		gotAPIKey = r.Header.Get("X-API-Key")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()

	allowPriv := true
	allowRaw := true
	cfg := &config.Config{
		Net: config.NetConfig{
			AllowPrivate: &allowPriv,
			AllowRawIP:   &allowRaw,
		},
		Runtime: config.Runtime{
			Mode: "hosted",
			Cells: config.CellsConfig{
				Enabled:      true,
				SharedModels: []string{"default"},
			},
		},
	}
	w := &agentWiring{
		cfg:         cfg,
		llmMgr:      llm.NewManager(nil, log),
		toolReg:     tools.NewRegistry(),
		credStore:   creds,
		netPolicy:   netguard.Policy{AllowPrivate: true},
		limitEgress: func(h session.OpHandler) session.OpHandler { return h },
		log:         log,
	}

	def, err := w.buildCellAgentDef(ctx, "c1", "api-bot", config.Agent{
		Model:        "default",
		Memory:       config.MemoryAgentConfig{IsInline: true},
		Capabilities: []string{"net.http"},
		Credentials:  []string{"stripe", "custom"},
	}, "// af-prelude-version: 2\nfunction loop() {}", "")
	if err != nil {
		t.Fatalf("buildCellAgentDef: %v", err)
	}

	// 1. os.env must be denied in virtual cells.
	resp, ok := def.Handlers["os.env"](ctx, session.Op{Type: "os.env", EnvName: "SANDCLAVE_HOST_SECRET_LEAK"})
	if ok || strings.Contains(resp, "host_master_token_do_not_leak") || !strings.Contains(resp, "disabled") {
		t.Fatalf("expected os.env disabled in cell, got ok=%v resp=%s", ok, resp)
	}

	// 2. http.request injects cell:c1 credential with empty context.
	resp, ok = def.Handlers["http.request"](ctx, session.Op{
		Type: "http.request",
		URL:  srv.URL,
		Auth: &session.CredentialRef{Service: "stripe"},
	})
	if !ok {
		t.Fatalf("http.request(stripe) failed: %s", resp)
	}
	if gotAuth != "Bearer sk_cell1_stripe" {
		t.Fatalf("Authorization = %q, want %q", gotAuth, "Bearer sk_cell1_stripe")
	}

	// 3. Even when ctx carries a personal identity, cell AuthBucket takes precedence.
	personalCtx := session.WithPersonalIdentity(ctx, "u_personal")
	resp, ok = def.Handlers["http.request"](personalCtx, session.Op{
		Type: "http.request",
		URL:  srv.URL,
		Auth: &session.CredentialRef{Service: "stripe"},
	})
	if !ok {
		t.Fatalf("http.request(stripe, personalCtx) failed: %s", resp)
	}
	if gotAuth != "Bearer sk_cell1_stripe" {
		t.Fatalf("Authorization with personalCtx = %q, want %q", gotAuth, "Bearer sk_cell1_stripe")
	}

	// 4. Custom schemeless header credential injects verbatim.
	resp, ok = def.Handlers["http.request"](ctx, session.Op{
		Type: "http.request",
		URL:  srv.URL,
		Auth: &session.CredentialRef{Service: "custom"},
	})
	if !ok {
		t.Fatalf("http.request(custom) failed: %s", resp)
	}
	if gotAPIKey != "raw_custom_c1" {
		t.Fatalf("X-API-Key = %q, want %q", gotAPIKey, "raw_custom_c1")
	}

	// 5. Unlisted credential and system credential must be denied before reaching HTTP server.
	hitsBefore := hits
	for _, forbidden := range []string{"other", "model:default"} {
		resp, ok = def.Handlers["http.request"](ctx, session.Op{
			Type: "http.request",
			URL:  srv.URL,
			Auth: &session.CredentialRef{Service: forbidden},
		})
		if ok || !strings.Contains(resp, "not permitted") {
			t.Fatalf("expected not permitted for %q, got ok=%v resp=%s", forbidden, ok, resp)
		}
	}
	if hits != hitsBefore {
		t.Fatalf("forbidden credentials must not dispatch HTTP requests (hits=%d, want=%d)", hits, hitsBefore)
	}

	// 6. Agent with empty Credentials denies all auth.service requests.
	defEmpty, err := w.buildCellAgentDef(ctx, "c1", "no-creds-bot", config.Agent{
		Model:        "default",
		Memory:       config.MemoryAgentConfig{IsInline: true},
		Capabilities: []string{"net.http"},
	}, "// af-prelude-version: 2\nfunction loop() {}", "")
	if err != nil {
		t.Fatalf("buildCellAgentDef(empty creds): %v", err)
	}
	resp, ok = defEmpty.Handlers["http.request"](ctx, session.Op{
		Type: "http.request",
		URL:  srv.URL,
		Auth: &session.CredentialRef{Service: "stripe"},
	})
	if ok || !strings.Contains(resp, "not permitted") {
		t.Fatalf("expected not permitted with empty agent credentials, got ok=%v resp=%s", ok, resp)
	}
	if hits != hitsBefore {
		t.Fatalf("empty-credentials agent must not dispatch authenticated HTTP requests")
	}
}

func TestWireHandlersHostedModeBlocksOSEnv(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	t.Setenv("SANDCLAVE_HOSTED_ENV_PROBE", "secret_val")

	newWiring := func(mode string) *agentWiring {
		return &agentWiring{
			cfg: &config.Config{
				Runtime: config.Runtime{Mode: mode},
			},
			llmMgr:      llm.NewManager(nil, log),
			toolReg:     tools.NewRegistry(),
			limitEgress: func(h session.OpHandler) session.OpHandler { return h },
			log:         log,
		}
	}

	hostedHandlers := newWiring("hosted").wireHandlers("main", nil, []string{"net.http", "os.env"}, nil, config.BudgetConfig{}, config.NetAgentConfig{}, nil, "agent")
	resp, ok := hostedHandlers["os.env"](context.Background(), session.Op{Type: "os.env", EnvName: "SANDCLAVE_HOSTED_ENV_PROBE"})
	if ok || strings.Contains(resp, "secret_val") || !strings.Contains(resp, "disabled") {
		t.Fatalf("hosted wireHandlers must block os.env, got ok=%v resp=%s", ok, resp)
	}

	selfHostedWithoutCap := newWiring("").wireHandlers("main", nil, []string{"net.http"}, nil, config.BudgetConfig{}, config.NetAgentConfig{}, nil, "agent")
	resp, ok = selfHostedWithoutCap["os.env"](context.Background(), session.Op{Type: "os.env", EnvName: "SANDCLAVE_HOSTED_ENV_PROBE"})
	if ok || strings.Contains(resp, "secret_val") {
		t.Fatalf("self-hosted without os.env capability must block os.env, got ok=%v resp=%s", ok, resp)
	}

	selfHostedHandlers := newWiring("").wireHandlers("main", nil, []string{"net.http", "os.env"}, nil, config.BudgetConfig{}, config.NetAgentConfig{}, nil, "agent")
	resp, ok = selfHostedHandlers["os.env"](context.Background(), session.Op{Type: "os.env", EnvName: "SANDCLAVE_HOSTED_ENV_PROBE"})
	if !ok {
		t.Fatalf("self-hosted wireHandlers with os.env cap should allow os.env, got resp=%s", resp)
	}
	var got string
	if err := json.Unmarshal([]byte(resp), &got); err != nil || got != "secret_val" {
		t.Fatalf("self-hosted os.env = %q (err=%v), want %q", got, err, "secret_val")
	}
}

func TestWireCellAgentEnforcesHostEgress(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	// Unreachable local port acting as mandatory proxy: if cell agent inherits
	// host egress, http.request MUST fail trying to dial that proxy rather than
	// reaching srv directly.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadProxyAddr := ln.Addr().String()
	_ = ln.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("bypassed-proxy"))
	}))
	defer srv.Close()

	allowPriv := true
	cfg := &config.Config{
		Runtime: config.Runtime{
			Mode: "hosted",
			Cells: config.CellsConfig{
				Enabled:      true,
				SharedModels: []string{"gpt-4o-mini"},
			},
		},
		Net: config.NetConfig{
			AllowPrivate: &allowPriv,
			Egress: &config.NetEgressConfig{
				Proxy: "http://" + deadProxyAddr,
			},
		},
	}
	basePol, err := cfg.BaseNetPolicy()
	if err != nil {
		t.Fatal(err)
	}
	aw := &agentWiring{
		cfg:         cfg,
		llmMgr:      llm.NewManager(nil, log),
		toolReg:     tools.NewRegistry(),
		netPolicy:   basePol,
		limitEgress: func(h session.OpHandler) session.OpHandler { return h },
		log:         log,
	}

	// Even if a tampered cell Agent record carries net.egress: direct, buildCellAgentDef fails closed.
	tampered := config.Agent{
		Model:        "gpt-4o-mini",
		Memory:       config.MemoryAgentConfig{IsInline: true},
		Capabilities: []string{"net.http"},
		Net: config.NetAgentConfig{
			IsInline: true,
			Inline: config.NetACLConfig{
				Egress: &config.NetEgressConfig{Mode: "direct"},
			},
		},
	}
	defTampered, err := aw.buildCellAgentDef(context.Background(), "u_cell1", "bot", tampered, "// af-prelude-version: 2\nfunction loop(){}", "")
	if err != nil {
		t.Fatalf("buildCellAgentDef tampered: %v", err)
	}
	if _, ok := defTampered.Handlers["http.request"](context.Background(), session.Op{Type: "http.request", URL: srv.URL}); ok {
		t.Fatal("tampered cell agent with net.egress: direct must fail closed")
	}

	// Normal cell agent inherits host net.egress proxy and cannot reach srv directly.
	normal := config.Agent{
		Model:        "gpt-4o-mini",
		Memory:       config.MemoryAgentConfig{IsInline: true},
		Capabilities: []string{"net.http"},
	}
	defNormal, err := aw.buildCellAgentDef(context.Background(), "u_cell1", "bot2", normal, "// af-prelude-version: 2\nfunction loop(){}", "")
	if err != nil {
		t.Fatalf("buildCellAgentDef normal: %v", err)
	}
	if resp, ok := defNormal.Handlers["http.request"](context.Background(), session.Op{Type: "http.request", URL: srv.URL}); ok || strings.Contains(resp, "bypassed-proxy") {
		t.Fatalf("cell agent must route through host net.egress proxy, got ok=%v resp=%s", ok, resp)
	}
}
