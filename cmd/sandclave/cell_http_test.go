package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

	srvAddr := strings.TrimPrefix(srv.URL, "http://")
	pxAddr, _ := startLocalConnectProxy(t, srvAddr)
	targetURL := "http://mock-api.example/"

	allowPriv := true
	allowRaw := true
	cfg := &config.Config{
		Net: config.NetConfig{
			AllowPrivate: &allowPriv,
			AllowRawIP:   &allowRaw,
			AllowCIDRs:   []string{"127.0.0.1/32"},
			Egress: &config.NetEgressConfig{
				Proxy:    "http://" + pxAddr,
				ProxyDNS: boolPtr(true),
			},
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

	// 0. Direct loopback must remain blocked even though host allows private & 127.0.0.1/32.
	if resp, ok := def.Handlers["http.request"](ctx, session.Op{Type: "http.request", URL: srv.URL}); ok || !strings.Contains(strings.ToLower(resp), "refusing to connect") {
		t.Fatalf("expected ForcePublicOnly loopback block, got ok=%v resp=%s", ok, resp)
	}

	// 1. os.env must be denied in virtual cells.
	resp, ok := def.Handlers["os.env"](ctx, session.Op{Type: "os.env", EnvName: "SANDCLAVE_HOST_SECRET_LEAK"})
	if ok || strings.Contains(resp, "host_master_token_do_not_leak") || !strings.Contains(resp, "disabled") {
		t.Fatalf("expected os.env disabled in cell, got ok=%v resp=%s", ok, resp)
	}

	// 2. http.request injects cell:c1 credential with empty context.
	resp, ok = def.Handlers["http.request"](ctx, session.Op{
		Type: "http.request",
		URL:  targetURL,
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
		URL:  targetURL,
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
		URL:  targetURL,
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
			URL:  targetURL,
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
		URL:  targetURL,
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

func startLocalConnectProxy(t *testing.T, targetAddr string) (addr string, hits *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var count atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				count.Add(1)
				up, derr := net.Dial("tcp", targetAddr)
				if derr != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), &count
}

func TestCellEgressProfilesRouteHTTPAndBYOKSeparately(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	httpOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "http-origin-ok")
	}))
	defer httpOrigin.Close()
	httpOriginAddr := strings.TrimPrefix(httpOrigin.URL, "http://")

	llmOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"id\":\"cmpl-1\",\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n")
	}))
	defer llmOrigin.Close()
	llmOriginAddr := strings.TrimPrefix(llmOrigin.URL, "http://")

	pxA, hitsA := startLocalConnectProxy(t, httpOriginAddr)
	pxB, hitsB := startLocalConnectProxy(t, httpOriginAddr)
	pxLLM_A, llmHitsA := startLocalConnectProxy(t, llmOriginAddr)
	pxLLM_B, llmHitsB := startLocalConnectProxy(t, llmOriginAddr)
	_, _ = pxLLM_A, pxLLM_B

	st, err := cells.Open(filepath.Join(t.TempDir(), "cells.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateCell(ctx, cells.Cell{ID: "cell_a", Plan: "free"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateCell(ctx, cells.Cell{ID: "cell_b", Plan: "pro"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateCell(ctx, cells.Cell{ID: "cell_bad", Plan: "free", EgressProfile: "nonexistent"}); err != nil {
		t.Fatal(err)
	}

	allowPriv := true
	cfg := &config.Config{
		Runtime: config.Runtime{
			Mode: "hosted",
			Cells: config.CellsConfig{
				Enabled:              true,
				SharedModels:         []string{"shared-model"},
				DefaultEgressProfile: "free",
				PlanEgressProfiles:   map[string]string{"pro": "pro"},
			},
		},
		Net: config.NetConfig{
			AllowPrivate: &allowPriv,
		},
		Profiles: config.Profiles{
			Egress: map[string]config.NetEgressConfig{
				"free":     {Proxy: "http://" + pxA, ProxyDNS: boolPtr(true)},
				"pro":      {Proxy: "http://" + pxB, ProxyDNS: boolPtr(true)},
				"llm_free": {Proxy: "http://" + pxLLM_A, ProxyDNS: boolPtr(true)},
				"llm_pro":  {Proxy: "http://" + pxLLM_B, ProxyDNS: boolPtr(true)},
			},
		},
	}

	resolver := newCellEgressResolver(cfg, st, log)
	defer resolver.Close()

	aw := &agentWiring{
		cfg:         cfg,
		cellsStore:  st,
		llmMgr:      llm.NewManager(nil, log),
		toolReg:     tools.NewRegistry(),
		cellEgress:  resolver,
		limitEgress: func(h session.OpHandler) session.OpHandler { return h },
		log:         log,
	}

	agentSpec := config.Agent{
		Model:        "shared-model",
		Memory:       config.MemoryAgentConfig{IsInline: true},
		Capabilities: []string{"net.http"},
	}

	defA, err := aw.buildCellAgentDef(ctx, "cell_a", "bot", agentSpec, "// af-prelude-version: 2\nfunction loop(){}", "")
	if err != nil {
		t.Fatal(err)
	}
	defB, err := aw.buildCellAgentDef(ctx, "cell_b", "bot", agentSpec, "// af-prelude-version: 2\nfunction loop(){}", "")
	if err != nil {
		t.Fatal(err)
	}
	defBad, err := aw.buildCellAgentDef(ctx, "cell_bad", "bot", agentSpec, "// af-prelude-version: 2\nfunction loop(){}", "")
	if err != nil {
		t.Fatal(err)
	}

	httpTargetURL := "http://mock-http.example/"
	if _, ok := defA.Handlers["http.request"](ctx, session.Op{Type: "http.request", URL: httpTargetURL}); !ok {
		t.Fatal("cell_a http.request failed")
	}
	if hitsA.Load() != 1 || hitsB.Load() != 0 {
		t.Fatalf("cell_a routed wrong: hitsA=%d hitsB=%d", hitsA.Load(), hitsB.Load())
	}

	if _, ok := defB.Handlers["http.request"](ctx, session.Op{Type: "http.request", URL: httpTargetURL}); !ok {
		t.Fatal("cell_b http.request failed")
	}
	if hitsA.Load() != 1 || hitsB.Load() != 1 {
		t.Fatalf("cell_b routed wrong: hitsA=%d hitsB=%d", hitsA.Load(), hitsB.Load())
	}

	if _, ok := defBad.Handlers["http.request"](ctx, session.Op{Type: "http.request", URL: httpTargetURL}); ok {
		t.Fatal("cell_bad with unknown egress_profile must fail closed")
	}

	// Verify BYOK models route via per-cell guardedHTTPClientResolver (switching cell_a -> llm_free, cell_b -> llm_pro).
	if _, err := st.PatchCell(ctx, cells.Cell{ID: "cell_a", DailyMicroUSDCap: -1, DailyTokensCap: -1, MaxMemoryBytes: -1, MaxTaskMemoryBytes: -1, MaxStorageBytes: -1, DailyBandwidthBytesCap: -1, DailyCPUTimeMSCap: -1, DailyMemoryMBMinCap: -1, EgressProfile: "llm_free"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PatchCell(ctx, cells.Cell{ID: "cell_b", DailyMicroUSDCap: -1, DailyTokensCap: -1, MaxMemoryBytes: -1, MaxTaskMemoryBytes: -1, MaxStorageBytes: -1, DailyBandwidthBytesCap: -1, DailyCPUTimeMSCap: -1, DailyMemoryMBMinCap: -1, EgressProfile: "llm_pro"}); err != nil {
		t.Fatal(err)
	}
	resolver.Invalidate("cell_a")
	resolver.Invalidate("cell_b")

	mgr := llm.NewManager(nil, log)
	mgr.SetGuardedHTTPClientResolver(func(rctx context.Context, modelName string) *http.Client {
		cid, _, ok := cells.ParseQualified(modelName)
		if !ok {
			return nil
		}
		return resolver.HTTPClientForCell(rctx, cid, 5*time.Second)
	})
	mgr.Upsert("cell:cell_a/byok", config.Model{Provider: "openai", Model: "gpt-4o-mini", BaseURL: "http://mock-llm.example/v1", APIKey: "k1"})
	mgr.Upsert("cell:cell_b/byok", config.Model{Provider: "openai", Model: "gpt-4o-mini", BaseURL: "http://mock-llm.example/v1", APIKey: "k2"})

	if _, err := mgr.Chat(ctx, "cell:cell_a/byok", []llm.Message{{Role: "user", Content: "hi"}}, llm.Opts{}); err != nil {
		t.Fatalf("cell_a BYOK chat failed: %v", err)
	}
	if _, err := mgr.Chat(ctx, "cell:cell_b/byok", []llm.Message{{Role: "user", Content: "hi"}}, llm.Opts{}); err != nil {
		t.Fatalf("cell_b BYOK chat failed: %v", err)
	}
	if llmHitsA.Load() != 1 || llmHitsB.Load() != 1 {
		t.Fatalf("BYOK per-cell proxy counts wrong: llmHitsA=%d llmHitsB=%d", llmHitsA.Load(), llmHitsB.Load())
	}
}

func boolPtr(b bool) *bool { return &b }
