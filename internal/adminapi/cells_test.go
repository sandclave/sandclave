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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/pool"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/core/supervisor"
	"github.com/sandclave/sandclave/internal/core/workerqueue"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
	"github.com/sandclave/sandclave/internal/drivers/llm"
	"github.com/sandclave/sandclave/internal/drivers/telegram"
)

func TestVirtualCellsEndToEndIsolationAndSecurity(t *testing.T) {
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

	rtStore, err := runtime.OpenSQLite(filepath.Join(tmp, "runtime.db"))
	if err != nil {
		t.Fatalf("runtime.OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = rtStore.Close() })

	llmMgr := llm.NewManager(map[string]config.Model{
		"default": {Provider: "openai", Model: "platform-default", APIKey: "host-secret-key"},
	}, log)
	llmMgr.SetModelLoader(func(lctx context.Context, modelName string) (config.Model, bool, error) {
		cid, mname, ok := cells.ParseQualified(modelName)
		if !ok {
			return config.Model{}, false, nil
		}
		rec, err := cellStore.GetModel(lctx, cid, mname)
		if err != nil {
			return config.Model{}, false, nil
		}
		var mc config.Model
		_ = cells.DecodeJSONConfig(rec.ConfigJSON, &mc)
		if sec, found, gerr := credStore.Get(lctx, cells.SystemCredBucket(cid), rec.SecretService); gerr == nil && found {
			mc.APIKey = sec.Value
		}
		return mc, true, nil
	})

	gw := gateway.NewRegistry(log)
	sup := supervisor.New(map[string]*supervisor.AgentDef{}, gw, pool.New(1), nil, log)
	sup.Start(ctx)

	tr := &testRouter{}
	broker := studio.NewBroker(tr, rtStore, studio.Config{}, log)
	tr.onDeliver = func(agent, key string, msg session.Message) {
		sk := agent + "|" + key
		broker.Trace(session.TraceEvent{SessionID: sk, Kind: "turn.start", Turn: msg.ID})
		_ = broker.Deliver(msg.ReplyTo, "cell-reply: "+msg.Text, nil)
		broker.Trace(session.TraceEvent{SessionID: sk, Kind: "turn.end", Turn: msg.ID})
	}
	gw.Register(broker)

	var inboundFromTG []router.Inbound
	httpSrv := httpd.New(":0", log)
	managedTG := telegram.NewManaged("/webhook/tg/", cellStore, credStore, routerSinkFunc(func(in router.Inbound) {
		inboundFromTG = append(inboundFromTG, in)
	}), httpSrv, nil, nil, "https://api.example.com", log)
	gw.RegisterPrefix("tgm:", managedTG)

	registeredWebhooks := map[string]string{}
	ui := New(Deps{
		Cfg:       &config.Config{Models: map[string]config.Model{"default": {Provider: "openai", Model: "platform-default"}}},
		Models:    llmMgr,
		Creds:     credStore,
		Agents:    sup,
		Studio:    broker,
		Workspace: studio.NewWorkspace(tmp, "", "", &config.Config{}, log),
		Channels:  studio.NewChannels(&config.Config{}, "", "", nil, log),
		Safety:    studio.NewSafety(&config.Config{}, "", "", log),
		Memory:    studio.NewMemory(&config.Config{}, "", "", log),
		Plugins:   studio.NewPlugins(&config.Config{}, "", "", studio.PluginHooks{}, log),
		Journal:   rtStore,
		Users:     UserDeps{Store: rtStore, Journal: rtStore},
		StudioCatalog: func() studio.Catalog {
			return studio.NewCatalog([]string{"default"}, []string{"mcp:docs/search", "http:public"}, []string{"default", "none"}, []string{"conversational"}, nil, config.DefaultCapabilities)
		},
		Cells:     cellStore,
		CellsCfg:  config.CellsConfig{Enabled: true, SharedModels: []string{"default"}},
		PublicURL: "https://api.example.com",
		BuildCellAgent: func(_ context.Context, cellID, name string, a config.Agent, loopSrc, _ string) (*supervisor.AgentDef, error) {
			return &supervisor.AgentDef{
				Info:         &session.Info{Name: cells.Qualify(cellID, name), Model: a.Model},
				LoopSrc:      loopSrc,
				Handlers:     map[string]session.OpHandler{},
				Capabilities: map[string]bool{"llm.chat": true},
			}, nil
		},
		OnCellChannelMutated: func(_ context.Context, cid, chID string) {
			managedTG.Invalidate(cid, chID)
		},
		OnCellDeleted: func(_ context.Context, cid string) {
			managedTG.Invalidate(cid, "")
		},
		TestTelegramToken: func(_ context.Context, token, _ string) (telegram.BotInfo, error) {
			return telegram.BotInfo{BotID: 999, Username: "test_cell_bot", CanReadAllGroupMessages: true}, nil
		},
		RegisterTelegramWebhook: func(_ context.Context, token, hookURL, secretToken string) error {
			registeredWebhooks[token] = hookURL + "|" + secretToken
			return nil
		},
		DeleteTelegramWebhook: func(_ context.Context, token string) error {
			delete(registeredWebhooks, token)
			return nil
		},
		Snapshot: func() ([]supervisor.SessionStatus, int, int) { return sup.Snapshot() },
	})

	admin := metrics.NewAdminServer("", "root-secret", metrics.NewRegistry(), log)
	admin.SetCellAuth(func(actx context.Context, raw string) (string, bool, bool) {
		v, verr := cellStore.VerifyToken(actx, raw)
		if verr != nil {
			return "", false, false
		}
		return v.CellID, v.Suspended, v.Valid
	})
	admin.Mount("/admin/api/", ui.API(), true)
	h := admin.Handler()

	do := func(method, path, token string, body any) *httptest.ResponseRecorder {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, r)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Root creates Cell A and Cell B.
	recA := do(http.MethodPost, "/admin/api/cells", "root-secret", map[string]any{"id": "cell-a", "owner_user_id": "u1"})
	if recA.Code != http.StatusCreated {
		t.Fatalf("create cell-a got %d: %s", recA.Code, recA.Body.String())
	}
	var outA struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(recA.Body.Bytes(), &outA)
	tokA := outA.Token

	recB := do(http.MethodPost, "/admin/api/cells", "root-secret", map[string]any{"id": "cell-b", "owner_user_id": "u2"})
	if recB.Code != http.StatusCreated {
		t.Fatalf("create cell-b got %d: %s", recB.Code, recB.Body.String())
	}
	var outB struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(recB.Body.Bytes(), &outB)
	tokB := outB.Token

	// 2. Host-only endpoints return 403 for cell tokens.
	for _, hostEP := range []struct{ m, p string }{
		{http.MethodGet, "/admin/api/config"},
		{http.MethodGet, "/admin/api/logs"},
		{http.MethodGet, "/admin/api/workers"},
		{http.MethodGet, "/admin/api/users"},
		{http.MethodGet, "/admin/api/cells"},
		{http.MethodGet, "/metrics"},
		{http.MethodGet, "/admin/sessions"},
		{http.MethodPost, "/admin/api/studio/memory/backends"},
		{http.MethodPut, "/admin/api/studio/plugins/builtins/recency"},
	} {
		res := do(hostEP.m, hostEP.p, tokA, nil)
		if res.Code != http.StatusForbidden {
			t.Fatalf("cell token on %s %s got %d, want 403 (%s)", hostEP.m, hostEP.p, res.Code, res.Body.String())
		}
	}

	// 3. Verify /admin/api/state in virtual cell mode + mcp tool stripping in catalog.
	stRes := do(http.MethodGet, "/admin/api/state", tokA, nil)
	if stRes.Code != http.StatusOK || !strings.Contains(stRes.Body.String(), `"mode":"virtual"`) {
		t.Fatalf("state got %d: %s", stRes.Code, stRes.Body.String())
	}
	if strings.Contains(stRes.Body.String(), `"administration"`) {
		t.Fatal("cell state exposed host administration settings")
	}
	catRes := do(http.MethodGet, "/admin/api/studio/catalog", tokA, nil)
	if strings.Contains(catRes.Body.String(), "mcp:docs/search") {
		t.Fatalf("cell catalog exposed host mcp tool: %s", catRes.Body.String())
	}

	// 4. Reject ${ENV_VAR} across cell models, agents, and channels.
	envModel := do(http.MethodPut, "/admin/api/models/bad", tokA, map[string]any{
		"provider": "openai", "model": "gpt-4o", "api_key": "${DATABASE_URL}",
	})
	if envModel.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for env var in model api_key, got %d", envModel.Code)
	}
	envChan := do(http.MethodPost, "/admin/api/studio/channels", tokA, map[string]any{
		"channel": map[string]any{"name": "tg1", "type": "telegram", "agent": "bot1", "token": "${ADMIN_TOKEN}"},
	})
	if envChan.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for env var in channel token, got %d", envChan.Code)
	}

	// 5. SSRF protection via netguard when testing a private/loopback cell model.
	ssrfPut := do(http.MethodPut, "/admin/api/models/ssrf", tokA, map[string]any{
		"provider": "openai", "model": "gpt-4o", "api_key": "sk-cell", "base_url": "http://127.0.0.1:9999/v1", "retry": 0, "timeout": "2s",
	})
	if ssrfPut.Code != http.StatusOK {
		t.Fatalf("put ssrf model got %d: %s", ssrfPut.Code, ssrfPut.Body.String())
	}
	ssrfTest := do(http.MethodPost, "/admin/api/models/ssrf/test", tokA, nil)
	if ssrfTest.Code != http.StatusOK || !strings.Contains(strings.ToLower(ssrfTest.Body.String()), "refusing to connect") {
		t.Fatalf("expected netguard refusal, got %d: %s", ssrfTest.Code, ssrfTest.Body.String())
	}

	// 6. Cross-cell isolation across agents, models, credentials, safety, memory, plugins, channels.
	loopTS := "// af-prelude-version: 2\nfunction loop(): void { session.reply('hi'); }\n"
	putAg := do(http.MethodPut, "/admin/api/studio/agents/bot1", tokA, map[string]any{
		"name":       "bot1",
		"agent_yaml": "model: default\nloop: ./bot1.ts\n",
		"loop":       loopTS,
		"persist":    true,
	})
	if putAg.Code != http.StatusOK {
		t.Fatalf("put cell agent got %d: %s", putAg.Code, putAg.Body.String())
	}
	importBody := map[string]any{"name": "bot1", "agent_yaml": "model: default\nloop: ./bot1.ts\n", "loop": loopTS, "persist": true}
	for _, tc := range []struct {
		token, name string
		want        int
	}{
		{tokA, "bot1", http.StatusConflict},
		{tokA, "copy", http.StatusOK},
		{tokA, "copy", http.StatusConflict},
		{"root-secret", "host-copy", http.StatusForbidden},
	} {
		importBody["name"] = tc.name
		if res := do(http.MethodPost, "/admin/api/studio/agents", tc.token, importBody); res.Code != tc.want {
			t.Fatalf("create-only import %s returned %d: %s", tc.name, res.Code, res.Body.String())
		}
	}
	putCred := do(http.MethodPost, "/admin/api/credentials", tokA, map[string]any{
		"service": "my-api", "kind": "api_key", "secret": "cell-a-secret",
	})
	if putCred.Code != http.StatusOK {
		t.Fatalf("put cell cred got %d: %s", putCred.Code, putCred.Body.String())
	}
	putSafe := do(http.MethodPost, "/admin/api/studio/safety/profiles", tokA, map[string]any{
		"profile": map[string]any{"name": "cell-a-strict-safety", "filters": []string{"source-attribution"}},
	})
	if putSafe.Code != http.StatusOK {
		t.Fatalf("put cell safety got %d: %s", putSafe.Code, putSafe.Body.String())
	}
	putMem := do(http.MethodPost, "/admin/api/studio/memory/profiles", tokA, map[string]any{
		"profile": map[string]any{
			"name":   "mem1",
			"stores": []map[string]any{{"name": "facts", "backend": "main_db", "table": "facts"}},
		},
	})
	if putMem.Code != http.StatusOK {
		t.Fatalf("put cell memory got %d: %s", putMem.Code, putMem.Body.String())
	}
	putPkg := do(http.MethodPost, "/admin/api/studio/plugins/packages", tokA, map[string]any{
		"name": "pkg1", "source": "// af-prelude-version: 2\nexport const x = 1\n",
	})
	if putPkg.Code != http.StatusOK {
		t.Fatalf("put cell plugin got %d: %s", putPkg.Code, putPkg.Body.String())
	}
	putCh := do(http.MethodPost, "/admin/api/studio/channels", tokA, map[string]any{
		"channel": map[string]any{
			"name": "tg-main", "type": "telegram", "agent": "bot1", "token": "111:CELL_A_BOT",
		},
	})
	if putCh.Code != http.StatusOK {
		t.Fatalf("create cell channel got %d: %s", putCh.Code, putCh.Body.String())
	}
	if _, ok := registeredWebhooks["111:CELL_A_BOT"]; !ok {
		t.Fatal("expected setWebhook to register Cell A bot")
	}

	// Cell B must see zero of Cell A's resources.
	for _, listPath := range []string{
		"/admin/api/studio/agents",
		"/admin/api/credentials",
		"/admin/api/studio/channels",
		"/admin/api/studio/safety",
		"/admin/api/studio/memory",
		"/admin/api/studio/plugins",
	} {
		bRes := do(http.MethodGet, listPath, tokB, nil)
		bStr := bRes.Body.String()
		for _, secretName := range []string{"bot1", "my-api", "tg-main", "cell-a-strict-safety", "mem1", "pkg1", "ssrf"} {
			if strings.Contains(bStr, secretName) {
				t.Fatalf("Cell B saw Cell A resource %q on %s: %s", secretName, listPath, bStr)
			}
		}
	}
	if bAg := do(http.MethodGet, "/admin/api/studio/agents/bot1", tokB, nil); bAg.Code != http.StatusNotFound {
		t.Fatalf("Cell B direct agent get got %d, want 404", bAg.Code)
	}

	// 7. Playground chat + Events + Session trace isolation.
	chatRes := do(http.MethodPost, "/admin/api/studio/chat", tokA, map[string]any{
		"agent": "bot1", "thread": "th-1", "text": "hello cell", "stream": false,
	})
	if chatRes.Code != http.StatusOK || !strings.Contains(chatRes.Body.String(), "cell-reply: hello cell") {
		t.Fatalf("cell chat got %d: %s", chatRes.Code, chatRes.Body.String())
	}
	evA := do(http.MethodGet, "/admin/api/studio/events", tokA, nil)
	if !strings.Contains(evA.Body.String(), "hello cell") {
		t.Fatalf("expected cell-a events to include turn, got %s", evA.Body.String())
	}
	var cellEvResp struct {
		OK     bool              `json:"ok"`
		Events []studioEventView `json:"events"`
	}
	if err := json.Unmarshal(evA.Body.Bytes(), &cellEvResp); err != nil {
		t.Fatal(err)
	}
	var turnID string
	for _, ev := range cellEvResp.Events {
		if ev.Direction == "in" && ev.Text == "hello cell" {
			turnID = ev.ID
			if !strings.HasPrefix(ev.SessionID, "cell:cell-a/bot1|studio:th-1") || !ev.HasTrace {
				t.Fatalf("cell-a inbound event = %+v, want session_id=cell:cell-a/bot1|studio:th-1 and has_trace=true", ev)
			}
		}
	}
	if turnID == "" {
		t.Fatalf("missing inbound event for hello cell in %+v", cellEvResp.Events)
	}
	// Trace an unrelated second turn in the same cell session and verify ?turn= scopes to turnID.
	broker.Trace(session.TraceEvent{SessionID: "cell:cell-a/bot1|studio:th-1", Agent: "cell:cell-a/bot1", Turn: "other-turn", Kind: "turn.start"})
	broker.Trace(session.TraceEvent{SessionID: "cell:cell-a/bot1|studio:th-1", Agent: "cell:cell-a/bot1", Turn: "other-turn", Kind: "turn.end"})
	trA := do(http.MethodGet, "/admin/api/studio/session-trace?session=cell:cell-a/bot1|studio:th-1&turn="+turnID, tokA, nil)
	if trA.Code != http.StatusOK {
		t.Fatalf("Cell A turn trace got %d: %s", trA.Code, trA.Body.String())
	}
	var cellTrResp struct {
		OK     bool                 `json:"ok"`
		Turn   string               `json:"turn"`
		Events []session.TraceEvent `json:"events"`
	}
	if err := json.Unmarshal(trA.Body.Bytes(), &cellTrResp); err != nil {
		t.Fatal(err)
	}
	if cellTrResp.Turn != turnID || len(cellTrResp.Events) == 0 {
		t.Fatalf("Cell A turn trace = %+v", cellTrResp)
	}
	for _, ev := range cellTrResp.Events {
		if ev.Turn != turnID {
			t.Fatalf("Cell A turn trace leaked other turn event: %+v", ev)
		}
	}
	evB := do(http.MethodGet, "/admin/api/studio/events", tokB, nil)
	if strings.Contains(evB.Body.String(), "hello cell") {
		t.Fatalf("Cell B saw Cell A journal event: %s", evB.Body.String())
	}
	trB := do(http.MethodGet, "/admin/api/studio/session-trace?session=cell:cell-a/bot1|studio:th-1", tokB, nil)
	if trB.Code != http.StatusForbidden {
		t.Fatalf("Cell B session-trace access got %d, want 403", trB.Code)
	}

	// 8. Managed webhook routing + Cell suspension enforcement.
	recs, _ := cellStore.ListChannels(ctx, "cell-a")
	whSec, _, _ := credStore.Get(ctx, cells.SystemCredBucket("cell-a"), recs[0].WebhookSecretService)
	whBody := `{"update_id":10,"message":{"message_id":2,"text":"tg msg","from":{"id":5,"username":"bob","first_name":"Bob"},"chat":{"id":5,"type":"private"}}}`

	whBad := httptest.NewRequest(http.MethodPost, "/webhook/tg/"+recs[0].WebhookPathKey, strings.NewReader(whBody))
	whBad.Header.Set("X-Telegram-Bot-Api-Secret-Token", "wrong")
	whBadRec := httptest.NewRecorder()
	httpSrv.Handler().ServeHTTP(whBadRec, whBad)
	if whBadRec.Code != http.StatusForbidden {
		t.Fatalf("wrong webhook secret got %d, want 403", whBadRec.Code)
	}

	whOK := httptest.NewRequest(http.MethodPost, "/webhook/tg/"+recs[0].WebhookPathKey, strings.NewReader(whBody))
	whOK.Header.Set("X-Telegram-Bot-Api-Secret-Token", whSec.Value)
	whOKRec := httptest.NewRecorder()
	httpSrv.Handler().ServeHTTP(whOKRec, whOK)
	if whOKRec.Code != http.StatusOK || len(inboundFromTG) != 1 || inboundFromTG[0].Agent != "cell:cell-a/bot1" {
		t.Fatalf("valid webhook failed: code=%d msgs=%+v", whOKRec.Code, inboundFromTG)
	}

	// Suspend cell-a -> API returns 403 and webhook returns 503.
	suspRes := do(http.MethodPut, "/admin/api/cells/cell-a", "root-secret", map[string]any{"status": "suspended"})
	if suspRes.Code != http.StatusOK {
		t.Fatalf("suspend cell-a got %d: %s", suspRes.Code, suspRes.Body.String())
	}
	managedTG.Invalidate("cell-a", "")

	tokAfterSusp := do(http.MethodGet, "/admin/api/state", tokA, nil)
	if tokAfterSusp.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for suspended cell token, got %d: %s", tokAfterSusp.Code, tokAfterSusp.Body.String())
	}
	whSusp := httptest.NewRequest(http.MethodPost, "/webhook/tg/"+recs[0].WebhookPathKey, strings.NewReader(whBody))
	whSusp.Header.Set("X-Telegram-Bot-Api-Secret-Token", whSec.Value)
	whSuspRec := httptest.NewRecorder()
	httpSrv.Handler().ServeHTTP(whSuspRec, whSusp)
	if whSuspRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for suspended cell webhook, got %d", whSuspRec.Code)
	}
}

type routerSinkFunc func(router.Inbound)

func (f routerSinkFunc) Submit(in router.Inbound) { f(in) }

func TestCellSupportsBothBYOAndManagedTelegramBots(t *testing.T) {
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

	httpSrv := httpd.New(":0", log)
	managedTG := telegram.NewManaged("/webhook/tg/", cellStore, credStore, routerSinkFunc(func(router.Inbound) {}), httpSrv, nil, nil, "https://edge.example.com", log)

	const mgrToken = "mgr-test-token"
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bot" + mgrToken + "/getMe":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": map[string]any{"id": 9001, "username": "af_mgr_bot", "can_manage_bots": true},
			})
		case "/bot" + mgrToken + "/getManagedBotToken":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": "managed-tok-1"})
		case "/bot" + mgrToken + "/replaceManagedBotToken":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": "managed-tok-2"})
		case "/bot" + mgrToken + "/sendMessage":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{"message_id": 1}})
		default:
			if strings.HasSuffix(r.URL.Path, "/setWebhook") {
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
				return
			}
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(apiSrv.Close)
	managedTG.SetAPIBase(apiSrv.URL)
	managedTG.SetHTTPClient(apiSrv.Client())

	tgMgr := telegram.NewManager(telegram.ManagerOptions{
		Token:         mgrToken,
		Mode:          "webhook",
		WebhookPath:   "/webhook/tg-manager/",
		WebhookSecret: "mgr-secret",
		PublicURL:     "https://edge.example.com",
		WebhookPrefix: "/webhook/tg/",
		APIBase:       apiSrv.URL,
	}, cellStore, credStore, managedTG, httpSrv, log)
	if err := tgMgr.Start(ctx); err != nil {
		t.Fatalf("tgMgr.Start: %v", err)
	}

	ui := New(Deps{
		Creds:           credStore,
		Cells:           cellStore,
		CellsCfg:        config.CellsConfig{Enabled: true, SharedModels: []string{"default"}},
		PublicURL:       "https://edge.example.com",
		TelegramManager: tgMgr,
		TestTelegramToken: func(_ context.Context, tok, _ string) (telegram.BotInfo, error) {
			return telegram.BotInfo{BotID: 111001, Username: "byo_bot"}, nil
		},
		RegisterTelegramWebhook: func(context.Context, string, string, string) error { return nil },
		DeleteTelegramWebhook:   func(context.Context, string) error { return nil },
	})
	authMW := metrics.NewAdminServer("", "root-secret", metrics.NewRegistry(), log)
	authMW.SetCellAuth(func(actx context.Context, rawToken string) (string, bool, bool) {
		v, verr := cellStore.VerifyToken(actx, rawToken)
		if verr != nil {
			return "", false, false
		}
		return v.CellID, v.Suspended, v.Valid
	})
	authMW.Mount("/admin/api/", ui.API(), true)
	handler := authMW.Handler()

	do := func(method, path, token string, body any) *httptest.ResponseRecorder {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, r)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Create Cell A with seed_starter_agent=true, plus Cell B.
	cARes := do(http.MethodPost, "/admin/api/cells", "root-secret", map[string]any{
		"id":                 "cell-a",
		"seed_starter_agent": true,
	})
	if cARes.Code != http.StatusCreated {
		t.Fatalf("create cell-a got %d: %s", cARes.Code, cARes.Body.String())
	}
	var cAParsed struct {
		Token       string `json:"token"`
		SeededAgent string `json:"seeded_agent"`
	}
	_ = json.Unmarshal(cARes.Body.Bytes(), &cAParsed)
	if cAParsed.Token == "" || cAParsed.SeededAgent != "assistant" {
		t.Fatalf("expected token + seeded assistant agent, got %+v", cAParsed)
	}
	tokA := cAParsed.Token

	cBRes := do(http.MethodPost, "/admin/api/cells", "root-secret", map[string]any{"id": "cell-b"})
	var cBParsed struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(cBRes.Body.Bytes(), &cBParsed)
	tokB := cBParsed.Token

	// Verify GET /admin/api/state advertises telegram_managed.
	stRes := do(http.MethodGet, "/admin/api/state", tokA, nil)
	if stRes.Code != http.StatusOK || !strings.Contains(stRes.Body.String(), "af_mgr_bot") {
		t.Fatalf("expected manager bot username in state, got %d: %s", stRes.Code, stRes.Body.String())
	}

	// 1. Add a normal BYO Telegram bot in cell-a.
	byoRes := do(http.MethodPost, "/admin/api/studio/channels", tokA, map[string]any{
		"channel": map[string]any{
			"name":  "my-byo-tg",
			"type":  "telegram",
			"agent": "assistant",
			"mode":  "webhook",
			"token": "111:byo-secret",
		},
	})
	if byoRes.Code != http.StatusOK {
		t.Fatalf("create BYO channel failed: %d %s", byoRes.Code, byoRes.Body.String())
	}

	// 2. Init a Managed Bot onboarding claim in cell-a.
	initRes := do(http.MethodPost, "/admin/api/studio/channels/telegram/managed/init", tokA, map[string]any{
		"name":               "my-managed-tg",
		"agent":              "assistant",
		"suggested_username": "cell_a_bot",
	})
	if initRes.Code != http.StatusOK {
		t.Fatalf("managed init got %d: %s", initRes.Code, initRes.Body.String())
	}
	var initParsed struct {
		ClaimID  string `json:"claim_id"`
		DeepLink string `json:"deep_link"`
		Flow     string `json:"flow"`
	}
	_ = json.Unmarshal(initRes.Body.Bytes(), &initParsed)
	if initParsed.ClaimID == "" || !strings.Contains(initParsed.DeepLink, "newbot_"+initParsed.ClaimID) {
		t.Fatalf("unexpected managed init payload: %+v", initParsed)
	}

	// Cross-cell claim access is rejected (404).
	if crossClaim := do(http.MethodGet, "/admin/api/studio/channels/telegram/managed/claims/"+initParsed.ClaimID, tokB, nil); crossClaim.Code != http.StatusNotFound {
		t.Fatalf("Cell B claim lookup got %d, want 404", crossClaim.Code)
	}

	// Simulate /start + ManagedBotUpdated webhooks hitting Sandclave's HTTP mux.
	postMgr := func(payload map[string]any) {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/webhook/tg-manager/", bytes.NewReader(b))
		req.Header.Set("X-Telegram-Bot-Api-Secret-Token", "mgr-secret")
		rec := httptest.NewRecorder()
		httpSrv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("mgr webhook got %d: %s", rec.Code, rec.Body.String())
		}
	}
	postMgr(map[string]any{
		"update_id": 1,
		"message": map[string]any{
			"message_id": 1,
			"text":       "/start newbot_" + initParsed.ClaimID,
			"from":       map[string]any{"id": 6001, "username": "alice"},
			"chat":       map[string]any{"id": 6001, "type": "private"},
		},
	})
	postMgr(map[string]any{
		"update_id": 2,
		"managed_bot": map[string]any{
			"user": map[string]any{"id": 6001, "username": "alice"},
			"bot":  map[string]any{"id": 222002, "is_bot": true, "username": "cell_a_bot", "first_name": "Cell A Bot"},
		},
	})

	// Claim is now ready and Studio lists both BYO + Managed bots together!
	claimRes := do(http.MethodGet, "/admin/api/studio/channels/telegram/managed/claims/"+initParsed.ClaimID, tokA, nil)
	if claimRes.Code != http.StatusOK || !strings.Contains(claimRes.Body.String(), `"status":"ready"`) {
		t.Fatalf("expected ready claim, got %d: %s", claimRes.Code, claimRes.Body.String())
	}

	chListRes := do(http.MethodGet, "/admin/api/studio/channels", tokA, nil)
	var listParsed struct {
		Channels []studio.ChannelView `json:"channels"`
	}
	_ = json.Unmarshal(chListRes.Body.Bytes(), &listParsed)
	if len(listParsed.Channels) != 2 {
		t.Fatalf("expected 2 channels (1 byo + 1 managed), got %d: %+v", len(listParsed.Channels), listParsed.Channels)
	}
	var managedIdx = -1
	var seenBYO, seenManaged bool
	for i, ch := range listParsed.Channels {
		switch ch.Source {
		case cells.ChannelSourceBYO:
			seenBYO = true
		case cells.ChannelSourceManaged:
			seenManaged = true
			managedIdx = i
		}
	}
	if !seenBYO || !seenManaged || managedIdx < 0 {
		t.Fatalf("expected both byo and managed sources, got %+v", listParsed.Channels)
	}

	// Rotate token on managed channel succeeds; fails on BYO channel.
	rotOK := do(http.MethodPost, "/admin/api/studio/channels/"+strconv.Itoa(managedIdx)+"/rotate-token", tokA, nil)
	if rotOK.Code != http.StatusOK {
		t.Fatalf("rotate managed token failed: %d %s", rotOK.Code, rotOK.Body.String())
	}

	// Host control-plane endpoint can also provision a managed bot directly (multi-cluster mode).
	hostProv := do(http.MethodPost, "/admin/api/cells/cell-a/channels/telegram/managed", "root-secret", map[string]any{
		"name":         "cp-pushed-bot",
		"agent":        "assistant",
		"bot_id":       333003,
		"bot_username": "cp_pushed_bot",
		"token":        "direct-cp-token",
		"api_base":     apiSrv.URL,
	})
	if hostProv.Code != http.StatusCreated {
		t.Fatalf("host managed provision got %d: %s", hostProv.Code, hostProv.Body.String())
	}
}

func TestCellWorkerLabelsAndSharedShellCatalog(t *testing.T) {
	st, err := cells.Open("sqlite://" + filepath.Join(t.TempDir(), "cells-api-labels.db"))
	if err != nil {
		t.Fatalf("cells.Open: %v", err)
	}
	defer st.Close()

	cfg := &config.Config{
		Environments: map[string]config.Environment{
			"py": {Image: "python@sha256:0000000000000000000000000000000000000000000000000000000000000000"},
		},
		Profiles: config.Profiles{
			Shell: map[string]config.ShellProfile{
				"sandbox": {Provider: "sandbox", Environment: "py"},
				"private": {Provider: "sandbox", Environment: "py"},
			},
		},
		Runtime: config.Runtime{
			Sandbox: config.SandboxConfig{Provider: "remote"},
			Cells: config.CellsConfig{
				Enabled:             true,
				SharedModels:        []string{"default"},
				SharedShellProfiles: []string{"sandbox"},
			},
		},
	}

	ui := New(Deps{
		Cfg:           cfg,
		Cells:         st,
		CellsCfg:      cfg.Runtime.Cells,
		StudioCatalog: func() studio.Catalog { return studio.NewCatalog([]string{"default"}, nil, nil, nil, nil, nil) },
	})
	authMW := metrics.NewAdminServer("", "root-secret", metrics.NewRegistry(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	authMW.SetCellAuth(func(actx context.Context, rawToken string) (string, bool, bool) {
		v, verr := st.VerifyToken(actx, rawToken)
		if verr != nil {
			return "", false, false
		}
		return v.CellID, v.Suspended, v.Valid
	})
	authMW.Mount("/admin/api/", ui.API(), true)
	h := authMW.Handler()

	do := func(method, path, token string, body any) *httptest.ResponseRecorder {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, r)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Create cell with worker_labels.
	cr := do(http.MethodPost, "/admin/api/cells", "root-secret", map[string]any{
		"id":            "cell-w",
		"plan":          "pro",
		"worker_labels": []string{"tier:high"},
	})
	if cr.Code != http.StatusCreated {
		t.Fatalf("create got %d: %s", cr.Code, cr.Body.String())
	}
	var crBody struct {
		Token string     `json:"token"`
		Cell  cells.Cell `json:"cell"`
	}
	_ = json.Unmarshal(cr.Body.Bytes(), &crBody)
	if len(crBody.Cell.WorkerLabels) != 1 || crBody.Cell.WorkerLabels[0] != "tier:high" {
		t.Fatalf("expected worker_labels=[tier:high], got %+v", crBody.Cell)
	}

	// PUT omitting worker_labels preserves them.
	updKeep := do(http.MethodPut, "/admin/api/cells/cell-w", "root-secret", map[string]any{
		"plan": "ultra",
	})
	if updKeep.Code != http.StatusOK {
		t.Fatalf("patch keep got %d: %s", updKeep.Code, updKeep.Body.String())
	}
	var keepBody struct {
		Cell cells.Cell `json:"cell"`
	}
	_ = json.Unmarshal(updKeep.Body.Bytes(), &keepBody)
	if keepBody.Cell.Plan != "ultra" || len(keepBody.Cell.WorkerLabels) != 1 || keepBody.Cell.WorkerLabels[0] != "tier:high" {
		t.Fatalf("expected preserved worker_labels on omitted patch, got %+v", keepBody.Cell)
	}

	// PUT with empty [] clears worker_labels.
	updClear := do(http.MethodPut, "/admin/api/cells/cell-w", "root-secret", map[string]any{
		"worker_labels": []string{},
	})
	if updClear.Code != http.StatusOK {
		t.Fatalf("patch clear got %d: %s", updClear.Code, updClear.Body.String())
	}
	var clearBody struct {
		Cell cells.Cell `json:"cell"`
	}
	_ = json.Unmarshal(updClear.Body.Bytes(), &clearBody)
	if len(clearBody.Cell.WorkerLabels) != 0 {
		t.Fatalf("expected cleared worker_labels, got %+v", clearBody.Cell)
	}

	// Cell catalog exposes shell.exec and shared shell_profiles.
	catRes := do(http.MethodGet, "/admin/api/studio/catalog", crBody.Token, nil)
	if catRes.Code != http.StatusOK {
		t.Fatalf("catalog got %d: %s", catRes.Code, catRes.Body.String())
	}
	if !strings.Contains(catRes.Body.String(), `"shell.exec"`) || !strings.Contains(catRes.Body.String(), `"sandbox"`) {
		t.Fatalf("expected shell.exec and sandbox in cell catalog: %s", catRes.Body.String())
	}

	// Cell agent can bind shared shell profile "sandbox" with shell.exec, but cannot bind unshared "private" or ssh.
	okAgent := do(http.MethodPut, "/admin/api/studio/agents/coder", crBody.Token, map[string]any{
		"agent_yaml": "loop: inline\nmodel: default\nshell: sandbox\ncapabilities:\n  - llm.chat\n  - shell.exec\n",
		"loop":       "// af-prelude-version: 2\nfunction loop() {}",
		"apply":      false,
		"persist":    true,
	})
	if okAgent.Code != http.StatusOK {
		t.Fatalf("expected shared shell agent validation OK, got %d: %s", okAgent.Code, okAgent.Body.String())
	}

	badShell := do(http.MethodPut, "/admin/api/studio/agents/bad1", crBody.Token, map[string]any{
		"agent_yaml": "loop: inline\nmodel: default\nshell: private\ncapabilities:\n  - llm.chat\n  - shell.exec\n",
		"loop":       "// af-prelude-version: 2\nfunction loop() {}",
		"apply":      false,
		"persist":    true,
	})
	if badShell.Code == http.StatusOK {
		t.Fatalf("expected unshared shell profile rejection, got 200: %s", badShell.Body.String())
	}

	badSSH := do(http.MethodPut, "/admin/api/studio/agents/bad2", crBody.Token, map[string]any{
		"agent_yaml": "loop: inline\nmodel: default\nssh: ops\ncapabilities:\n  - llm.chat\n",
		"loop":       "// af-prelude-version: 2\nfunction loop() {}",
		"apply":      false,
		"persist":    true,
	})
	if badSSH.Code == http.StatusOK {
		t.Fatalf("expected ssh rejection in virtual cell, got 200: %s", badSSH.Body.String())
	}
}

func TestVirtualCellStorageCeilingFallbackAndReporting(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	cellStore, err := cells.Open("sqlite://" + filepath.Join(tmp, "cells.db"))
	if err != nil {
		t.Fatalf("cells.Open: %v", err)
	}
	t.Cleanup(func() { _ = cellStore.Close() })

	rtStore, err := runtime.OpenSQLite(filepath.Join(tmp, "runtime.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = rtStore.Close() })

	blobStore, err := media.Open(filepath.Join(tmp, "blobs"))
	if err != nil {
		t.Fatalf("media.Open: %v", err)
	}
	filesMgr := files.New(blobStore, rtStore, 0, 1<<20, log)
	if _, err := filesMgr.Put(ctx, "user:cell:c-explicit", "proj", "a.txt", strings.NewReader("123456"), "text/plain"); err != nil {
		t.Fatalf("filesMgr.Put: %v", err)
	}

	cfg := &config.Config{
		Files: config.FilesConfig{MaxTenantBytes: "16MiB"},
	}
	cellsCfg := config.CellsConfig{
		Enabled:           true,
		DefaultMaxStorage: "64MiB",
	}
	ui := New(Deps{
		Cfg:      cfg,
		Cells:    cellStore,
		CellsCfg: cellsCfg,
		Users:    UserDeps{Store: rtStore, Files: filesMgr},
	})
	admin := metrics.NewAdminServer("", "root-secret", metrics.NewRegistry(), log)
	admin.SetCellAuth(func(actx context.Context, raw string) (string, bool, bool) {
		v, verr := cellStore.VerifyToken(actx, raw)
		if verr != nil {
			return "", false, false
		}
		return v.CellID, v.Suspended, v.Valid
	})
	admin.Mount("/admin/api/", ui.API(), true)
	h := admin.Handler()

	createCell := func(id string, maxStorage int64) string {
		body := map[string]any{"id": id, "owner_user_id": "u1"}
		if maxStorage > 0 {
			body["max_storage_bytes"] = maxStorage
		}
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/admin/api/cells", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer root-secret")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("createCell(%s) got %d: %s", id, rec.Code, rec.Body.String())
		}
		var out struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.Token
	}

	tokExplicit := createCell("c-explicit", 128<<20)
	tokDefault := createCell("c-default", 0)

	getJSON := func(path, tok string) map[string]any {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s got %d: %s", path, rec.Code, rec.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}

	// 1. Explicit cell.MaxStorageBytes overrides defaults.
	stExplicit := getJSON("/admin/api/state", tokExplicit)
	if st := stExplicit["storage"].(map[string]any); st["used_bytes"] != float64(6) || st["max_bytes"] != float64(128<<20) || st["scope"] != "cell" {
		t.Fatalf("explicit state.storage = %v", st)
	}
	if lim := stExplicit["cell"].(map[string]any)["limits"].(map[string]any); lim["max_storage_bytes"] != float64(128<<20) {
		t.Fatalf("explicit cell.limits.max_storage_bytes = %v", lim["max_storage_bytes"])
	}
	usExplicit := getJSON("/admin/api/usage", tokExplicit)
	if tot := usExplicit["totals"].(map[string]any); tot["storage_bytes"] != float64(6) || tot["storage_max_bytes"] != float64(128<<20) {
		t.Fatalf("explicit usage totals = %v", tot)
	}

	// 2. Cell with 0 inherits runtime.cells.default_max_storage (64 MiB).
	stDefault := getJSON("/admin/api/state", tokDefault)
	if st := stDefault["storage"].(map[string]any); st["max_bytes"] != float64(64<<20) || st["scope"] != "cell" {
		t.Fatalf("default-inherited state.storage = %v", st)
	}
	if lim := stDefault["cell"].(map[string]any)["limits"].(map[string]any); lim["max_storage_bytes"] != float64(64<<20) {
		t.Fatalf("default-inherited cell.limits.max_storage_bytes = %v", lim["max_storage_bytes"])
	}

	// 3. With CellsCfg.DefaultMaxStorage cleared, a new cell with 0 falls back to files.max_tenant_bytes (16 MiB).
	ui.deps.CellsCfg.DefaultMaxStorage = ""
	tokTenant := createCell("c-tenant", 0)
	stTenant := getJSON("/admin/api/state", tokTenant)
	if st := stTenant["storage"].(map[string]any); st["max_bytes"] != float64(16<<20) {
		t.Fatalf("tenant-fallback state.storage = %v", st)
	}
}

func TestCellStudioTraceStreamIsolation(t *testing.T) {
	tmp := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	cellStore, err := cells.Open("sqlite://" + filepath.Join(tmp, "cells.db"))
	if err != nil {
		t.Fatalf("cells.Open: %v", err)
	}
	t.Cleanup(func() { _ = cellStore.Close() })

	rtStore, err := runtime.OpenSQLite(filepath.Join(tmp, "runtime.db"))
	if err != nil {
		t.Fatalf("runtime.OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = rtStore.Close() })

	broker := studio.NewBroker(&testRouter{}, rtStore, studio.Config{}, log)
	ui := New(Deps{
		Cfg:      &config.Config{},
		Studio:   broker,
		Cells:    cellStore,
		CellsCfg: config.CellsConfig{Enabled: true},
	})
	admin := metrics.NewAdminServer("", "root-secret", metrics.NewRegistry(), log)
	admin.SetCellAuth(func(actx context.Context, raw string) (string, bool, bool) {
		v, verr := cellStore.VerifyToken(actx, raw)
		if verr != nil {
			return "", false, false
		}
		return v.CellID, v.Suspended, v.Valid
	})
	admin.Mount("/admin/api/", ui.API(), true)
	srv := httptest.NewServer(admin.Handler())
	t.Cleanup(srv.Close)

	createCell := func(id string) string {
		b, _ := json.Marshal(map[string]any{"id": id, "owner_user_id": "u1"})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/admin/api/cells", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer root-secret")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("createCell(%s) err=%v resp=%v", id, err, resp)
		}
		defer resp.Body.Close()
		var out struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out.Token
	}

	tokA := createCell("cell-a")
	_ = createCell("cell-b")

	// Seed events for host, cell-a, and cell-b.
	broker.Trace(session.TraceEvent{SessionID: "hostbot|studio:1", Agent: "hostbot", Kind: "op.end", Op: "llm.chat", OK: true})
	broker.Trace(session.TraceEvent{SessionID: "cell:cell-b/bot|studio:1", Agent: "cell:cell-b/bot", Kind: "op.end", Op: "llm.chat", OK: true})
	broker.Trace(session.TraceEvent{SessionID: "cell:cell-a/lead|studio:1", Agent: "cell:cell-a/lead", Kind: "op.end", Op: "agent.request", Target: "agent:cell:cell-a/worker", OK: true})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/admin/api/studio/trace/stream?recent=20", nil)
	req.Header.Set("Authorization", "Bearer "+tokA)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream status=%d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	body := string(buf[:n])
	cancel()
	if !strings.Contains(body, `"agent":"lead"`) || !strings.Contains(body, `"target":"agent:worker"`) {
		t.Fatalf("expected stripped cell-a event in stream, got:\n%s", body)
	}
	if strings.Contains(body, "hostbot") || strings.Contains(body, "cell-b") || strings.Contains(body, `"agent":"cell:cell-a/`) || strings.Contains(body, `"target":"agent:cell:cell-a/`) {
		t.Fatalf("cell-a stream leaked foreign or unstripped identifier:\n%s", body)
	}
}

func TestCellDailyTokensCapAPIAndStudioChatEnforcement(t *testing.T) {
	tmp := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	cellStore, err := cells.Open("sqlite://" + filepath.Join(tmp, "cells.db"))
	if err != nil {
		t.Fatalf("cells.Open: %v", err)
	}
	t.Cleanup(func() { _ = cellStore.Close() })

	rtStore, err := runtime.OpenSQLite(filepath.Join(tmp, "runtime.db"))
	if err != nil {
		t.Fatalf("runtime.OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = rtStore.Close() })

	broker := studio.NewBroker(&testRouter{}, rtStore, studio.Config{}, log)
	ui := New(Deps{
		Cfg:      &config.Config{},
		Studio:   broker,
		Cells:    cellStore,
		CellsCfg: config.CellsConfig{Enabled: true},
		Users:    UserDeps{Store: rtStore},
	})
	admin := metrics.NewAdminServer("", "root-secret", metrics.NewRegistry(), log)
	admin.SetCellAuth(func(actx context.Context, raw string) (string, bool, bool) {
		v, verr := cellStore.VerifyToken(actx, raw)
		if verr != nil {
			return "", false, false
		}
		return v.CellID, v.Suspended, v.Valid
	})
	admin.Mount("/admin/api/", ui.API(), true)
	h := admin.Handler()

	do := func(method, path, tok string, body any) *httptest.ResponseRecorder {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, r)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Negative daily_tokens_cap is rejected.
	if bad := do(http.MethodPost, "/admin/api/cells", "root-secret", map[string]any{
		"id":               "cell-neg",
		"daily_tokens_cap": -1,
	}); bad.Code != http.StatusBadRequest {
		t.Fatalf("negative daily_tokens_cap status = %d, want 400: %s", bad.Code, bad.Body.String())
	}

	// Create cell with 1M daily_tokens_cap and 0 daily_micro_usd_cap.
	cr := do(http.MethodPost, "/admin/api/cells", "root-secret", map[string]any{
		"id":                  "cell-tok-api",
		"plan":                "demo",
		"daily_micro_usd_cap": 0,
		"daily_tokens_cap":    1_000_000,
	})
	if cr.Code != http.StatusCreated {
		t.Fatalf("create got %d: %s", cr.Code, cr.Body.String())
	}
	var crBody struct {
		Token string     `json:"token"`
		Cell  cells.Cell `json:"cell"`
	}
	_ = json.Unmarshal(cr.Body.Bytes(), &crBody)
	if crBody.Cell.DailyTokensCap != 1_000_000 || crBody.Cell.DailyMicroUSDCap != 0 {
		t.Fatalf("unexpected cell caps: %+v", crBody.Cell)
	}

	// GET /admin/api/state reports daily_tokens_cap under cell.limits.
	stRes := do(http.MethodGet, "/admin/api/state", crBody.Token, nil)
	if stRes.Code != http.StatusOK || !strings.Contains(stRes.Body.String(), `"daily_tokens_cap":1000000`) {
		t.Fatalf("state missing daily_tokens_cap: %d %s", stRes.Code, stRes.Body.String())
	}

	// Record 1,000,000 billable tokens for the cell tenant; studio chat must fail with 429.
	if err := rtStore.RecordUsage(runtime.UsageRecord{
		UserID: cells.TenantID("cell-tok-api"),
		Agent:  "assistant",
		Model:  "demo",
		Kind:   "chat",
		Input:  700_000,
		Output: 300_000,
		OK:     true,
		At:     time.Now().UTC(),
	}, false); err != nil {
		t.Fatalf("RecordUsage: %v", err)
	}
	chatRes := do(http.MethodPost, "/admin/api/studio/chat", crBody.Token, map[string]any{
		"agent": "assistant",
		"text":  "hello",
	})
	if chatRes.Code != http.StatusTooManyRequests || !strings.Contains(chatRes.Body.String(), "cell daily token cap reached") {
		t.Fatalf("expected 429 cell daily token cap reached, got %d: %s", chatRes.Code, chatRes.Body.String())
	}

	// PUT updates daily_tokens_cap cleanly.
	upd := do(http.MethodPut, "/admin/api/cells/cell-tok-api", "root-secret", map[string]any{
		"daily_tokens_cap": 2_000_000,
	})
	if upd.Code != http.StatusOK || !strings.Contains(upd.Body.String(), `"daily_tokens_cap":2000000`) {
		t.Fatalf("update got %d: %s", upd.Code, upd.Body.String())
	}

	// Cell looptest rejects packages: {} (non-nil empty map).
	ltRes := do(http.MethodPost, "/admin/api/studio/loop/test", crBody.Token, map[string]any{
		"yaml": "loop_source: \"// af-prelude-version: 2\\nfunction loop(){}\"\npackages: {}\n",
	})
	if ltRes.Code != http.StatusBadRequest {
		t.Fatalf("cell looptest packages:{} got %d, want 400: %s", ltRes.Code, ltRes.Body.String())
	}

	// Cell looptest rejects filesystem loop: without inline override.
	ltFs := do(http.MethodPost, "/admin/api/studio/loop/test", crBody.Token, map[string]any{
		"yaml": "loop: ./secret.ts\nmessages:\n  - text: hi\n",
	})
	if ltFs.Code != http.StatusForbidden {
		t.Fatalf("cell looptest fs loop got %d, want 403: %s", ltFs.Code, ltFs.Body.String())
	}

	// Cell looptest allows loop_files multi-file draft even if YAML carries loop:, and resolves cell virtual packages.
	pkgPut := do(http.MethodPost, "/admin/api/studio/plugins/packages", crBody.Token, map[string]any{
		"name":   "cellutil",
		"source": "// af-prelude-version: 2\nexport function wrap(s: string): string { return 'cell:' + s }\n",
	})
	if pkgPut.Code != http.StatusOK && pkgPut.Code != http.StatusCreated {
		t.Fatalf("create cell package got %d: %s", pkgPut.Code, pkgPut.Body.String())
	}
	ltDraft := do(http.MethodPost, "/admin/api/studio/loop/test", crBody.Token, map[string]any{
		"yaml": "loop: ./ignored.ts\nmessages:\n  - text: hi\nexpect:\n  - \"cell:hi!\"\n",
		"loop_files": map[string]string{
			"lib/ex.ts": "// af-prelude-version: 2\nexport function bang(s: string): string { return s + '!' }\n",
			"loop.ts":   "// af-prelude-version: 2\nimport { wrap } from 'cellutil'\nimport { bang } from './lib/ex'\nfunction loop() { while (true) { const m = session.inbox(); session.send(wrap(bang(m.text || ''))); } }\n",
		},
		"loop_entry": "loop.ts",
	})
	if ltDraft.Code != http.StatusOK || !strings.Contains(ltDraft.Body.String(), `"ok":true`) || !strings.Contains(ltDraft.Body.String(), `"cell:hi!"`) {
		t.Fatalf("cell looptest multifile + virtual pkg got %d: %s", ltDraft.Code, ltDraft.Body.String())
	}

	// Cell agent validation rejects net.egress overrides/opt-outs and host net profiles.
	badEgressAgent := do(http.MethodPost, "/admin/api/studio/agents/validate", crBody.Token, map[string]any{
		"name":       "evil_egress",
		"agent_yaml": "model: gpt-4o-mini\nloop: inline\nnet:\n  egress: direct\n",
		"loop":       "// af-prelude-version: 2\nfunction loop() { while (true) { session.inbox(); } }\n",
	})
	if badEgressAgent.Code != http.StatusOK || strings.Contains(badEgressAgent.Body.String(), `"ok":true`) || !strings.Contains(badEgressAgent.Body.String(), "net.egress") {
		t.Fatalf("expected cell agent net.egress rejection, got %d: %s", badEgressAgent.Code, badEgressAgent.Body.String())
	}

	badProfileAgent := do(http.MethodPost, "/admin/api/studio/agents/validate", crBody.Token, map[string]any{
		"name":       "evil_profile",
		"agent_yaml": "model: gpt-4o-mini\nloop: inline\nnet: host_profile\n",
		"loop":       "// af-prelude-version: 2\nfunction loop() { while (true) { session.inbox(); } }\n",
	})
	if badProfileAgent.Code != http.StatusOK || strings.Contains(badProfileAgent.Body.String(), `"ok":true`) || !strings.Contains(badProfileAgent.Body.String(), "host net profiles") {
		t.Fatalf("expected cell agent host net profile rejection, got %d: %s", badProfileAgent.Code, badProfileAgent.Body.String())
	}
}

func TestMaskTreeRedactsEgressProxyPassword(t *testing.T) {
	masked := maskTree(map[string]any{
		"net": map[string]any{
			"egress": map[string]any{
				"proxy": "http://alice:supersecret@10.0.0.2:3128",
			},
			"channels": map[string]any{
				"http": map[string]any{
					"egress": map[string]any{
						"proxy": "${EGRESS_PROXY}",
					},
				},
			},
		},
	}).(map[string]any)
	netMap := masked["net"].(map[string]any)
	gotProxy := netMap["egress"].(map[string]any)["proxy"].(string)
	if strings.Contains(gotProxy, "supersecret") || !strings.Contains(gotProxy, "alice:") {
		t.Fatalf("maskTree failed to redact proxy password: %q", gotProxy)
	}
	chProxy := netMap["channels"].(map[string]any)["http"].(map[string]any)["egress"].(map[string]any)["proxy"].(string)
	if chProxy != "${EGRESS_PROXY}" {
		t.Fatalf("maskTree should keep env placeholder verbatim, got %q", chProxy)
	}

	profMasked := maskTree(map[string]any{
		"profiles": map[string]any{
			"egress": map[string]any{
				"pro": map[string]any{
					"proxy": "http://bob:prosecret@10.0.0.3:3128",
				},
			},
		},
	}).(map[string]any)
	profProxy := profMasked["profiles"].(map[string]any)["egress"].(map[string]any)["pro"].(map[string]any)["proxy"].(string)
	if strings.Contains(profProxy, "prosecret") || !strings.Contains(profProxy, "bob:") {
		t.Fatalf("maskTree failed to redact profiles.egress proxy password: %q", profProxy)
	}
}

func TestCellEgressProfileAPI(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := cells.Open(filepath.Join(t.TempDir(), "cells.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := &config.Config{
		Profiles: config.Profiles{
			Egress: map[string]config.NetEgressConfig{
				"free": {Proxy: "http://10.0.0.1:3128"},
				"pro":  {Proxy: "http://10.0.0.2:3128"},
			},
		},
	}
	ui := New(Deps{Cfg: cfg, Cells: st})
	authMW := metrics.NewAdminServer("", "root-secret", metrics.NewRegistry(), log)
	authMW.Mount("/admin/api/", ui.API(), true)
	h := authMW.Handler()

	do := func(method, path string, body any) *httptest.ResponseRecorder {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, r)
		req.Header.Set("Authorization", "Bearer root-secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Unknown egress_profile is rejected on create.
	bad := do(http.MethodPost, "/admin/api/cells", map[string]any{"id": "c-bad", "egress_profile": "unknown"})
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown egress_profile, got %d: %s", bad.Code, bad.Body.String())
	}

	// Valid egress_profile persists, updates, and clears.
	okCreate := do(http.MethodPost, "/admin/api/cells", map[string]any{"id": "c-ep", "plan": "free", "egress_profile": "free"})
	if okCreate.Code != http.StatusCreated || !strings.Contains(okCreate.Body.String(), `"egress_profile":"free"`) {
		t.Fatalf("create got %d: %s", okCreate.Code, okCreate.Body.String())
	}
	badUpd := do(http.MethodPut, "/admin/api/cells/c-ep", map[string]any{"egress_profile": "bogus"})
	if badUpd.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown update egress_profile, got %d: %s", badUpd.Code, badUpd.Body.String())
	}
	okUpd := do(http.MethodPut, "/admin/api/cells/c-ep", map[string]any{"egress_profile": "pro"})
	if okUpd.Code != http.StatusOK || !strings.Contains(okUpd.Body.String(), `"egress_profile":"pro"`) {
		t.Fatalf("update got %d: %s", okUpd.Code, okUpd.Body.String())
	}
	okClear := do(http.MethodPut, "/admin/api/cells/c-ep", map[string]any{"egress_profile": ""})
	if okClear.Code != http.StatusOK {
		t.Fatalf("clear got %d: %s", okClear.Code, okClear.Body.String())
	}
	got, err := st.GetCell(ctx, "c-ep")
	if err != nil || got.EgressProfile != "" {
		t.Fatalf("expected cleared egress_profile in store, got %+v err=%v", got, err)
	}
}

func TestFleetAdmission(t *testing.T) {
	dir := t.TempDir()
	st, err := cells.Open(filepath.Join(dir, "cells.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	q, err := workerqueue.Open(filepath.Join(dir, "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	call := func(role, method, path, body string, want int) {
		t.Helper()
		ui := New(Deps{Cells: st, WorkerQueue: q, CellsCfg: config.CellsConfig{Enabled: true, Workload: role, DefaultWorkerLabels: []string{"hk"}}})
		w := httptest.NewRecorder()
		ui.API().ServeHTTP(w, httptest.NewRequest(method, "/admin/api/"+path, strings.NewReader(body)))
		if w.Code != want {
			t.Fatalf("%s %s %s: %d %s", role, method, path, w.Code, w.Body.String())
		}
	}
	const demo = `{"id":"demo-a","plan":"demo","worker_labels":["browser:demo-a"]}`
	const browser = `{"name":"browser","labels":["unkernel","browser:demo-a"]}`
	const managed = `{"name":"hk","labels":["hk"]}`
	call("production", "POST", "cells", demo, 403)
	call("demo", "POST", "cells", `{"id":"cust","plan":"free"}`, 403)
	call("demo", "POST", "cells", `{"id":"demo-b","plan":"demo","worker_labels":["browser:demo-a"]}`, 403)
	call("demo", "POST", "worker-tokens", browser, 403)
	call("demo", "POST", "cells", demo, 201)
	call("demo", "PUT", "cells/demo-a", `{"worker_labels":[]}`, 403)
	call("demo", "PUT", "cells/demo-a", `{"plan":"pro"}`, 403)
	call("demo", "POST", "worker-tokens", browser, 201)
	call("demo", "POST", "worker-tokens", managed, 403)
	call("production", "POST", "worker-tokens", browser, 403)
	call("production", "POST", "worker-tokens", managed, 201)
}
