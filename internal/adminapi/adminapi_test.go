package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
	"github.com/sandclave/sandclave/internal/drivers/llm"
	"github.com/sandclave/sandclave/internal/drivers/telegram"
)

const testConfig = `# a comment outside the models section that must survive persist
version: "2"
models:
  default:
    provider: openai
    model: gpt-4o-mini
    api_key: sk-testsecret1234
agents:
  bot:
    loop: ./loop.ts
`

// fixture builds a UI against a temp config file and returns the pieces the
// tests poke at.
type fixture struct {
	ui      *UI
	models  *llm.Manager
	cfgDir  string
	cfgPath string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "sandclave.yaml")
	if err := os.WriteFile(path, []byte(testConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("fixture config does not load: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := llm.NewManager(cfg.Models, log)
	ui := New(Deps{
		ConfigPath: path,
		Cfg:        cfg,
		Models:     mgr,
		StartedAt:  time.Now(),
		Version:    "test",
	})
	return &fixture{ui: ui, models: mgr, cfgDir: dir, cfgPath: path}
}

func do(t *testing.T, h http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = strings.NewReader(string(b))
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("response not JSON: %v\n%s", err, rec.Body.String())
	}
	return v
}

// --- auth ------------------------------------------------------------------

func TestAPIRequiresTokenWhenMounted(t *testing.T) {
	f := newFixture(t)
	reg := metrics.NewRegistry()
	admin := metrics.NewAdminServer("127.0.0.1:0", "tok123", reg, nil)
	admin.Mount("/admin/api/", f.ui.API(), true)
	srv := httptest.NewServer(admin.Handler())
	defer srv.Close()

	// No token: API rejected.
	resp, err := http.Get(srv.URL + "/admin/api/state")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthed API: got %d", resp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/admin/api/state", nil)
	req.Header.Set("Authorization", "Bearer tok123")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authed API: got %d", resp.StatusCode)
	}
}

// --- models ----------------------------------------------------------------

func TestModelsListMasksSecrets(t *testing.T) {
	f := newFixture(t)
	rec := do(t, f.ui.API(), http.MethodGet, "/admin/api/models", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "sk-testsecret1234") {
		t.Fatal("list leaked the API key")
	}
	if !strings.Contains(body, "…1234") {
		t.Fatalf("list missing last-4 fingerprint: %s", body)
	}
	v := decode(t, rec)
	models := v["models"].([]any)
	m := models[0].(map[string]any)
	if m["in_runtime"] != true || m["in_file"] != true || m["drift"] != false {
		t.Fatalf("fresh state should be in sync: %v", m)
	}
}

func TestModelUpsertHotAppliesAndDrifts(t *testing.T) {
	f := newFixture(t)
	rec := do(t, f.ui.API(), http.MethodPut, "/admin/api/models/fast", map[string]any{
		"provider": "anthropic", "model": "claude-haiku-4-5", "api_key": "sk-ant-9999",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("upsert: got %d %s", rec.Code, rec.Body.String())
	}
	cfg, err := f.models.Get("fast")
	if err != nil || cfg.Provider != "anthropic" {
		t.Fatalf("hot apply failed: %v %v", cfg, err)
	}
	// New runtime-only entry shows drift; existing untouched entry does not.
	rec = do(t, f.ui.API(), http.MethodGet, "/admin/api/models", nil)
	v := decode(t, rec)
	for _, mAny := range v["models"].([]any) {
		m := mAny.(map[string]any)
		if m["name"] == "fast" && (m["drift"] != true || m["in_file"] != false) {
			t.Fatalf("fast should be drifted runtime-only: %v", m)
		}
		if m["name"] == "default" && m["drift"] != false {
			t.Fatalf("default should be clean: %v", m)
		}
	}
}

func TestModelUpsertBlankKeyKeepsExisting(t *testing.T) {
	f := newFixture(t)
	rec := do(t, f.ui.API(), http.MethodPut, "/admin/api/models/default", map[string]any{
		"provider": "openai", "model": "gpt-5", // no api_key
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("upsert: got %d", rec.Code)
	}
	cfg, _ := f.models.Get("default")
	if cfg.APIKey != "sk-testsecret1234" {
		t.Fatalf("blank api_key wiped the secret: %q", cfg.APIKey)
	}
	if cfg.Model != "gpt-5" {
		t.Fatalf("other fields must still update: %+v", cfg)
	}
}

func TestModelUpsertValidation(t *testing.T) {
	f := newFixture(t)
	api := f.ui.API()
	if rec := do(t, api, http.MethodPut, "/admin/api/models/x", map[string]any{
		"provider": "bogus", "model": "m",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad provider: got %d", rec.Code)
	}
	if rec := do(t, api, http.MethodPut, "/admin/api/models/x", map[string]any{
		"provider": "openai",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing model: got %d", rec.Code)
	}
	if rec := do(t, api, http.MethodPut, "/admin/api/models/x", map[string]any{
		"provider": "openai", "model": "m", "timeout": "not-a-duration",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad timeout: got %d", rec.Code)
	}
	if rec := do(t, api, http.MethodPut, "/admin/api/models/x", map[string]any{
		"provider": "openai", "model": "m", "thinking": "banana",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad thinking: got %d", rec.Code)
	}
}

func TestModelUpsertThinkingApplies(t *testing.T) {
	f := newFixture(t)
	rec := do(t, f.ui.API(), http.MethodPut, "/admin/api/models/default", map[string]any{
		"provider": "openai", "model": "gpt-5", "thinking": "xhigh",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("upsert: got %d %s", rec.Code, rec.Body.String())
	}
	cfg, _ := f.models.Get("default")
	if cfg.Thinking != "xhigh" {
		t.Fatalf("thinking not applied: %+v", cfg)
	}
	// The list view exposes it so the editor can round-trip the field.
	rec = do(t, f.ui.API(), http.MethodGet, "/admin/api/models", nil)
	v := decode(t, rec)
	for _, mAny := range v["models"].([]any) {
		m := mAny.(map[string]any)
		if m["name"] == "default" && m["thinking"] != "xhigh" {
			t.Fatalf("list view dropped thinking: %v", m)
		}
	}
}

func TestModelRemove(t *testing.T) {
	f := newFixture(t)
	do(t, f.ui.API(), http.MethodDelete, "/admin/api/models/default", nil)
	if _, err := f.models.Get("default"); err == nil {
		t.Fatal("remove did not apply to the manager")
	}
}

func TestModelsPersistRoundTrip(t *testing.T) {
	f := newFixture(t)
	do(t, f.ui.API(), http.MethodPut, "/admin/api/models/fast", map[string]any{
		"provider": "gemini", "model": "gemini-3-flash",
	})
	rec := do(t, f.ui.API(), http.MethodPost, "/admin/api/models/persist", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("persist: got %d %s", rec.Code, rec.Body.String())
	}

	// The file now loads with both models, and the unrelated comment survived.
	raw, err := os.ReadFile(f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "a comment outside the models section") {
		t.Fatalf("persist clobbered unrelated content:\n%s", raw)
	}
	cfg, err := config.Load(f.cfgPath)
	if err != nil {
		t.Fatalf("persisted file does not load: %v", err)
	}
	if _, ok := cfg.Models["fast"]; !ok {
		t.Fatalf("persisted file missing fast: %v", cfg.Models)
	}
	if _, err := os.Stat(f.cfgPath + ".bak"); err != nil {
		t.Fatalf("no .bak written: %v", err)
	}

	// Drift is cleared after persist.
	rec = do(t, f.ui.API(), http.MethodGet, "/admin/api/models", nil)
	v := decode(t, rec)
	for _, mAny := range v["models"].([]any) {
		m := mAny.(map[string]any)
		if m["drift"] != false {
			t.Fatalf("post-persist drift should be clean: %v", m)
		}
	}
}

func TestModelsRevert(t *testing.T) {
	f := newFixture(t)
	do(t, f.ui.API(), http.MethodPut, "/admin/api/models/default", map[string]any{
		"provider": "openai", "model": "gpt-5",
	})
	rec := do(t, f.ui.API(), http.MethodPost, "/admin/api/models/revert", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("revert: got %d %s", rec.Code, rec.Body.String())
	}
	cfg, _ := f.models.Get("default")
	if cfg.Model != "gpt-4o-mini" {
		t.Fatalf("revert did not restore file state: %+v", cfg)
	}
}

func TestModelTestUnknownModel(t *testing.T) {
	f := newFixture(t)
	rec := do(t, f.ui.API(), http.MethodPost, "/admin/api/models/nope/test", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("got %d", rec.Code)
	}
}

// --- config ----------------------------------------------------------------

func TestConfigGetMasksView(t *testing.T) {
	f := newFixture(t)
	rec := do(t, f.ui.API(), http.MethodGet, "/admin/api/config", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d", rec.Code)
	}
	v := decode(t, rec)
	if !strings.Contains(v["raw"].(string), "sk-testsecret1234") {
		t.Fatal("raw editor must carry the true file content")
	}
	view, _ := json.Marshal(v["view"])
	if strings.Contains(string(view), "sk-testsecret1234") {
		t.Fatal("structured view leaked the API key")
	}
	if !strings.Contains(string(view), "••••") {
		t.Fatalf("view not masked: %s", view)
	}
	if v["mtime"].(float64) == 0 {
		t.Fatal("mtime missing")
	}
}

func TestConfigValidate(t *testing.T) {
	f := newFixture(t)
	api := f.ui.API()
	rec := do(t, api, http.MethodPost, "/admin/api/config/validate", map[string]any{"raw": testConfig})
	if v := decode(t, rec); v["ok"] != true {
		t.Fatalf("valid config rejected: %v", v)
	}
	bad := strings.Replace(testConfig, "loop: ./loop.ts", "loop: ./loop.ts\n    bogus_field: 1", 1)
	rec = do(t, api, http.MethodPost, "/admin/api/config/validate", map[string]any{"raw": bad})
	v := decode(t, rec)
	if v["ok"] != false || !strings.Contains(v["error"].(string), "bogus_field") {
		t.Fatalf("strict validation did not name the field: %v", v)
	}
}

func TestConfigSaveConflict(t *testing.T) {
	f := newFixture(t)
	// Grab the current mtime, then touch the file so the saved mtime is stale.
	rec0 := do(t, f.ui.API(), http.MethodGet, "/admin/api/config", nil)
	mtime := int64(decode(t, rec0)["mtime"].(float64))
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(f.cfgPath, future, future); err != nil {
		t.Fatal(err)
	}
	rec := do(t, f.ui.API(), http.MethodPost, "/admin/api/config/save", map[string]any{
		"raw": testConfig, "mtime": mtime,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("stale mtime: got %d %s", rec.Code, rec.Body.String())
	}
}

func TestConfigSaveWritesBak(t *testing.T) {
	f := newFixture(t)
	rec0 := do(t, f.ui.API(), http.MethodGet, "/admin/api/config", nil)
	mtime := int64(decode(t, rec0)["mtime"].(float64))
	updated := strings.Replace(testConfig, "gpt-4o-mini", "gpt-5", 1)
	rec := do(t, f.ui.API(), http.MethodPost, "/admin/api/config/save", map[string]any{
		"raw": updated, "mtime": mtime,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("save: got %d %s", rec.Code, rec.Body.String())
	}
	bak, err := os.ReadFile(f.cfgPath + ".bak")
	if err != nil || !strings.Contains(string(bak), "gpt-4o-mini") {
		t.Fatalf("backup missing original content: %v", err)
	}
	cur, _ := os.ReadFile(f.cfgPath)
	if !strings.Contains(string(cur), "gpt-5") {
		t.Fatal("file not updated")
	}
}

func TestConfigSaveRejectsInvalid(t *testing.T) {
	f := newFixture(t)
	rec0 := do(t, f.ui.API(), http.MethodGet, "/admin/api/config", nil)
	mtime := int64(decode(t, rec0)["mtime"].(float64))
	rec := do(t, f.ui.API(), http.MethodPost, "/admin/api/config/save", map[string]any{
		"raw": "not: [valid", "mtime": mtime,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid config saved: got %d", rec.Code)
	}
}

// --- metrics + logs + credentials ------------------------------------------

func TestMetricsHandler(t *testing.T) {
	f := newFixture(t)
	reg := metrics.NewRegistry()
	c := metrics.NewCounter("test_counter", "test")
	reg.Register(c)
	c.Add(7)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.ui.deps.History = reg.StartSampler(ctx, 10*time.Millisecond, 10)
	time.Sleep(50 * time.Millisecond)

	rec := do(t, f.ui.API(), http.MethodGet, "/admin/api/metrics", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d", rec.Code)
	}
	v := decode(t, rec)
	if v["latest"].(map[string]any)["test_counter"].(float64) != 7 {
		t.Fatalf("latest wrong: %v", v["latest"])
	}
	pts := v["series"].(map[string]any)["test_counter"].([]any)
	if len(pts) < 2 {
		t.Fatalf("sampler did not accumulate points: %v", pts)
	}
}

func TestLogRingAndTee(t *testing.T) {
	ring := NewLogRing(3)
	ring.Push("one")
	ring.Push("two")
	ring.Push("three")
	ring.Push("four") // evicts "one"
	recent, ch, unsub := ring.Subscribe()
	if len(recent) != 3 || recent[0] != "two" {
		t.Fatalf("ring did not trim: %v", recent)
	}

	ring.Push("five")
	select {
	case line := <-ch:
		if line != "five" {
			t.Fatalf("subscriber got %q", line)
		}
	case <-time.After(time.Second):
		t.Fatal("subscriber received nothing")
	}
	unsub()

	// The tee handler formats one line and forwards downstream.
	ring2 := NewLogRing(10)
	var captured []string
	down := &captureHandler{lines: &captured}
	h := NewTeeHandler(down, ring2)
	log := slog.New(h)
	log.Info("hello\nworld", "key", "val")
	if len(captured) != 1 {
		t.Fatalf("downstream not called: %v", captured)
	}
	got := ring2.Recent()
	if len(got) != 1 || !strings.Contains(got[0], "hello world") || strings.Contains(got[0], "\n") {
		t.Fatalf("bad tee line: %q", got)
	}
	if !strings.Contains(got[0], "INF") || !strings.Contains(got[0], "key=val") {
		t.Fatalf("tee line missing level/attrs: %q", got[0])
	}
}

type captureHandler struct{ lines *[]string }

func (h *captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	*h.lines = append(*h.lines, r.Message)
	return nil
}
func (h *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(string) slog.Handler      { return h }

func TestLogsSSE(t *testing.T) {
	f := newFixture(t)
	ring := NewLogRing(10)
	ring.Push("boot line")
	f.ui.deps.Logs = ring
	srv := httptest.NewServer(f.ui.API())
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/admin/api/logs", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type: %q", ct)
	}
	go func() {
		time.Sleep(100 * time.Millisecond)
		ring.Push("live line")
	}()
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	got := string(buf[:n])
	if !strings.Contains(got, "data: boot line") {
		t.Fatalf("recent lines not replayed: %q", got)
	}
	n, _ = resp.Body.Read(buf)
	got = string(buf[:n])
	if !strings.Contains(got, "data: live line") {
		t.Fatalf("live lines not streamed: %q", got)
	}
}

func TestCredentialUsers(t *testing.T) {
	f := newFixture(t)
	store, err := credentials.Open(filepath.Join(f.cfgDir, "creds.db"), "master-key", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	if err := store.Put(ctx, "u_1", "openai", "api_key", "sk-live-9999", "", ""); err != nil {
		t.Fatal(err)
	}
	f.ui.deps.Creds = store

	rec := do(t, f.ui.API(), http.MethodGet, "/admin/api/credentials/users", nil)
	v := decode(t, rec)
	users := v["users"].([]any)
	if len(users) != 1 || users[0] != "u_1" {
		t.Fatalf("users: %v", users)
	}
}

func TestStateNoSecrets(t *testing.T) {
	f := newFixture(t)
	rec := do(t, f.ui.API(), http.MethodGet, "/admin/api/state", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "sk-testsecret1234") {
		t.Fatal("state leaked the API key")
	}
	v := decode(t, rec)
	if v["agents"].([]any)[0].(map[string]any)["name"] != "bot" {
		t.Fatalf("agents missing: %v", v)
	}
}

// ---- merged from audit_fixes_test.go ----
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
	managedTG.SetHTTPClient(apiSrv.Client())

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

	// Verify media_enabled is true on /admin/api/state and managed secrets cannot be rotated via cell PUT.
	stRes := doReq(http.MethodGet, "/admin/api/state", tok, nil)
	if !strings.Contains(stRes.Body.String(), `"media_enabled":true`) {
		t.Fatalf("expected media_enabled:true on state, got %s", stRes.Body.String())
	}
	recs, _ := cellStore.ListChannels(ctx, "c1")
	oldSec, _, _ := credStore.Get(ctx, cells.SystemCredBucket("c1"), recs[0].WebhookSecretService)
	updCh := doReq(http.MethodPut, "/admin/api/studio/channels/0", tok, map[string]any{
		"channel": studio.ChannelDraft{Name: "mg", Type: "telegram", Agent: "assistant", ClearSecretTok: true, MediaAllow: []string{"image/*"}, MediaMaxBytes: 4096},
	})
	if updCh.Code != http.StatusForbidden {
		t.Fatalf("expected forbidden managed channel edit: %d %s", updCh.Code, updCh.Body.String())
	}
	newSec, _, _ := credStore.Get(ctx, cells.SystemCredBucket("c1"), recs[0].WebhookSecretService)
	if newSec.Value == "" || newSec.Value != oldSec.Value {
		t.Fatalf("cell edit changed stored webhook secret")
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

// ---- merged from models_guard_test.go ----
// TestModelRoutesWithoutAManager: the model routes dereferenced the live manager
// without checking, so a console built without one — which any embedder or test
// that wires a single surface does — panicked on a nil pointer instead of
// answering. Each route must report the reason.
func TestModelRoutesWithoutAManager(t *testing.T) {
	ui := New(Deps{}) // no Models
	routes := []struct{ method, path string }{
		{http.MethodGet, "/admin/api/models"},
		{http.MethodPut, "/admin/api/models/m"},
		{http.MethodDelete, "/admin/api/models/m"},
		{http.MethodPost, "/admin/api/models/m/test"},
		{http.MethodPost, "/admin/api/models/persist"},
		{http.MethodPost, "/admin/api/models/revert"},
	}
	for _, route := range routes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panicked with no models manager: %v", r)
				}
			}()
			rec := do(t, ui.API(), route.method, route.path, map[string]any{})
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("got %d (%s); want 503", rec.Code, strings.TrimSpace(rec.Body.String()))
			}
		})
	}
}

func TestStateAndUsageReportSelfHostedStorageAndCeilings(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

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
	if _, err := filesMgr.Put(ctx, "agent:assistant", "workspace", "notes.txt", strings.NewReader("0123456789"), "text/plain"); err != nil {
		t.Fatalf("filesMgr.Put: %v", err)
	}

	cfg := &config.Config{
		Files: config.FilesConfig{
			MaxTenantBytes: "100MiB",
			MaxTotalBytes:  "1GiB",
		},
	}
	ui := New(Deps{
		Cfg:       cfg,
		StartedAt: time.Now(),
		Version:   "test",
		Users: UserDeps{
			Store: rtStore,
			Files: filesMgr,
		},
	})

	stateRec := do(t, ui.API(), http.MethodGet, "/admin/api/state", nil)
	if stateRec.Code != http.StatusOK {
		t.Fatalf("state status=%d body=%s", stateRec.Code, stateRec.Body.String())
	}
	stateBody := decode(t, stateRec)
	storage, ok := stateBody["storage"].(map[string]any)
	if !ok {
		t.Fatalf("missing storage object in /admin/api/state: %v", stateBody)
	}
	if storage["used_bytes"] != float64(10) ||
		storage["max_bytes"] != float64(1<<30) ||
		storage["per_tenant_max_bytes"] != float64(100<<20) ||
		storage["scope"] != "instance" {
		t.Fatalf("unexpected state.storage: %v", storage)
	}

	usageRec := do(t, ui.API(), http.MethodGet, "/admin/api/usage", nil)
	if usageRec.Code != http.StatusOK {
		t.Fatalf("usage status=%d body=%s", usageRec.Code, usageRec.Body.String())
	}
	usageBody := decode(t, usageRec)
	totals, ok := usageBody["totals"].(map[string]any)
	if !ok {
		t.Fatalf("missing totals in /admin/api/usage: %v", usageBody)
	}
	if totals["storage_bytes"] != float64(10) ||
		totals["storage_max_bytes"] != float64(1<<30) ||
		totals["per_tenant_storage_max_bytes"] != float64(100<<20) {
		t.Fatalf("unexpected usage totals: %v", totals)
	}
}

func TestRuntimeRestartEndpointAndState(t *testing.T) {
	f := newFixture(t)

	// Default fixture has no Restart hook and defaults config_store to "file".
	rec := do(t, f.ui.API(), http.MethodGet, "/admin/api/state", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("state status=%d body=%s", rec.Code, rec.Body.String())
	}
	st := decode(t, rec)
	if st["can_restart"] != false || st["config_store"] != "file" {
		t.Fatalf("unexpected state fields: can_restart=%v config_store=%v", st["can_restart"], st["config_store"])
	}
	rec = do(t, f.ui.API(), http.MethodPost, "/admin/api/runtime/restart", map[string]any{"confirm": true})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when Restart nil, got %d: %s", rec.Code, rec.Body.String())
	}

	// Wire Restart hook with an initial validation error, then success.
	failOnce := true
	calls := 0
	f.ui.deps.ConfigStore = "database"
	f.ui.deps.Restart = func() error {
		calls++
		if failOnce {
			failOnce = false
			return context.DeadlineExceeded
		}
		return nil
	}

	rec = do(t, f.ui.API(), http.MethodGet, "/admin/api/state", nil)
	st = decode(t, rec)
	if st["can_restart"] != true || st["config_store"] != "database" {
		t.Fatalf("unexpected state fields: can_restart=%v config_store=%v", st["can_restart"], st["config_store"])
	}

	// Missing confirm -> 400.
	rec = do(t, f.ui.API(), http.MethodPost, "/admin/api/runtime/restart", map[string]any{"confirm": false})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when confirm=false, got %d", rec.Code)
	}

	// Hook error -> 400 and does not wedge restarting flag.
	rec = do(t, f.ui.API(), http.MethodPost, "/admin/api/runtime/restart", map[string]any{"confirm": true})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when hook fails, got %d", rec.Code)
	}

	// Retry succeeds -> 202.
	rec = do(t, f.ui.API(), http.MethodPost, "/admin/api/runtime/restart", map[string]any{"confirm": true})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	body := decode(t, rec)
	if body["ok"] != true || body["restarting"] != true {
		t.Fatalf("unexpected 202 body: %v", body)
	}
	if calls != 2 {
		t.Fatalf("expected 2 calls to Restart, got %d", calls)
	}

	// Concurrent second restart -> 409.
	rec = do(t, f.ui.API(), http.MethodPost, "/admin/api/runtime/restart", map[string]any{"confirm": true})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate restart, got %d", rec.Code)
	}

	// Virtual cell scope must be rejected by hostOnly.
	req := httptest.NewRequest(http.MethodPost, "/admin/api/runtime/restart", strings.NewReader(`{"confirm":true}`))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(metrics.WithCellID(req.Context(), "cell_1"))
	cellRec := httptest.NewRecorder()
	f.ui.API().ServeHTTP(cellRec, req)
	if cellRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 in virtual cell scope, got %d", cellRec.Code)
	}
}

func TestConfigSaveTriggersHotReloadVsRestartRequired(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"triggers", "agents", "loops"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sysYAML := "version: \"2\"\nmodels:\n  default:\n    provider: openai\n    model: gpt-4o-mini\n    api_key: sk-test\ngateway:\n  listen: \":0\"\n"
	trigYAML := "triggers: []\n"
	agentYAML := "loop: ../loops/bot.ts\n"
	loopTS := "// af-prelude-version: 2\nfor (;;) { session.inbox(); }\n"
	if err := os.WriteFile(filepath.Join(dir, "system.yaml"), []byte(sysYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "triggers", "tick.yaml"), []byte(trigYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "agents", "bot.yaml"), []byte(agentYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "loops", "bot.ts"), []byte(loopTS), 0o600); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, err := config.LoadDir(dir, log)
	if err != nil {
		t.Fatalf("load dir: %v", err)
	}
	ui := New(Deps{ConfigDir: dir, Cfg: cfg, StartedAt: time.Now()})

	stTrig, _ := os.Stat(filepath.Join(dir, "triggers", "tick.yaml"))
	rec := do(t, ui.API(), http.MethodPost, "/admin/api/config/save", map[string]any{
		"file":  "triggers/tick.yaml",
		"raw":   trigYAML,
		"mtime": stTrig.ModTime().Unix(),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("save trigger fragment: %d %s", rec.Code, rec.Body.String())
	}
	body := decode(t, rec)
	if body["restart_required"] != false {
		t.Fatalf("expected restart_required=false for triggers/tick.yaml, got %v", body)
	}

	stSys, _ := os.Stat(filepath.Join(dir, "system.yaml"))
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/config/save", map[string]any{
		"file":  "system.yaml",
		"raw":   sysYAML,
		"mtime": stSys.ModTime().Unix(),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("save system.yaml: %d %s", rec.Code, rec.Body.String())
	}
	body = decode(t, rec)
	if body["restart_required"] != true {
		t.Fatalf("expected restart_required=true for system.yaml, got %v", body)
	}
}

func TestStateStudioShellIssue(t *testing.T) {
	f := newFixture(t)
	f.ui.deps.StudioShell = func() (string, string) { return "microsandbox:unavailable", "image" }
	v := decode(t, do(t, f.ui.API(), http.MethodGet, "/admin/api/state", nil))
	if v["studio_shell"] != "microsandbox:unavailable" || v["studio_shell_issue"] != "image" {
		t.Fatal("missing shell failure details")
	}
	f.ui.deps.StudioShell = func() (string, string) { return "microsandbox:ready", "" }
	v = decode(t, do(t, f.ui.API(), http.MethodGet, "/admin/api/state", nil))
	if _, ok := v["studio_shell_issue"]; ok {
		t.Fatal("ready state contains a failure")
	}
}
