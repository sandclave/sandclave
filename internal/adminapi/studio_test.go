package adminapi

import (
	"context"
	"encoding/json"
	"fmt"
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
	"github.com/sandclave/sandclave/internal/core/execguard"
	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/pool"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/core/supervisor"
	"github.com/sandclave/sandclave/internal/scriptpkg"
	"github.com/sandclave/sandclave/internal/vm"
)

// studioFixture builds a UI with a real workspace, a supervisor holding one
// echo agent, and a broker whose router simulates a turn.
type studioFixture struct {
	ui     *UI
	dir    string
	sup    *supervisor.Supervisor
	broker *studio.Broker
	router *testRouter
	ws     *studio.Workspace
	guard  *execguard.Store
}

type testRouter struct {
	onDeliver func(agent, key string, msg session.Message)
}

func (f *testRouter) Deliver(agent, key string, msg session.Message) error {
	if f.onDeliver != nil {
		f.onDeliver(agent, key, msg)
	}
	return nil
}
func (f *testRouter) StopSession(string)              {}
func (f *testRouter) SessionBusy(string) (bool, bool) { return false, true }

func newStudioFixture(t *testing.T) *studioFixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "system.yaml"), []byte("version: \"1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "profiles"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "profiles", "base.yaml"), []byte("name: base\nloop: ./base.ts\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A minimal runtime config for validation (ValidateAgent only needs the
	// capability ceiling and models).
	cfg, err := config.LoadDir(dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("fixture configdir does not load: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sup := supervisor.New(map[string]*supervisor.AgentDef{}, gateway.NewRegistry(log), pool.New(1), nil, log)
	sup.Start(context.Background())

	r := &testRouter{}
	b := studio.NewBroker(r, nil, studio.Config{
		ValidateUser: func(id string) bool { return id == "u_known" },
	}, log)
	r.onDeliver = func(agent, key string, msg session.Message) {
		sk := agent + "|" + key
		b.Trace(session.TraceEvent{SessionID: sk, Kind: "turn.start", Turn: msg.ID})
		_ = b.Deliver(msg.ReplyTo, "echo: "+msg.Text, nil)
		b.Trace(session.TraceEvent{SessionID: sk, Kind: "turn.end", Turn: msg.ID})
	}

	// The playground needs a configured agent definition to target.
	if err := sup.UpsertAgent("echo", &supervisor.AgentDef{
		Info:     &session.Info{Name: "echo"},
		Handlers: map[string]session.OpHandler{},
	}); err != nil {
		t.Fatal(err)
	}

	guard := execguard.NewStore(nil)
	ws := studio.NewWorkspace(dir, "", "", cfg, log)
	ui := New(Deps{
		ConfigDir: dir,
		Cfg:       cfg,
		Agents:    sup,
		BuildAgent: func(name string, a config.Agent) (*supervisor.AgentDef, error) {
			return &supervisor.AgentDef{
				Info:         &session.Info{Name: name, Model: a.Model},
				LoopFile:     a.Loop,
				Handlers:     map[string]session.OpHandler{},
				Capabilities: map[string]bool{},
			}, nil
		},
		Studio:    b,
		Workspace: ws,
		Guard:     guard,
		StudioCatalog: func() studio.Catalog {
			return studio.NewCatalog([]string{"default"}, []string{"mcp:docs/search"}, []string{"default", "none"}, nil, nil, []string{"tools"})
		},
	})
	return &studioFixture{ui: ui, dir: dir, sup: sup, broker: b, router: r, ws: ws, guard: guard}
}

func testLoopBody() string {
	return fmt.Sprintf("// af-prelude-version: %d\nfunction loop() {\n  const m = session.inbox();\n  session.send(m.text);\n}\n", vm.PreludeVersion)
}

func TestStudioCatalogAndValidate(t *testing.T) {
	f := newStudioFixture(t)
	rec := do(t, f.ui.API(), "GET", "/admin/api/studio/catalog", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"mcp:docs/search"`) || !strings.Contains(rec.Body.String(), `"standard_loops_digest"`) {
		t.Fatalf("catalog = %d %s", rec.Code, rec.Body.String())
	}

	body := map[string]any{
		"name":       "lab",
		"agent_yaml": "loop: ./lab.ts\ncapabilities: [tools]\n",
		"loop":       testLoopBody(),
	}
	rec = do(t, f.ui.API(), "POST", "/admin/api/studio/agents/validate", body)
	var v struct {
		OK     bool     `json:"ok"`
		Errors []string `json:"errors"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	if !v.OK {
		t.Fatalf("valid agent rejected: %v", v.Errors)
	}

	body["loop"] = "function loop() {}\n" // no prelude directive
	rec = do(t, f.ui.API(), "POST", "/admin/api/studio/agents/validate", body)
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	if v.OK {
		t.Fatal("loop without a prelude directive accepted")
	}
}

func TestStudioApplyPersistAndDelete(t *testing.T) {
	f := newStudioFixture(t)
	body := map[string]any{
		"agent_yaml":   "loop: ./lab.ts\ncapabilities: [tools]\n",
		"loop":         testLoopBody(),
		"instructions": "Be terse.",
		"persist":      true,
	}
	rec := do(t, f.ui.API(), "PUT", "/admin/api/studio/agents/lab", body)
	if rec.Code != 200 {
		t.Fatalf("apply = %d %s", rec.Code, rec.Body.String())
	}
	var v struct {
		OK        bool `json:"ok"`
		Applied   bool `json:"applied"`
		Persisted bool `json:"persisted"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	if !v.OK || !v.Applied || !v.Persisted {
		t.Fatalf("apply response = %+v (%s)", v, rec.Body.String())
	}
	if _, ok := f.sup.Agents()["lab"]; !ok {
		t.Fatal("agent not installed in the runtime")
	}
	if !f.ws.Persisted("lab") {
		t.Fatal("agent not persisted")
	}

	rec = do(t, f.ui.API(), "GET", "/admin/api/studio/agents/lab", nil)
	if rec.Code != 200 {
		t.Fatalf("get = %d %s", rec.Code, rec.Body.String())
	}
	var detail struct {
		Loop         string `json:"loop"`
		Instructions string `json:"instructions"`
		Source       string `json:"source"`
		Persisted    bool   `json:"persisted"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &detail)
	if !strings.Contains(detail.Loop, "function loop") || detail.Instructions != "Be terse." || !detail.Persisted {
		t.Fatalf("detail = %+v", detail)
	}

	rec = do(t, f.ui.API(), "DELETE", "/admin/api/studio/agents/lab?persist=true", nil)
	if rec.Code != 200 {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := f.sup.Agents()["lab"]; ok {
		t.Fatal("agent still in the runtime")
	}
	if _, _, _, _, err := f.ws.Load("lab"); err == nil {
		t.Fatal("agent still persisted")
	}
}

// TestStudioGetPrefersTheLiveEdit: the boot config is a startup snapshot, so a
// reload after Apply must show what was applied, not the pre-edit definition.
func TestStudioGetPrefersTheLiveEdit(t *testing.T) {
	f := newStudioFixture(t)
	body := map[string]any{
		"agent_yaml": "loop: ./base.ts\ncapabilities: [tools, llm.chat]\n",
		"loop":       testLoopBody(),
		"persist":    false,
	}
	rec := do(t, f.ui.API(), "PUT", "/admin/api/studio/agents/base", body)
	if rec.Code != 200 {
		t.Fatalf("apply = %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, f.ui.API(), "GET", "/admin/api/studio/agents/base", nil)
	var detail struct {
		Capabilities []string `json:"capabilities"`
		Source       string   `json:"source"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &detail)
	joined := strings.Join(detail.Capabilities, ",")
	if !strings.Contains(joined, "llm.chat") || detail.Source != "runtime" {
		t.Fatalf("reload after apply = %+v, want the applied definition", detail)
	}
}

func TestStudioChatNonStream(t *testing.T) {
	f := newStudioFixture(t)
	rec := do(t, f.ui.API(), "POST", "/admin/api/studio/chat", map[string]any{
		"agent":  "echo",
		"thread": "t1",
		"text":   "hi",
		"stream": false,
	})
	if rec.Code != 200 {
		t.Fatalf("chat = %d %s", rec.Code, rec.Body.String())
	}
	var v struct {
		OK     bool `json:"ok"`
		Result struct {
			Thread  string `json:"thread"`
			Replies []struct {
				Text string `json:"text"`
			} `json:"replies"`
		} `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	if !v.OK || len(v.Result.Replies) != 1 || v.Result.Replies[0].Text != "echo: hi" || v.Result.Thread != "t1" {
		t.Fatalf("chat response = %s", rec.Body.String())
	}

	// The trace buffered for the thread is readable.
	rec = do(t, f.ui.API(), "GET", "/admin/api/studio/trace/echo/t1", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"turn.start"`) {
		t.Fatalf("trace = %d %s", rec.Code, rec.Body.String())
	}
}

func TestStudioChatRejectsUnknownAgent(t *testing.T) {
	f := newStudioFixture(t)
	rec := do(t, f.ui.API(), "POST", "/admin/api/studio/chat", map[string]any{"agent": "nope", "text": "hi"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("chat unknown agent = %d", rec.Code)
	}
}

func TestStudioChatSSE(t *testing.T) {
	f := newStudioFixture(t)
	req := httptest.NewRequest("POST", "/admin/api/studio/chat", strings.NewReader(`{"agent":"echo","thread":"t2","text":"hi"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.ui.API().ServeHTTP(rec, req)
	body := rec.Body.String()
	if !strings.Contains(body, "event: reply") || !strings.Contains(body, "event: done") {
		t.Fatalf("SSE body = %q", body)
	}
}

// TestStudioChatRefusesBeforeTheStreamStarts: an act-as id that is not a
// profile used to yield a 200 and an empty stream, which a client cannot tell
// from a dropped connection. It is a 400 with the reason, in both modes.
func TestStudioChatRefusesBeforeTheStreamStarts(t *testing.T) {
	f := newStudioFixture(t)
	for _, stream := range []bool{true, false} {
		rec := do(t, f.ui.API(), "POST", "/admin/api/studio/chat", map[string]any{
			"agent": "echo", "text": "hi", "act_as_user": "u_gone", "stream": stream,
		})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "u_gone is not a known profile") {
			t.Fatalf("stream=%v: chat = %d %s", stream, rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); strings.Contains(ct, "event-stream") {
			t.Fatalf("stream=%v: refusal was sent as a stream (%s)", stream, ct)
		}
	}
	// A known profile still chats.
	rec := do(t, f.ui.API(), "POST", "/admin/api/studio/chat", map[string]any{
		"agent": "echo", "text": "hi", "act_as_user": "u_known", "stream": false,
	})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "echo: hi") {
		t.Fatalf("known act-as = %d %s", rec.Code, rec.Body.String())
	}
}

// TestStudioChatReportsALoopFailure: the stream ends with an error event
// naming the failure (never a bare close, never "done"), and the non-stream
// form answers ok=false with the trace of how far the turn got.
func TestStudioChatReportsALoopFailure(t *testing.T) {
	f := newStudioFixture(t)
	f.router.onDeliver = func(agent, key string, msg session.Message) {
		sk := agent + "|" + key
		f.broker.Trace(session.TraceEvent{SessionID: sk, Kind: "turn.start", Turn: msg.ID})
		f.broker.Trace(session.TraceEvent{SessionID: sk, Kind: "error", Err: "llm.chat: connection refused"})
	}

	req := httptest.NewRequest("POST", "/admin/api/studio/chat", strings.NewReader(`{"agent":"echo","thread":"t3","text":"hi"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.ui.API().ServeHTTP(rec, req)
	body := rec.Body.String()
	if !strings.Contains(body, "event: error") || !strings.Contains(body, "the loop failed: llm.chat: connection refused") {
		t.Fatalf("SSE body has no error event: %q", body)
	}
	if strings.Contains(body, "event: done") {
		t.Fatalf("a failed turn was also reported done: %q", body)
	}
	if n := strings.Count(body, "event: error"); n != 1 {
		t.Fatalf("error reported %d times: %q", n, body)
	}

	rec = do(t, f.ui.API(), "POST", "/admin/api/studio/chat", map[string]any{
		"agent": "echo", "thread": "t4", "text": "hi", "stream": false,
	})
	var v struct {
		OK     bool   `json:"ok"`
		Error  string `json:"error"`
		Events []struct {
			Type string `json:"type"`
		} `json:"events"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	if rec.Code != 200 || v.OK || !strings.Contains(v.Error, "connection refused") || len(v.Events) == 0 {
		t.Fatalf("non-stream loop failure = %d %s", rec.Code, rec.Body.String())
	}
}

func TestStudioDisabled(t *testing.T) {
	ui := New(Deps{Cfg: &config.Config{}})
	rec := do(t, ui.API(), "GET", "/admin/api/studio/agents", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled studio = %d", rec.Code)
	}
}

func TestStudioLoopTest(t *testing.T) {
	f := newStudioFixture(t)

	// 1. Invalid YAML rejected cleanly with 400.
	rec := do(t, f.ui.API(), "POST", "/admin/api/studio/loop/test", map[string]any{
		"yaml": "messages: [not valid: yaml",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid yaml code = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}

	// 2. Inline loop_source scenario captures sends, ops, assertions, and trace events.
	rec = do(t, f.ui.API(), "POST", "/admin/api/studio/loop/test", map[string]any{
		"yaml": `
messages:
  - from: tester
    text: ping
expect:
  - "echo:ping"
`,
		"loop_source": fmt.Sprintf("// af-prelude-version: %d\nfunction loop() {\n  while (true) {\n    const m = session.inbox();\n    session.send(\"echo:\" + (m.text || \"\"));\n  }\n}\n", vm.PreludeVersion),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("inline loop test code = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		OK     bool `json:"ok"`
		Result struct {
			OK         bool     `json:"ok"`
			Sends      []string `json:"sends"`
			Ops        []string `json:"ops"`
			Assertions []struct {
				Kind string `json:"kind"`
				OK   bool   `json:"ok"`
			} `json:"assertions"`
			Events []session.TraceEvent `json:"events"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if !out.OK || !out.Result.OK || len(out.Result.Sends) != 1 || out.Result.Sends[0] != "echo:ping" {
		t.Fatalf("unexpected inline result: %+v", out)
	}
	if len(out.Result.Assertions) != 1 || !out.Result.Assertions[0].OK {
		t.Fatalf("expected passing assertion, got %+v", out.Result.Assertions)
	}
	if len(out.Result.Events) == 0 {
		t.Fatal("expected captured trace events")
	}

	// 3. Agent lookup scenario resolves loop_source from Studio workspace/supervisor.
	if err := f.sup.UpsertAgent("replayer", &supervisor.AgentDef{
		Info:     &session.Info{Name: "replayer", Model: "test-model"},
		LoopSrc:  testLoopBody(),
		Handlers: map[string]session.OpHandler{},
	}); err != nil {
		t.Fatal(err)
	}
	rec = do(t, f.ui.API(), "POST", "/admin/api/studio/loop/test", map[string]any{
		"yaml": `
agent: replayer
messages:
  - from: alice
    text: hello replay
expect:
  - "hello replay"
`,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("agent lookup loop test code = %d: %s", rec.Code, rec.Body.String())
	}
	var out2 struct {
		OK     bool `json:"ok"`
		Result struct {
			OK    bool     `json:"ok"`
			Sends []string `json:"sends"`
		} `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out2)
	if !out2.OK || !out2.Result.OK || len(out2.Result.Sends) != 1 || out2.Result.Sends[0] != "hello replay" {
		t.Fatalf("unexpected agent lookup result: %+v (%s)", out2, rec.Body.String())
	}

	// 4. Draft loop_source overrides saved agent without mutating saved agent.
	rec = do(t, f.ui.API(), "POST", "/admin/api/studio/loop/test", map[string]any{
		"agent": "replayer",
		"yaml": `
messages:
  - text: ping
expect:
  - "draft:ping"
`,
		"loop_source": fmt.Sprintf("// af-prelude-version: %d\nfunction loop() {\n  while (true) {\n    const m = session.inbox();\n    session.send(\"draft:\" + (m.text || \"\"));\n  }\n}\n", vm.PreludeVersion),
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("draft override code = %d: %s", rec.Code, rec.Body.String())
	}
	var outDraft struct {
		OK     bool `json:"ok"`
		Result struct {
			OK    bool     `json:"ok"`
			Sends []string `json:"sends"`
		} `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &outDraft)
	if !outDraft.OK || !outDraft.Result.OK || len(outDraft.Result.Sends) != 1 || outDraft.Result.Sends[0] != "draft:ping" {
		t.Fatalf("unexpected draft override result: %+v (%s)", outDraft, rec.Body.String())
	}
	// Verify saved agent still produces saved response.
	rec = do(t, f.ui.API(), "POST", "/admin/api/studio/loop/test", map[string]any{
		"yaml": "agent: replayer\nmessages:\n  - text: still saved\nexpect:\n  - \"still saved\"\n",
	})
	var outSaved struct {
		OK     bool `json:"ok"`
		Result struct {
			OK    bool     `json:"ok"`
			Sends []string `json:"sends"`
		} `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &outSaved)
	if !outSaved.OK || !outSaved.Result.OK || len(outSaved.Result.Sends) != 1 || outSaved.Result.Sends[0] != "still saved" {
		t.Fatalf("saved agent mutated or failed: %+v (%s)", outSaved, rec.Body.String())
	}

	// 5. Draft multi-file bundle (loop_files + loop_entry) resolves relative helper.
	rec = do(t, f.ui.API(), "POST", "/admin/api/studio/loop/test", map[string]any{
		"agent": "replayer",
		"yaml":  "messages:\n  - text: world\nexpect:\n  - \"helper:world\"\n",
		"loop_files": map[string]string{
			"lib/fmt.ts": fmt.Sprintf("// af-prelude-version: %d\nexport function fmt(s: string): string { return 'helper:' + s }\n", vm.PreludeVersion),
			"loop.ts":    fmt.Sprintf("// af-prelude-version: %d\nimport { fmt } from './lib/fmt'\nfunction loop() { while (true) { const m = session.inbox(); session.send(fmt(m.text || '')); } }\n", vm.PreludeVersion),
		},
		"loop_entry": "loop.ts",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("draft multifile code = %d: %s", rec.Code, rec.Body.String())
	}
	var outMulti struct {
		OK     bool `json:"ok"`
		Result struct {
			OK    bool     `json:"ok"`
			Sends []string `json:"sends"`
		} `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &outMulti)
	if !outMulti.OK || !outMulti.Result.OK || len(outMulti.Result.Sends) != 1 || outMulti.Result.Sends[0] != "helper:world" {
		t.Fatalf("unexpected draft multifile result: %+v (%s)", outMulti, rec.Body.String())
	}

	// 6. Saved multi-file host agent replayed by agent: name resolves relative imports.
	putMulti := do(t, f.ui.API(), "PUT", "/admin/api/studio/agents/multihost", map[string]any{
		"agent_yaml": "loop: ./loops/multihost\n",
		"loop_files": map[string]string{
			"lib/tag.ts": fmt.Sprintf("// af-prelude-version: %d\nexport function tag(s: string): string { return 'saved-multi:' + s }\n", vm.PreludeVersion),
			"loop.ts":    fmt.Sprintf("// af-prelude-version: %d\nimport { tag } from './lib/tag'\nfunction loop() { while (true) { const m = session.inbox(); session.send(tag(m.text || '')); } }\n", vm.PreludeVersion),
		},
		"loop_entry": "loop.ts",
		"persist":    true,
	})
	if putMulti.Code != http.StatusOK {
		t.Fatalf("put multihost code = %d: %s", putMulti.Code, putMulti.Body.String())
	}
	rec = do(t, f.ui.API(), "POST", "/admin/api/studio/loop/test", map[string]any{
		"yaml": "agent: multihost\nmessages:\n  - text: ok\nexpect:\n  - \"saved-multi:ok\"\n",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("saved multifile loop test code = %d: %s", rec.Code, rec.Body.String())
	}
	var outSavedMulti struct {
		OK     bool `json:"ok"`
		Result struct {
			OK    bool     `json:"ok"`
			Sends []string `json:"sends"`
		} `json:"result"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &outSavedMulti)
	if !outSavedMulti.OK || !outSavedMulti.Result.OK || len(outSavedMulti.Result.Sends) != 1 || outSavedMulti.Result.Sends[0] != "saved-multi:ok" {
		t.Fatalf("unexpected saved multifile result: %+v (%s)", outSavedMulti, rec.Body.String())
	}
}

func TestStudioApprovalsAPI(t *testing.T) {
	f := newStudioFixture(t)
	ctx := context.Background()

	rec1, err := f.guard.CreateApproval(ctx, execguard.ActionRequest{
		CanonicalID:  "builtin:fs.write",
		Revision:     "r1",
		Kind:         execguard.ActionWrite,
		Destination:  "sandbox:app",
		Description:  "Write config file",
		NeedsConfirm: true,
		Args:         map[string]any{"path": "cfg.yaml", "api_key": "topsecret"},
		Caller: execguard.Caller{
			Agent:             "echo",
			SessionKey:        "echo|studio:t1",
			ApproverPrincipal: "studio:operator",
			Channel:           "studio",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec2, err := f.guard.CreateApproval(ctx, execguard.ActionRequest{
		CanonicalID:  "builtin:shell.exec",
		Revision:     "r2",
		Kind:         execguard.ActionWrite,
		Destination:  "sandbox:other",
		NeedsConfirm: true,
		Caller: execguard.Caller{
			Agent:      "echo",
			SessionKey: "echo|studio:t2",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// List filtered by session_key returns only the redacted matching approval.
	res := do(t, f.ui.API(), "GET", "/admin/api/studio/approvals?session_key=echo|studio:t1", nil)
	if res.Code != http.StatusOK {
		t.Fatalf("list approvals code = %d: %s", res.Code, res.Body.String())
	}
	var listResp struct {
		OK        bool                       `json:"ok"`
		Approvals []execguard.ApprovalRecord `json:"approvals"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Approvals) != 1 || listResp.Approvals[0].ID != rec1.ID {
		t.Fatalf("unexpected filtered approvals: %+v", listResp.Approvals)
	}
	if listResp.Approvals[0].RedactedArgs["api_key"] != "[REDACTED]" {
		t.Fatalf("expected api_key redacted, got %v", listResp.Approvals[0].RedactedArgs)
	}

	// Approve rec1 via POST decision -> 200.
	res = do(t, f.ui.API(), "POST", "/admin/api/studio/approvals/"+rec1.ID+"/decision", map[string]any{"approve": true})
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"approved"`) {
		t.Fatalf("approve code = %d: %s", res.Code, res.Body.String())
	}
	// Repeating decision -> 409 Conflict.
	res = do(t, f.ui.API(), "POST", "/admin/api/studio/approvals/"+rec1.ID+"/decision", map[string]any{"approve": false})
	if res.Code != http.StatusConflict {
		t.Fatalf("double decide code = %d, want 409: %s", res.Code, res.Body.String())
	}

	// Deny rec2 using string decision -> 200.
	res = do(t, f.ui.API(), "POST", "/admin/api/studio/approvals/"+rec2.ID+"/decision", map[string]any{"decision": "deny"})
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"denied"`) {
		t.Fatalf("deny code = %d: %s", res.Code, res.Body.String())
	}

	// Missing approval id -> 404.
	res = do(t, f.ui.API(), "POST", "/admin/api/studio/approvals/no-such-id/decision", map[string]any{"approve": true})
	if res.Code != http.StatusNotFound {
		t.Fatalf("missing id code = %d, want 404: %s", res.Code, res.Body.String())
	}
}

func TestStudioEventsAndSessionTrace(t *testing.T) {
	f := newStudioFixture(t)
	ctx := context.Background()
	rt, err := runtime.OpenSQLite(filepath.Join(t.TempDir(), "runtime.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close() })
	f.ui.deps.Journal = rt

	now := time.Now().Unix()
	entries := []runtime.JournalEntry{
		{ID: "e1", Ts: now - 40, Direction: "in", Status: "routed", Channel: "telegram", Chat: "-1001", Sender: "alice", Agent: "support", SessionID: "support|telegram:-1001", Text: "hello group"},
		{ID: "e2", Ts: now - 30, Direction: "out", Status: "ignored", Channel: "telegram", Chat: "-1001", Agent: "support", SessionID: "support|telegram:-1001", Text: "not_mentioned", Err: "not_mentioned"},
		{ID: "e3", Ts: now - 20, Direction: "out", Status: "delivered", Channel: "telegram", Chat: "-1001", Agent: "support", SessionID: "support|telegram:-1001", Text: "hi @alice"},
		{ID: "e4", Ts: now - 10, Direction: "in", Status: "dropped_allowlist", Channel: "telegram", Chat: "-1002", Sender: "mallory", Agent: "sales", Text: "blocked", Err: "allow_users"},
		{ID: "e5", Ts: now - 5, Direction: "out", Status: "blocked_safety", Channel: "webhook", Chat: "w1", Agent: "support", SessionID: "support|webhook:w1", Text: "", Err: "pii"},
	}
	for _, e := range entries {
		if err := rt.RecordMessage(ctx, e); err != nil {
			t.Fatalf("record %s: %v", e.ID, err)
		}
	}

	// Trace an external telegram session in the broker.
	f.broker.Trace(session.TraceEvent{SessionID: "support|telegram:-1001", Agent: "support", Kind: "turn.skip", Text: "not_mentioned", OK: true})

	// 1. Filter by chat and check has_trace + outcome mapping.
	res := do(t, f.ui.API(), "GET", "/admin/api/studio/events?channel=telegram&chat=-1001", nil)
	if res.Code != http.StatusOK {
		t.Fatalf("events code = %d: %s", res.Code, res.Body.String())
	}
	var evResp struct {
		OK     bool              `json:"ok"`
		Events []studioEventView `json:"events"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &evResp); err != nil {
		t.Fatal(err)
	}
	if len(evResp.Events) != 3 {
		t.Fatalf("events = %+v, want 3", evResp.Events)
	}
	if !evResp.Events[0].HasTrace || evResp.Events[0].Outcome != "answered" {
		t.Fatalf("newest event = %+v", evResp.Events[0])
	}
	if evResp.Events[1].Outcome != "ignored" || evResp.Events[2].Outcome != "received" {
		t.Fatalf("outcomes = %+v", evResp.Events)
	}

	// 2. status=dropped matches dropped_* and blocked_* across agents.
	res = do(t, f.ui.API(), "GET", "/admin/api/studio/events?status=dropped", nil)
	if res.Code != http.StatusOK {
		t.Fatalf("dropped events code = %d: %s", res.Code, res.Body.String())
	}
	evResp.Events = nil
	if err := json.Unmarshal(res.Body.Bytes(), &evResp); err != nil {
		t.Fatal(err)
	}
	if len(evResp.Events) != 2 || evResp.Events[0].ID != "e5" || evResp.Events[1].ID != "e4" {
		t.Fatalf("dropped events = %+v", evResp.Events)
	}

	// 3. status=ignored&agent=support filters accurately.
	res = do(t, f.ui.API(), "GET", "/admin/api/studio/events?status=ignored&agent=support", nil)
	evResp.Events = nil
	_ = json.Unmarshal(res.Body.Bytes(), &evResp)
	if len(evResp.Events) != 1 || evResp.Events[0].ID != "e2" {
		t.Fatalf("ignored support events = %+v", evResp.Events)
	}

	// 4. session-trace endpoint returns trace for external telegram session and error on missing param.
	res = do(t, f.ui.API(), "GET", "/admin/api/studio/session-trace?session=support|telegram:-1001", nil)
	if res.Code != http.StatusOK {
		t.Fatalf("session-trace code = %d: %s", res.Code, res.Body.String())
	}
	var trResp struct {
		OK      bool                 `json:"ok"`
		Session string               `json:"session"`
		Events  []session.TraceEvent `json:"events"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &trResp); err != nil {
		t.Fatal(err)
	}
	if len(trResp.Events) != 1 || trResp.Events[0].Kind != "turn.skip" {
		t.Fatalf("trace events = %+v", trResp.Events)
	}

	res = do(t, f.ui.API(), "GET", "/admin/api/studio/session-trace", nil)
	if res.Code != http.StatusBadRequest {
		t.Fatalf("missing session expected 400, got %d", res.Code)
	}
}

func TestStudioEventsAndSessionTraceTurnScoping(t *testing.T) {
	f := newStudioFixture(t)
	ctx := context.Background()
	rt, err := runtime.OpenSQLite(filepath.Join(t.TempDir(), "runtime.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Close() })
	f.ui.deps.Journal = rt

	sk := "support|telegram:-1001"
	now := time.Now().Unix()
	entries := []runtime.JournalEntry{
		{ID: "t0", Ts: now - 30, Direction: "in", Status: "routed", Channel: "telegram", Chat: "-1001", Sender: "alice", Agent: "support", Text: "old untraced"},
		{ID: "t1", Ts: now - 20, Direction: "out", Status: "delivered", Channel: "telegram", Chat: "-1001", Agent: "support", SessionID: sk, Text: "reply 1"},
		{ID: "t2", Ts: now - 10, Direction: "in", Status: "routed", Channel: "telegram", Chat: "-1001", Sender: "alice", Agent: "support", Text: "run shell"},
	}
	for _, e := range entries {
		if err := rt.RecordMessage(ctx, e); err != nil {
			t.Fatalf("record %s: %v", e.ID, err)
		}
	}

	// Trace two distinct turns in the same session.
	f.broker.Trace(session.TraceEvent{SessionID: sk, Agent: "support", Turn: "t1", Kind: "turn.start"})
	f.broker.Trace(session.TraceEvent{SessionID: sk, Agent: "support", Turn: "t1", Kind: "op.end", Op: "llm.chat", OK: true})
	f.broker.Trace(session.TraceEvent{SessionID: sk, Agent: "support", Turn: "t1", Kind: "turn.end"})
	f.broker.Trace(session.TraceEvent{SessionID: sk, Agent: "support", Turn: "t2", Kind: "turn.start"})
	f.broker.Trace(session.TraceEvent{SessionID: sk, Agent: "support", Turn: "t2", Kind: "op.end", Op: "shell.run", OK: true})
	f.broker.Trace(session.TraceEvent{SessionID: sk, Agent: "support", Turn: "t2", Kind: "turn.end"})

	// Events list resolves inbound t2's session_id, marks t1 & t2 has_trace=true, and marks untraced t0 has_trace=false.
	res := do(t, f.ui.API(), "GET", "/admin/api/studio/events?channel=telegram&chat=-1001", nil)
	if res.Code != http.StatusOK {
		t.Fatalf("events code = %d: %s", res.Code, res.Body.String())
	}
	var evResp struct {
		OK     bool              `json:"ok"`
		Events []studioEventView `json:"events"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &evResp); err != nil {
		t.Fatal(err)
	}
	if len(evResp.Events) != 3 {
		t.Fatalf("events = %+v, want 3", evResp.Events)
	}
	byID := map[string]studioEventView{}
	for _, ev := range evResp.Events {
		byID[ev.ID] = ev
	}
	if !byID["t2"].HasTrace || byID["t2"].SessionID != sk {
		t.Fatalf("t2 = %+v, want has_trace=true and session_id=%q", byID["t2"], sk)
	}
	if !byID["t1"].HasTrace {
		t.Fatalf("t1 = %+v, want has_trace=true", byID["t1"])
	}
	if byID["t0"].HasTrace {
		t.Fatalf("t0 = %+v, want has_trace=false for untraced turn", byID["t0"])
	}

	// Querying session-trace with ?turn=t1 returns only t1 events.
	res = do(t, f.ui.API(), "GET", "/admin/api/studio/session-trace?session="+sk+"&turn=t1", nil)
	if res.Code != http.StatusOK {
		t.Fatalf("session-trace t1 code = %d: %s", res.Code, res.Body.String())
	}
	var trResp struct {
		OK      bool                 `json:"ok"`
		Session string               `json:"session"`
		Turn    string               `json:"turn"`
		Events  []session.TraceEvent `json:"events"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &trResp); err != nil {
		t.Fatal(err)
	}
	if trResp.Turn != "t1" || len(trResp.Events) != 3 {
		t.Fatalf("t1 trace = %+v, want turn=t1 and 3 events", trResp)
	}
	for _, ev := range trResp.Events {
		if ev.Turn != "t1" {
			t.Fatalf("t1 trace leaked event: %+v", ev)
		}
	}

	// Querying session-trace with ?turn=t2 returns only t2 events.
	res = do(t, f.ui.API(), "GET", "/admin/api/studio/session-trace?session="+sk+"&turn=t2", nil)
	trResp.Events = nil
	_ = json.Unmarshal(res.Body.Bytes(), &trResp)
	if trResp.Turn != "t2" || len(trResp.Events) != 3 {
		t.Fatalf("t2 trace = %+v, want turn=t2 and 3 events", trResp)
	}
	for _, ev := range trResp.Events {
		if ev.Turn != "t2" {
			t.Fatalf("t2 trace leaked event: %+v", ev)
		}
	}

	// Omitting ?turn= returns all 6 events.
	res = do(t, f.ui.API(), "GET", "/admin/api/studio/session-trace?session="+sk, nil)
	trResp.Events = nil
	_ = json.Unmarshal(res.Body.Bytes(), &trResp)
	if len(trResp.Events) != 6 {
		t.Fatalf("full session trace len = %d, want 6", len(trResp.Events))
	}
}

func TestStudioValidateCrossLoopAndPackageImports(t *testing.T) {
	f := newStudioFixture(t)
	dir := t.TempDir()
	pkgDir := filepath.Join(dir, "shared")
	if err := os.MkdirAll(pkgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "helpers.ts"), []byte("// af-prelude-version: 2\nexport function greet(x: string): string { return 'hi ' + x }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prevPkgs := scriptpkg.Packages()
	scriptpkg.SetPackages(map[string]string{"shared": pkgDir})
	t.Cleanup(func() { scriptpkg.SetPackages(prevPkgs) })

	// 1. Single-file loop importing a shared package via ES import.
	res := do(t, f.ui.API(), "POST", "/admin/api/studio/agents/validate", map[string]any{
		"name":       "bot",
		"agent_yaml": "loop: ./bot.ts\ncapabilities: [tools]\n",
		"loop":       "// af-prelude-version: 2\nimport { greet } from 'shared'\nexport function loop() { session.send({ text: greet('world') }) }\n",
	})
	if res.Code != http.StatusOK {
		t.Fatalf("validate single status = %d: %s", res.Code, res.Body.String())
	}
	var out struct {
		OK       bool     `json:"ok"`
		Errors   []string `json:"errors"`
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || len(out.Errors) != 0 || len(out.Warnings) != 0 {
		t.Fatalf("expected clean validation for ES package import, got %+v", out)
	}

	// 2. Multi-file loop bundle importing a shared package + relative helper.
	res = do(t, f.ui.API(), "POST", "/admin/api/studio/agents/validate", map[string]any{
		"name":       "bot",
		"agent_yaml": "loop: ./bot\ncapabilities: [tools]\n",
		"loop_entry": "loop.ts",
		"loop_files": map[string]string{
			"lib/tasks.ts": "// af-prelude-version: 2\nimport { greet } from 'shared'\nexport function runTask(x: string): string { return greet(x) }\n",
			"loop.ts":      "// af-prelude-version: 2\nimport {\n  runTask as run,\n} from './lib/tasks'\nfunction loop() { session.send({ text: run('ok') }) }\n",
		},
	})
	if res.Code != http.StatusOK {
		t.Fatalf("validate bundle status = %d: %s", res.Code, res.Body.String())
	}
	out = struct {
		OK       bool     `json:"ok"`
		Errors   []string `json:"errors"`
		Warnings []string `json:"warnings"`
	}{}
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || len(out.Errors) != 0 || len(out.Warnings) != 0 {
		t.Fatalf("expected clean validation for multi-file bundle, got %+v", out)
	}
}

func TestHostStudioTraceStreamFiltering(t *testing.T) {
	f := newStudioFixture(t)
	srv := httptest.NewServer(f.ui.API())
	defer srv.Close()

	f.broker.Trace(session.TraceEvent{SessionID: "support|studio:1", Agent: "support", Kind: "op.end", Op: "llm.chat", OK: true})
	f.broker.Trace(session.TraceEvent{SessionID: "other|studio:1", Agent: "other", Kind: "op.end", Op: "llm.chat", OK: true})
	f.broker.Trace(session.TraceEvent{SessionID: "cell:c1/support|studio:1", Agent: "cell:c1/support", Kind: "op.end", Op: "llm.chat", OK: true})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/admin/api/studio/trace/stream?agents=support&recent=10", nil)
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
	if !strings.Contains(body, `"agent":"support"`) {
		t.Fatalf("expected support event in stream, got:\n%s", body)
	}
	if strings.Contains(body, `"agent":"other"`) || strings.Contains(body, "cell:c1") {
		t.Fatalf("host stream leaked filtered or cell event:\n%s", body)
	}
}

func TestStudioStaleBundleRejectedBeforeStage(t *testing.T) {
	f := newStudioFixture(t)
	path := "/admin/api/studio/agents/lab"
	body := map[string]any{"agent_yaml": "loop: ./lab.ts\ncapabilities: [tools]\n", "loop": testLoopBody(), "instructions": "original", "persist": true}
	api := f.ui.API()
	first := do(t, api, "PUT", path, body)
	var result struct{ Files studio.AgentFiles }
	if err := json.Unmarshal(first.Body.Bytes(), &result); err != nil || result.Files.Revision == "" {
		t.Fatal(first.Body.String())
	}
	for _, file := range []string{result.Files.LoopPath, result.Files.InstructionsPath} {
		get := do(t, api, "GET", path, nil)
		if err := json.Unmarshal(get.Body.Bytes(), &result); err != nil || result.Files.Revision == "" {
			t.Fatal(get.Body.String())
		}
		body["expect_revision"] = result.Files.Revision
		original, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		changed := string(original) + "\n// external edit"
		if err := os.WriteFile(file, []byte(changed), 0600); err != nil {
			t.Fatal(err)
		}
		rec := do(t, api, "PUT", path, body)
		if rec.Code != 409 {
			t.Fatalf("stale save: %d %s", rec.Code, rec.Body.String())
		}
		if got, err := os.ReadFile(file); err != nil || string(got) != changed {
			t.Fatal("staged over external edit")
		}
	}
}

func TestStudioConcurrentBundleSave(t *testing.T) {
	f := newStudioFixture(t)
	api := f.ui.API()
	path := "/admin/api/studio/agents/lab"
	put := func(rev, text string) *httptest.ResponseRecorder {
		return do(t, api, "PUT", path, map[string]any{
			"agent_yaml": "loop: ./lab.ts\ncapabilities: [tools]\n", "loop": testLoopBody(), "instructions": text, "persist": true, "expect_revision": rev,
		})
	}
	first := put("", "original")
	var result struct{ Files studio.AgentFiles }
	if err := json.Unmarshal(first.Body.Bytes(), &result); err != nil || result.Files.Revision == "" {
		t.Fatal(first.Body.String())
	}
	codes := make(chan int, 2)
	for _, text := range []string{"one", "two"} {
		go func() { codes <- put(result.Files.Revision, text).Code }()
	}
	a, b := <-codes, <-codes
	if !(a == 200 && b == 409 || a == 409 && b == 200) {
		t.Fatalf("concurrent saves: %d %d", a, b)
	}
}

func TestScenarioSaveBoundary(t *testing.T) {
	f := newStudioFixture(t)
	const agent = "/admin/api/studio/agents/lab"
	const path = agent + "/scenarios/greeting"
	const body = "messages: [{text: hello}]\n"
	put := func(yaml string) *httptest.ResponseRecorder {
		return do(t, f.ui.API(), "PUT", path, map[string]any{"yaml": yaml})
	}
	if rec := put(body); rec.Code != 409 {
		t.Fatal(rec.Code)
	}
	if rec := do(t, f.ui.API(), "PUT", agent, map[string]any{"agent_yaml": "loop: ./lab.ts\n", "loop": testLoopBody(), "persist": true}); rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	for _, bad := range []string{"agent: other", "loop: old.ts", "loop_source: x", "unknown: x", "packages: {}"} {
		if rec := put(bad + "\n" + body); rec.Code != 400 {
			t.Errorf("%s: %d %s", bad, rec.Code, rec.Body)
		}
	}
	r := httptest.NewRequest("PUT", path, nil)
	rec := httptest.NewRecorder()
	f.ui.API().ServeHTTP(rec, r.WithContext(metrics.WithCellID(r.Context(), "cell")))
	if rec.Code != 403 {
		t.Fatalf("cell access %d", rec.Code)
	}
	rec = put(body)
	var saved studio.ScenarioFile
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &saved) != nil || saved.Revision == "" || !strings.Contains(saved.YAML, "lab") {
		t.Fatal(rec.Body)
	}
	if rec := put(body); rec.Code != 409 {
		t.Fatal(rec.Code)
	}
}

func TestStudioLoopTestBundleErrorLocations(t *testing.T) {
	f := newStudioFixture(t)
	rec := do(t, f.ui.API(), "POST", "/admin/api/studio/loop/test", map[string]any{
		"yaml": "messages: [{text: hi}]\n",
		"loop_files": map[string]string{
			"lib/helper.ts": fmt.Sprintf("// af-prelude-version: %d\nexport function fail() {\n  throw new Error('draft failed');\n}", vm.PreludeVersion),
			"loop.ts":       fmt.Sprintf("// af-prelude-version: %d\nimport { loops } from 'sandclave:loops/v1';\nimport { fail } from './lib/helper';\nfunction loop() {\n  loops.onText(() => fail());\n}", vm.PreludeVersion),
		},
		"loop_entry": "loop.ts",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("draft bundle code = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Result struct {
			Error string `json:"error"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"draft failed", "lib/helper.ts:3:", "loop.ts:5:"} {
		if !strings.Contains(out.Result.Error, want) {
			t.Errorf("missing %s in %s", want, out.Result.Error)
		}
	}
}
