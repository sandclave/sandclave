package caps

import (
	"context"
	"errors"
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
	"github.com/sandclave/sandclave/internal/core/identity"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/pool"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/drivers/llm"
)

// ---- merged from caps_embed_test.go ----
// embedMgrFor builds an llm.Manager with one "omni" openai-shaped model
// pointed at url.
func embedMgrFor(url string) *llm.Manager {
	return llm.NewManager(map[string]config.Model{
		"omni": {Provider: "openai", Model: "jina-embeddings-v5-omni-small", BaseURL: url},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// TestEmbedHandlerResolvesHandleAndPassesOpts drives the llm.embed caps
// handler with a mixed batch (text string part + blob-store image handle)
// and asserts the request body: handle resolved to raw base64, Jina doc
// objects, task/dimensions passthrough.
func TestEmbedHandlerResolvesHandleAndPassesOpts(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		// The content type is load-bearing now. Go's sniffer labels this JSON
		// fixture text/plain, and the official SDK refuses to decode a response
		// whose content type is not JSON; the hand-rolled client decoded
		// whatever it was handed.
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"index":0,"embedding":[0.1]}],"usage":{"prompt_tokens":3}}`))
	}))
	defer srv.Close()

	store, err := media.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ref, err := store.Put(strings.NewReader("imgbytes"), "image/png", media.Policy{Allow: []string{"image/*"}})
	if err != nil {
		t.Fatal(err)
	}

	h := LLMHandlers(embedMgrFor(srv.URL), store)
	resp, ok := h["llm.embed"](context.Background(), session.Op{
		Type:  "llm.embed",
		Model: "omni",
		Inputs: []media.Part{
			{Type: "text", Text: "describe"},
			{Type: "image", MIME: "image/png", Handle: ref.Handle, Name: "p.png"},
		},
		Task:       "retrieval.passage",
		Dimensions: 256,
	})
	if !ok {
		t.Fatalf("llm.embed failed: %s", resp)
	}
	// imgbytes -> base64
	const b64 = "aW1nYnl0ZXM="
	for _, want := range []string{
		`"text":"describe"`,
		`"image":"` + b64 + `"`, // handle resolved to raw base64
		`"task":"retrieval.passage"`,
		`"dimensions":256`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body missing %q\n%s", want, body)
		}
	}
}

// TestEmbedHandlerUnresolvedHandleFails: no store wired -> clear error, no request.
func TestEmbedHandlerUnresolvedHandleFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("no request should be sent")
	}))
	defer srv.Close()
	h := LLMHandlers(embedMgrFor(srv.URL), nil)
	resp, ok := h["llm.embed"](context.Background(), session.Op{
		Type:   "llm.embed",
		Model:  "omni",
		Inputs: []media.Part{{Type: "image", MIME: "image/png", Handle: "media:" + strings.Repeat("a", 64)}},
	})
	if ok {
		t.Fatalf("expected failure, got %s", resp)
	}
	if !strings.Contains(resp, "no media store configured") {
		t.Fatalf("wrong error: %s", resp)
	}
}

// ---- merged from metering_test.go ----
type fakeRecorder struct {
	got       []runtime.UsageRecord
	withEvent []bool
	fail      bool
}

func (f *fakeRecorder) RecordUsage(rec runtime.UsageRecord, withEvent bool) error {
	if f.fail {
		return errors.New("ledger unavailable")
	}
	f.got = append(f.got, rec)
	f.withEvent = append(f.withEvent, withEvent)
	return nil
}

func TestReplyUsageExtractsEveryTokenClass(t *testing.T) {
	u, ok := replyUsage(`{"text":"hi","usage":{"input":100,"output":20,"cached":64,"cache_write":8,"reasoning":5}}`)
	if !ok {
		t.Fatal("usage should be recognized")
	}
	if u.Input != 100 || u.Output != 20 || u.Cached != 64 || u.CacheWrite != 8 || u.Reasoning != 5 {
		t.Fatalf("token classes not extracted: %+v", u)
	}

	// No usage at all: the caller falls back to its estimate.
	if _, ok := replyUsage(`{"text":"hi"}`); ok {
		t.Error("a reply without usage must not report usage")
	}
	if _, ok := replyUsage(`not json`); ok {
		t.Error("a malformed reply must not report usage")
	}
	// Zero tokens is 'no usage', not 'zero usage'.
	if _, ok := replyUsage(`{"usage":{"input":0,"output":0}}`); ok {
		t.Error("an all-zero usage must not be treated as reported")
	}
}

// Attribution is the security-relevant part: a channel turn is charged to its
// user, and engine-fired work lands in the shared service bucket rather than on
// somebody's account.
func TestMeteringAttributesToTheContextUser(t *testing.T) {
	rec := &fakeRecorder{}
	mt := Metering{Agent: "bot", Ledger: rec, Events: true}
	u := usageCounts{Input: 10, Output: 2, Cached: 4}

	mt.record(context.Background(), session.Op{Model: "m"}, "chat", u, true)
	mt.record(session.WithPersonalIdentity(context.Background(), "u_1"), session.Op{Model: "m"}, "chat", u, true)

	if len(rec.got) != 2 {
		t.Fatalf("expected two records, got %d", len(rec.got))
	}
	if rec.got[0].UserID != "" {
		t.Errorf("a userless context must land in the service bucket, got %q", rec.got[0].UserID)
	}
	if rec.got[1].UserID != "u_1" {
		t.Errorf("user attribution lost: %q", rec.got[1].UserID)
	}
	if rec.got[1].Agent != "bot" || rec.got[1].Model != "m" || rec.got[1].Kind != "chat" {
		t.Errorf("attribution fields wrong: %+v", rec.got[1])
	}
	if rec.got[1].Cached != 4 || !rec.got[1].OK {
		t.Errorf("token classes or status lost: %+v", rec.got[1])
	}
	if !rec.withEvent[1] {
		t.Error("the event flag must reach the ledger")
	}
}

func TestMeteringRecordsFailuresWithoutTokens(t *testing.T) {
	rec := &fakeRecorder{}
	mt := Metering{Agent: "bot", Ledger: rec}
	mt.record(context.Background(), session.Op{Model: "m"}, "rerank", usageCounts{}, false)

	if len(rec.got) != 1 {
		t.Fatalf("a failed call is still an invocation: %+v", rec.got)
	}
	if rec.got[0].OK {
		t.Error("failure status lost")
	}
	if rec.got[0].Kind != "rerank" {
		t.Errorf("kind lost: %q", rec.got[0].Kind)
	}

	mt.record(context.Background(), session.Op{Model: "dec"}, "decide", usageCounts{Input: 42}, true)
	if len(rec.got) != 2 || rec.got[1].Kind != "decide" || rec.got[1].Input != 42 || !rec.got[1].OK {
		t.Errorf("decide ledger record wrong: %+v", rec.got)
	}
}

func TestMeteringNilLedgerIsANoOp(t *testing.T) {
	// No ledger configured: accounting is off, and nothing panics.
	Metering{Agent: "bot"}.record(context.Background(), session.Op{}, "chat", usageCounts{Input: 1}, true)
}

// A ledger write failure must not fail the LLM call it was measuring — but it
// must be visible, not silent.
func TestMeteringLedgerFailureIsCounted(t *testing.T) {
	c, ok := metrics.Global().Get("sandclave_usage_record_failed")
	if !ok {
		t.Fatal("sandclave_usage_record_failed is not registered")
	}
	before := c.Value()

	mt := Metering{Agent: "bot", Ledger: &fakeRecorder{fail: true}}
	mt.record(context.Background(), session.Op{}, "chat", usageCounts{Input: 1}, true)

	if got := c.Value(); got != before+1 {
		t.Fatalf("a failed ledger write must be counted: before=%d after=%d", before, got)
	}
}

// ---- merged from llm_quota_test.go ----
// sseProvider answers every chat with a fixed usage block, so a test can
// predict exactly what the ledger will hold.
func sseProvider(t *testing.T, inputTokens int) *httptest.Server {
	t.Helper()
	body := `data: {"choices":[{"delta":{"content":"ok"}}]}

data: {"choices":[{"delta":{}}],"usage":{"prompt_tokens":` + itoa(inputTokens) + `,"completion_tokens":1}}

data: [DONE]

`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// The whole point of enforcement: once a user's daily quota is spent, the next
// call is refused before it reaches the provider.
func TestUserQuotaDeniesTheCallBeforeTheProvider(t *testing.T) {
	dir := t.TempDir()
	ledger, err := runtime.OpenSQLite(filepath.Join(dir, "runtime.db"))
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	reg, err := identity.Open(filepath.Join(dir, "identity.db"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("open identity: %v", err)
	}
	t.Cleanup(func() { _ = reg.Close() })
	p, err := reg.CreateProfile("Oscar", "")
	if err != nil {
		t.Fatalf("create profile: %v", err)
	}
	limit := int64(150)
	if err := reg.Update(p.UserID, nil, nil, &limit); err != nil {
		t.Fatalf("set limit: %v", err)
	}

	var providerHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerHits++
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"choices":[{"delta":{"content":"ok"}}]}

data: {"choices":[{"delta":{}}],"usage":{"prompt_tokens":100,"completion_tokens":1}}

data: [DONE]

`)
	}))
	defer srv.Close()

	mgr := llm.NewManager(map[string]config.Model{
		"default": {Provider: "openai", Model: "m", BaseURL: srv.URL},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	quota := accounting.New(ledger, reg.LimitFor, 0)
	h := MeteredLLMHandlers(mgr, nil, Metering{
		Quota:  quota,
		Agent:  "bot",
		Ledger: ledger,
	})
	chat := h["llm.chat"]
	ctx := session.WithPersonalIdentity(context.Background(), p.UserID)
	// MaxTokens pins the reservation estimate to 100, so the arithmetic is
	// about the quota rather than the default 4096-token guess.
	op := session.Op{
		Type: "llm.chat", Model: "default", MaxTokens: 100,
		Messages: []session.ChatMessage{{Role: "user", Content: "hi"}},
	}

	if resp, ok := chat(ctx, op); !ok {
		t.Fatalf("first call should be allowed: %s", resp)
	}
	if providerHits != 1 {
		t.Fatalf("expected one provider call, got %d", providerHits)
	}

	// 100 of 150 is spent, so another 100 cannot be reserved.
	resp, ok := chat(ctx, op)
	if ok {
		t.Fatal("the second call should have been refused")
	}
	if !strings.Contains(resp, "user_quota_exhausted") {
		t.Fatalf("refusal should name the quota, got %s", resp)
	}
	if providerHits != 1 {
		t.Fatalf("a refused call must not reach the provider, hits=%d", providerHits)
	}

	// A context with no user has no account: it is accounted to the service
	// bucket and never quota-limited.
	if _, ok := chat(context.Background(), op); !ok {
		t.Fatal("a userless call must not be quota-limited")
	}
	if providerHits != 2 {
		t.Fatalf("the userless call should have reached the provider, hits=%d", providerHits)
	}
}

// An unregistered handle carries no user stamp, so its traffic is never charged
// to anyone's quota — the property that stops a forged link from burning
// somebody else's budget.
func TestQuotaIgnoresTrafficWithoutAUser(t *testing.T) {
	dir := t.TempDir()
	ledger, err := runtime.OpenSQLite(filepath.Join(dir, "runtime.db"))
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	t.Cleanup(func() { _ = ledger.Close() })
	srv := sseProvider(t, 10)
	mgr := llm.NewManager(map[string]config.Model{
		"default": {Provider: "openai", Model: "m", BaseURL: srv.URL},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	// A default limit of 1 token: any user-attributed call would be refused.
	quota := accounting.New(ledger, nil, 1)
	h := MeteredLLMHandlers(mgr, nil, Metering{Quota: quota, Agent: "bot", Ledger: ledger})
	op := session.Op{
		Type: "llm.chat", Model: "default", MaxTokens: 10,
		Messages: []session.ChatMessage{{Role: "user", Content: "hi"}},
	}

	if resp, ok := h["llm.chat"](context.Background(), op); !ok {
		t.Fatalf("traffic with no user must pass: %s", resp)
	}
	// The same call attributed to a user would be refused.
	ctx := session.WithPersonalIdentity(context.Background(), "u_someone")
	if resp, ok := h["llm.chat"](ctx, op); ok {
		t.Fatalf("a user-attributed call over the limit must be refused: %s", resp)
	}
	// And the uncharged traffic landed in the service bucket, not on a user.
	day := runtime.DayKey(time.Now())
	totals, err := ledger.UsageForDay("", day)
	if err != nil {
		t.Fatalf("usage: %v", err)
	}
	if totals.Calls == 0 {
		t.Fatal("userless traffic should be recorded in the service bucket")
	}
}

// ---- merged from multimodal_test.go ----
// TestLLMChatResolvesAttachmentHandleToBase64 wires the full
// inbound→caps→provider path through the PRODUCTION LLMHandlers: a message
// lands with a blob-store image handle, a loop forwards it into llm.chat, and
// the caps layer resolves the handle to inline base64 so the provider sees a
// data URI. This is the core multimodal guarantee: bytes never cross the
// bridge, only the handle does. (It lives in package caps — not session —
// because caps imports session; the reverse would be a cycle. The session
// package used to carry a copy of the handler, which tested the copy.)
func TestLLMChatResolvesAttachmentHandleToBase64(t *testing.T) {
	// Provider endpoint asserts the request body carries the resolved data URI.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), "data:image/png;base64,aGVsbG8=") {
			t.Errorf("provider body missing resolved data uri\n%s", b)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		// A chunk the SDK can decode, then the terminator — `data: [DONE]`
		// alone ends the stream without yielding an event, which the provider
		// now reports. The assertion above is on the request body.
		_, _ = w.Write([]byte(
			`data: {"choices":[{"delta":{}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}` + "\n\n" +
				"data: [DONE]\n\n"))
	}))
	defer srv.Close()

	// Blob store: put the image, get the handle.
	store, err := media.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ref, err := store.Put(strings.NewReader("hello"), "image/png", media.Policy{Allow: []string{"image/*"}})
	if err != nil {
		t.Fatal(err)
	}

	mgr := llm.NewManager(map[string]config.Model{
		"default": {Provider: "openai", Model: "m", BaseURL: srv.URL},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	gw := &schemaGW{}
	a := session.New("main|test",
		session.Identity{SessionID: "main|test", Agent: "main", Capabilities: map[string]bool{"llm.chat": true}},
		&session.Info{Name: "main", HistoryBudget: 100},
		gw, nil, nil, nil, nil,
		map[string]session.OpHandler{
			"llm.chat": LLMHandlers(mgr, store)["llm.chat"],
		},
		pool.New(1), slog.New(slog.NewTextHandler(io.Discard, nil)))
	a.LoopSrc = directive() + `
function loop() {
  const msg = session.inbox();
  const parts = [];
  for (const att of msg.attachments || []) {
    parts.push({ type: "text", text: "describe" });
    parts.push(att);
  }
  const info = agent.info();
  try {
    llm.chat([{ role: "user", parts: parts }], { model: info.model });
    session.send("done");
  } catch (e) {
    session.send("err: " + (e instanceof Error ? e.message : String(e)));
  }
}
`
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)

	// Deliver a message carrying the media handle as an attachment.
	a.Mailbox <- session.Message{
		ID: "m1", Type: "user", From: "u", Text: "describe this",
		Channel: "telegram", ReplyTo: "123",
		Attachments: []media.Part{{Type: "image", MIME: "image/png", Handle: ref.Handle, Name: "pic.png"}},
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		gw.mu.Lock()
		n := len(gw.sends)
		gw.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	gw.mu.Lock()
	sends := append([]string(nil), gw.sends...)
	gw.mu.Unlock()
	if len(sends) == 0 {
		t.Fatal("no reply from loop")
	}
	if !strings.HasPrefix(sends[0], "done") {
		t.Fatalf("loop failed: %s", sends[0])
	}
	// The provider was hit and its assertion passed (or the test already
	// failed above).
}
