package chatreq

import (
	"path/filepath"
	"testing"

	"github.com/sandclave/sandclave/internal/core/session"
)

func TestRequestParamsAndLuaView(t *testing.T) {
	temp := 0.25
	topP := 0.9
	seed := int64(42)
	ptc := false
	req := &Request{
		ID:                "req-1",
		Model:             "gpt-test",
		Stream:            true,
		IncludeUsage:      true,
		Messages:          []session.ChatMessage{{Role: "user", Content: "hello"}},
		Tools:             []session.ToolSpec{{Name: "lookup"}},
		ToolChoice:        "auto",
		ParallelToolCalls: &ptc,
		Temperature:       &temp,
		TopP:              &topP,
		MaxTokens:         256,
		Stop:              []string{"END"},
		Seed:              &seed,
		ResponseFormat:    map[string]any{"type": "json_object"},
		User:              "u-1",
		Metadata:          map[string]any{"conversation_id": "conv-9"},
	}

	params := req.Params()
	if params["temperature"] != 0.25 || params["top_p"] != 0.9 || params["max_tokens"] != 256 || params["seed"] != int64(42) || params["parallel_tool_calls"] != false {
		t.Fatalf("unexpected Params(): %#v", params)
	}

	view := req.LuaView()
	if view["model"] != "gpt-test" || view["stream"] != true || view["tool_choice"] != "auto" || view["user"] != "u-1" {
		t.Fatalf("unexpected LuaView(): %#v", view)
	}
	if _, ok := view["tools"]; !ok {
		t.Fatal("LuaView missing tools")
	}
	if _, ok := view["metadata"]; !ok {
		t.Fatal("LuaView missing metadata")
	}

	empty := &Request{Model: "m"}
	emptyView := empty.LuaView()
	for _, omitted := range []string{"tools", "tool_choice", "user", "metadata"} {
		if _, ok := emptyView[omitted]; ok {
			t.Errorf("empty Request LuaView unexpectedly set %q", omitted)
		}
	}
}

func TestRegistryInMemoryLifecycle(t *testing.T) {
	reg := NewRegistry()
	req := &Request{ID: "id-1", Model: "m", Messages: []session.ChatMessage{{Role: "user", Content: "hi"}}}
	ref := reg.Add(req)
	if ref == "" || req.Ref != ref {
		t.Fatalf("expected generated ref, got %q", ref)
	}
	if reg.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", reg.Len())
	}
	got, ok := reg.Get(ref)
	if !ok || got.Model != "m" {
		t.Fatalf("Get(%q) = (%v, %v)", ref, got, ok)
	}

	// Existing ref is preserved across Add.
	req2 := &Request{Ref: "custom-ref", Model: "m2"}
	if gotRef := reg.Add(req2); gotRef != "custom-ref" {
		t.Fatalf("Add preserved ref = %q, want custom-ref", gotRef)
	}

	reg.Remove(ref)
	if _, ok := reg.Get(ref); ok {
		t.Fatalf("expected %q to be removed", ref)
	}
	if reg.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", reg.Len())
	}

	reg.Reset()
	if reg.Len() != 0 {
		t.Fatalf("Len() after Reset = %d, want 0", reg.Len())
	}
}

func TestRegistrySQLitePersistenceRoundTrip(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "chatreq.db")
	writer := NewRegistry()
	if err := writer.SetStore(dbPath); err != nil {
		t.Fatalf("SetStore(writer): %v", err)
	}
	defer writer.Close()

	req := &Request{
		Ref:      "rq-shared-1",
		ID:       "r1",
		Model:    "deepseek-chat",
		Stream:   true,
		Messages: []session.ChatMessage{{Role: "user", Content: "ping"}},
		Metadata: map[string]any{"k": "v"},
	}
	writer.Add(req)

	// A second registry instance without local cache resolves from SQLite.
	reader := NewRegistry()
	if err := reader.SetStore(dbPath); err != nil {
		t.Fatalf("SetStore(reader): %v", err)
	}
	defer reader.Close()

	got, ok := reader.Get("rq-shared-1")
	if !ok || got == nil {
		t.Fatal("expected reader to fetch persisted request from SQLite")
	}
	if got.Model != "deepseek-chat" || !got.Stream || len(got.Messages) != 1 || got.Messages[0].Content != "ping" {
		t.Fatalf("unexpected decoded request: %+v", got)
	}

	writer.Remove("rq-shared-1")
	if _, ok := reader.Get("rq-shared-1"); !ok {
		// reader cached it in memory; a brand new instance observes the delete.
	}
	third := NewRegistry()
	if err := third.SetStore(dbPath); err != nil {
		t.Fatalf("SetStore(third): %v", err)
	}
	defer third.Close()
	if _, ok := third.Get("rq-shared-1"); ok {
		t.Fatal("expected persisted row to be deleted after Remove")
	}
}

func TestIngressHistory(t *testing.T) {
	r := NewRegistry()
	ref := r.Add(&Request{ID: "id", Messages: []session.ChatMessage{{Role: "user", Content: "first"}, {Role: "tool", Content: "result"}}})
	m := session.Message{ReplyTo: "id", Payload: map[string]any{"request_ref": ref}}
	if s, ok := r.IngressText(m); !ok || s != "first\nresult" {
		t.Fatalf("history %q", s)
	}
	m.ReplyTo = "other"
	if _, ok := r.IngressText(m); ok {
		t.Fatal("unrelated request")
	}
}
