package vm

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadTurnsVM(t *testing.T) *State {
	t.Helper()
	st := New(2_000_000)
	t.Cleanup(st.Close)
	if err := st.LoadBase(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"routing_table.ts", "recency.ts"} {
		code, err := os.ReadFile(filepath.Join("..", "builtins", "ts", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if err := st.Eval("@"+name, string(code)); err != nil {
			t.Fatalf("eval %s: %v", name, err)
		}
	}
	return st
}

type capturedPut struct {
	Table string          `json:"table"`
	Key   string          `json:"key"`
	Value json.RawMessage `json:"value"`
	TTL   int             `json:"ttl"`
}

func runTurnsScript(t *testing.T, script string, stored map[string]json.RawMessage) ([]capturedPut, string) {
	t.Helper()
	st := loadTurnsVM(t)
	var puts []capturedPut
	var sent string

	status, msg := st.Start("loop", "test", directive()+script)
	for status == Yielded {
		var op struct {
			Type  string          `json:"type"`
			Table string          `json:"table"`
			Key   string          `json:"key"`
			Value json.RawMessage `json:"value"`
			TTL   int             `json:"ttl"`
			Text  string          `json:"text"`
			Query struct {
				Kind   string `json:"kind"`
				Prefix string `json:"prefix"`
				Text   string `json:"text"`
				K      int    `json:"k"`
			} `json:"query"`
		}
		if err := json.Unmarshal([]byte(msg), &op); err != nil {
			t.Fatalf("decode op %q: %v", msg, err)
		}
		switch op.Type {
		case "agent.info":
			status, msg = st.Resume(`{"memory":{"stores":{"dialogue":{"backend":"b","table":"t"}}}}`, true)
		case "send":
			sent = op.Text
			status, msg = st.Resume("true", true)
		case "store.put":
			puts = append(puts, capturedPut{Table: op.Table, Key: op.Key, Value: op.Value, TTL: op.TTL})
			if stored != nil {
				stored[op.Key] = op.Value
			}
			status, msg = st.Resume("true", true)
		case "store.query":
			type rec struct {
				Key   string          `json:"key"`
				Value json.RawMessage `json:"value"`
			}
			var recs []rec
			for k, v := range stored {
				if op.Query.Kind == "prefix" && !strings.HasPrefix(k, op.Query.Prefix) {
					continue
				}
				recs = append(recs, rec{Key: k, Value: v})
			}
			if op.Query.K > 0 && len(recs) > op.Query.K {
				recs = recs[:op.Query.K]
			}
			b, _ := json.Marshal(map[string]any{"records": recs})
			status, msg = st.Resume(string(b), true)
		default:
			t.Fatalf("unexpected op %s: %s", op.Type, msg)
		}
	}
	if status != Finished {
		t.Fatalf("script ended with status=%v msg=%s", status, msg)
	}
	return puts, sent
}

func TestMemoryTurnsSaveRejectsLegacyTurnWithoutMessages(t *testing.T) {
	_, res := runTurnsScript(t, `
function loop() {
  let err1 = "";
  try {
    memory.write({ type: "turn", id: "1", text: "hi", reply: "hello" });
  } catch (e) {
    err1 = e instanceof Error ? e.message : String(e);
  }
  let err2 = "";
  try {
    memory.turns.save({ id: "2" });
  } catch (e) {
    err2 = e instanceof Error ? e.message : String(e);
  }
  session.send(json.encode({ err1: err1, err2: err2 }));
}
`, map[string]json.RawMessage{})
	if !strings.Contains(res, "messages array") {
		t.Fatalf("expected TypeError for missing messages, got %s", res)
	}
}

func TestMemoryTurnsSaveSanitizesAndKeysThread(t *testing.T) {
	stored := map[string]json.RawMessage{}
	puts, res := runTurnsScript(t, `
function loop() {
  const big = "x".repeat(6000);
  const saved = memory.turns.save({
    id: "m1",
    ts: 1700000000000,
    thread: "tg:12",
    channel: "telegram",
    from: "ada",
    ttl: 3600,
    messages: [
      { role: "user", content: "check", parts: [{ type: "image", handle: "media:abc", data: "BASE64", mime: "image/png" }] },
      { role: "assistant", content: "", tool_calls: [{ id: "c1", name: "sh", args: { cmd: "ls" } }], thinking_blocks: [{ type: "thinking", thinking: "secret", signature: "sig" }] },
      { role: "tool", tool_call_id: "c1", tool_result: { out: big } },
      { role: "assistant", content: "all good" },
    ],
  });
  session.send(json.encode(saved));
}
`, stored)

	if len(puts) != 1 {
		t.Fatalf("puts = %d; want 1", len(puts))
	}
	if puts[0].Key != "turn:tg%3A12:m1" {
		t.Fatalf("key = %q; want turn:tg%%3A12:m1", puts[0].Key)
	}
	if puts[0].TTL != 3600 {
		t.Fatalf("ttl = %d; want 3600", puts[0].TTL)
	}

	var saved struct {
		Type     string `json:"type"`
		ID       string `json:"id"`
		TS       int64  `json:"ts"`
		Text     string `json:"text"`
		Thread   string `json:"thread"`
		TTL      int    `json:"ttl"`
		Messages []struct {
			Role           string           `json:"role"`
			Content        string           `json:"content"`
			Parts          []map[string]any `json:"parts"`
			ToolResult     any              `json:"tool_result"`
			ThinkingBlocks []map[string]any `json:"thinking_blocks"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(puts[0].Value, &saved); err != nil {
		t.Fatalf("unmarshal stored turn: %v (%s)", err, string(puts[0].Value))
	}
	if saved.TTL != 0 {
		t.Fatalf("transient ttl leaked into stored value: %s", string(puts[0].Value))
	}
	if saved.Text != "check\nall good" {
		t.Fatalf("synthesized text = %q; want %q", saved.Text, "check\nall good")
	}
	if _, hasData := saved.Messages[0].Parts[0]["data"]; hasData {
		t.Fatalf("inline base64 data was not stripped: %+v", saved.Messages[0].Parts[0])
	}
	if saved.Messages[1].ThinkingBlocks != nil {
		t.Fatalf("thinking_blocks were not stripped by default: %+v", saved.Messages[1].ThinkingBlocks)
	}
	if saved.Messages[2].ToolResult != nil || !strings.HasSuffix(saved.Messages[2].Content, "…[truncated]") {
		t.Fatalf("oversized tool_result not truncated to content: %+v", saved.Messages[2])
	}
	if !strings.Contains(res, `"id":"m1"`) {
		t.Fatalf("unexpected return value: %s", res)
	}
}

func TestMemoryTurnsRecentMessagesSearchAndFlatten(t *testing.T) {
	stored := map[string]json.RawMessage{
		"turn:tg%3A12:t2":  json.RawMessage(`{"type":"turn","id":"t2","ts":200,"thread":"tg:12","text":"second","messages":[{"role":"user","content":"q2"},{"role":"assistant","content":"","tool_calls":[{"id":"tc1","name":"lookup"}]},{"role":"tool","tool_call_id":"tc1","tool_result":{"ok":true}},{"role":"assistant","content":"a2"}]}`),
		"turn:tg%3A12:t1":  json.RawMessage(`{"type":"turn","id":"t1","ts":100,"thread":"tg:12","text":"first","messages":[{"role":"user","content":"","parts":[{"type":"image","handle":"media:dead"}]},{"role":"assistant","content":"a1"}]}`),
		"turn:tg%3A123:t9": json.RawMessage(`{"type":"turn","id":"t9","ts":300,"thread":"tg:123","text":"other thread","messages":[{"role":"user","content":"other"}]}`),
	}

	_, res := runTurnsScript(t, `
function loop() {
  const recent = memory.turns.recent({ thread: "tg:12", limit: 10 });
  const msgsDefault = memory.turns.messages({ thread: "tg:12", limit: 10 });
  const msgsNoTools = memory.turns.to_messages(recent, { include_tools: false });
  const hits = memory.turns.search("second", { thread: "tg:12", k: 5 });
  // Orphan tool repair check:
  const repaired = memory.turns.to_messages([{
    type: "turn",
    id: "bad",
    ts: 1,
    text: "bad",
    messages: [
      { role: "tool", tool_call_id: "orphan", content: "x" },
      { role: "assistant", content: "kept", tool_calls: [{ id: "missing", name: "f" }] },
    ],
  }]);
  session.send(json.encode({
    recent_ids: recent.map(t => t.id),
    default_roles: msgsDefault.map(m => m.role),
    first_content: msgsDefault[0].content,
    no_tools_roles: msgsNoTools.map(m => m.role),
    hit_ids: hits.map(h => h.turn.id),
    repaired: repaired,
  }));
}
`, stored)

	var got struct {
		RecentIDs    []string `json:"recent_ids"`
		DefaultRoles []string `json:"default_roles"`
		FirstContent string   `json:"first_content"`
		NoToolsRoles []string `json:"no_tools_roles"`
		HitIDs       []string `json:"hit_ids"`
		Repaired     []struct {
			Role      string `json:"role"`
			Content   string `json:"content"`
			ToolCalls []any  `json:"tool_calls"`
		} `json:"repaired"`
	}
	if err := json.Unmarshal([]byte(res), &got); err != nil {
		t.Fatalf("unmarshal result: %v (%s)", err, res)
	}
	if strings.Join(got.RecentIDs, ",") != "t1,t2" {
		t.Fatalf("recent_ids = %v; want [t1 t2] (chronological + thread-isolated)", got.RecentIDs)
	}
	if strings.Join(got.DefaultRoles, ",") != "user,assistant,user,assistant,tool,assistant" {
		t.Fatalf("default_roles = %v", got.DefaultRoles)
	}
	if got.FirstContent != "[image]" {
		t.Fatalf("first_content = %q; want [image] placeholder when include_media=false", got.FirstContent)
	}
	if strings.Join(got.NoToolsRoles, ",") != "user,assistant,user,assistant" {
		t.Fatalf("no_tools_roles = %v", got.NoToolsRoles)
	}
	if strings.Join(got.HitIDs, ",") != "t1,t2" && len(got.HitIDs) == 0 {
		t.Fatalf("hit_ids = %v; expected thread-filtered hits", got.HitIDs)
	}
	for _, id := range got.HitIDs {
		if id == "t9" {
			t.Fatalf("search leaked turn from tg:123 into tg:12: %v", got.HitIDs)
		}
	}
	if len(got.Repaired) != 1 || got.Repaired[0].Role != "assistant" || got.Repaired[0].Content != "kept" || len(got.Repaired[0].ToolCalls) != 0 {
		t.Fatalf("repaired = %+v; expected orphan tool dropped and unmatched tool_calls stripped", got.Repaired)
	}
}
