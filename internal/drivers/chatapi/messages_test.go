package chatapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

const messagesBody = `{"model":"coder","max_tokens":128,"messages":[{"role":"user","content":"hello"}]}`

func TestMessagesNormalization(t *testing.T) {
	d := &Driver{exposed: map[string]bool{"coder": true}}
	h := http.Header{}
	h.Set("X-Claude-Code-Session-Id", "s")
	h.Set("X-Claude-Code-Agent-Id", "review")
	h.Set("X-Claude-Code-Request-Class", "subagent")
	r, _, err := d.parseAnthropic([]byte(`{
   "model":"coder","max_tokens":128,"stream":true,
   "system":[{"type":"text","text":"first"},{"type":"text","text":"second"}],
   "messages":[
     {"role":"user","content":"hello"},
     {"role":"assistant","content":[{"type":"tool_use","id":"a","name":"Read","input":{"file_path":"a"}}]},
     {"role":"user","content":[{"type":"tool_result","tool_use_id":"a","content":[{"type":"text","text":"denied"}],"is_error":true}]}
   ],
   "tools":[{"name":"Read","input_schema":{"type":"object"}}],
   "tool_choice":{"type":"tool","name":"Read","disable_parallel_tool_use":true},
   "stop_sequences":["stop"]
 }`), h, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Client.Name != "claude-code" || r.Client.Purpose != "subagent" || r.Client.AgentID != "review" || r.ConversationID != "s" || r.Client.Protocol != "messages" {
		t.Fatalf("client: %+v", r.Client)
	}
	if len(r.Messages) != 4 || r.Messages[0].Content != "first\nsecond" || r.Messages[2].ToolCalls[0].Args["file_path"] != "a" || r.Messages[3].Role != "tool" || r.Messages[3].ToolCallID != "a" || !strings.Contains(r.Messages[3].Content, "denied") {
		t.Fatalf("messages: %+v", r.Messages)
	}
	if !r.Stream || r.MaxTokens != 128 || r.ToolChoice != "function:Read" || r.Tools[0].Name != "Read" || *r.ParallelToolCalls || r.Stop[0] != "stop" {
		t.Fatalf("params: %+v", r)
	}
}

func TestMessagesAuthErrorsAndCounting(t *testing.T) {
	st := newStack(t, stackOpts{auth: "key", keys: []string{"valid"}})
	h := map[string]string{"x-api-key": "valid"}
	const count = "/v1/messages/count_tokens"
	for _, tc := range []struct {
		path, body string
		headers    map[string]string
		status     int
		kind       string
	}{
		{"/v1/messages", messagesBody, nil, 401, "authentication_error"},
		{count, messagesBody, nil, 401, "authentication_error"},
		{count, strings.Replace(messagesBody, "coder", "other", 1), h, 404, "not_found_error"},
		{"/v1/messages", minimalBody("hi"), h, 400, "invalid_request_error"},
		{"/v1/messages", strings.Replace(messagesBody, `"hello"`, `[{"type":"tool_result"}]`, 1), h, 400, "invalid_request_error"},
		{"/v1/messages", strings.Replace(messagesBody, `"hello"`, `[{"type":"image"}]`, 1), h, 400, "invalid_request_error"},
	} {
		status, b := readAll(t, st.do(t, "POST", tc.path, tc.body, tc.headers))
		if status != tc.status || !strings.Contains(b, `"type":"error"`) || !strings.Contains(b, tc.kind) {
			t.Fatalf("%s: %d %s", tc.path, status, b)
		}
	}
	resp := st.do(t, "POST", count, minimalBody("hi"), h)
	status, b := readAll(t, resp)
	var result struct {
		Input int `json:"input_tokens"`
	}
	if status != 200 || resp.Header.Get("X-Sandclave-Token-Count") != "estimate" || json.Unmarshal([]byte(b), &result) != nil || result.Input < 1 || st.reqs.Len() != 0 || st.upstream.callCount() != 0 {
		t.Fatalf("count: %d %s", status, b)
	}
}

func TestMessagesTextAndTools(t *testing.T) {
	st := newStack(t, stackOpts{auth: "none", loopSrc: `// af-prelude-version: 2
function loop() {
 while(true) {
  session.inbox();
  const req=chat.request();
  session.send_delta("Hello");
  session.reply({text:"Hello there",tool_calls:[{name:"Read",id:"a",args:{file_path:"foo"}}],
    finish_reason:"tool_calls",usage:{input:12,output:3}});
 }
}`})
	status, b := readAll(t, st.do(t, "POST", "/v1/messages?beta=true", messagesBody, nil))
	for _, want := range []string{`"type":"message"`, `"text":"Hello there"`, `"input":{"file_path":"foo"}`, `"stop_reason":"tool_use"`, `"output_tokens":3`} {
		if status != 200 || !strings.Contains(b, want) {
			t.Fatalf("want %s in %d %s", want, status, b)
		}
	}
	resp := st.do(t, "POST", "/v1/messages", strings.Replace(messagesBody, `"max_tokens"`, `"stream":true,"max_tokens"`, 1), nil)
	status, b = readAll(t, resp)
	var events []string
	for _, frame := range strings.Split(strings.TrimSpace(b), "\n\n") {
		event, data, found := strings.Cut(frame, "\ndata: ")
		if !found || !json.Valid([]byte(data)) {
			t.Fatalf("bad frame: %s", frame)
		}
		events = append(events, strings.TrimPrefix(event, "event: "))
	}
	want := "message_start content_block_start content_block_delta content_block_delta content_block_stop content_block_start content_block_delta content_block_stop message_delta message_stop"
	if status != 200 || strings.Join(events, " ") != want || strings.Count(b, "Hello") != 1 || !strings.Contains(b, "input_json_delta") || !strings.Contains(b, `"index":1`) || !strings.Contains(b, `"input_tokens":12`) {
		t.Fatalf("events: %v\n%s", events, b)
	}
}

func TestChatClientScopes(t *testing.T) {
	st := newStack(t, stackOpts{auth: "none", loopSrc: `// af-prelude-version: 2
function loop(){let n=0;while(true){
 session.inbox();
 const c=chat.request().client;
 session.reply({text:[c.name,c.purpose,c.agentId || "-",++n].join("/")});
}}`})
	for _, tc := range []struct {
		h    map[string]string
		want string
	}{
		{map[string]string{"X-Session-ID": "s"}, "openai/main/-/1"},
		{map[string]string{"X-Session-ID": "s"}, "openai/main/-/1"},
		{map[string]string{"X-OpenCode-Session-Id": "s"}, "opencode/main/-/1"},
		{map[string]string{"X-Session-ID": "s", "X-Zcode-Query-Source": "main_turn"}, "zcode/main/-/1"},
		{map[string]string{"X-Session-ID": "s", "X-Zcode-Query-Source": "title"}, "zcode/auxiliary/-/1"},
		{map[string]string{"X-Session-ID": "s", "X-Zcode-Query-Source": "main_turn"}, "zcode/main/-/2"},
		{map[string]string{"X-Claude-Code-Session-Id": "s"}, "claude-code/main/-/1"},
		{map[string]string{"X-Claude-Code-Session-Id": "s", "X-Claude-Code-Agent-Id": "a"}, "claude-code/subagent/a/1"},
		{map[string]string{"X-Claude-Code-Session-Id": "s", "X-Claude-Code-Agent-Id": "b"}, "claude-code/subagent/b/1"},
		{map[string]string{"X-Claude-Code-Session-Id": "s", "X-Claude-Code-Agent-Id": "a"}, "claude-code/subagent/a/2"},
		{map[string]string{"X-Claude-Code-Session-Id": "s", "X-Claude-Code-Request-Class": "compaction"}, "claude-code/compaction/-/1"},
		{map[string]string{"X-Claude-Code-Session-Id": "s", "X-Claude-Code-Request-Class": "compaction"}, "claude-code/compaction/-/1"},
		{map[string]string{"X-Claude-Code-Session-Id": "s"}, "claude-code/main/-/2"},
	} {
		path := "/v1/chat/completions"
		if tc.h["X-Claude-Code-Session-Id"] != "" {
			path = "/v1/messages"
		}
		status, b := readAll(t, st.do(t, "POST", path, messagesBody, tc.h))
		if status != 200 || !strings.Contains(b, tc.want) {
			t.Fatalf("want %s got %d %s", tc.want, status, b)
		}
	}
}

func TestMessagesTimeout(t *testing.T) {
	st := newStack(t, stackOpts{auth: "none", timeout: 100 * time.Millisecond, delay: time.Second})
	for _, stream := range []bool{false, true} {
		body := messagesBody
		if stream {
			body = strings.Replace(body, `"max_tokens"`, `"stream":true,"max_tokens"`, 1)
		}
		status, b := readAll(t, st.do(t, "POST", "/v1/messages", body, nil))
		if !strings.Contains(b, "timeout_error") || (!stream && status != 504) || (stream && (!strings.Contains(b, "event: error") || strings.Contains(b, "[DONE]"))) {
			t.Fatalf("timeout: %d %s", status, b)
		}
	}
}
