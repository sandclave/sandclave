package chatapi

import (
	"encoding/json"
	"net/http"

	"github.com/sandclave/sandclave/internal/core/gateway"
)

// Keep pre-turn errors (including authentication and size limits) in the
// requested dialect without duplicating any of the admission checks.
type messagesWriter struct{ http.ResponseWriter }

func (w *messagesWriter) Flush() { _ = http.NewResponseController(w.ResponseWriter).Flush() }

func messagesError(status int, message string) map[string]any {
	kind := "api_error"
	switch status {
	case 400, 405:
		kind = "invalid_request_error"
	case 401:
		kind = "authentication_error"
	case 403:
		kind = "permission_error"
	case 404:
		kind = "not_found_error"
	case 413:
		kind = "request_too_large"
	case 429:
		kind = "rate_limit_error"
	case 503:
		kind = "overloaded_error"
	case 504:
		kind = "timeout_error"
	}
	return map[string]any{"type": "error", "error": map[string]string{"type": kind, "message": message}}
}

func messagesEvent(kind string, data map[string]any) []byte {
	data["type"] = kind
	return append([]byte("event: "+kind+"\n"), sseData(data)...)
}
func messageUsage(u *gateway.Usage) map[string]int {
	if u == nil {
		u = &gateway.Usage{}
	}
	return map[string]int{"input_tokens": u.Input, "output_tokens": u.Output}
}
func messageStop(finish string, tools int) string {
	switch finish {
	case "length":
		return "max_tokens"
	case "content_filter":
		return "refusal"
	}
	if tools > 0 {
		return "tool_use"
	}
	return "end_turn"
}

func (t *turn) messageBody(blocks []map[string]any, stop any, u *gateway.Usage) map[string]any {
	return map[string]any{"id": "msg_" + t.id, "type": "message", "role": "assistant", "model": t.model,
		"content": blocks, "stop_reason": stop, "stop_sequence": nil, "usage": messageUsage(u)}
}

func (t *turn) bufferedMessage(text, finish string, calls []gateway.ToolCall, usage *gateway.Usage) []byte {
	blocks := []map[string]any{}
	if text != "" || len(calls) == 0 {
		blocks = append(blocks, map[string]any{"type": "text", "text": text})
	}
	for _, c := range calls {
		blocks = append(blocks, map[string]any{"type": "tool_use", "id": c.ID, "name": c.Name, "input": json.RawMessage(c.Arguments)})
	}
	body, _ := json.Marshal(t.messageBody(blocks, messageStop(finish, len(calls)), usage))
	return body
}

func (t *turn) messageText(text string, first bool) {
	if first {
		t.writeFrame(messagesEvent("content_block_start", map[string]any{"index": 0, "content_block": map[string]string{"type": "text", "text": ""}}))
	}
	t.writeFrame(messagesEvent("content_block_delta", map[string]any{"index": 0, "delta": map[string]string{"type": "text_delta", "text": text}}))
}

func (t *turn) finishMessagesStream(streamed, remaining, finish string, calls []gateway.ToolCall, usage *gateway.Usage) {
	index := 0
	if remaining != "" || (streamed == "" && len(calls) == 0) {
		t.messageText(remaining, streamed == "")
	}
	if streamed != "" || remaining != "" || len(calls) == 0 {
		t.writeFrame(messagesEvent("content_block_stop", map[string]any{"index": index}))
		index++
	}
	for _, c := range calls {
		t.writeFrame(messagesEvent("content_block_start", map[string]any{"index": index, "content_block": map[string]any{"type": "tool_use", "id": c.ID, "name": c.Name, "input": map[string]any{}}}))
		t.writeFrame(messagesEvent("content_block_delta", map[string]any{"index": index, "delta": map[string]string{"type": "input_json_delta", "partial_json": c.Arguments}}))
		t.writeFrame(messagesEvent("content_block_stop", map[string]any{"index": index}))
		index++
	}
	t.writeFrame(messagesEvent("message_delta", map[string]any{"delta": map[string]any{"stop_reason": messageStop(finish, len(calls)), "stop_sequence": nil}, "usage": messageUsage(usage)}))
	t.writeFrame(messagesEvent("message_stop", map[string]any{}))
}
