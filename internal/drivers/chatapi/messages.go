package chatapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/sandclave/sandclave/internal/core/chatreq"
)

// Messages uses the same authenticated channel, request registry and session
// machinery as Chat Completions. Only the wire codecs differ.
type messagesInput struct {
	Model    string          `json:"model"`
	System   json.RawMessage `json:"system"`
	Messages []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"messages"`
	Stream      bool            `json:"stream"`
	MaxTokens   *int            `json:"max_tokens"`
	Temperature *float64        `json:"temperature"`
	TopP        *float64        `json:"top_p"`
	Stop        json.RawMessage `json:"stop_sequences"`
	Metadata    map[string]any  `json:"metadata"`
	Tools       []struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		Schema      map[string]any `json:"input_schema"`
	} `json:"tools"`
	Choice *struct {
		Type            string `json:"type"`
		Name            string `json:"name"`
		DisableParallel bool   `json:"disable_parallel_tool_use"`
	} `json:"tool_choice"`
}

type messageBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	ToolUseID string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
	IsError   bool            `json:"is_error"`
}

func decodeBlocks(data json.RawMessage) ([]messageBlock, error) {
	if len(data) == 0 || string(data) == "null" {
		return nil, fmt.Errorf("missing content")
	}
	if data[0] == '"' {
		var text string
		if err := json.Unmarshal(data, &text); err != nil {
			return nil, err
		}
		return []messageBlock{{Type: "text", Text: text}}, nil
	}
	var blocks []messageBlock
	err := json.Unmarshal(data, &blocks)
	return blocks, err
}

// Convert one Messages turn into assistant calls or separate tool results.
// A result and a fresh user instruction can appear in the same user turn.
func appendBlocks(w *completionRequest, role string, data json.RawMessage) error {
	if role != "user" && role != "assistant" && role != "system" {
		return fmt.Errorf("unsupported message role %q", role)
	}
	blocks, err := decodeBlocks(data)
	if err != nil || len(blocks) == 0 {
		return fmt.Errorf("expected text or an array of content blocks")
	}
	m := wireMessage{Role: role}
	var text []string
	for _, b := range blocks {
		switch b.Type {
		case "text":
			text = append(text, b.Text)
		case "tool_use":
			if role != "assistant" || b.Name == "" || b.ID == "" || len(b.Input) == 0 || b.Input[0] != '{' {
				return fmt.Errorf("tool_use requires an assistant message, id, name and object input")
			}
			call := wireToolCall{ID: b.ID, Type: "function"}
			call.Function.Name, call.Function.Arguments = b.Name, string(b.Input)
			m.ToolCalls = append(m.ToolCalls, call)
		case "tool_result":
			if role != "user" || b.ToolUseID == "" {
				return fmt.Errorf("tool_result requires a user message and tool_use_id")
			}
			var parts []string
			if b.IsError {
				parts = append(parts, "[tool error]")
			}
			if len(b.Content) > 0 {
				results, e := decodeBlocks(b.Content)
				if e != nil {
					return fmt.Errorf("invalid tool_result content")
				}
				for _, p := range results {
					if p.Type != "text" {
						return fmt.Errorf("unsupported tool_result block %q", p.Type)
					}
					parts = append(parts, p.Text)
				}
			}
			raw, _ := json.Marshal(strings.Join(parts, "\n"))
			w.Messages = append(w.Messages, wireMessage{Role: "tool", ToolCallID: b.ToolUseID, Content: raw})
		case "thinking", "redacted_thinking":
			if role != "assistant" {
				return fmt.Errorf("thinking blocks require an assistant message")
			}
			// Never feed a client's private reasoning back as instructions.
		default:
			return fmt.Errorf("unsupported Messages block %q", b.Type)
		}
	}
	if len(text) > 0 || len(m.ToolCalls) > 0 {
		m.Content, _ = json.Marshal(strings.Join(text, "\n"))
		w.Messages = append(w.Messages, m)
	}
	return nil
}

func (d *Driver) parseAnthropic(body []byte, h http.Header, user *string, count bool) (*chatreq.Request, string, *apiError) {
	var in messagesInput
	if json.Unmarshal(body, &in) != nil {
		return nil, "", badRequest("invalid Messages JSON")
	}
	if !count && (in.MaxTokens == nil || *in.MaxTokens <= 0) {
		return nil, "", badRequest("max_tokens must be positive")
	}
	if len(in.Messages) == 0 {
		return nil, "", badRequest("messages must not be empty")
	}
	w := completionRequest{Model: in.Model, Stream: in.Stream, MaxTokens: in.MaxTokens, Temperature: in.Temperature, TopP: in.TopP, Stop: in.Stop, Metadata: in.Metadata}
	if len(in.System) > 0 {
		if err := appendBlocks(&w, "system", in.System); err != nil {
			return nil, "", badRequest("system: " + err.Error())
		}
	}
	for i, m := range in.Messages {
		if err := appendBlocks(&w, m.Role, m.Content); err != nil {
			return nil, "", badRequest(fmt.Sprintf("messages[%d]: %s", i, err))
		}
	}
	for _, t := range in.Tools {
		if t.Schema == nil {
			return nil, "", badRequest("only client tools with input_schema are supported")
		}
		tool := wireTool{Type: "function"}
		tool.Function.Name, tool.Function.Description, tool.Function.Parameters = t.Name, t.Description, t.Schema
		w.Tools = append(w.Tools, tool)
	}
	if t := in.Choice; t != nil {
		switch t.Type {
		case "auto", "none":
			w.ToolChoice, _ = json.Marshal(t.Type)
		case "any":
			w.ToolChoice = json.RawMessage(`"required"`)
		case "tool":
			w.ToolChoice, _ = json.Marshal(map[string]any{"type": "function", "function": map[string]string{"name": t.Name}})
		default:
			return nil, "", badRequest("unsupported tool_choice")
		}
		if t.DisableParallel {
			parallel := false
			w.ParallelToolCalls = &parallel
		}
	}
	return d.normalize(w, len(body), h, user, true)
}

// Match the runtime's token_budget approximation. The agent can choose its
// upstream at execution time, so this endpoint cannot know its tokenizer.
func estimateInput(r *chatreq.Request) int {
	data, _ := json.Marshal([]any{r.Messages, r.Tools, r.ToolChoice})
	return (len(data) + 3) / 4
}
