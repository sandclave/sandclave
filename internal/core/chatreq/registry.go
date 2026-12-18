// Package chatreq holds the parsed request behind an OpenAI-compatible turn.
//
// The whole body must not cross the router's script bridge: a coding client sends
// megabytes of history, and D6 keeps it in Go. The channel stores the parsed
// request here under a reference; the message carries only that reference, and
// the two script ops that need the request (llm.forward, openai.request) resolve it
// from the current turn's payload.
//
// A registry is per driver (per channel) and per process. A keyed session that
// moves to another instance between turns has no entry for its next request
// until that request itself lands here — the channel is the only writer, and
// the request that arrives with a turn is always registered before the message
// is delivered.
package chatreq

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/storedb"
)

// Client contains untrusted routing hints, never credentials or identity.
type Client struct {
	Name      string `json:"name"`
	Protocol  string `json:"protocol"`
	Purpose   string `json:"purpose"`
	SessionID string `json:"sessionId,omitempty"`
	AgentID   string `json:"agentId,omitempty"`
}

// Request is one parsed chat request. Messages and Tools are the
// provider-neutral shapes the runtime already uses, so llm.forward hands them
// straight to the LLM driver without a second conversion.
type Request struct {
	Client Client
	Ref    string // registry key; the message payload's request_ref
	ID     string // request id; also the message id (idempotency may make it stable)
	Model  string
	Stream bool
	// IncludeUsage is stream_options.include_usage: the client wants a usage
	// chunk at the end of the stream.
	IncludeUsage bool

	Messages []session.ChatMessage
	Tools    []session.ToolSpec

	ToolChoice        string // "" | auto | none | required | function:<name>
	ParallelToolCalls *bool
	Temperature       *float64
	TopP              *float64
	MaxTokens         int
	Stop              []string
	Seed              *int64
	ResponseFormat    map[string]any

	// User and Metadata are the client's own fields, untrusted by design.
	User     string
	Metadata map[string]any
	// ConversationID is the untrusted grouping hint resolved from headers or metadata.
	ConversationID string

	// Bytes is the request body's size, for the payload's metadata.
	Bytes int
}

// Params is the sampling-parameter view openai.request returns to script.
func (r *Request) Params() map[string]any {
	p := map[string]any{}
	if r.Temperature != nil {
		p["temperature"] = *r.Temperature
	}
	if r.TopP != nil {
		p["top_p"] = *r.TopP
	}
	if r.MaxTokens > 0 {
		p["max_tokens"] = r.MaxTokens
	}
	if len(r.Stop) > 0 {
		p["stop"] = r.Stop
	}
	if r.Seed != nil {
		p["seed"] = *r.Seed
	}
	if r.ResponseFormat != nil {
		p["response_format"] = r.ResponseFormat
	}
	if r.ParallelToolCalls != nil {
		p["parallel_tool_calls"] = *r.ParallelToolCalls
	}
	return p
}

// LuaView is the table openai.request returns: the full request, minus its
// handle. It is deliberately the client's own shape so a loop can inspect what
// was sent without a translation table in the docs.
func (r *Request) LuaView() map[string]any {
	out := map[string]any{
		"client":   r.Client,
		"model":    r.Model,
		"stream":   r.Stream,
		"messages": r.Messages,
		"params":   r.Params(),
	}
	if len(r.Tools) > 0 {
		out["tools"] = r.Tools
	}
	if r.ToolChoice != "" {
		out["tool_choice"] = r.ToolChoice
	}
	if r.User != "" {
		out["user"] = r.User
	}
	if r.Metadata != nil {
		out["metadata"] = r.Metadata
	}
	return out
}

// Registry maps request refs to parsed requests for one channel driver. The
// driver removes an entry when its turn ends, or persists across instances via storedb.
type Registry struct {
	mu    sync.Mutex
	byRef map[string]*Request
	db    *storedb.DB
}

func NewRegistry() *Registry {
	return &Registry{byRef: map[string]*Request{}}
}

// SetStore enables shared cross-instance persistence for request payloads.
func (r *Registry) SetStore(target string) error {
	db, err := storedb.Open(target)
	if err != nil {
		return fmt.Errorf("chatreq: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := db.ExecDDL(ctx, `
		CREATE TABLE IF NOT EXISTS chat_requests (
			ref        TEXT PRIMARY KEY,
			data       TEXT NOT NULL,
			expires_at BIGINT NOT NULL
		)`); err != nil {
		_ = db.Close()
		return fmt.Errorf("chatreq schema: %w", err)
	}
	_ = db.ExecDDL(ctx, `CREATE INDEX IF NOT EXISTS idx_chat_requests_expires ON chat_requests (expires_at)`)
	r.mu.Lock()
	if r.db != nil {
		_ = r.db.Close()
	}
	r.db = db
	r.mu.Unlock()
	return nil
}

// Close releases any shared store handle.
func (r *Registry) Close() error {
	r.mu.Lock()
	db := r.db
	r.db = nil
	r.mu.Unlock()
	if db != nil {
		return db.Close()
	}
	return nil
}

// Add stores a request and returns its ref. A request that already has one
// keeps it (an idempotent retry joins the running request).
func (r *Registry) Add(req *Request) string {
	if req.Ref == "" {
		req.Ref = "rq-" + uuid.NewString()
	}
	r.mu.Lock()
	r.byRef[req.Ref] = req
	db := r.db
	r.mu.Unlock()
	if db != nil {
		if raw, err := json.Marshal(req); err == nil {
			now := time.Now()
			exp := now.Add(30 * time.Minute).UnixMilli()
			_, _ = db.Exec(context.Background(), `
				INSERT INTO chat_requests (ref, data, expires_at) VALUES (?, ?, ?)
				ON CONFLICT (ref) DO UPDATE SET data = excluded.data, expires_at = excluded.expires_at`,
				req.Ref, string(raw), exp)
			_, _ = db.Exec(context.Background(), `DELETE FROM chat_requests WHERE expires_at < ?`, now.UnixMilli())
		}
	}
	return req.Ref
}

// Get resolves a ref locally or from the shared store.
func (r *Registry) Get(ref string) (*Request, bool) {
	r.mu.Lock()
	req, ok := r.byRef[ref]
	db := r.db
	r.mu.Unlock()
	if ok {
		return req, true
	}
	if db != nil && ref != "" {
		var raw string
		err := db.QueryRow(context.Background(), `SELECT data FROM chat_requests WHERE ref = ? AND expires_at >= ?`,
			ref, time.Now().UnixMilli()).Scan(&raw)
		if err != nil && err != sql.ErrNoRows {
			return nil, false
		}
		if err == nil {
			var decoded Request
			if json.Unmarshal([]byte(raw), &decoded) == nil {
				// Only the ingress pod observes completion and may cache the request.
				return &decoded, true
			}
		}
	}
	return nil, false
}

// Remove drops a finished request.
func (r *Registry) Remove(ref string) {
	r.mu.Lock()
	delete(r.byRef, ref)
	db := r.db
	r.mu.Unlock()
	if db != nil && ref != "" {
		_, _ = db.Exec(context.Background(), `DELETE FROM chat_requests WHERE ref = ?`, ref)
	}
}

// Len reports how many requests are registered (tests and metrics).
func (r *Registry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byRef)
}

// Reset clears the registry (the admin/refresh path, tests).
func (r *Registry) Reset() {
	r.mu.Lock()
	r.byRef = map[string]*Request{}
	r.mu.Unlock()
}

// IngressText resolves the history only inside the host. It never becomes the
// message text visible to a script or written to a message journal.
func (r *Registry) IngressText(m session.Message) (string, bool) {
	ref, _ := m.Payload["request_ref"].(string)
	req, ok := r.Get(ref)
	if !ok || req.ID != m.ReplyTo {
		return "", false
	}
	var b strings.Builder
	for _, msg := range req.Messages {
		b.WriteString(msg.Content)
		b.WriteByte('\n')
		for _, part := range msg.Parts {
			if part.Text != "" {
				b.WriteString(part.Text)
				b.WriteByte('\n')
			}
		}
		for _, v := range []any{msg.ToolCalls, msg.ToolResult, msg.ThinkingBlocks} {
			if raw, err := json.Marshal(v); err != nil {
				return "", false
			} else if string(raw) != "null" {
				b.Write(raw)
				b.WriteByte('\n')
			}
		}
	}
	return strings.TrimSuffix(b.String(), "\n"), true
}
