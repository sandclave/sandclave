// Package llm is the LLM driver: named model configurations behind a single
// streaming-first API. Providers: anthropic, openai, and openai-responses —
// each targeting Anthropic/OpenAI-compatible endpoints via base_url. All
// providers normalize into one event stream; Chat is just a buffered stream.
package llm

import (
	"context"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"github.com/sandclave/sandclave/internal/core/session"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/netguard"
)

// Message is a single chat turn. Content is plain text; Parts carries
// multimodal content (text + media descriptors) when set — the plain-text
// path is untouched for existing callers. ToolCalls is set on an assistant
// turn that requested tools; ToolCallID and ToolResult are set on a "tool"
// role turn that carries a tool's result back to the model. ThinkingBlocks
// on an assistant turn replays reasoning content captured from an earlier
// reply (Anthropic requires it on continuations when thinking is enabled);
// only the Anthropic serializer consumes it — providers without replay
// semantics ignore the field.
type Message struct {
	Role           string           `json:"role"`
	Content        string           `json:"content,omitempty"`
	Parts          []media.Part     `json:"parts,omitempty"`
	ToolCalls      []ToolCall       `json:"tool_calls,omitempty"`
	ToolCallID     string           `json:"tool_call_id,omitempty"`
	ToolResult     any              `json:"tool_result,omitempty"`
	ThinkingBlocks []map[string]any `json:"thinking_blocks,omitempty"`
}

// hasMedia reports whether any message in the list carries non-text parts.
func hasMedia(msgs []Message) bool {
	for _, m := range msgs {
		for _, p := range m.Parts {
			if p.Type != "text" {
				return true
			}
		}
	}
	return false
}

// dataURI renders a media part as a data: URL. Requires Data (base64) to be
// resolved; MIME defaults to application/octet-stream.
func dataURI(p media.Part) string {
	mime := p.MIME
	if mime == "" {
		mime = "application/octet-stream"
	}
	return "data:" + mime + ";base64," + p.Data
}

// ToolCall is one tool invocation the model requested. Args is the parsed
// arguments object.
type ToolCall struct {
	ID   string         `json:"id,omitempty"`
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
	// Raw is the provider's own argument text, when it sent one. Args is the
	// decoded form a loop reads; Raw is what a channel hands back to a client
	// that asked for the model's output unchanged — decoding and re-encoding
	// loses the difference between [] and {} once the value has been a script
	// table, drops nulls, and rounds integers above 2^53.
	Raw string `json:"arguments,omitempty"`
}

// ToolDef is the provider-agnostic shape a loop passes in opts.Tools. Each
// provider reshapes it to its native request format in its open func.
type ToolDef struct {
	Name        string
	Description string
	Parameters  map[string]any
}

// Opts are per-call overrides from script (llm.chat opts).
type Opts struct {
	Temperature *float64
	MaxTokens   int
	Thinking    string // "" | off | low | medium | high | xhigh | max (see Thinking)
	Tools       []ToolDef
	// ToolChoice is "auto", "none", "required", or "function:<name>" for a
	// named function. Empty means the provider's default.
	ToolChoice        string
	ParallelToolCalls *bool
	TopP              *float64
	Stop              []string
	Seed              *int64
	// ResponseFormat is the OpenAI-shaped structured-output object:
	// {"type":"text"|"json_object"|"json_schema", ...}. Providers with no
	// equivalent refuse it rather than silently dropping the request's shape.
	ResponseFormat map[string]any
	// Passthrough marks options and messages that came from a client's request
	// (llm.forward) rather than from the loop's author. It changes two things.
	// An option the provider cannot express is dropped instead of refused —
	// a client that always sends temperature must still get an answer — except
	// response_format and a named tool choice, where a silent drop would
	// change what the caller receives. And the runtime does not itself fetch a
	// media URL the client supplied: a provider that fetches URLs gets the URL,
	// one that needs the bytes uploaded refuses the part.
	Passthrough bool
}

// Usage counts tokens as reported by the provider (0 when unknown).
// Reasoning is the provider's separate count of thinking tokens where it
// reports one (OpenAI-shaped completion/output token details); Anthropic and
// Gemini fold thinking into Output, so it stays 0 there.
//
// Cached is prompt tokens served from the provider's prompt cache, billed at a
// discount; CacheWrite is tokens written into it. Only Anthropic bills cache
// creation separately (and is the only provider reporting it here) — elsewhere
// CacheWrite stays 0.
type Usage struct {
	Input      int `json:"input"`
	Output     int `json:"output"`
	Cached     int `json:"cached,omitempty"`
	CacheWrite int `json:"cache_write,omitempty"`
	Reasoning  int `json:"reasoning,omitempty"`
}

// Reply is one buffered completion: the assistant text plus everything the
// provider reported alongside it. Thinking is the reasoning content joined
// for reading ("" when the provider sent none); ThinkingBlocks are the raw
// provider blocks — defined only where the provider defines them (Anthropic
// thinking/redacted_thinking, Responses reasoning items, Gemini thought
// parts), nil on Chat Completions, where reasoning is a bare string. The
// blocks round-trip: passing them back as thinking_blocks on an assistant
// message replays them (Anthropic requires this for multi-round tool use).
type Reply struct {
	Text           string
	Thinking       string
	ThinkingBlocks []map[string]any
	ToolCalls      []ToolCall
	Media          []media.Part
	Usage          Usage
	// FinishReason is why the model stopped, in the OpenAI vocabulary every
	// provider's own value is mapped to: "stop", "length" (the output limit
	// cut the answer short), "tool_calls" or "content_filter". Empty when the
	// provider did not say.
	FinishReason string
}

// Frame is one llm.stream.next step. Delta is a text fragment; on Done the
// terminal fields carry the full reply payload (Usage, ToolCalls, Thinking,
// ThinkingBlocks, Media — the same values Chat would have returned).
type Frame struct {
	Delta          string
	Done           bool
	Usage          Usage
	ToolCalls      []ToolCall
	Media          []media.Part
	Thinking       string
	ThinkingBlocks []map[string]any
	FinishReason   string // terminal only; see Reply.FinishReason
}

// event is one normalized provider event: a text delta, terminal usage, an
// error, or the assembled tool_calls at stream end. Exactly one of the fields
// is meaningful per event; a closed channel means the stream is over.
// thinking/thinkingBlocks/media are terminal-only: providers assemble them
// internally and attach the full payload to their end-of-stream events, so
// consumers see it exactly once, with toolCalls and/or usage.
type event struct {
	delta          string
	usage          Usage
	err            error
	toolCalls      []ToolCall
	media          []media.Part
	thinking       string
	thinkingBlocks []map[string]any
	finish         string // terminal: the normalised finish reason, when known
}

// Manager resolves model names to provider clients and owns live streams.
// The model set is hot-swappable (Upsert/Remove/SetAll, e.g. from the admin
// web UI): resolution happens per call, so an edit takes effect on the next
// request without touching live sessions.
type Manager struct {
	mmu                  sync.RWMutex // guards models
	models               map[string]config.Model
	http                 *http.Client
	guardedHTTP          *http.Client
	guardedHTTPResolver  func(ctx context.Context, modelName string) *http.Client
	downloadHTTPResolver func(ctx context.Context, cellID string) *http.Client
	log                  *slog.Logger

	mu      sync.Mutex
	streams map[string]*Stream

	// resolveSecret lazily resolves a model api_key that is still a raw
	// reference (${VAR} / cred:<service>) — i.e. loaded via the configdir
	// path. Wired from main with a config.Resolver; nil means "treat every
	// key as a literal" (the legacy path expands at load, so keys arrive
	// literal). A failed resolution is NOT cached: the next call retries.
	resolveSecret func(raw string) (string, bool)

	// modelLoader lazily resolves virtual-cell model configurations on demand.
	modelLoader func(ctx context.Context, name string) (config.Model, bool, error)

	// userKeys supplies the acting user's own key for key_source:user models.
	// nil means no resolver is wired, and every user-keyed call fails closed.
	userKeys UserKeySource
}

// UserKeySource resolves the key a key_source:user model sends, for the user
// the request acts for. The user is read from ctx by the implementation (the
// session layer stamps it), which keeps this package free of session imports.
//
// Key returns ErrNoUser when ctx carries no user. refresh asks for a key other
// than the one handed out last, because the provider rejected that one; an
// implementation that cannot obtain a new key returns an error.
type UserKeySource interface {
	Key(ctx context.Context, service string, refresh bool) (string, error)
}

// ErrNoUser is what a UserKeySource returns for a request that acts for nobody
// (engine-internal traffic, an unlinked handle). A user-keyed model has no key
// to send then, and the call fails rather than borrowing one.
var ErrNoUser = errors.New("no user in context: a key_source:user model needs the acting user's key")

// SetSecretResolver installs the lazy api_key resolver (see the field).
func (m *Manager) SetSecretResolver(fn func(string) (string, bool)) {
	m.resolveSecret = fn
}

// SetUserKeys installs the per-user key resolver for key_source:user models.
func (m *Manager) SetUserKeys(src UserKeySource) {
	m.userKeys = src
}

// SetModelLoader installs an on-demand loader for model entries not preloaded
// into memory (used for virtual-cell models).
func (m *Manager) SetModelLoader(fn func(ctx context.Context, name string) (config.Model, bool, error)) {
	m.modelLoader = fn
}

// SetGuardedHTTPClient overrides the SSRF-guarded HTTP client used for
// virtual-cell models (intended for tests).
func (m *Manager) SetGuardedHTTPClient(c *http.Client) {
	m.guardedHTTP = c
}

// SetGuardedHTTPClientResolver installs a per-request resolver for SSRF-guarded
// HTTP clients used by virtual-cell models (e.g. per-cell egress proxies).
func (m *Manager) SetGuardedHTTPClientResolver(fn func(ctx context.Context, modelName string) *http.Client) {
	m.guardedHTTPResolver = fn
}

// SetDownloadHTTPClientResolver installs a per-cell resolver for SSRF-guarded
// HTTP clients used when downloading remote media URLs during LLM calls (e.g.
// Gemini Files API uploads), including calls targeting shared platform models.
func (m *Manager) SetDownloadHTTPClientResolver(fn func(ctx context.Context, cellID string) *http.Client) {
	m.downloadHTTPResolver = fn
}

type cellCtxKey struct{}

// WithCell tags ctx with the owning virtual cell ID so provider-side media
// downloads always route through that cell's egress policy.
func WithCell(ctx context.Context, cellID string) context.Context {
	if cellID == "" {
		return ctx
	}
	return context.WithValue(ctx, cellCtxKey{}, cellID)
}

// CellFromCtx returns the virtual cell ID tagged on ctx, or "".
func CellFromCtx(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(cellCtxKey{}).(string); ok {
		return v
	}
	return ""
}

type downloadClientCtxKey struct{}

func withDownloadClient(ctx context.Context, c *http.Client) context.Context {
	if c == nil {
		return ctx
	}
	return context.WithValue(ctx, downloadClientCtxKey{}, c)
}

func downloadClientFromCtx(ctx context.Context) *http.Client {
	if ctx == nil {
		return nil
	}
	if c, ok := ctx.Value(downloadClientCtxKey{}).(*http.Client); ok {
		return c
	}
	return nil
}

func (m *Manager) downloadClientFor(ctx context.Context, modelName string) *http.Client {
	cellID := CellFromCtx(ctx)
	if cellID == "" && strings.HasPrefix(modelName, "cell:") {
		rest := strings.TrimPrefix(modelName, "cell:")
		if idx := strings.IndexByte(rest, '/'); idx > 0 {
			cellID = rest[:idx]
		}
	}
	if cellID == "" {
		return nil
	}
	if m.downloadHTTPResolver != nil {
		if c := m.downloadHTTPResolver(ctx, cellID); c != nil {
			return c
		}
		return &http.Client{
			Transport: (netguard.Policy{DenyAll: true}).Transport(),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	if m.guardedHTTP != nil {
		return m.guardedHTTP
	}
	return &http.Client{
		Transport: (netguard.Policy{DenyAll: true}).Transport(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// clientForModel returns the HTTP client for name; virtual-cell models
// ("cell:...") always use the SSRF-guarded client.
func (m *Manager) clientForModel(ctx context.Context, name string) *http.Client {
	if strings.HasPrefix(name, "cell:") {
		if m.guardedHTTPResolver != nil {
			if c := m.guardedHTTPResolver(ctx, name); c != nil {
				return c
			}
		}
		if m.guardedHTTP != nil {
			return m.guardedHTTP
		}
	}
	return m.http
}

func (m *Manager) resolveModel(ctx context.Context, name string) (config.Model, error) {
	cfg, err := m.resolveWithContext(ctx, name)
	if err != nil {
		return config.Model{}, err
	}
	if cfg.UserKeyed() {
		return m.withUserKey(ctx, name, cfg, false)
	}
	isCellModel := strings.HasPrefix(name, "cell:")
	if !isCellModel && m.resolveSecret != nil && cfg.APIKey != "" {
		v, ok := m.resolveSecret(cfg.APIKey)
		if !ok {
			return config.Model{}, fmt.Errorf("model %q: cannot resolve api_key %q (set the env var or store the credential)", name, cfg.APIKey)
		}
		cfg.APIKey = v
	}
	if !isCellModel && cfg.Provider == "sandclave" && cfg.APIKey == "" {
		if envKey := os.Getenv("SANDCLAVE_CLOUD_KEY"); envKey != "" {
			cfg.APIKey = envKey
		}
	}
	return cfg, nil
}

// withUserKey stamps the acting user's key onto a user-keyed model's config.
// Whatever api_key the entry carries is discarded first, so a failure can only
// ever produce an error, never a request carrying some other key.
func (m *Manager) withUserKey(ctx context.Context, name string, cfg config.Model, refresh bool) (config.Model, error) {
	cfg.APIKey = ""
	if m.userKeys == nil {
		return config.Model{}, fmt.Errorf("model %q: key_source is user but no per-user key resolver is configured", name)
	}
	key, err := m.userKeys.Key(ctx, cfg.CredentialService(), refresh)
	if err != nil {
		return config.Model{}, fmt.Errorf("model %q: %w", name, err)
	}
	if key == "" {
		return config.Model{}, fmt.Errorf("model %q: the per-user key resolver returned an empty key", name)
	}
	cfg.APIKey = key
	return cfg, nil
}

// rekey is the one recovery a user-keyed request gets from a 401: the user's
// key may have been rotated or revoked upstream since it was cached, so ask the
// resolver for a fresh one. ok is false when the error was not a 401, the model
// is not user-keyed, or no fresh key could be had (that error is logged and the
// original 401 stands).
func (m *Manager) rekey(ctx context.Context, cfg config.Model, err error) (config.Model, bool) {
	if !cfg.UserKeyed() || !isUnauthorized(err) {
		return cfg, false
	}
	fresh, rerr := m.withUserKey(ctx, cfg.Model, cfg, true)
	if rerr != nil {
		m.log.Warn("llm: user key rejected and could not be refreshed", "model", cfg.Model, "err", rerr)
		return cfg, false
	}
	return fresh, true
}

func NewManager(models map[string]config.Model, log *slog.Logger) *Manager {
	return &Manager{
		models: cloneModels(models),
		http: &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return errors.New("stopped after 10 redirects")
				}
				if len(via) > 0 {
					prev := via[len(via)-1].URL
					if strings.EqualFold(prev.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http") {
						return errors.New("refusing https to http redirect")
					}
					if !strings.EqualFold(prev.Host, req.URL.Host) {
						req.Header.Del("Authorization")
						req.Header.Del("X-Api-Key")
						req.Header.Del("X-Goog-Api-Key")
						req.Header.Del("Api-Key")
					}
				}
				return nil
			},
		}, // per-request ctx carries the timeout
		guardedHTTP: &http.Client{
			Transport: netguard.Policy{}.Transport(),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		log:     log.With("driver", "llm"),
		streams: map[string]*Stream{},
	}
}

// cloneModels copies a model set, always returning a non-nil map so runtime
// Upsert can never assign into a nil map (a config with no models: key yields
// a nil map at boot).
func cloneModels(models map[string]config.Model) map[string]config.Model {
	out := make(map[string]config.Model, len(models))
	for k, v := range models {
		out[k] = v
	}
	return out
}

func (m *Manager) resolve(name string) (config.Model, error) {
	if name == "" {
		name = "default"
	}
	m.mmu.RLock()
	cfg, ok := m.models[name]
	m.mmu.RUnlock()
	if !ok {
		return config.Model{}, fmt.Errorf("unknown model %q", name)
	}
	return cfg, nil
}

func (m *Manager) resolveWithContext(ctx context.Context, name string) (config.Model, error) {
	if name == "" {
		name = "default"
	}
	m.mmu.RLock()
	cfg, ok := m.models[name]
	m.mmu.RUnlock()
	if ok {
		return cfg, nil
	}
	if m.modelLoader != nil {
		loaded, found, err := m.modelLoader(ctx, name)
		if err != nil {
			return config.Model{}, err
		}
		if found {
			m.Upsert(name, loaded)
			return loaded, nil
		}
	}
	return config.Model{}, fmt.Errorf("unknown model %q", name)
}

// Upsert adds or replaces a named model at runtime. In-flight requests keep
// the config they resolved with; the next call sees the new one.
func (m *Manager) Upsert(name string, cfg config.Model) {
	m.mmu.Lock()
	m.models[name] = cfg
	m.mmu.Unlock()
}

// Remove deletes a named model. In-flight requests are unaffected.
func (m *Manager) Remove(name string) {
	m.mmu.Lock()
	delete(m.models, name)
	m.mmu.Unlock()
}

// SetAll replaces the entire model set (e.g. reverting to the config file's
// models: section).
func (m *Manager) SetAll(models map[string]config.Model) {
	m.mmu.Lock()
	m.models = cloneModels(models)
	m.mmu.Unlock()
}

// List returns a copy of the current model set, keyed by name.
func (m *Manager) List() map[string]config.Model {
	m.mmu.RLock()
	defer m.mmu.RUnlock()
	return cloneModels(m.models)
}

// Get returns the live config for a named model ("" resolves to "default").
func (m *Manager) Get(name string) (config.Model, error) { return m.resolve(name) }

// Chat performs a full completion and returns the buffered reply: text,
// tool_calls requested at stream end, reported usage, and whatever thinking
// content the provider sent (passive capture — surfaced, never requested
// beyond what the thinking level already asks for).
func (m *Manager) Chat(ctx context.Context, model string, msgs []Message, opts Opts) (*Reply, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cfg, err := m.resolveModel(ctx, model)
	if err != nil {
		return nil, err
	}
	if dc := m.downloadClientFor(ctx, model); dc != nil {
		ctx = withDownloadClient(ctx, dc)
	}
	events, err := m.openWithRetry(ctx, m.clientForModel(ctx, model), cfg, msgs, opts)
	if err != nil {
		return nil, err
	}
	r := &Reply{}
	for ev := range events {
		if ev.err != nil {
			return nil, ev.err
		}
		r.Text += ev.delta
		r.Usage = ev.usage
		if ev.thinking != "" {
			r.Thinking = ev.thinking
		}
		if ev.thinkingBlocks != nil {
			r.ThinkingBlocks = ev.thinkingBlocks
		}
		if len(ev.toolCalls) > 0 {
			r.ToolCalls = ev.toolCalls
		}
		if len(ev.media) > 0 {
			r.Media = append(r.Media, ev.media...)
		}
		if ev.finish != "" {
			r.FinishReason = ev.finish
		}
	}
	return r, nil
}

// Stream is a live completion; Next blocks for the next delta.
type Stream struct {
	owner  string
	nextMu sync.Mutex
	ch     chan event
	cancel context.CancelFunc

	// Terminal payload captured from events as they pass through (usage and
	// tool calls may arrive on separate events before the close). Only
	// StreamNext touches these, and one loop calls it sequentially.
	usage    Usage
	calls    []ToolCall
	media    []media.Part
	thinking string
	blocks   []map[string]any
	finish   string
}

// StreamOpen starts a completion and returns a stream id for StreamNext.
func (m *Manager) StreamOpen(ctx context.Context, model string, msgs []Message, opts Opts) (string, error) {
	cfg, err := m.resolveModel(ctx, model)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithCancel(ctx)
	if dc := m.downloadClientFor(ctx, model); dc != nil {
		ctx = withDownloadClient(ctx, dc)
	}
	events, err := m.openWithRetry(ctx, m.clientForModel(ctx, model), cfg, msgs, opts)
	if err != nil {
		cancel()
		return "", err
	}
	id := "st-" + uuid.NewString()
	st := &Stream{owner: session.SessionKeyFromCtx(ctx), ch: make(chan event, 16), cancel: cancel}
	m.mu.Lock()
	m.streams[id] = st
	m.mu.Unlock()
	context.AfterFunc(ctx, func() { m.StreamClose(id) })
	go func() {
		defer close(st.ch)
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-events:
				if !ok {
					return
				}
				select {
				case st.ch <- ev:
				case <-ctx.Done():
					return
				}
			}
		}

	}()
	return id, nil
}

// StreamNext returns the next frame; done=true means the stream finished
// (usage, toolCalls, and the terminal thinking payload are valid then). A
// finished stream unregisters itself.
//
// A tool-call event ends the turn but is not the last event on the stream:
// every provider emits it immediately *before* the usage frame. Returning Done
// there — which this used to do — reported the call as costing nothing, and
// usage feeds the per-user ledger and the agent budget. It also left the stream
// registered, because that path never called StreamClose, so the entry, its
// cancel func, the response body and the provider goroutine survived until the
// process exited. So: keep receiving, accumulate, and return Done from the
// close. A usage-only frame is swallowed for the same reason — it carries no
// delta, and an empty delta reads to a script `for` as end-of-stream.
func (m *Manager) StreamNext(ctx context.Context, id string) (Frame, error) {
	m.mu.Lock()
	st, ok := m.streams[id]
	m.mu.Unlock()
	if !ok || st.owner != session.SessionKeyFromCtx(ctx) {
		return Frame{}, fmt.Errorf("unknown stream %q", id)
	}
	st.nextMu.Lock()
	defer st.nextMu.Unlock()
	for {
		select {
		case ev, open := <-st.ch:
			if !open {
				done := Frame{Done: true, Usage: st.usage, ToolCalls: st.calls, Media: st.media, Thinking: st.thinking, ThinkingBlocks: st.blocks, FinishReason: st.finish}
				m.StreamClose(id)
				return done, nil
			}
			if ev.finish != "" {
				st.finish = ev.finish
			}
			if ev.usage.Input != 0 || ev.usage.Output != 0 {
				st.usage = ev.usage
			}
			if len(ev.toolCalls) > 0 {
				st.calls = ev.toolCalls
			}
			if len(ev.media) > 0 {
				st.media = append(st.media, ev.media...)
			}
			if ev.thinking != "" {
				st.thinking = ev.thinking
			}
			if ev.thinkingBlocks != nil {
				st.blocks = ev.thinkingBlocks
			}
			if ev.err != nil {
				done := Frame{Done: true, Usage: st.usage, ToolCalls: st.calls, Media: st.media, Thinking: st.thinking, ThinkingBlocks: st.blocks, FinishReason: st.finish}
				m.StreamClose(id)
				return done, ev.err
			}
			if ev.delta != "" {
				return Frame{Delta: ev.delta, Usage: st.usage}, nil
			}
			// A tool call, or a usage-only frame: no delta to hand back, so keep
			// draining rather than reporting an empty one.
		case <-ctx.Done():
			m.StreamClose(id)
			return Frame{}, ctx.Err()
		}
	}
}

func (m *Manager) CloseOwnedStream(ctx context.Context, id string) {
	m.mu.Lock()
	st := m.streams[id]
	m.mu.Unlock()
	if st != nil && st.owner == session.SessionKeyFromCtx(ctx) {
		m.StreamClose(id)
	}
}

// StreamClose cancels and unregisters a stream (idempotent).
func (m *Manager) StreamClose(id string) {
	m.mu.Lock()
	st, ok := m.streams[id]
	delete(m.streams, id)
	m.mu.Unlock()
	if ok {
		st.cancel()
	}
}

// openWithRetry establishes the event stream, retrying establishment
// failures (transport, 429, 5xx). Once events flow, errors are terminal.
func (m *Manager) openWithRetry(ctx context.Context, client *http.Client, cfg config.Model, msgs []Message, opts Opts) (<-chan event, error) {
	retry := cfg.Retry
	if retry < 0 {
		retry = 0
	}
	var last error
	rekeyed := false
	for attempt := 0; attempt <= retry; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(500<<uint(attempt-1)) * time.Millisecond
			m.log.Warn("llm: retrying", "model", cfg.Model, "attempt", attempt, "backoff", backoff, "err", last)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		m.log.Debug("llm: chat request", "provider", cfg.Provider, "model", cfg.Model, "messages", len(msgs), "media", hasMedia(msgs), "attempt", attempt)
		events, retryable, err := m.open(ctx, client, cfg, msgs, opts)
		if err == nil {
			return events, nil
		}
		// A user-keyed request whose key was rejected gets one more try with a
		// freshly issued key. It does not consume a retry slot: a stale key is
		// not a provider fault, and rekey only succeeds once per call.
		if !rekeyed {
			if fresh, ok := m.rekey(ctx, cfg, err); ok {
				rekeyed, cfg = true, fresh
				attempt--
				continue
			}
		}
		last = err
		if !retryable {
			return nil, err
		}
	}
	return nil, last
}

// open dispatches to the provider. The bool marks the error retryable.
func (m *Manager) open(ctx context.Context, client *http.Client, cfg config.Model, msgs []Message, opts Opts) (<-chan event, bool, error) {
	if client == nil {
		client = m.http
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.TimeoutD())
	events, retryable, err := openProvider(ctx, client, cfg, msgs, opts)
	if err != nil {
		cancel()
		return nil, retryable, err
	}
	// the event channel outlives this function; cancel when it closes
	out := make(chan event, 16)
	go func() {
		defer cancel()
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-events:
				if !ok {
					return
				}
				if !sendEvent(ctx, out, ev) {
					return
				}
			}
		}
	}()
	return out, false, nil
}

func sendEvent(ctx context.Context, ch chan<- event, ev event) bool {
	select {
	case ch <- ev:
		return true
	case <-ctx.Done():
		return false
	}
}
