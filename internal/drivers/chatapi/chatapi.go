// Package chatapi is the Chat Completions and Messages channel driver (type: chat).
//
// It is a channel, not a proxy: it authenticates, parses, correlates the reply
// and speaks SSE, and makes no decision about meaning. script decides — the route
// handler picks the session (one per request, or one per conversation) and the
// loop decides what the request is (forward it to a model, enrich it, answer it
// as an agent). The default loop is a faithful pass-through, so a client that is
// itself an agent gets exactly a model.
//
// The request body does not cross the script bridge (D6). The message carries a
// small payload with a request_ref; the parsed request lives in the shared
// chatreq registry, where llm.forward reads it and chat.request exposes it on
// demand.
package chatapi

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/sandclave/sandclave/internal/core/chatreq"
	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/supervisor"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
)

// Defaults. The timeout is the whole request, not one model call; a coding
// turn that runs tools can legitimately take minutes.
const (
	DefaultPath            = "/v1/"
	DefaultTimeout         = 600 * time.Second
	DefaultMaxRequestBytes = 32 << 20
)

// heartbeatInterval is how often an idle SSE stream sends a comment line so a
// proxy does not close it. A variable so a test can observe the beat.
var heartbeatInterval = 15 * time.Second

// Options is one chat channel's resolved configuration.
type Options struct {
	// Path is the prefix the endpoints hang off; it ends with "/".
	Path string
	// Agents are the exposed agent names, in /v1/models order. The request's
	// model names one of them.
	Agents []string
	// Protocols selects the mounted APIs. Nil enables both.
	Protocols []string
	// Auth is user_token | key | none, already validated against the config.
	Auth string
	// Keys are the resolved shared keys for auth: key.
	Keys []string
	// TokenUser resolves a per-user bearer token for auth: user_token.
	TokenUser func(token string) (userID string, ok bool)
	// Timeout bounds one whole request.
	Timeout time.Duration
	// MaxRequestBytes bounds the POST body.
	MaxRequestBytes int
	// ExposeReasoning sends model reasoning as reasoning_content.
	ExposeReasoning bool
	// Ready reports whether the instance is serving; false answers 503.
	Ready func() bool
	// StopSession terminates one session (for a cancelled ephemeral request).
	StopSession func(sessionKey string)
	// Store, Media, and Policy are the channel media policy: a data-URL image
	// is ingested through them before it reaches a provider.
	Store  media.Store
	Media  *media.Service
	Policy media.Policy
	// Requests is the parsed-request registry shared with llm.forward.
	Requests *chatreq.Registry
	// OriginOwner stamps inbound turns with this instance's owner id for cross-AZ reply relay.
	OriginOwner string
	// DefaultUserUUID stamps a core-owned tenant UUID (e.g. "cell:<cid>") onto
	// auth:key inbound turns in virtual-cell mode.
	DefaultUserUUID string
	// QualifyAgent maps an external model/agent name to the internal routed name
	// (e.g. "assistant" -> "cell:<cid>/assistant").
	QualifyAgent func(string) string
}

// Driver serves the selected HTTP endpoints and implements the gateway's delivery
// interfaces.
type Driver struct {
	name    string
	path    string
	agents  []string
	exposed map[string]bool
	auth    string
	keys    [][]byte
	opt     Options
	sink    router.Sink
	log     *slog.Logger

	seq atomic.Uint64

	mu      sync.Mutex
	pending map[string]*turn // reply id → running turn
	idem    map[string]*turn // Idempotency-Key hash → running turn
}

// New constructs the driver and mounts its routes on the shared listener.
func New(name string, opt Options, sink router.Sink, srv *httpd.Server, log *slog.Logger) *Driver {
	if opt.Path == "" {
		opt.Path = DefaultPath
	}
	if opt.Timeout <= 0 {
		opt.Timeout = DefaultTimeout
	}
	if opt.MaxRequestBytes <= 0 {
		opt.MaxRequestBytes = DefaultMaxRequestBytes
	}
	if opt.Requests == nil {
		opt.Requests = chatreq.NewRegistry()
	}
	d := &Driver{
		name:    name,
		path:    opt.Path,
		agents:  append([]string(nil), opt.Agents...),
		exposed: make(map[string]bool, len(opt.Agents)),
		auth:    opt.Auth,
		opt:     opt,
		sink:    sink,
		log:     log.With("driver", "chatapi", "channel", name),
		pending: map[string]*turn{},
		idem:    map[string]*turn{},
	}
	for _, a := range opt.Agents {
		d.exposed[a] = true
	}
	for _, k := range opt.Keys {
		d.keys = append(d.keys, []byte(k))
	}
	if srv != nil {
		srv.Handle(d.path, d.handleCatchAll)
		if opt.Protocols == nil || slices.Contains(opt.Protocols, "openai") {
			srv.Handle(d.path+"chat/completions", d.handleChat)
			srv.Handle(d.path+"models", d.handleModels)
			srv.Handle(d.path+"models/", d.handleModel)
		}
		if opt.Protocols == nil || slices.Contains(opt.Protocols, "anthropic") {
			srv.Handle(d.path+"messages", d.handleChat)
			srv.Handle(d.path+"messages/count_tokens", d.handleChat)
		}
	}
	return d
}

// ServeHTTP dispatches OpenAI/Anthropic chat routes relative to d.path when
// mounted dynamically (e.g. under a virtual-cell prefix).
func (d *Driver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, d.path)
	if !strings.HasPrefix(r.URL.Path, d.path) {
		d.handleCatchAll(w, r)
		return
	}
	oaEnabled := d.opt.Protocols == nil || slices.Contains(d.opt.Protocols, "openai")
	anEnabled := d.opt.Protocols == nil || slices.Contains(d.opt.Protocols, "anthropic")
	switch {
	case oaEnabled && rel == "chat/completions":
		d.handleChat(w, r)
	case oaEnabled && rel == "models":
		d.handleModels(w, r)
	case oaEnabled && strings.HasPrefix(rel, "models/"):
		d.handleModel(w, r)
	case anEnabled && (rel == "messages" || rel == "messages/count_tokens"):
		d.handleChat(w, r)
	default:
		d.handleCatchAll(w, r)
	}
}

func (d *Driver) qualifyAgent(agent string) string {
	if d.opt.QualifyAgent != nil {
		return d.opt.QualifyAgent(agent)
	}
	return agent
}

func (d *Driver) Name() string { return d.name }

// HasWaiter implements gateway.WaiterChecker.
func (d *Driver) HasWaiter(replyTo string) bool {
	return d.lookup(replyTo) != nil
}

// lookup resolves the turn a reply belongs to.
func (d *Driver) lookup(replyTo string) *turn {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pending[replyTo]
}

// Deliver implements gateway.Driver: session.send on this channel appends to
// the turn's content (3.4).
func (d *Driver) Deliver(replyTo, text string, attachments []media.Part) error {
	t := d.lookup(replyTo)
	if t == nil {
		return fmt.Errorf("chat channel %q has no pending request %q", d.name, replyTo)
	}
	return t.Deliver(replyTo, text, attachments)
}

// DeliverReply implements gateway.ReplyDriver.
func (d *Driver) DeliverReply(replyTo string, r gateway.Reply) error {
	t := d.lookup(replyTo)
	if t == nil {
		return fmt.Errorf("chat channel %q has no pending request %q", d.name, replyTo)
	}
	return t.DeliverReply(replyTo, r)
}

// DeliverDelta implements gateway.DeltaDriver.
func (d *Driver) DeliverDelta(replyTo, text string) error {
	t := d.lookup(replyTo)
	if t == nil {
		return fmt.Errorf("chat channel %q has no pending request %q", d.name, replyTo)
	}
	return t.DeliverDelta(replyTo, text)
}

// EndTurn implements gateway.TurnDriver. A turn the driver no longer knows is
// not an error: the request timed out and its record is gone.
func (d *Driver) EndTurn(replyTo string, err error) {
	if t := d.lookup(replyTo); t != nil {
		t.EndTurn(replyTo, err)
	}
}

// handleCatchAll answers anything else under the channel's path in OpenAI's
// error envelope, rather than httpd's plain-text 404.
func (d *Driver) handleCatchAll(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotFound, "invalid_request_error", "unknown_endpoint",
		fmt.Sprintf("%s %s is unavailable on this channel", r.Method, r.URL.Path))
}

func (d *Driver) handleChat(w http.ResponseWriter, r *http.Request) {
	count := r.URL.Path == d.path+"messages/count_tokens"
	messages := count || r.URL.Path == d.path+"messages"
	if messages {
		w = &messagesWriter{w}
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "method_not_allowed", "this endpoint accepts POST only")
		return
	}
	if d.opt.Ready != nil && !d.opt.Ready() {
		writeError(w, http.StatusServiceUnavailable, "server_error", "server_unavailable", "the runtime is draining; retry shortly")
		return
	}
	userUUID, from, ok := d.authenticate(w, r)
	if !ok {
		return
	}

	body, tooLarge, err := readBody(r, d.opt.MaxRequestBytes)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request_error", "invalid_request_error", "could not read the request body: "+err.Error())
		return
	}
	if tooLarge {
		writeError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "request_too_large",
			fmt.Sprintf("request body exceeds max_request_bytes (%d)", d.opt.MaxRequestBytes))
		return
	}
	var req *chatreq.Request
	var agent string
	var perr *apiError
	if messages {
		req, agent, perr = d.parseAnthropic(body, r.Header, userUUID, count)
	} else {
		req, agent, perr = d.parseWithUser(body, r.Header, userUUID)
	}
	if perr != nil {
		writeError(w, perr.status, perr.typ, perr.code, perr.message)
		return
	}

	if count {
		// Counting never creates a turn or contacts a provider.
		w.Header().Set("X-Sandclave-Token-Count", "estimate")
		writeJSON(w, http.StatusOK, map[string]int{"input_tokens": estimateInput(req)})
		return
	}

	// Idempotency: a retried request joins the turn that is still running; a
	// retry after that turn finished is a new turn. The key is scoped to the
	// caller, body and resolved conversation. Identical bodies can belong to
	// different sessions when the client supplies the conversation by header.
	var idemHash string
	if idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key")); idemKey != "" {
		bodySum := sha256.Sum256(body)
		h := sha256.New()
		h.Write([]byte(from))
		h.Write([]byte{0})
		h.Write([]byte(idemKey))
		h.Write([]byte{0})
		h.Write(bodySum[:])
		// Includes protocol, resolved session, purpose and subagent.
		_ = json.NewEncoder(h).Encode(req.Client)
		idemHash = hex.EncodeToString(h.Sum(nil)[:16])
	}

	d.mu.Lock()
	var t *turn
	if idemHash != "" {
		t = d.idem[idemHash]
	}
	joined := t != nil
	if t == nil {
		// A turn is always a fresh request id. The Idempotency-Key joins the
		// turn that is still running; a repeat after it finished is a new turn
		// (the plan's rule), and reusing the id would let it collide with the
		// old ephemeral session while that one is still exiting.
		req.ID = "req-" + uuid.NewString()
		d.opt.Requests.Add(req)
		t = newTurn(d, req)
		t.idemKey = idemHash
		ttl := d.opt.Timeout
		if ttl <= 0 {
			ttl = DefaultTimeout
		}
		turnRef := t
		t.expireTimer = time.AfterFunc(ttl+time.Minute, func() {
			d.remove(turnRef)
		})
		d.pending[req.ID] = t
		if idemHash != "" {
			d.idem[idemHash] = t
		}
	}
	t.attach()
	d.mu.Unlock()

	if !joined {
		routedAgent := d.qualifyAgent(agent)
		msg := d.messageFor(req, routedAgent, from, userUUID, len(body))
		// A retried request is the same *message*: its id is derived from the
		// Idempotency-Key (a hash, never the raw header) so an audit trail or a
		// deduplicating consumer sees one message. The request/session id stays
		// fresh per turn, because a repeat after the turn finished is a new turn.
		if idemHash != "" {
			msg.ID = "msg-" + idemHash
		}
		d.sink.Submit(router.Inbound{
			Channel: d.name,
			Agent:   routedAgent,
			Message: msg,
			// Delivery happens in the router goroutine. A refusal (ephemeral
			// cap, unknown agent, a route that dropped the message) comes back
			// here so the request can answer at once instead of waiting out
			// its timeout.
			Fail: func(err error) { t.EndTurn(t.id, err) },
		})
	}

	// The turn's own mode decides the wire form. A joined request has the same
	// body as the one that started the turn, so the two always agree.
	if t.stream {
		d.serveStream(w, r, t)
		return
	}
	d.serveBuffered(w, r, t)
}

func (d *Driver) handleModels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "method_not_allowed", "models accepts GET only")
		return
	}
	if _, _, ok := d.authenticate(w, r); !ok {
		return
	}
	data := make([]map[string]any, 0, len(d.agents))
	for _, a := range d.agents {
		data = append(data, modelObject(a))
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": data})
}

func (d *Driver) handleModel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "invalid_request_error", "method_not_allowed", "models/{id} accepts GET only")
		return
	}
	if _, _, ok := d.authenticate(w, r); !ok {
		return
	}
	id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, d.path), "models/")
	if !d.exposed[id] {
		writeError(w, http.StatusNotFound, "invalid_request_error", "model_not_found",
			fmt.Sprintf("the model %q does not exist; this channel exposes %s", id, strings.Join(d.agents, ", ")))
		return
	}
	writeJSON(w, http.StatusOK, modelObject(id))
}

func modelObject(id string) map[string]any {
	return map[string]any{
		"id":       id,
		"object":   "model",
		"created":  0,
		"owned_by": "sandclave",
	}
}

// authenticate resolves the caller. user_token stamps the profile onto the
// message's provenance; key and none stamp known-empty, which is what keeps
// the sender-address fallback from minting a tenant out of a key label.
func (d *Driver) authenticate(w http.ResponseWriter, r *http.Request) (userUUID *string, from string, ok bool) {
	switch d.auth {
	case "user_token":
		token := bearerToken(r)
		if token == "" || d.opt.TokenUser == nil {
			writeError(w, http.StatusUnauthorized, "invalid_request_error", "invalid_api_key", "missing bearer token")
			return nil, "", false
		}
		user, found := d.opt.TokenUser(token)
		if !found {
			writeError(w, http.StatusUnauthorized, "invalid_request_error", "invalid_api_key", "the bearer token is unknown or revoked")
			return nil, "", false
		}
		u := user
		return &u, "user:" + d.name + ":" + user, true
	case "key":
		presented := bearerToken(r)
		if presented == "" {
			presented = r.Header.Get("x-api-key")
		}
		if presented == "" || !d.keyMatches(presented) {
			writeError(w, http.StatusUnauthorized, "invalid_request_error", "invalid_api_key", "the API key is missing or wrong")
			return nil, "", false
		}
		userVal := ""
		if d.opt.DefaultUserUUID != "" {
			userVal = d.opt.DefaultUserUUID
		}
		digest := sha256.Sum256([]byte(presented))
		return &userVal, "user:" + d.name + ":key:" + hex.EncodeToString(digest[:16]), true
	default: // none
		empty := ""
		return &empty, "user:" + d.name + ":anonymous", true
	}
}

// keyMatches compares in constant time against every configured key, so a
// wrong key's position does not leak through timing.
func (d *Driver) keyMatches(presented string) bool {
	got := []byte(presented)
	match := 0
	for _, k := range d.keys {
		match |= subtle.ConstantTimeCompare(got, k)
	}
	return match == 1
}

func bearerToken(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if h == "" {
		return ""
	}
	if len(h) >= 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// readBody reads at most max+1 bytes so an oversized body is refused without
// buffering it all.
func readBody(r *http.Request, max int) ([]byte, bool, error) {
	b, err := io.ReadAll(io.LimitReader(r.Body, int64(max)+1))
	_ = r.Body.Close()
	if err != nil {
		return nil, false, err
	}
	if len(b) > max {
		return nil, true, nil
	}
	return b, false, nil
}

// messageFor builds the small message the router and loop see. The body stays
// in the registry (D6): the payload carries metadata and a handle.
func (d *Driver) messageFor(req *chatreq.Request, agent, from string, userUUID *string, bytes int) session.Message {
	payload := map[string]any{
		"api":           "openai.chat",
		"client":        req.Client,
		"request_id":    req.ID,
		"request_ref":   req.Ref,
		"model":         req.Model,
		"stream":        req.Stream,
		"message_count": len(req.Messages),
		"has_tools":     len(req.Tools) > 0,
		"bytes":         bytes,
	}
	if req.ConversationID != "" {
		payload["conversation_id"] = req.ConversationID
	}
	if req.User != "" {
		payload["user"] = req.User
	}
	if req.Metadata != nil {
		payload["metadata"] = req.Metadata
	}
	return session.Message{
		ID:          req.ID,
		Type:        "user",
		From:        from,
		Text:        lastUserText(req.Messages),
		Channel:     d.name,
		ReplyTo:     req.ID,
		OriginOwner: d.opt.OriginOwner,
		Payload:     payload,
		Provenance: &session.Provenance{
			Kind:      "channel",
			Principal: from,
			UserUUID:  userUUID,
		},
		Ts: time.Now().Unix(),
	}
}

// lastUserText is the message's display text: the last
// user turn's text parts, or empty when the last turn is a tool result.
func lastUserText(msgs []session.ChatMessage) string {
	if len(msgs) == 0 {
		return ""
	}
	last := msgs[len(msgs)-1]
	if last.Role == "tool" {
		return ""
	}
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role != "user" {
			continue
		}
		var b strings.Builder
		b.WriteString(msgs[i].Content)
		for _, p := range msgs[i].Parts {
			if p.Type == "text" && p.Text != "" {
				if b.Len() > 0 {
					b.WriteByte('\n')
				}
				b.WriteString(p.Text)
			}
		}
		return b.String()
	}
	return ""
}

// remove forgets a finished turn, so a retry after it is a new turn.
func (d *Driver) remove(t *turn) {
	if t.expireTimer != nil {
		t.expireTimer.Stop()
	}
	d.mu.Lock()
	delete(d.pending, t.id)
	if t.idemKey != "" && d.idem[t.idemKey] == t {
		delete(d.idem, t.idemKey)
	}
	d.mu.Unlock()
	t.forgetRequest()
}

// leave is one HTTP request giving up on its turn: the client went away, or
// the request's deadline passed. When nobody is left listening, a one-turn
// session has no reason to keep spending tokens, so it is stopped — and taken
// out of the idempotency table first, so a retry that arrives while it is
// winding down starts a fresh turn instead of joining one that is being
// cancelled. A conversation's turn is left to finish: its effects (memory,
// state) are the conversation's, and a retry can still join it and read the
// answer from the start.
func (d *Driver) leave(t *turn) {
	if !t.detach() {
		return
	}
	stoppable := d.stoppable(t)
	if !stoppable && d.opt.StopSession != nil && t.idemKey != "" {
		return
	}
	d.mu.Lock()
	// An attach between the detach above and here means a retry joined after
	// all: the turn has a listener again and must keep running.
	t.mu.Lock()
	orphaned := t.listeners == 0 && !t.ended
	t.mu.Unlock()
	if orphaned && t.idemKey != "" && d.idem[t.idemKey] == t {
		delete(d.idem, t.idemKey)
	}
	d.mu.Unlock()
	if orphaned {
		d.remove(t)
		if stoppable {
			d.opt.StopSession(t.agent + "|req:" + t.id)
		}
	}
}

// stoppable reports whether the session behind a turn is the one-turn session
// the built-in route gives a request with no conversation id (3.5). A custom
// route that keys differently makes the stop a no-op rather than a wrong kill.
func (d *Driver) stoppable(t *turn) bool {
	return d.opt.StopSession != nil && t.agent != "" && t.conversationID == ""
}

func writeError(w http.ResponseWriter, status int, typ, code, message string) {
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "1")
	}
	if _, ok := w.(*messagesWriter); ok {
		writeJSON(w, status, messagesError(status, message))
		return
	}
	writeJSON(w, status, map[string]any{"error": errorEnvelope(typ, code, message)})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// statusForError maps a turn failure to the HTTP contract. The loop's failures
// arrive as error strings; the two the table names by code are recognised by
// their markers, and everything else is an upstream error.
func statusForError(err error) (status int, typ, code, message string) {
	if err == nil {
		return http.StatusOK, "", "", ""
	}
	msg := err.Error()
	var timedOut *turnTimeout
	var unknownAgent *supervisor.UnknownAgentError
	switch {
	case errors.As(err, &timedOut):
		return http.StatusGatewayTimeout, "timeout", "timeout", msg
	case errors.As(err, &unknownAgent):
		return http.StatusNotFound, "invalid_request_error", "model_not_found", fmt.Sprintf("the model %q does not exist", unknownAgent.Agent)
	case errors.Is(err, router.ErrNotRouted):
		return http.StatusServiceUnavailable, "server_error", "server_unavailable", "the deployment's route did not hand this request to an agent"
	case errors.Is(err, router.ErrQueueFull):
		return http.StatusServiceUnavailable, "server_error", "server_unavailable", "the router ingress queue is full; retry shortly"
	case errors.Is(err, session.ErrSafetyBlocked) || strings.Contains(msg, "blocked by safety"):
		return http.StatusBadRequest, "invalid_request_error", "content_filter", msg
	case strings.Contains(msg, "user_quota_exhausted"):
		return http.StatusTooManyRequests, "insufficient_quota", "insufficient_quota", "the user's quota is exhausted"
	case strings.Contains(msg, "budget_exhausted"):
		return http.StatusTooManyRequests, "insufficient_quota", "insufficient_quota", "the agent's token budget is exhausted"
	case errors.Is(err, supervisor.ErrTenantBusy), errors.Is(err, supervisor.ErrSessionCap):
		return http.StatusTooManyRequests, "rate_limit_exceeded", "rate_limit_exceeded", msg
	case strings.Contains(msg, "upstream_error: "):
		// llm.forward marks a failure of the model call itself. The upstream's
		// own words stay in the log: they can carry a URL or a key fragment.
		return http.StatusBadGateway, "upstream_error", "upstream_error", "the model call failed; the upstream error was logged"
	case strings.Contains(msg, "invalid_request"), strings.Contains(msg, "has no equivalent"), strings.Contains(msg, "tool_choice names function"):
		// The request asked for something the agent's model cannot do
		// (a response_format or a named tool choice with no equivalent, a
		// remote media URL the provider cannot take). The client can act on
		// the message, so it is passed on.
		return http.StatusBadRequest, "invalid_request_error", "invalid_request_error", msg
	default:
		// Anything else is the agent's own loop failing — a bug in its script, a
		// reload or shutdown mid-turn. Blaming the model for that would send an
		// operator looking in the wrong place.
		return http.StatusInternalServerError, "server_error", "server_error", "the agent could not complete this request; the error was logged"
	}
}
