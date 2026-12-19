// Package gateway is the channel registry: session replies are routed back
// to the channel the inbound message arrived on.
package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/metrics"
)

// Driver is a live channel's delivery half (webhook, telegram, ...).
type Driver interface {
	Name() string
	// Deliver sends text (plus optional media attachments) to a
	// channel-specific target (chat id, pending webhook request id, ...).
	// A channel that cannot deliver media returns an error, never a silent
	// drop.
	Deliver(replyTo string, text string, attachments []media.Part) error
}

// PrefixDriver handles multiplexed delivery for dynamically provisioned
// virtual-cell channels sharing a namespace prefix (e.g. "tgm:<cell>:<bot>").
type PrefixDriver interface {
	DeliverFor(channel, replyTo, text string, attachments []media.Part) error
}

// PrefixDriverResolver is optionally implemented by a PrefixDriver to return
// the underlying concrete Driver for a channel name so optional interfaces
// (ReplyDriver, DeltaDriver, TurnDriver, WaiterChecker, ApprovalDriver) are
// preserved with exact fidelity (e.g. SSE streaming for chatapi channels and
// buffered delta fallback for plain text channels).
type PrefixDriverResolver interface {
	PrefixDriver
	ResolveDriver(channel string) (Driver, bool)
}

// ToolCall is one tool invocation in a structured reply. Arguments is the JSON
// encoding of the call's arguments — the wire form every OpenAI-shaped client
// concatenates.
type ToolCall struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// Usage is a reply's token accounting, translated from llm.Usage. It is a
// wire-shaped copy rather than an import so the gateway stays free of the LLM
// driver.
type Usage struct {
	Input      int `json:"input"`
	Output     int `json:"output"`
	Cached     int `json:"cached"`
	CacheWrite int `json:"cache_write"`
	Reasoning  int `json:"reasoning"`
}

// Reply is a finished assistant message. Text is the answer; ToolCalls are the
// invocations the model requested; FinishReason is "stop", "tool_calls",
// "length" or "content_filter". Usage is nil when the provider reported none.
type Reply struct {
	Text         string
	ToolCalls    []ToolCall
	FinishReason string
	Usage        *Usage
	Reasoning    string
}

// ReplyDriver is the optional structured half of a channel. A channel that does
// not implement it gets Deliver for the text, and an error for a reply that
// carries tool calls — a silent drop would look like a model that answered
// nothing.
type ReplyDriver interface {
	DeliverReply(replyTo string, r Reply) error
}

// DeltaDriver is the optional streaming half. A channel that does not implement
// it gets its deltas buffered in the registry and flushed on EndTurn, so a
// streaming loop still produces one complete text reply on every channel.
type DeltaDriver interface {
	DeliverDelta(replyTo string, text string) error
}

// ApprovalPrompt carries the redacted details of a pending action approval
// for channels or Studio to display and approve/deny via structured callbacks.
type ApprovalPrompt struct {
	ID          string         `json:"id"`
	SessionKey  string         `json:"session_key,omitempty"`
	Agent       string         `json:"agent,omitempty"`
	Action      string         `json:"action"`
	Destination string         `json:"destination,omitempty"`
	Description string         `json:"description,omitempty"`
	ArgsPreview map[string]any `json:"args_preview,omitempty"`
	ExpiresAt   int64          `json:"expires_at,omitempty"`
}

// ApprovalDriver is implemented by channels that handle interactive structured
// approvals natively (e.g., Studio UI, interactive button channels).
type ApprovalDriver interface {
	DeliverApproval(replyTo string, p ApprovalPrompt) error
}

// TurnDriver is the optional end-of-turn signal. EndTurn is called exactly once
// per turn: success, error, crash or cancellation. A channel that does not
// implement it needs nothing from it (the fallbacks above finish on Deliver).
type TurnDriver interface {
	EndTurn(replyTo string, err error)
}

// WaiterChecker reports whether this process currently holds an active waiter
// for replyTo (used for cross-instance reply relay routing).
type WaiterChecker interface {
	HasWaiter(replyTo string) bool
}

// RelayPublishFunc publishes a serialized channel event to the owning pod.
type RelayPublishFunc func(ctx context.Context, targetOwner, channel, replyTo, kind, payload string) error

type originEntry struct {
	owner   string
	expires time.Time
}

type prefixEntry struct {
	prefix string
	driver PrefixDriver
}

// Registry maps channel names to drivers.
type Registry struct {
	mu       sync.RWMutex
	drivers  map[string]Driver
	prefixes []prefixEntry
	log      *slog.Logger

	// deltaMu guards deltas, the fallback buffer for a channel without a
	// DeltaDriver: fragments accumulate here and are flushed as one text on
	// EndTurn. The key is channel + "\x00" + replyTo, which cannot collide
	// because a channel name never contains NUL.
	deltaMu sync.Mutex
	deltas  map[string]*strings.Builder

	originMu    sync.Mutex
	origins     map[string]originEntry
	originSweep time.Time
	localOwner  string
	relayFn     RelayPublishFunc
}

func NewRegistry(log *slog.Logger) *Registry {
	return &Registry{
		drivers: map[string]Driver{},
		deltas:  map[string]*strings.Builder{},
		origins: map[string]originEntry{},
		log:     log.With("module", "gateway"),
	}
}

// SetRelay configures cross-instance reply fallback when a waiter lives on another pod.
func (r *Registry) SetRelay(localOwner string, fn RelayPublishFunc) {
	r.originMu.Lock()
	r.localOwner = localOwner
	r.relayFn = fn
	r.originMu.Unlock()
}

// RecordOrigin records which instance originated (channel, replyTo).
func (r *Registry) RecordOrigin(channel, replyTo, originOwner string) {
	if channel == "" || replyTo == "" || originOwner == "" {
		return
	}
	const maxOrigins = 16384
	now := time.Now()
	r.originMu.Lock()
	if r.origins == nil {
		r.origins = map[string]originEntry{}
	}
	if len(r.origins) > 1024 && now.Sub(r.originSweep) >= 30*time.Second {
		r.originSweep = now
		for k, v := range r.origins {
			if now.After(v.expires) {
				delete(r.origins, k)
			}
		}
	}
	key := channel + "\x00" + replyTo
	if _, exists := r.origins[key]; !exists && len(r.origins) >= maxOrigins {
		for k := range r.origins {
			delete(r.origins, k)
			if len(r.origins) < maxOrigins {
				break
			}
		}
	}
	r.origins[key] = originEntry{owner: originOwner, expires: now.Add(15 * time.Minute)}
	r.originMu.Unlock()
}

func (r *Registry) remoteTarget(channel, replyTo string) (string, RelayPublishFunc) {
	r.originMu.Lock()
	defer r.originMu.Unlock()
	if r.relayFn == nil {
		return "", nil
	}
	ent, ok := r.origins[channel+"\x00"+replyTo]
	if !ok || ent.owner == "" || ent.owner == r.localOwner || time.Now().After(ent.expires) {
		return "", nil
	}
	return ent.owner, r.relayFn
}

func hasLocalWaiter(d Driver, replyTo string) bool {
	if wc, ok := d.(WaiterChecker); ok {
		return wc.HasWaiter(replyTo)
	}
	return true
}

func (r *Registry) Register(d Driver) {
	r.mu.Lock()
	r.drivers[d.Name()] = d
	r.mu.Unlock()
	r.log.Info("channel registered", "channel", d.Name())
}

// Unregister removes a channel driver by name from the egress registry.
func (r *Registry) Unregister(name string) {
	r.mu.Lock()
	_, existed := r.drivers[name]
	delete(r.drivers, name)
	r.mu.Unlock()
	if existed {
		r.log.Info("channel unregistered", "channel", name)
	}
}

// RegisterPrefix registers a PrefixDriver for dynamically routed channel prefixes
// (such as "tgm:" for managed virtual-cell Telegram bots).
func (r *Registry) RegisterPrefix(prefix string, d PrefixDriver) {
	if prefix == "" || d == nil {
		return
	}
	r.mu.Lock()
	for i := range r.prefixes {
		if r.prefixes[i].prefix == prefix {
			r.prefixes[i].driver = d
			r.mu.Unlock()
			return
		}
	}
	r.prefixes = append(r.prefixes, prefixEntry{prefix: prefix, driver: d})
	r.mu.Unlock()
	r.log.Info("channel prefix registered", "prefix", prefix)
}

type prefixDriverAdapter struct {
	channel string
	pd      PrefixDriver
}

func (a prefixDriverAdapter) Name() string { return a.channel }
func (a prefixDriverAdapter) Deliver(replyTo, text string, attachments []media.Part) error {
	return a.pd.DeliverFor(a.channel, replyTo, text, attachments)
}

// Send delivers text to the message's origin channel. A reply to an unknown
// channel is an error the session should hear about (op failure), not a
// silent drop.
//
// It is also where egress is counted: every reply the engine delivers goes
// through here, so one pair of increments covers the whole egress path, and a
// failure is counted whether it is an unknown channel or a delivery error.
func (r *Registry) resolveDriverLocked(channel string) (Driver, bool) {
	if d, ok := r.drivers[channel]; ok {
		return d, true
	}
	for _, p := range r.prefixes {
		if strings.HasPrefix(channel, p.prefix) {
			if res, ok := p.driver.(PrefixDriverResolver); ok {
				if d, found := res.ResolveDriver(channel); found {
					return d, true
				}
			}
			return prefixDriverAdapter{channel: channel, pd: p.driver}, true
		}
	}
	return nil, false
}

func (r *Registry) Send(channel, replyTo, text string, attachments []media.Part) error {
	metrics.Inc("sandclave_egress_total")
	r.mu.RLock()
	d, ok := r.resolveDriverLocked(channel)
	r.mu.RUnlock()
	if !ok {
		if target, fn := r.remoteTarget(channel, replyTo); target != "" {
			if payload, err := json.Marshal(struct {
				Text        string       `json:"text"`
				Attachments []media.Part `json:"attachments,omitempty"`
			}{Text: text, Attachments: attachments}); err == nil {
				if rerr := fn(context.Background(), target, channel, replyTo, "deliver", string(payload)); rerr == nil {
					return nil
				}
			}
		}
		metrics.Inc("sandclave_egress_failed")
		metrics.Inc("sandclave_channel_errors")
		return fmt.Errorf("unknown channel %q", channel)
	}
	if target, fn := r.remoteTarget(channel, replyTo); target != "" && !hasLocalWaiter(d, replyTo) {
		payload, _ := json.Marshal(struct {
			Text        string       `json:"text"`
			Attachments []media.Part `json:"attachments,omitempty"`
		}{Text: text, Attachments: attachments})
		if rerr := fn(context.Background(), target, channel, replyTo, "deliver", string(payload)); rerr == nil {
			return nil
		}
	}
	if err := d.Deliver(replyTo, text, attachments); err != nil {
		if target, fn := r.remoteTarget(channel, replyTo); target != "" {
			payload, _ := json.Marshal(struct {
				Text        string       `json:"text"`
				Attachments []media.Part `json:"attachments,omitempty"`
			}{Text: text, Attachments: attachments})
			if rerr := fn(context.Background(), target, channel, replyTo, "deliver", string(payload)); rerr == nil {
				return nil
			}
		}
		metrics.Inc("sandclave_egress_failed")
		metrics.Inc("sandclave_channel_errors")
		return err
	}
	return nil
}

// SendApproval delivers a runtime-owned approval prompt to channel. Channels
// implementing ApprovalDriver receive the structured ApprovalPrompt; plain text
// channels receive a redacted summary showing action, destination, and args.
func (r *Registry) SendApproval(channel, replyTo string, p ApprovalPrompt) error {
	d, err := r.driver(channel)
	if err != nil {
		return err
	}
	if ad, ok := d.(ApprovalDriver); ok {
		if target, fn := r.remoteTarget(channel, replyTo); target != "" && !hasLocalWaiter(d, replyTo) {
			if payload, err := json.Marshal(p); err == nil {
				if rerr := fn(context.Background(), target, channel, replyTo, "approval", string(payload)); rerr == nil {
					return nil
				}
			}
		}
		return ad.DeliverApproval(replyTo, p)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Confirmation required: %s", p.Action)
	if p.Destination != "" {
		fmt.Fprintf(&b, "\nTarget: %s", p.Destination)
	}
	if len(p.ArgsPreview) > 0 {
		if raw, err := json.Marshal(p.ArgsPreview); err == nil {
			fmt.Fprintf(&b, "\nArgs: %s", string(raw))
		}
	}
	if p.ExpiresAt > 0 {
		fmt.Fprintf(&b, "\nExpires: %s", time.Unix(p.ExpiresAt, 0).UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(&b, "\nReply \"YES [ref:%s]\" to approve or \"NO [ref:%s]\" to deny.", p.ID, p.ID)
	return r.Send(channel, replyTo, b.String(), nil)
}

// driver resolves a registered driver, counting the failure the way Send does.
func (r *Registry) driver(channel string) (Driver, error) {
	r.mu.RLock()
	d, ok := r.resolveDriverLocked(channel)
	r.mu.RUnlock()
	if !ok {
		metrics.Inc("sandclave_egress_failed")
		metrics.Inc("sandclave_channel_errors")
		return nil, fmt.Errorf("unknown channel %q", channel)
	}
	return d, nil
}

// SendReply delivers a finished assistant message. A driver that implements
// ReplyDriver gets the structure. A driver that does not gets the text through
// Deliver — unless the reply carries tool calls, which cannot be expressed as
// text and are refused rather than silently dropped.
func (r *Registry) SendReply(channel, replyTo string, rep Reply) error {
	metrics.Inc("sandclave_egress_total")
	d, err := r.driver(channel)
	if err != nil {
		if target, fn := r.remoteTarget(channel, replyTo); target != "" {
			if payload, merr := json.Marshal(rep); merr == nil {
				if rerr := fn(context.Background(), target, channel, replyTo, "reply", string(payload)); rerr == nil {
					return nil
				}
			}
		}
		return err
	}
	if rd, ok := d.(ReplyDriver); ok {
		if target, fn := r.remoteTarget(channel, replyTo); target != "" && !hasLocalWaiter(d, replyTo) {
			if payload, merr := json.Marshal(rep); merr == nil {
				if rerr := fn(context.Background(), target, channel, replyTo, "reply", string(payload)); rerr == nil {
					return nil
				}
			}
		}
		if err := rd.DeliverReply(replyTo, rep); err != nil {
			if target, fn := r.remoteTarget(channel, replyTo); target != "" {
				if payload, merr := json.Marshal(rep); merr == nil {
					if rerr := fn(context.Background(), target, channel, replyTo, "reply", string(payload)); rerr == nil {
						return nil
					}
				}
			}
			metrics.Inc("sandclave_egress_failed")
			metrics.Inc("sandclave_channel_errors")
			return err
		}
		return nil
	}
	if len(rep.ToolCalls) > 0 {
		metrics.Inc("sandclave_egress_failed")
		metrics.Inc("sandclave_channel_errors")
		return fmt.Errorf("channel %q does not support structured replies (the reply carried %d tool calls)", channel, len(rep.ToolCalls))
	}
	if rep.Text == "" {
		// A reply with no text and no tool calls has nothing a text channel
		// can show (a refused answer is the usual case); an empty message
		// would only confuse the person on the other end.
		return nil
	}
	if target, fn := r.remoteTarget(channel, replyTo); target != "" && !hasLocalWaiter(d, replyTo) {
		if payload, merr := json.Marshal(struct {
			Text string `json:"text"`
		}{Text: rep.Text}); merr == nil {
			if rerr := fn(context.Background(), target, channel, replyTo, "deliver", string(payload)); rerr == nil {
				return nil
			}
		}
	}
	if err := d.Deliver(replyTo, rep.Text, nil); err != nil {
		if target, fn := r.remoteTarget(channel, replyTo); target != "" {
			if payload, merr := json.Marshal(struct {
				Text string `json:"text"`
			}{Text: rep.Text}); merr == nil {
				if rerr := fn(context.Background(), target, channel, replyTo, "deliver", string(payload)); rerr == nil {
					return nil
				}
			}
		}
		metrics.Inc("sandclave_egress_failed")
		metrics.Inc("sandclave_channel_errors")
		return err
	}
	return nil
}

// SendDelta delivers one text fragment. A driver that implements DeltaDriver
// streams it; any other driver gets the fragments buffered and flushed as one
// text on EndTurn, which is what keeps a streaming loop correct on a channel
// that never learned about streams.
func (r *Registry) SendDelta(channel, replyTo, text string) error {
	d, err := r.driver(channel)
	if err != nil {
		return err
	}
	if dd, ok := d.(DeltaDriver); ok {
		if target, fn := r.remoteTarget(channel, replyTo); target != "" && !hasLocalWaiter(d, replyTo) {
			if payload, merr := json.Marshal(struct {
				Text string `json:"text"`
			}{Text: text}); merr == nil {
				if rerr := fn(context.Background(), target, channel, replyTo, "delta", string(payload)); rerr == nil {
					return nil
				}
			}
		}
		if err := dd.DeliverDelta(replyTo, text); err != nil {
			if target, fn := r.remoteTarget(channel, replyTo); target != "" {
				if payload, merr := json.Marshal(struct {
					Text string `json:"text"`
				}{Text: text}); merr == nil {
					if rerr := fn(context.Background(), target, channel, replyTo, "delta", string(payload)); rerr == nil {
						return nil
					}
				}
			}
			metrics.Inc("sandclave_egress_failed")
			metrics.Inc("sandclave_channel_errors")
			return err
		}
		return nil
	}
	key := channel + "\x00" + replyTo
	r.deltaMu.Lock()
	b, ok := r.deltas[key]
	if !ok {
		b = &strings.Builder{}
		r.deltas[key] = b
	}
	b.WriteString(text)
	r.deltaMu.Unlock()
	return nil
}

// EndTurn ends one turn. Any buffered deltas are delivered first — they are the
// answer for a channel with no streaming support — and then a TurnDriver is
// told the turn is over, with the error that ended it, if any.
func (r *Registry) EndTurn(channel, replyTo string, turnErr error) {
	key := channel + "\x00" + replyTo
	r.deltaMu.Lock()
	b, ok := r.deltas[key]
	delete(r.deltas, key)
	r.deltaMu.Unlock()
	if ok && b.Len() > 0 {
		if err := r.Send(channel, replyTo, b.String(), nil); err != nil {
			r.log.Warn("buffered delta flush failed", "channel", channel, "reply_to", replyTo, "err", err)
		}
	}
	d, err := r.driver(channel)
	if err != nil {
		return
	}
	if td, ok := d.(TurnDriver); ok {
		if target, fn := r.remoteTarget(channel, replyTo); target != "" && !hasLocalWaiter(d, replyTo) {
			errStr := ""
			if turnErr != nil {
				errStr = turnErr.Error()
			}
			payload, _ := json.Marshal(struct {
				Error string `json:"error,omitempty"`
			}{Error: errStr})
			if rerr := fn(context.Background(), target, channel, replyTo, "end_turn", string(payload)); rerr == nil {
				return
			}
		}
		td.EndTurn(replyTo, turnErr)
	}
}

// DeliverLocalEvent applies a relayed reply event directly to the local driver on
// the origin instance without re-relaying.
func (r *Registry) DeliverLocalEvent(channel, replyTo, kind, payload string) error {
	r.mu.RLock()
	d, ok := r.resolveDriverLocked(channel)
	r.mu.RUnlock()
	if !ok {
		return fmt.Errorf("unknown channel %q", channel)
	}
	switch kind {
	case "deliver":
		var p struct {
			Text        string       `json:"text"`
			Attachments []media.Part `json:"attachments,omitempty"`
		}
		if err := json.Unmarshal([]byte(payload), &p); err != nil {
			return err
		}
		return d.Deliver(replyTo, p.Text, p.Attachments)
	case "reply":
		var rep Reply
		if err := json.Unmarshal([]byte(payload), &rep); err != nil {
			return err
		}
		if rd, ok := d.(ReplyDriver); ok {
			return rd.DeliverReply(replyTo, rep)
		}
		return d.Deliver(replyTo, rep.Text, nil)
	case "delta":
		var p struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal([]byte(payload), &p); err != nil {
			return err
		}
		if dd, ok := d.(DeltaDriver); ok {
			return dd.DeliverDelta(replyTo, p.Text)
		}
		return nil
	case "end_turn":
		var p struct {
			Error string `json:"error,omitempty"`
		}
		_ = json.Unmarshal([]byte(payload), &p)
		if td, ok := d.(TurnDriver); ok {
			var err error
			if p.Error != "" {
				err = fmt.Errorf("%s", p.Error)
			}
			td.EndTurn(replyTo, err)
		}
		return nil
	case "approval":
		var ap ApprovalPrompt
		if err := json.Unmarshal([]byte(payload), &ap); err != nil {
			return err
		}
		if ad, ok := d.(ApprovalDriver); ok {
			return ad.DeliverApproval(replyTo, ap)
		}
		return nil
	default:
		return fmt.Errorf("unknown relay kind %q", kind)
	}
}
