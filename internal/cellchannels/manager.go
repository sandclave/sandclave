// Package cellchannels dynamically multiplexes HTTP/webhook/chat/reverse-WS
// endpoints and reconciles stateful outbound connections (Discord gateway,
// Slack socket, QQ/Feishu WS, OneBot forward WS, Email IMAP, Telegram polling)
// for virtual-cell channels. Telegram webhook and Managed Bot records stay on
// telegram.ManagedDriver for backwards compatibility.
package cellchannels

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/chatreq"
	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
)

// Options configures a cellchannels.Manager.
type Options struct {
	Prefix             string
	PublicURL          string
	OriginOwner        string
	Store              *cells.Store
	Creds              *credentials.Store
	Sink               router.Sink
	HTTPServer         *httpd.Server
	MediaStore         media.Store
	MediaSvc           *media.Service
	KV                 media.KV
	ChatRequests       *chatreq.Registry
	WebhookStoreTarget string
	PresignTTL         time.Duration
	CacheTTL           time.Duration
	ReconcileInterval  time.Duration
	Log                *slog.Logger

	// PolicyForCell resolves the cell's ForcePublicOnly netguard.Policy.
	PolicyForCell func(ctx context.Context, cellID string) netguard.Policy
	// HTTPClientForCell resolves the cell's ForcePublicOnly *http.Client (redirects disabled).
	HTTPClientForCell func(ctx context.Context, cellID string, timeout time.Duration) *http.Client
	// MediaClientForCell resolves the cell's ForcePublicOnly media *http.Client (<=5 redirects).
	MediaClientForCell func(ctx context.Context, cellID string, timeout time.Duration) *http.Client
	// AllowsCell filters cells admitted by this runtime instance (e.g. workload gate).
	AllowsCell func(cell cells.Cell) bool
	// StartManaged runs a stateful channel under a cluster lease in regional mode.
	StartManaged func(ctx context.Context, name string, start func(context.Context) error) (context.CancelFunc, error)
	// Ready reports whether chat channels should accept requests.
	Ready func() bool
	// StopSession terminates an ephemeral chat request session.
	StopSession func(sessionKey string)
	// OnDrop logs allowlist drops.
	OnDrop func(channel, agent, chatID, sender, text, reason string)
}

type managedEntry struct {
	driver     gateway.Driver
	handler    http.Handler
	closer     func()
	record     cells.ChannelRecord
	journal    session.JournalMode
	policyHash string
	startFn    func(context.Context) error
	cancel     context.CancelFunc
	expiresAt  time.Time
}

// Manager implements gateway.PrefixDriverResolver and dynamic HTTP multiplexing
// for all generic virtual-cell channels under "cellch:<cellID>:<channelID>".
type Manager struct {
	opts Options
	log  *slog.Logger

	mu       sync.RWMutex
	byKey    map[string]*managedEntry
	byChan   map[string]*managedEntry
	stateful map[string]*managedEntry
	closed   bool
	parent   context.Context
	cancel   context.CancelFunc
	wakeCh   chan struct{}
}

// New creates a Manager and mounts opts.Prefix ONCE on opts.HTTPServer (when non-nil).
func New(opts Options) *Manager {
	p := strings.TrimSpace(opts.Prefix)
	if p == "" {
		p = "/webhook/cell/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	opts.Prefix = p
	if opts.CacheTTL <= 0 {
		opts.CacheTTL = 60 * time.Second
	}
	if opts.ReconcileInterval <= 0 {
		opts.ReconcileInterval = 60 * time.Second
	}
	if opts.PresignTTL <= 0 {
		opts.PresignTTL = 10 * time.Minute
	}
	if opts.ChatRequests == nil {
		opts.ChatRequests = chatreq.NewRegistry()
	}
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	m := &Manager{
		opts:     opts,
		log:      log.With("module", "cellchannels"),
		byKey:    map[string]*managedEntry{},
		byChan:   map[string]*managedEntry{},
		stateful: map[string]*managedEntry{},
		wakeCh:   make(chan struct{}, 1),
	}
	if opts.HTTPServer != nil {
		opts.HTTPServer.Handle(opts.Prefix, m.handleHTTP)
	}
	return m
}

// Prefix returns the mounted HTTP subtree prefix.
func (m *Manager) Prefix() string { return m.opts.Prefix }

// DeliverFor implements gateway.PrefixDriver.
func (m *Manager) DeliverFor(channel, replyTo, text string, attachments []media.Part) error {
	d, ok := m.ResolveDriver(channel)
	if !ok {
		return fmt.Errorf("cell channel %q unavailable", channel)
	}
	return d.Deliver(replyTo, text, attachments)
}

// ResolveDriver implements gateway.PrefixDriverResolver so gateway preserves
// ReplyDriver, DeltaDriver, TurnDriver, and WaiterChecker fidelity.
func (m *Manager) ResolveDriver(channel string) (gateway.Driver, bool) {
	m.mu.RLock()
	if ent, ok := m.stateful[channel]; ok && ent.driver != nil {
		m.mu.RUnlock()
		return ent.driver, true
	}
	if ent, ok := m.byChan[channel]; ok && ent.driver != nil {
		m.mu.RUnlock()
		return ent.driver, true
	}
	m.mu.RUnlock()

	cid, chID, ok := cells.ParseGenericChannel(channel)
	if !ok || m.opts.Store == nil {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rec, err := m.opts.Store.GetChannel(ctx, cid, chID)
	if err != nil || cells.IsLegacyTelegramChannel(rec) {
		return nil, false
	}
	cell, err := m.opts.Store.GetCell(ctx, cid)
	if err != nil || cell.Status != cells.StatusActive || !m.allowsCell(cell) {
		return nil, false
	}
	if cells.ChannelModeIsStateful(rec.Type, modeOfRecord(rec)) {
		return nil, false
	}
	ent, err := m.loadOrBuildHTTP(ctx, rec, cell)
	if err != nil || ent == nil || ent.driver == nil {
		return nil, false
	}
	return ent.driver, true
}

// JournalModeFor returns the configured journal mode for a cellch: channel.
// Chat channels default to metadata so full API request payloads are not stored.
func (m *Manager) JournalModeFor(channelName string) (session.JournalMode, bool) {
	m.mu.RLock()
	if ent, ok := m.stateful[channelName]; ok {
		jm := ent.journal
		m.mu.RUnlock()
		return jm, true
	}
	if ent, ok := m.byChan[channelName]; ok {
		jm := ent.journal
		m.mu.RUnlock()
		return jm, true
	}
	m.mu.RUnlock()

	cid, chID, ok := cells.ParseGenericChannel(channelName)
	if !ok || m.opts.Store == nil {
		return session.JournalFull, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rec, err := m.opts.Store.GetChannel(ctx, cid, chID)
	if err != nil {
		return session.JournalFull, false
	}
	sc, err := cells.DecodeStoredChannelConfig(rec)
	if err != nil {
		return session.JournalFull, false
	}
	return journalModeForConfig(sc.Config), true
}

// Invalidate drops cached HTTP drivers for a cell (or one channel) and triggers
// a background reconcile of stateful channels.
func (m *Manager) Invalidate(cellID, channelID string) {
	var toClose []func()
	m.mu.Lock()
	if channelID != "" {
		chanName := cells.GenericChannelName(cellID, channelID)
		if ent, ok := m.byChan[chanName]; ok {
			delete(m.byChan, chanName)
			if ent.record.WebhookPathKey != "" {
				delete(m.byKey, ent.record.WebhookPathKey)
			}
			if ent.closer != nil {
				toClose = append(toClose, ent.closer)
			}
		}
	} else {
		prefix := "cellch:" + cellID + ":"
		for k, ent := range m.byChan {
			if strings.HasPrefix(k, prefix) {
				delete(m.byChan, k)
				if ent.record.WebhookPathKey != "" {
					delete(m.byKey, ent.record.WebhookPathKey)
				}
				if ent.closer != nil {
					toClose = append(toClose, ent.closer)
				}
			}
		}
	}
	m.mu.Unlock()
	for _, fn := range toClose {
		fn()
	}
	m.triggerReconcile()
}

// Close cancels all stateful channels and closes cached HTTP/reverse-WS drivers.
func (m *Manager) Close() {
	var toCancel []context.CancelFunc
	var toClose []func()
	m.mu.Lock()
	m.closed = true
	if m.cancel != nil {
		m.cancel()
	}
	for k, ent := range m.stateful {
		delete(m.stateful, k)
		if ent.cancel != nil {
			toCancel = append(toCancel, ent.cancel)
		}
		if ent.closer != nil {
			toClose = append(toClose, ent.closer)
		}
	}
	for k, ent := range m.byChan {
		delete(m.byChan, k)
		if ent.closer != nil {
			toClose = append(toClose, ent.closer)
		}
	}
	m.byKey = map[string]*managedEntry{}
	m.mu.Unlock()
	for _, fn := range toCancel {
		fn()
	}
	for _, fn := range toClose {
		fn()
	}
}

func (m *Manager) allowsCell(cell cells.Cell) bool {
	if m.opts.AllowsCell != nil {
		return m.opts.AllowsCell(cell)
	}
	return true
}

// SetStartManaged installs the cluster-lease wrapper for stateful outbound
// channels before Start is called.
func (m *Manager) SetStartManaged(fn func(ctx context.Context, name string, start func(context.Context) error) (context.CancelFunc, error)) {
	m.mu.Lock()
	m.opts.StartManaged = fn
	m.mu.Unlock()
}

func (m *Manager) policyForCell(ctx context.Context, cellID string) netguard.Policy {
	if m.opts.PolicyForCell != nil {
		return m.opts.PolicyForCell(ctx, cellID).ForcePublicOnly()
	}
	return (netguard.Policy{}).ForcePublicOnly()
}

func (m *Manager) httpClientForCell(ctx context.Context, cellID string, timeout time.Duration) *http.Client {
	if m.opts.HTTPClientForCell != nil {
		if c := m.opts.HTTPClientForCell(ctx, cellID, timeout); c != nil {
			return c
		}
	}
	pol := m.policyForCell(ctx, cellID)
	return &http.Client{
		Transport: pol.Transport(),
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (m *Manager) mediaClientForCell(ctx context.Context, cellID string, timeout time.Duration) *http.Client {
	if m.opts.MediaClientForCell != nil {
		if c := m.opts.MediaClientForCell(ctx, cellID, timeout); c != nil {
			return c
		}
	}
	pol := m.policyForCell(ctx, cellID)
	return &http.Client{
		Transport: pol.Transport(),
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || req.URL == nil || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func (m *Manager) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, m.opts.Prefix) {
		http.NotFound(w, r)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, m.opts.Prefix)
	key := rest
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		key = rest[:idx]
	}
	if key == "" {
		http.NotFound(w, r)
		return
	}
	ent, err := m.resolveByKey(r.Context(), key)
	if err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "channel unavailable", http.StatusServiceUnavailable)
		return
	}
	if ent.handler == nil {
		http.NotFound(w, r)
		return
	}
	ent.handler.ServeHTTP(w, r)
}

func (m *Manager) resolveByKey(ctx context.Context, key string) (*managedEntry, error) {
	now := time.Now()
	m.mu.RLock()
	ent, ok := m.byKey[key]
	m.mu.RUnlock()
	if ok && now.Before(ent.expiresAt) {
		return ent, nil
	}
	if m.opts.Store == nil {
		return nil, cells.ErrNotFound
	}
	rec, cell, err := m.opts.Store.GetChannelByWebhookKey(ctx, key)
	if err != nil {
		return nil, err
	}
	if cell.Status != cells.StatusActive || !m.allowsCell(cell) || cells.IsLegacyTelegramChannel(rec) {
		return nil, cells.ErrNotFound
	}
	return m.loadOrBuildHTTP(ctx, rec, cell)
}

func (m *Manager) loadOrBuildHTTP(ctx context.Context, rec cells.ChannelRecord, cell cells.Cell) (*managedEntry, error) {
	pol := m.policyForCell(ctx, rec.CellID)
	polHash := pol.Digest()
	chanName := cells.GenericChannelName(rec.CellID, rec.ID)

	m.mu.RLock()
	existing, ok := m.byChan[chanName]
	m.mu.RUnlock()
	if ok && existing.record.UpdatedAt == rec.UpdatedAt && existing.policyHash == polHash {
		m.mu.Lock()
		if cur, still := m.byChan[chanName]; still && cur.record.UpdatedAt == rec.UpdatedAt && cur.policyHash == polHash {
			cur.expiresAt = time.Now().Add(m.opts.CacheTTL)
			if rec.WebhookPathKey != "" {
				m.byKey[rec.WebhookPathKey] = cur
			}
			m.mu.Unlock()
			return cur, nil
		}
		m.mu.Unlock()
	}

	built, err := m.buildEntry(ctx, rec, cell, pol)
	if err != nil {
		return nil, err
	}
	var oldCloser func()
	m.mu.Lock()
	if prev, exists := m.byChan[chanName]; exists && prev != nil {
		oldCloser = prev.closer
	}
	m.byChan[chanName] = built
	if rec.WebhookPathKey != "" {
		m.byKey[rec.WebhookPathKey] = built
	}
	m.mu.Unlock()
	if oldCloser != nil {
		oldCloser()
	}
	return built, nil
}

func modeOfRecord(rec cells.ChannelRecord) string {
	sc, err := cells.DecodeStoredChannelConfig(rec)
	if err != nil {
		return ""
	}
	return sc.Config.Mode
}

func journalModeForConfig(ch config.Channel) session.JournalMode {
	return session.ParseJournalMode(ch.JournalMode())
}

func decodeKeys(raw string) []string {
	var out []string
	if json.Unmarshal([]byte(raw), &out) == nil {
		return out
	}
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}
