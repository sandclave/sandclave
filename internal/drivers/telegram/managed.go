package telegram

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
)

// ManagedBotConfig is the JSON payload stored inside cell_channels.config_json
// for type="telegram".
type ManagedBotConfig struct {
	AllowUsers              []int64  `json:"allow_users,omitempty"`
	MediaAllow              []string `json:"media_allow,omitempty"`
	MediaMaxBytes           int      `json:"media_max_bytes,omitempty"`
	APIBase                 string   `json:"api_base,omitempty"`
	BotID                   int64    `json:"bot_id,omitempty"`
	BotUsername             string   `json:"bot_username,omitempty"`
	CanReadAllGroupMessages bool     `json:"can_read_all_group_messages,omitempty"`
}

type managedEntry struct {
	driver        *Driver
	record        cells.ChannelRecord
	webhookSecret string
	cellStatus    string
	botStatus     string
	updatedAt     int64
	expiresAt     time.Time
}

// ManagedDriver multiplexes inbound Telegram webhooks and outbound deliveries
// for dynamically provisioned virtual-cell bots over a single shared HTTP route
// and pooled HTTP transport.
type ManagedDriver struct {
	store          *cells.Store
	creds          *credentials.Store
	sink           router.Sink
	mediaStore     media.Store
	mediaSvc       *media.Service
	prefix         string
	publicURL      string
	apiBase        string
	client         *http.Client
	clientResolver func(ctx context.Context, cellID string) *http.Client
	log            *slog.Logger
	tokenRefresher func(ctx context.Context, ch cells.ChannelRecord) (string, error)

	OnDrop func(channel, agent, chatID, sender, text, reason string)

	mu        sync.RWMutex
	byPathKey map[string]*managedEntry
	byChan    map[string]*managedEntry
	ttl       time.Duration
}

// NewManaged creates a ManagedDriver and mounts the single shared webhook
// subtree on srv when srv != nil.
func NewManaged(
	prefix string,
	store *cells.Store,
	creds *credentials.Store,
	sink router.Sink,
	srv *httpd.Server,
	mediaStore media.Store,
	mediaSvc *media.Service,
	publicURL string,
	log *slog.Logger,
) *ManagedDriver {
	if prefix == "" {
		prefix = "/webhook/tg/"
	}
	if !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	if log == nil {
		log = slog.Default()
	}
	shared := newGuardedClient(40 * time.Second)
	m := &ManagedDriver{
		store:      store,
		creds:      creds,
		sink:       sink,
		mediaStore: mediaStore,
		mediaSvc:   mediaSvc,
		prefix:     prefix,
		publicURL:  strings.TrimRight(publicURL, "/"),
		client:     shared,
		log:        log.With("driver", "telegram-managed"),
		byPathKey:  map[string]*managedEntry{},
		byChan:     map[string]*managedEntry{},
		ttl:        60 * time.Second,
	}
	if srv != nil {
		srv.Handle(prefix, m.handleWebhook)
	}
	return m
}

// Prefix returns the normalized HTTP subtree prefix handled by this driver.
func (m *ManagedDriver) Prefix() string { return m.prefix }

// SetTokenRefresher installs a callback invoked when a managed bot token returns
// 401/Unauthorized so the runtime can re-fetch from Manager and retry once.
func (m *ManagedDriver) SetTokenRefresher(fn func(ctx context.Context, ch cells.ChannelRecord) (string, error)) {
	m.mu.Lock()
	m.tokenRefresher = fn
	m.mu.Unlock()
}

func newGuardedClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: (netguard.Policy{}).Transport(),
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// SetHTTPClient overrides the HTTP client used for Bot API calls (used in tests).
func (m *ManagedDriver) SetHTTPClient(c *http.Client) {
	if m != nil && c != nil {
		m.mu.Lock()
		m.client = c
		m.mu.Unlock()
	}
}

// SetClientResolver installs a per-cell HTTP client resolver (used for per-cell
// egress proxy/interface assignment).
func (m *ManagedDriver) SetClientResolver(fn func(ctx context.Context, cellID string) *http.Client) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.clientResolver = fn
	m.mu.Unlock()
}

func (m *ManagedDriver) defaultHTTPClient() *http.Client {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	c := m.client
	m.mu.RUnlock()
	return c
}

func (m *ManagedDriver) clientForCell(ctx context.Context, cellID string) *http.Client {
	m.mu.RLock()
	resolver := m.clientResolver
	fallback := m.client
	m.mu.RUnlock()
	if resolver != nil && cellID != "" {
		if c := resolver(ctx, cellID); c != nil {
			return c
		}
	}
	return fallback
}

// SetAPIBase overrides api.telegram.org (used in tests).
func (m *ManagedDriver) SetAPIBase(base string) {
	m.apiBase = strings.TrimRight(strings.TrimSpace(base), "/")
}

// Invalidate drops cached entries for one cell or specific channelID.
func (m *ManagedDriver) Invalidate(cellID, channelID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if channelID != "" {
		chanName := cells.ChannelName(cellID, channelID)
		if ent, ok := m.byChan[chanName]; ok {
			delete(m.byChan, chanName)
			if ent.driver != nil && ent.driver.path != "" {
				delete(m.byPathKey, ent.driver.path)
			}
		}
		for k, ent := range m.byPathKey {
			if ent.driver != nil && ent.driver.name == chanName {
				delete(m.byPathKey, k)
			}
		}
		return
	}
	chanPrefix := "tgm:" + cellID + ":"
	for k := range m.byChan {
		if strings.HasPrefix(k, chanPrefix) {
			delete(m.byChan, k)
		}
	}
	for k, ent := range m.byPathKey {
		if ent.driver != nil && strings.HasPrefix(ent.driver.name, chanPrefix) {
			delete(m.byPathKey, k)
		}
	}
}

func (m *ManagedDriver) buildEntry(ctx context.Context, ch cells.ChannelRecord, cell cells.Cell) (*managedEntry, error) {
	if m.creds == nil {
		return nil, errors.New("credentials store is not configured")
	}
	var cfg ManagedBotConfig
	_ = cells.DecodeJSONConfig(ch.ConfigJSON, &cfg)

	tok := ""
	if ch.SecretService != "" {
		sec, found, err := m.creds.Get(ctx, cells.SystemCredBucket(ch.CellID), ch.SecretService)
		if err != nil {
			return nil, err
		}
		if found {
			tok = strings.TrimSpace(sec.Value)
		}
	}
	whSecret := ""
	if ch.WebhookSecretService != "" {
		sec, found, err := m.creds.Get(ctx, cells.SystemCredBucket(ch.CellID), ch.WebhookSecretService)
		if err != nil {
			return nil, err
		}
		if found {
			whSecret = strings.TrimSpace(sec.Value)
		}
	}

	allow := map[int64]bool{}
	for _, id := range cfg.AllowUsers {
		allow[id] = true
	}
	var mstore media.Store
	pol := media.Policy{Allow: cfg.MediaAllow, MaxBytes: int64(cfg.MediaMaxBytes)}
	if pol.Enabled() && m.mediaStore != nil {
		mstore = m.mediaStore
	}
	apiBase := strings.TrimRight(strings.TrimSpace(cfg.APIBase), "/")
	if apiBase == "" {
		apiBase = m.apiBase
	}
	chanName := cells.ChannelName(ch.CellID, ch.ID)
	d := &Driver{
		name:            chanName,
		token:           tok,
		agent:           cells.Qualify(ch.CellID, ch.Agent),
		allow:           allow,
		mode:            "webhook",
		path:            ch.WebhookPathKey,
		secretToken:     whSecret,
		apiBase:         apiBase,
		store:           mstore,
		media:           m.mediaSvc,
		pol:             pol,
		sink:            m.sink,
		log:             m.log.With("cell", ch.CellID, "channel_id", ch.ID),
		client:          m.clientForCell(ctx, ch.CellID),
		OnDrop:          m.OnDrop,
		defaultUserUUID: cells.TenantID(ch.CellID),
	}
	if cfg.BotID > 0 || cfg.BotUsername != "" {
		d.SetBotInfo(BotInfo{
			BotID:                   cfg.BotID,
			Username:                cfg.BotUsername,
			CanReadAllGroupMessages: cfg.CanReadAllGroupMessages,
			PrivacyModeEnabled:      !cfg.CanReadAllGroupMessages,
		})
	}
	return &managedEntry{
		driver:        d,
		record:        ch,
		webhookSecret: whSecret,
		cellStatus:    cell.Status,
		botStatus:     ch.Status,
		updatedAt:     ch.UpdatedAt,
		expiresAt:     time.Now().Add(m.ttl),
	}, nil
}

func (m *ManagedDriver) resolveByKey(ctx context.Context, key string) (*managedEntry, error) {
	now := time.Now()
	m.mu.RLock()
	ent, ok := m.byPathKey[key]
	m.mu.RUnlock()
	if ok && now.Before(ent.expiresAt) {
		return ent, nil
	}
	ch, cell, err := m.store.GetChannelByWebhookKey(ctx, key)
	if err != nil {
		return nil, err
	}
	ent, err = m.buildEntry(ctx, ch, cell)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.byPathKey[key] = ent
	m.byChan[ent.driver.name] = ent
	m.mu.Unlock()
	return ent, nil
}

func (m *ManagedDriver) resolveByChannel(ctx context.Context, chanName string) (*managedEntry, error) {
	now := time.Now()
	m.mu.RLock()
	ent, ok := m.byChan[chanName]
	m.mu.RUnlock()
	if ok && now.Before(ent.expiresAt) {
		return ent, nil
	}
	cellID, chID, ok := cells.ParseTelegramChannel(chanName)
	if !ok {
		return nil, fmt.Errorf("invalid managed telegram channel %q", chanName)
	}
	cell, err := m.store.GetCell(ctx, cellID)
	if err != nil {
		return nil, err
	}
	ch, err := m.store.GetChannel(ctx, cellID, chID)
	if err != nil {
		return nil, err
	}
	ent, err = m.buildEntry(ctx, ch, cell)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	if ch.WebhookPathKey != "" {
		m.byPathKey[ch.WebhookPathKey] = ent
	}
	m.byChan[chanName] = ent
	m.mu.Unlock()
	return ent, nil
}

func (m *ManagedDriver) handleWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	key := strings.Trim(strings.TrimPrefix(r.URL.Path, m.prefix), "/")
	if key == "" || strings.Contains(key, "/") {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	ent, err := m.resolveByKey(r.Context(), key)
	if err != nil {
		if errors.Is(err, cells.ErrNotFound) {
			http.Error(w, "unknown webhook", http.StatusNotFound)
			return
		}
		http.Error(w, "webhook lookup unavailable", http.StatusServiceUnavailable)
		return
	}
	if ent.cellStatus != cells.StatusActive || ent.botStatus != cells.StatusActive {
		http.Error(w, "channel inactive", http.StatusServiceUnavailable)
		return
	}
	if ent.webhookSecret == "" {
		http.Error(w, "webhook authentication unavailable", http.StatusServiceUnavailable)
		return
	}
	got := r.Header.Get(secretTokenHeader)
	if got == "" {
		http.Error(w, "missing secret token", http.StatusUnauthorized)
		return
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(ent.webhookSecret)) != 1 {
		http.Error(w, "secret token mismatch", http.StatusForbidden)
		return
	}
	var u update
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&u); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	ent.driver.handleUpdate(u)
	w.WriteHeader(http.StatusOK)
}

// DeliverFor implements gateway.PrefixDriver for "tgm:<cellID>:<channelID>".
func (m *ManagedDriver) DeliverFor(channel, replyTo, text string, attachments []media.Part) error {
	ctx, cancel := context.WithTimeout(context.Background(), uploadTimeout)
	defer cancel()
	ent, err := m.resolveByChannel(ctx, channel)
	if err != nil {
		return err
	}
	if ent.cellStatus != cells.StatusActive {
		return errors.New("cell is suspended")
	}
	if ent.botStatus != cells.StatusActive {
		return errors.New("telegram bot is paused or disabled")
	}
	if ent.driver.token == "" {
		return errors.New("telegram bot token missing")
	}
	err = ent.driver.Deliver(replyTo, text, attachments)
	if err != nil {
		scrub := func(s string, tok string) string {
			if tok != "" {
				return strings.ReplaceAll(s, tok, "***")
			}
			return s
		}
		clean := scrub(err.Error(), ent.driver.token)
		lower := strings.ToLower(clean)
		isAuthErr := strings.Contains(lower, "401") || strings.Contains(lower, "unauthorized") || strings.Contains(lower, "token was revoked")
		if isAuthErr && ent.record.Source == cells.ChannelSourceManaged && ent.record.TelegramBotID > 0 {
			m.mu.RLock()
			refresher := m.tokenRefresher
			m.mu.RUnlock()
			if refresher != nil {
				if newTok, rerr := refresher(ctx, ent.record); rerr == nil && newTok != "" {
					m.Invalidate(ent.record.CellID, ent.record.ID)
					if ent2, lerr := m.resolveByChannel(ctx, channel); lerr == nil && ent2.driver != nil {
						if retryErr := ent2.driver.Deliver(replyTo, text, attachments); retryErr == nil {
							return nil
						} else {
							clean = scrub(retryErr.Error(), ent2.driver.token)
						}
					}
				}
			}
		}
		lower = strings.ToLower(clean)
		if strings.Contains(lower, "401") || strings.Contains(lower, "unauthorized") || strings.Contains(lower, "token was revoked") {
			if cellID, chID, ok := cells.ParseTelegramChannel(channel); ok {
				_ = m.store.SetChannelStatus(ctx, cellID, chID, "error", clean)
				m.Invalidate(cellID, chID)
			}
		}
		return errors.New(clean)
	}
	return nil
}

func callBotAPI(ctx context.Context, token, apiBase, method string, payload any, out any, client *http.Client) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("telegram token is required")
	}
	base := strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if base == "" {
		base = "https://api.telegram.org"
	}
	if client == nil {
		client = newGuardedClient(callTimeout)
	}
	scrub := func(s string) string { return strings.ReplaceAll(s, token, "***") }

	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	reqCtx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, base+"/bot"+token+"/"+method, bodyReader)
	if err != nil {
		return errors.New(scrub(err.Error()))
	}
	if bodyReader != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New(scrub(err.Error()))
	}
	defer resp.Body.Close()

	var env struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&env); err != nil {
		return fmt.Errorf("telegram %s returned HTTP %d", method, resp.StatusCode)
	}
	if !env.OK || resp.StatusCode != http.StatusOK {
		desc := strings.TrimSpace(env.Description)
		if desc == "" {
			desc = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return fmt.Errorf("telegram %s failed: %s", method, scrub(desc))
	}
	if out != nil && len(env.Result) > 0 {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return fmt.Errorf("decode telegram %s result: %s", method, scrub(err.Error()))
		}
	}
	return nil
}

// RegisterWebhook calls Telegram's setWebhook for a managed bot token with
// default ["message"] updates. Token values are scrubbed from returned errors.
func RegisterWebhook(ctx context.Context, token, apiBase, hookURL, secretToken string, client *http.Client) error {
	return RegisterWebhookWithUpdates(ctx, token, apiBase, hookURL, secretToken, []string{"message"}, client)
}

// RegisterWebhookWithUpdates calls Telegram's setWebhook with a custom allowed_updates slice.
func RegisterWebhookWithUpdates(ctx context.Context, token, apiBase, hookURL, secretToken string, allowedUpdates []string, client *http.Client) error {
	if len(allowedUpdates) == 0 {
		allowedUpdates = []string{"message"}
	}
	params := map[string]any{
		"url":             hookURL,
		"allowed_updates": allowedUpdates,
	}
	if secretToken != "" {
		params["secret_token"] = secretToken
	}
	return callBotAPI(ctx, token, apiBase, "setWebhook", params, nil, client)
}

// GetManagedBotToken retrieves the Bot API access token for a managed child bot.
func GetManagedBotToken(ctx context.Context, managerToken, apiBase string, botUserID int64, client *http.Client) (string, error) {
	if botUserID <= 0 {
		return "", errors.New("telegram managed bot user_id is required")
	}
	var tok string
	err := callBotAPI(ctx, managerToken, apiBase, "getManagedBotToken", map[string]any{"user_id": botUserID}, &tok, client)
	return strings.TrimSpace(tok), err
}

// ReplaceManagedBotToken revokes a managed child bot's token and issues a new one.
func ReplaceManagedBotToken(ctx context.Context, managerToken, apiBase string, botUserID int64, client *http.Client) (string, error) {
	if botUserID <= 0 {
		return "", errors.New("telegram managed bot user_id is required")
	}
	var tok string
	err := callBotAPI(ctx, managerToken, apiBase, "replaceManagedBotToken", map[string]any{"user_id": botUserID}, &tok, client)
	return strings.TrimSpace(tok), err
}

// SetManagedBotAccessSettings configures Telegram's native user allow-list for a managed bot.
func SetManagedBotAccessSettings(ctx context.Context, managerToken, apiBase string, botUserID int64, restricted bool, addedUserIDs []int64, client *http.Client) error {
	if botUserID <= 0 {
		return errors.New("telegram managed bot user_id is required")
	}
	params := map[string]any{
		"user_id":              botUserID,
		"is_access_restricted": restricted,
	}
	if len(addedUserIDs) > 0 {
		params["added_user_ids"] = addedUserIDs
	}
	return callBotAPI(ctx, managerToken, apiBase, "setManagedBotAccessSettings", params, nil, client)
}

// RemoveWebhook clears a managed bot's Telegram webhook without dropping pending updates.
func RemoveWebhook(ctx context.Context, token, apiBase string, client *http.Client) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil
	}
	base := strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if base == "" {
		base = "https://api.telegram.org"
	}
	if client == nil {
		client = newGuardedClient(callTimeout)
	}
	reqCtx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, base+"/bot"+token+"/deleteWebhook", strings.NewReader(`{"drop_pending_updates":false}`))
	if err != nil {
		return errors.New(strings.ReplaceAll(err.Error(), token, "***"))
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return errors.New(strings.ReplaceAll(err.Error(), token, "***"))
	}
	defer resp.Body.Close()
	return nil
}
