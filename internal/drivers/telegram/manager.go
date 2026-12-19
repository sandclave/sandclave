package telegram

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/go-telegram/bot"
	"github.com/go-telegram/bot/models"

	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
)

// ManagerOptions configures the platform-wide Telegram Bot API 9.6 Manager Bot.
type ManagerOptions struct {
	Token         string
	Mode          string // "webhook" (default) | "polling"
	WebhookPath   string // default "/webhook/tg-manager/"
	WebhookSecret string
	PublicURL     string
	WebhookPrefix string // ManagedDriver prefix (e.g. "/webhook/tg/")
	APIBase       string
}

// InitClaimInput configures a new Managed Bot onboarding link/claim.
type InitClaimInput struct {
	CellID            string
	ChannelName       string
	Agent             string
	SuggestedName     string
	SuggestedUsername string
	AllowUsers        []int64
	MediaAllow        []string
	MediaMaxBytes     int
	ForceStartFlow    bool
}

// ProvisionParams holds parameters to bind a managed Telegram bot into a cell.
type ProvisionParams struct {
	CellID        string
	ChannelID     string
	Name          string
	Agent         string
	BotID         int64
	BotUsername   string
	OwnerTGUserID int64
	Token         string // optional; fetched from Telegram via GetManagedBotToken if empty
	AllowUsers    []int64
	MediaAllow    []string
	MediaMaxBytes int
	APIBase       string
}

// Manager runs the Telegram Bot API 9.6 Manager Bot control plane in-process.
// It receives /start claims and ManagedBotUpdated webhooks, retrieves child bot
// tokens via getManagedBotToken, writes encrypted credentials to cell_sys,
// registers child /webhook/tg/<pathKey> endpoints, and syncs token rotations.
type Manager struct {
	token         string
	mode          string
	webhookPath   string
	webhookSecret string
	publicURL     string
	webhookPrefix string
	apiBase       string

	store   *cells.Store
	creds   *credentials.Store
	managed *ManagedDriver
	client  *http.Client
	log     *slog.Logger

	mu      sync.RWMutex
	botInfo BotInfo
	hasInfo bool

	OnCellChannelMutated func(ctx context.Context, cellID, channelID string)
}

// NewManager constructs a Manager Bot controller and mounts its webhook route on
// srv when Mode == "webhook".
func NewManager(
	opts ManagerOptions,
	store *cells.Store,
	creds *credentials.Store,
	managed *ManagedDriver,
	srv *httpd.Server,
	log *slog.Logger,
) *Manager {
	if log == nil {
		log = slog.Default()
	}
	logger := log.With("driver", "telegram-manager")

	mode := strings.TrimSpace(opts.Mode)
	if mode != "polling" {
		mode = "webhook"
	}
	wpath := strings.TrimSpace(opts.WebhookPath)
	if wpath == "" {
		wpath = "/webhook/tg-manager/"
	}
	if !strings.HasPrefix(wpath, "/") {
		wpath = "/" + wpath
	}
	if !strings.HasSuffix(wpath, "/") {
		wpath += "/"
	}

	prefix := strings.TrimSpace(opts.WebhookPrefix)
	if prefix == "" && managed != nil {
		prefix = managed.Prefix()
	}
	if prefix == "" {
		prefix = "/webhook/tg/"
	}
	if !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}

	secret := strings.TrimSpace(opts.WebhookSecret)
	if mode == "webhook" && secret == "" {
		generated, err := generateWebhookSecret()
		if err != nil {
			logger.Error("telegram manager webhook_secret generation failed", "err", err)
		} else {
			secret = generated
			if strings.TrimSpace(opts.PublicURL) != "" {
				logger.Warn("runtime.cells.telegram_manager.webhook_secret is unset; using an ephemeral per-pod secret (configure a shared webhook_secret for multi-pod HA)")
			}
		}
	}

	var client *http.Client
	if managed != nil {
		client = managed.defaultHTTPClient()
	}
	if client == nil {
		client = newGuardedClient(40 * time.Second)
	}

	m := &Manager{
		token:         strings.TrimSpace(opts.Token),
		mode:          mode,
		webhookPath:   wpath,
		webhookSecret: secret,
		publicURL:     strings.TrimRight(strings.TrimSpace(opts.PublicURL), "/"),
		webhookPrefix: prefix,
		apiBase:       strings.TrimRight(strings.TrimSpace(opts.APIBase), "/"),
		store:         store,
		creds:         creds,
		managed:       managed,
		client:        client,
		log:           logger,
	}
	if managed != nil {
		managed.SetTokenRefresher(m.RefreshChannelToken)
	}
	if mode == "webhook" && srv != nil {
		srv.Handle(wpath, m.handleWebhook)
	}
	return m
}

// SetBotInfo seeds the Manager Bot's cached identity (primarily for tests).
func (m *Manager) SetBotInfo(info BotInfo) {
	m.mu.Lock()
	m.botInfo = info
	m.hasInfo = true
	m.mu.Unlock()
}

// BotUsername returns the Manager Bot's Telegram @username (without "@"),
// resolving via getMe if not yet cached.
func (m *Manager) BotUsername(ctx context.Context) string {
	m.mu.RLock()
	if m.hasInfo && m.botInfo.Username != "" {
		u := m.botInfo.Username
		m.mu.RUnlock()
		return u
	}
	m.mu.RUnlock()

	if m.token == "" {
		return ""
	}
	info, err := TestToken(ctx, m.token, m.apiBase, m.client)
	if err != nil {
		m.log.Debug("telegram manager getMe failed", "err", err)
		return ""
	}
	m.SetBotInfo(info)
	return info.Username
}

// Start verifies the Manager Bot's capabilities via getMe and, in webhook mode,
// registers setWebhook with allowed_updates=["message", "managed_bot"].
func (m *Manager) Start(ctx context.Context) error {
	if m.token == "" {
		return errors.New("telegram manager bot_token is empty")
	}
	info, err := TestToken(ctx, m.token, m.apiBase, m.client)
	if err != nil {
		m.log.Warn("telegram manager getMe check failed at boot", "err", err)
	} else {
		m.SetBotInfo(info)
		if !info.CanManageBots {
			m.log.Error("telegram manager bot does not have Bot Management Mode enabled in @BotFather (can_manage_bots=false)",
				"bot_username", info.Username, "bot_id", info.BotID)
		} else {
			m.log.Info("telegram manager bot ready", "bot_username", info.Username, "bot_id", info.BotID, "mode", m.mode)
		}
	}
	if m.mode == "webhook" && m.publicURL != "" {
		hookURL := m.publicURL + m.webhookPath
		if err := RegisterWebhookWithUpdates(ctx, m.token, m.apiBase, hookURL, m.webhookSecret, []string{"message", "managed_bot"}, m.client); err != nil {
			m.log.Warn("telegram manager setWebhook failed", "url", hookURL, "err", err)
			return err
		}
		m.log.Info("telegram manager webhook registered", "url", hookURL)
	}
	return nil
}

// RunPolling runs long-polling for the Manager Bot until ctx is canceled.
func (m *Manager) RunPolling(ctx context.Context) error {
	if m.token == "" {
		return errors.New("telegram manager bot_token is empty")
	}
	_ = RemoveWebhook(ctx, m.token, m.apiBase, m.client)
	pollClient := newGuardedClient(pollTimeout + 15*time.Second)
	if m.client != nil {
		cp := *m.client
		cp.Timeout = pollTimeout + 15*time.Second
		pollClient = &cp
	}
	opts := []bot.Option{
		bot.WithHTTPClient(pollTimeout, pollClient),
		bot.WithAllowedUpdates(bot.AllowedUpdates{"message", "managed_bot"}),
		bot.WithDefaultHandler(func(uCtx context.Context, _ *bot.Bot, upd *models.Update) {
			if upd == nil {
				return
			}
			m.handleUpdate(uCtx, fromSDK(upd))
		}),
	}
	if m.apiBase != "" {
		opts = append(opts, bot.WithServerURL(m.apiBase))
	}
	b, err := bot.New(m.token, opts...)
	if err != nil {
		return fmt.Errorf("telegram manager polling init: %w", err)
	}
	m.log.Info("telegram manager polling started")
	b.Start(ctx)
	m.log.Info("telegram manager polling stopped")
	return nil
}

// SanitizeBotUsername produces a valid Telegram bot username (5-32 chars of
// [A-Za-z0-9_], starting with a letter and ending with "_bot").
func SanitizeBotUsername(cellID, name, suggested string) string {
	raw := strings.TrimPrefix(strings.TrimSpace(suggested), "@")
	if raw == "" {
		raw = strings.TrimSpace(name)
		if raw == "" {
			raw = cellID
		}
		if len(cellID) > 0 && !strings.Contains(strings.ToLower(raw), strings.ToLower(cellID)) {
			short := cellID
			if len(short) > 6 {
				short = short[:6]
			}
			raw = raw + "_" + short
		}
	}
	var b strings.Builder
	for _, r := range raw {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	clean := strings.Trim(b.String(), "_")
	for strings.Contains(clean, "__") {
		clean = strings.ReplaceAll(clean, "__", "_")
	}
	if clean == "" || !unicode.IsLetter(rune(clean[0])) {
		clean = "af_" + clean
	}
	lower := strings.ToLower(clean)
	if !strings.HasSuffix(lower, "bot") {
		if len(clean) > 28 {
			clean = clean[:28]
		}
		clean = strings.TrimRight(clean, "_") + "_bot"
	}
	if len(clean) > 32 {
		suffix := "_bot"
		if strings.HasSuffix(lower, "bot") && !strings.HasSuffix(lower, "_bot") {
			suffix = "bot"
		}
		head := strings.TrimRight(clean[:32-len(suffix)], "_")
		if head == "" {
			head = "af"
		}
		clean = head + suffix
	}
	if len(clean) < 5 {
		clean = "af_" + clean
		if !strings.HasSuffix(strings.ToLower(clean), "bot") {
			clean += "_bot"
		}
	}
	return clean
}

// InitClaim creates a short-lived Managed Bot onboarding claim and returns the
// Telegram deep link to send the user to.
func (m *Manager) InitClaim(ctx context.Context, in InitClaimInput) (claim cells.TelegramBotClaim, deepLink, flow, mgrUser string, err error) {
	if m.store == nil {
		return cells.TelegramBotClaim{}, "", "", "", errors.New("cells store is unavailable")
	}
	mgrUser = m.BotUsername(ctx)
	if mgrUser == "" {
		return cells.TelegramBotClaim{}, "", "", "", errors.New("telegram manager bot username is unavailable; verify runtime.cells.telegram_manager.bot_token")
	}
	cell, err := m.store.GetCell(ctx, in.CellID)
	if err != nil {
		return cells.TelegramBotClaim{}, "", "", "", err
	}
	sugUser := SanitizeBotUsername(in.CellID, in.ChannelName, in.SuggestedUsername)
	sugName := strings.TrimSpace(in.SuggestedName)
	if sugName == "" {
		sugName = in.ChannelName
	}
	allowJSON := "[]"
	if len(in.AllowUsers) > 0 {
		if j, merr := json.Marshal(in.AllowUsers); merr == nil {
			allowJSON = string(j)
		}
	}
	mediaAllowJSON := "[]"
	if len(in.MediaAllow) > 0 {
		if j, merr := json.Marshal(in.MediaAllow); merr == nil {
			mediaAllowJSON = string(j)
		}
	}

	req := cells.TelegramBotClaim{
		CellID:            in.CellID,
		ChannelName:       in.ChannelName,
		Agent:             in.Agent,
		SuggestedUsername: sugUser,
		SuggestedName:     sugName,
		AllowUsersJSON:    allowJSON,
		MediaAllowJSON:    mediaAllowJSON,
		MediaMaxBytes:     in.MediaMaxBytes,
		Status:            cells.ClaimStatusPending,
	}
	if cell.TelegramUserID > 0 && !in.ForceStartFlow {
		req.TelegramUserID = cell.TelegramUserID
		flow = "direct_newbot"
	} else {
		flow = "start_button"
	}
	claim, err = m.store.CreateTelegramClaim(ctx, req)
	if err != nil {
		return cells.TelegramBotClaim{}, "", "", "", err
	}
	if flow == "direct_newbot" {
		deepLink = fmt.Sprintf("https://t.me/newbot/%s/%s?name=%s", mgrUser, url.PathEscape(sugUser), url.QueryEscape(sugName))
	} else {
		deepLink = fmt.Sprintf("https://t.me/%s?start=newbot_%s", mgrUser, url.QueryEscape(claim.ID))
	}
	return claim, deepLink, flow, mgrUser, nil
}

func (m *Manager) handleWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if m.webhookSecret == "" {
		http.Error(w, "webhook authentication unavailable", http.StatusServiceUnavailable)
		return
	}
	got := r.Header.Get(secretTokenHeader)
	if got == "" {
		http.Error(w, "missing secret token", http.StatusUnauthorized)
		return
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(m.webhookSecret)) != 1 {
		http.Error(w, "secret token mismatch", http.StatusForbidden)
		return
	}
	var u update
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&u); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	m.handleUpdate(r.Context(), u)
	w.WriteHeader(http.StatusOK)
}

func (m *Manager) handleUpdate(ctx context.Context, u update) {
	if u.ManagedBot != nil {
		m.handleManagedBotUpdated(ctx, *u.ManagedBot)
		return
	}
	if u.Message == nil {
		return
	}
	text := strings.TrimSpace(u.Message.Text)
	if !strings.HasPrefix(text, "/start") || u.Message.From.ID <= 0 {
		return
	}
	parts := strings.Fields(text)
	if len(parts) < 2 || !strings.HasPrefix(parts[1], "newbot_") {
		return
	}
	claimID := strings.TrimPrefix(parts[1], "newbot_")
	claim, err := m.store.BindTelegramClaimUser(ctx, claimID, u.Message.From.ID, 0)
	if err != nil {
		m.sendManagerText(ctx, u.Message.Chat.ID, fmt.Sprintf("Could not prepare bot creation: %s.", err.Error()), nil)
		return
	}
	_ = m.store.SetCellTelegramUser(ctx, claim.CellID, u.Message.From.ID)

	markup := map[string]any{
		"keyboard": [][]map[string]any{{
			{
				"text": "Create @" + claim.SuggestedUsername,
				"request_managed_bot": map[string]any{
					"request_id":         claim.RequestID,
					"suggested_name":     claim.SuggestedName,
					"suggested_username": claim.SuggestedUsername,
				},
			},
		}},
		"resize_keyboard":   true,
		"one_time_keyboard": true,
	}
	prompt := fmt.Sprintf("Tap the button below to create @%s (%s) and connect it to your Sandclave agent %q.",
		claim.SuggestedUsername, claim.SuggestedName, claim.Agent)
	m.sendManagerText(ctx, u.Message.Chat.ID, prompt, markup)
}

func (m *Manager) handleManagedBotUpdated(ctx context.Context, ev tgManagedBotUpdated) {
	if m.store == nil || ev.Bot.ID <= 0 {
		return
	}
	existing, cell, err := m.store.GetChannelByTelegramBotID(ctx, ev.Bot.ID)
	if err == nil {
		if cell.Status != cells.StatusActive {
			return
		}
		tok, terr := GetManagedBotToken(ctx, m.token, m.apiBase, ev.Bot.ID, m.client)
		if terr != nil {
			m.log.Warn("managed_bot update token fetch failed", "bot_id", ev.Bot.ID, "err", terr)
			return
		}
		if existing.SecretService == "" {
			existing.SecretService = "tg:" + existing.ID + ":token"
		}
		if err := m.creds.Put(ctx, cells.SystemCredBucket(cell.ID), existing.SecretService, "telegram_token", tok, "", ""); err != nil {
			m.log.Warn("managed_bot credential update failed", "cell", cell.ID, "channel", existing.ID, "err", err)
			return
		}
		var cfg ManagedBotConfig
		_ = cells.DecodeJSONConfig(existing.ConfigJSON, &cfg)
		cfg.BotID = ev.Bot.ID
		if ev.Bot.Username != "" {
			cfg.BotUsername = ev.Bot.Username
		}
		if whSec := m.ensureWebhookRegistered(ctx, cell.ID, &existing, tok, cfg.APIBase); whSec != "" {
			existing.WebhookSecretService = whSec
		}
		if encoded, merr := cells.MarshalJSONConfig(cfg); merr == nil {
			existing.ConfigJSON = encoded
		}
		existing.Source = cells.ChannelSourceManaged
		existing.TelegramBotID = ev.Bot.ID
		if ev.User.ID > 0 {
			existing.OwnerTGUserID = ev.User.ID
		}
		existing.Status = cells.StatusActive
		existing.LastError = ""
		if _, perr := m.store.PutChannel(ctx, existing); perr != nil {
			m.log.Warn("managed_bot channel update failed", "cell", cell.ID, "channel", existing.ID, "err", perr)
		}
		m.notifyMutated(ctx, cell.ID, existing.ID)
		return
	}
	if !errors.Is(err, cells.ErrNotFound) {
		m.log.Warn("managed_bot lookup failed", "bot_id", ev.Bot.ID, "err", err)
		return
	}

	claim, cerr := m.store.MatchPendingTelegramClaim(ctx, ev.User.ID, ev.Bot.Username)
	if cerr != nil {
		if errors.Is(cerr, cells.ErrNotFound) && ev.User.ID > 0 {
			m.sendManagerText(ctx, ev.User.ID, "No active Sandclave setup session matched this bot. Open Sandclave Studio -> Channels -> Add Telegram Bot to link it.", map[string]any{"remove_keyboard": true})
		}
		return
	}

	var allowUsers []int64
	_ = json.Unmarshal([]byte(claim.AllowUsersJSON), &allowUsers)
	var mediaAllow []string
	_ = json.Unmarshal([]byte(claim.MediaAllowJSON), &mediaAllow)

	rec, _, perr := m.ProvisionManagedChannel(ctx, ProvisionParams{
		CellID:        claim.CellID,
		Name:          claim.ChannelName,
		Agent:         claim.Agent,
		BotID:         ev.Bot.ID,
		BotUsername:   ev.Bot.Username,
		OwnerTGUserID: ev.User.ID,
		AllowUsers:    allowUsers,
		MediaAllow:    mediaAllow,
		MediaMaxBytes: claim.MediaMaxBytes,
	})
	if perr != nil {
		_ = m.store.FailTelegramClaim(ctx, claim.ID, perr.Error())
		if ev.User.ID > 0 {
			m.sendManagerText(ctx, ev.User.ID, fmt.Sprintf("Failed to attach @%s: %s", ev.Bot.Username, perr.Error()), map[string]any{"remove_keyboard": true})
		}
		return
	}
	if ev.User.ID > 0 {
		_ = m.store.SetCellTelegramUser(ctx, claim.CellID, ev.User.ID)
	}
	_ = m.store.CompleteTelegramClaim(ctx, claim.ID, rec.ID, ev.Bot.ID, ev.Bot.Username)
	if ev.User.ID > 0 {
		m.sendManagerText(ctx, ev.User.ID,
			fmt.Sprintf("Connected @%s to your Sandclave agent %q. Open https://t.me/%s to start chatting.", ev.Bot.Username, claim.Agent, ev.Bot.Username),
			map[string]any{"remove_keyboard": true},
		)
	}
}

// ProvisionManagedChannel binds a managed Telegram child bot into cell_channels,
// writes its encrypted credentials, registers its shared webhook, and
// invalidates ManagedDriver caches across pods.
func (m *Manager) ProvisionManagedChannel(ctx context.Context, p ProvisionParams) (cells.ChannelRecord, string, error) {
	if m.store == nil || m.creds == nil {
		return cells.ChannelRecord{}, "", errors.New("cells and credentials stores are required")
	}
	cell, err := m.store.GetCell(ctx, p.CellID)
	if err != nil {
		return cells.ChannelRecord{}, "", err
	}
	if cell.Status != cells.StatusActive {
		return cells.ChannelRecord{}, "", errors.New("cell is suspended")
	}
	if p.BotID <= 0 {
		return cells.ChannelRecord{}, "", errors.New("telegram bot_id is required")
	}

	// Fetch child token via Bot API 9.6 if caller did not supply one directly.
	tok := strings.TrimSpace(p.Token)
	if tok == "" {
		if m.token == "" {
			return cells.ChannelRecord{}, "", errors.New("telegram bot token or manager bot is required")
		}
		tok, err = GetManagedBotToken(ctx, m.token, m.apiBase, p.BotID, m.client)
		if err != nil {
			return cells.ChannelRecord{}, "", err
		}
	}

	var rec cells.ChannelRecord
	var cfg ManagedBotConfig
	updatingExisting := false
	if existing, _, gerr := m.store.GetChannelByTelegramBotID(ctx, p.BotID); gerr == nil {
		if existing.CellID != p.CellID {
			return cells.ChannelRecord{}, "", fmt.Errorf("%w: telegram bot %d already belongs to another cell", cells.ErrConflict, p.BotID)
		}
		rec = existing
		_ = cells.DecodeJSONConfig(rec.ConfigJSON, &cfg)
		updatingExisting = true
	}

	if !updatingExisting {
		existingList, err := m.store.ListChannels(ctx, p.CellID)
		if err != nil {
			return cells.ChannelRecord{}, "", err
		}
		if cell.MaxChannels > 0 && len(existingList) >= cell.MaxChannels {
			return cells.ChannelRecord{}, "", fmt.Errorf("cell channel limit reached (%d)", cell.MaxChannels)
		}
		// Deduplicate channel display name cleanly if re-run.
		name := strings.TrimSpace(p.Name)
		if name == "" {
			if p.BotUsername != "" {
				name = p.BotUsername
			} else {
				name = fmt.Sprintf("tg-%d", p.BotID)
			}
		}
		for _, ex := range existingList {
			if ex.Name == name {
				name = fmt.Sprintf("%s-%d", name, p.BotID%10000)
				break
			}
		}
		rec.Name = name
		rec.CellID = p.CellID
		if strings.TrimSpace(p.ChannelID) != "" {
			rec.ID = strings.TrimSpace(p.ChannelID)
		} else {
			randID, _ := cells.NewRandomKey(9)
			rec.ID = "ch_" + strings.ReplaceAll(strings.ReplaceAll(randID, "-", "a"), "_", "b")
		}
		pathKey, err := cells.NewRandomKey(24)
		if err != nil {
			return cells.ChannelRecord{}, "", err
		}
		rec.WebhookPathKey = pathKey
	} else {
		if strings.TrimSpace(p.Name) != "" {
			rec.Name = strings.TrimSpace(p.Name)
		}
		if rec.WebhookPathKey == "" {
			pathKey, err := cells.NewRandomKey(24)
			if err != nil {
				return cells.ChannelRecord{}, "", err
			}
			rec.WebhookPathKey = pathKey
		}
	}

	rec.Type = "telegram"
	rec.Agent = strings.TrimSpace(p.Agent)
	rec.Source = cells.ChannelSourceManaged
	rec.TelegramBotID = p.BotID
	if p.OwnerTGUserID > 0 {
		rec.OwnerTGUserID = p.OwnerTGUserID
	}
	if rec.SecretService == "" {
		rec.SecretService = "tg:" + rec.ID + ":token"
	}
	if rec.WebhookSecretService == "" {
		rec.WebhookSecretService = "tg:" + rec.ID + ":webhook"
	}

	if err := m.creds.Put(ctx, cells.SystemCredBucket(p.CellID), rec.SecretService, "telegram_token", tok, "", ""); err != nil {
		return cells.ChannelRecord{}, "", err
	}

	cfg.BotID = p.BotID
	if p.BotUsername != "" {
		cfg.BotUsername = strings.TrimPrefix(strings.TrimSpace(p.BotUsername), "@")
	}
	if len(p.AllowUsers) > 0 {
		cfg.AllowUsers = p.AllowUsers
	}
	if len(p.MediaAllow) > 0 {
		cfg.MediaAllow = p.MediaAllow
	}
	if p.MediaMaxBytes > 0 {
		cfg.MediaMaxBytes = p.MediaMaxBytes
	}
	if strings.TrimSpace(p.APIBase) != "" {
		cfg.APIBase = strings.TrimSpace(p.APIBase)
	}

	// Optionally verify/enrich privacy mode metadata; ignore transient errors if bot token is brand new.
	if cfg.BotUsername == "" {
		if info, terr := TestToken(ctx, tok, cfg.APIBase, m.clientForCell(ctx, p.CellID)); terr == nil {
			cfg.BotUsername = info.Username
			cfg.CanReadAllGroupMessages = info.CanReadAllGroupMessages
		}
	}

	whSecret := m.ensureWebhookSecret(ctx, p.CellID, rec.WebhookSecretService)
	cfgJSON, err := cells.MarshalJSONConfig(cfg)
	if err != nil {
		return cells.ChannelRecord{}, "", err
	}
	rec.ConfigJSON = cfgJSON
	rec.Status = cells.StatusActive
	rec.LastError = ""

	savedNote := "managed telegram bot saved and live"
	if m.publicURL != "" {
		hookURL := m.publicURL + m.webhookPrefix + rec.WebhookPathKey
		if err := RegisterWebhook(ctx, tok, m.effectiveChildAPIBase(cfg.APIBase), hookURL, whSecret, m.clientForCell(ctx, p.CellID)); err != nil {
			rec.Status = "error"
			rec.LastError = err.Error()
			savedNote = "managed bot saved, but setWebhook failed: " + err.Error()
		}
	} else {
		savedNote = "managed bot saved in database (set gateway.public_url to auto-register webhook)"
	}

	if len(p.AllowUsers) > 0 && m.token != "" {
		_ = SetManagedBotAccessSettings(ctx, m.token, m.apiBase, p.BotID, true, p.AllowUsers, m.client)
	}

	saved, err := m.store.PutChannel(ctx, rec)
	if err != nil {
		return cells.ChannelRecord{}, "", err
	}
	m.notifyMutated(ctx, p.CellID, saved.ID)
	return saved, savedNote, nil
}

// RotateChannelToken replaces a managed child bot's token via Bot API 9.6
// replaceManagedBotToken, updates cell_sys, re-registers webhook, and invalidates caches.
func (m *Manager) RotateChannelToken(ctx context.Context, cellID string, ch cells.ChannelRecord) (cells.ChannelRecord, error) {
	if ch.Source != cells.ChannelSourceManaged || ch.TelegramBotID <= 0 {
		return cells.ChannelRecord{}, errors.New("token rotation is only supported for managed Telegram bots")
	}
	if m.token == "" {
		return cells.ChannelRecord{}, errors.New("telegram manager bot is not configured")
	}
	newTok, err := ReplaceManagedBotToken(ctx, m.token, m.apiBase, ch.TelegramBotID, m.client)
	if err != nil {
		return cells.ChannelRecord{}, err
	}
	if ch.SecretService == "" {
		ch.SecretService = "tg:" + ch.ID + ":token"
	}
	if err := m.creds.Put(ctx, cells.SystemCredBucket(cellID), ch.SecretService, "telegram_token", newTok, "", ""); err != nil {
		return cells.ChannelRecord{}, err
	}
	var cfg ManagedBotConfig
	_ = cells.DecodeJSONConfig(ch.ConfigJSON, &cfg)
	whSecret := m.ensureWebhookSecret(ctx, cellID, ch.WebhookSecretService)
	if m.publicURL != "" && ch.WebhookPathKey != "" {
		hookURL := m.publicURL + m.webhookPrefix + ch.WebhookPathKey
		if err := RegisterWebhook(ctx, newTok, m.effectiveChildAPIBase(cfg.APIBase), hookURL, whSecret, m.clientForCell(ctx, cellID)); err != nil {
			ch.Status = "error"
			ch.LastError = err.Error()
			_, _ = m.store.PutChannel(ctx, ch)
			m.notifyMutated(ctx, cellID, ch.ID)
			return cells.ChannelRecord{}, err
		}
	}
	ch.Status = cells.StatusActive
	ch.LastError = ""
	saved, err := m.store.PutChannel(ctx, ch)
	if err != nil {
		return cells.ChannelRecord{}, err
	}
	m.notifyMutated(ctx, cellID, ch.ID)
	return saved, nil
}

// RefreshChannelToken fetches the current managed bot token via getManagedBotToken
// (used for 401 self-healing on outbound delivery).
func (m *Manager) RefreshChannelToken(ctx context.Context, ch cells.ChannelRecord) (string, error) {
	if m.token == "" || ch.Source != cells.ChannelSourceManaged || ch.TelegramBotID <= 0 {
		return "", errors.New("managed token refresh unavailable")
	}
	tok, err := GetManagedBotToken(ctx, m.token, m.apiBase, ch.TelegramBotID, m.client)
	if err != nil {
		return "", err
	}
	if tok == "" {
		return "", errors.New("telegram returned empty managed bot token")
	}
	if ch.SecretService == "" {
		ch.SecretService = "tg:" + ch.ID + ":token"
	}
	if err := m.creds.Put(ctx, cells.SystemCredBucket(ch.CellID), ch.SecretService, "telegram_token", tok, "", ""); err != nil {
		return "", err
	}
	var cfg ManagedBotConfig
	_ = cells.DecodeJSONConfig(ch.ConfigJSON, &cfg)
	whSecret := m.ensureWebhookSecret(ctx, ch.CellID, ch.WebhookSecretService)
	if m.publicURL != "" && ch.WebhookPathKey != "" {
		hookURL := m.publicURL + m.webhookPrefix + ch.WebhookPathKey
		_ = RegisterWebhook(ctx, tok, m.effectiveChildAPIBase(cfg.APIBase), hookURL, whSecret, m.clientForCell(ctx, ch.CellID))
	}
	if ch.Status != cells.StatusActive || ch.LastError != "" {
		_ = m.store.SetChannelStatus(ctx, ch.CellID, ch.ID, cells.StatusActive, "")
	}
	m.notifyMutated(ctx, ch.CellID, ch.ID)
	return tok, nil
}

// SyncBotAccessSettings pushes updated allow_users permissions to Bot API 9.6
// for a managed child bot.
func (m *Manager) SyncBotAccessSettings(ctx context.Context, botID int64, allowUsers []int64) error {
	if m == nil || m.token == "" || botID <= 0 {
		return nil
	}
	return SetManagedBotAccessSettings(ctx, m.token, m.apiBase, botID, len(allowUsers) > 0, allowUsers, m.client)
}

func (m *Manager) clientForCell(ctx context.Context, cellID string) *http.Client {
	if m != nil && m.managed != nil && cellID != "" {
		if c := m.managed.clientForCell(ctx, cellID); c != nil {
			return c
		}
	}
	return m.client
}

func (m *Manager) effectiveChildAPIBase(childAPIBase string) string {
	if strings.TrimSpace(childAPIBase) != "" {
		return strings.TrimRight(strings.TrimSpace(childAPIBase), "/")
	}
	if m.managed != nil && m.managed.apiBase != "" {
		return m.managed.apiBase
	}
	return m.apiBase
}

func (m *Manager) ensureWebhookSecret(ctx context.Context, cellID, service string) string {
	if service == "" || m.creds == nil {
		return ""
	}
	if sec, found, err := m.creds.Get(ctx, cells.SystemCredBucket(cellID), service); err == nil && found && strings.TrimSpace(sec.Value) != "" {
		return strings.TrimSpace(sec.Value)
	}
	gen, err := cells.NewRandomKey(32)
	if err != nil {
		return ""
	}
	_ = m.creds.Put(ctx, cells.SystemCredBucket(cellID), service, "telegram_webhook_secret", gen, "", "")
	return gen
}

func (m *Manager) ensureWebhookRegistered(ctx context.Context, cellID string, rec *cells.ChannelRecord, tok, apiBase string) string {
	if rec.WebhookPathKey == "" {
		if k, err := cells.NewRandomKey(24); err == nil {
			rec.WebhookPathKey = k
		}
	}
	if rec.WebhookSecretService == "" {
		rec.WebhookSecretService = "tg:" + rec.ID + ":webhook"
	}
	whSecret := m.ensureWebhookSecret(ctx, cellID, rec.WebhookSecretService)
	if m.publicURL != "" && rec.WebhookPathKey != "" {
		hookURL := m.publicURL + m.webhookPrefix + rec.WebhookPathKey
		_ = RegisterWebhook(ctx, tok, m.effectiveChildAPIBase(apiBase), hookURL, whSecret, m.clientForCell(ctx, cellID))
	}
	return rec.WebhookSecretService
}

func (m *Manager) notifyMutated(ctx context.Context, cellID, channelID string) {
	if m.managed != nil {
		m.managed.Invalidate(cellID, channelID)
	}
	if m.OnCellChannelMutated != nil {
		m.OnCellChannelMutated(ctx, cellID, channelID)
	}
}

func (m *Manager) sendManagerText(ctx context.Context, chatID int64, text string, replyMarkup any) {
	if m.token == "" || chatID == 0 || text == "" {
		return
	}
	payload := map[string]any{
		"chat_id": chatID,
		"text":    text,
	}
	if replyMarkup != nil {
		payload["reply_markup"] = replyMarkup
	}
	if err := callBotAPI(ctx, m.token, m.apiBase, "sendMessage", payload, nil, m.client); err != nil {
		m.log.Debug("telegram manager sendMessage failed", "chat_id", chatID, "err", err)
	}
}
