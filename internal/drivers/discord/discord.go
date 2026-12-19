// Package discord implements the native Discord channel driver.
//
// Inbound events arrive over either:
//   - "gateway" (default): Discord Gateway WebSocket v10 (Hello, Heartbeat,
//     Identify/Resume, MESSAGE_CREATE). Requires no public callback URL.
//   - "interactions": Discord HTTP Interactions endpoint verified with the
//     application's Ed25519 public key (X-Signature-Ed25519 / X-Signature-Timestamp).
//
// Outbound replies and attachments are sent via the Discord REST API v10.
package discord

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
)

// DefaultAPIBase is the Discord REST API v10 base URL.
const DefaultAPIBase = "https://discord.com/api/v10"

const (
	callTimeout           = 15 * time.Second
	uploadTimeout         = 60 * time.Second
	defaultMaxMediaBytes  = 8 << 20
	maxOutboundMediaBytes = 25 << 20
)

// Scene names matching gateway config.
const (
	SceneDM       = "dm"
	SceneGuild    = "guild"
	SceneGuildAll = "guild_all"
)

// DefaultScenes listens to DMs and @-mentions in guild channels.
var DefaultScenes = []string{SceneDM, SceneGuild}

// Gateway intents.
const (
	intentGuilds         = 1 << 0
	intentGuildMessages  = 1 << 9
	intentDirectMessages = 1 << 12
	intentMessageContent = 1 << 15
)

// Options configures a Discord driver instance.
type Options struct {
	Token           string
	AppID           string
	PublicKey       string // hex Ed25519 public key (interactions mode)
	Mode            string // "gateway" (default) | "interactions"
	Path            string // HTTP path mounted in interactions mode
	PublicURL       string
	Scenes          []string
	APIBase         string
	Media           *media.Service
	HTTPClient      *http.Client // optional guarded client for REST + gateway WS
	MediaClient     *http.Client // optional guarded client for inbound/outbound media URL fetches
	DefaultUserUUID string       // core-owned tenant stamp (e.g. "cell:<cid>")
}

// Driver connects Sandclave to one Discord bot application.
type Driver struct {
	name      string
	agent     string
	token     string
	appID     string
	pubKey    ed25519.PublicKey
	mode      string
	path      string
	publicURL string
	scenes    map[string]bool
	apiBase   string

	media           *media.Service
	store           media.Store
	pol             media.Policy
	sink            router.Sink
	log             *slog.Logger
	client          *http.Client
	mediaClient     *http.Client
	defaultUserUUID string

	seen *dedup

	gwMu             sync.Mutex
	sessionID        string
	resumeGatewayURL string
	seq              int64
	botID            string
	botName          string

	// wsURL overrides GET /gateway/bot in tests.
	wsURL     string
	retryBase time.Duration
}

// New constructs a Discord driver and mounts the Interactions route if needed.
func New(name, agent string, opts Options, sink router.Sink, srv *httpd.Server, store media.Store, pol media.Policy, log *slog.Logger) *Driver {
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "gateway"
	}
	base := strings.TrimRight(strings.TrimSpace(opts.APIBase), "/")
	if base == "" {
		base = DefaultAPIBase
	}
	scenes := map[string]bool{}
	rawScenes := opts.Scenes
	if len(rawScenes) == 0 {
		rawScenes = DefaultScenes
	}
	for _, s := range rawScenes {
		if v := strings.ToLower(strings.TrimSpace(s)); v != "" {
			scenes[v] = true
		}
	}
	if log == nil {
		log = slog.Default()
	}
	var pubKey ed25519.PublicKey
	if pkHex := strings.TrimSpace(opts.PublicKey); pkHex != "" {
		if raw, err := hex.DecodeString(pkHex); err == nil && len(raw) == ed25519.PublicKeySize {
			pubKey = ed25519.PublicKey(raw)
		}
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: uploadTimeout}
	}
	d := &Driver{
		name:            name,
		agent:           agent,
		token:           strings.TrimSpace(opts.Token),
		appID:           strings.TrimSpace(opts.AppID),
		pubKey:          pubKey,
		mode:            mode,
		path:            opts.Path,
		publicURL:       strings.TrimRight(opts.PublicURL, "/"),
		scenes:          scenes,
		apiBase:         base,
		media:           opts.Media,
		store:           store,
		pol:             pol,
		sink:            sink,
		log:             log.With("driver", "discord", "channel", name, "mode", mode),
		client:          client,
		mediaClient:     opts.MediaClient,
		defaultUserUUID: opts.DefaultUserUUID,
		seen:            newDedup(4096, 30*time.Minute),
		retryBase:       time.Second,
	}
	if mode == "interactions" {
		if d.path == "" {
			d.path = "/webhook/discord/"
		}
		if srv != nil {
			srv.Handle(d.path, d.handleInteractions)
		}
	}
	return d
}

// Name returns the configured channel name.
func (d *Driver) Name() string { return d.name }

// ServeHTTP dispatches Discord Interactions webhooks when mounted dynamically.
func (d *Driver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.handleInteractions(w, r)
}

// Start begins gateway websocket streaming or logs interactions readiness.
func (d *Driver) Start(ctx context.Context) error {
	switch d.mode {
	case "gateway":
		go d.runGateway(ctx)
		return nil
	case "interactions":
		if d.publicURL != "" {
			d.log.Info("discord interactions ready; set this Interactions Endpoint URL in the Discord Developer Portal", "url", d.publicURL+d.path)
		} else {
			d.log.Info("discord interactions ready; set <public https url>"+d.path+" as the Interactions Endpoint URL", "path", d.path)
		}
		return nil
	default:
		return fmt.Errorf("discord: unknown mode %q (use gateway or interactions)", d.mode)
	}
}

// Stop fulfills the driver lifecycle contract; ctx cancellation ends WS loops.
func (d *Driver) Stop(_ context.Context) {}

func (d *Driver) intents() int {
	bits := intentGuilds | intentMessageContent
	if d.scenes[SceneDM] {
		bits |= intentDirectMessages
	}
	if d.scenes[SceneGuild] || d.scenes[SceneGuildAll] {
		bits |= intentGuildMessages
	}
	return bits
}

type apiError struct {
	Status     int
	Code       int     `json:"code"`
	Message    string  `json:"message"`
	RetryAfter float64 `json:"retry_after"`
}

func (e *apiError) Error() string {
	return fmt.Sprintf("discord api: status %d code %d: %s", e.Status, e.Code, e.Message)
}

func (d *Driver) call(ctx context.Context, method, path string, in, out any) error {
	var payload []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		payload = b
	}
	for attempt := 0; attempt < 3; attempt++ {
		var body io.Reader
		if payload != nil {
			body = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, d.apiBase+path, body)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bot "+d.token)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := d.client.Do(req)
		if err != nil {
			return err
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()

		if resp.StatusCode == http.StatusTooManyRequests {
			wait := retryDelay(resp, data)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
				continue
			}
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			var ae apiError
			_ = json.Unmarshal(data, &ae)
			ae.Status = resp.StatusCode
			if ae.Message == "" {
				ae.Message = strings.TrimSpace(string(data))
			}
			return &ae
		}
		if out != nil && len(data) > 0 {
			if err := json.Unmarshal(data, out); err != nil {
				return fmt.Errorf("discord api: %s %s: bad json: %w", method, path, err)
			}
		}
		return nil
	}
	return errors.New("discord api: rate limit retries exhausted")
}

func retryDelay(resp *http.Response, body []byte) time.Duration {
	var rl struct {
		RetryAfter float64 `json:"retry_after"`
	}
	if json.Unmarshal(body, &rl) == nil && rl.RetryAfter > 0 {
		return time.Duration(rl.RetryAfter * float64(time.Second))
	}
	if h := resp.Header.Get("Retry-After"); h != "" {
		if secs, err := strconv.ParseFloat(h, 64); err == nil && secs > 0 {
			return time.Duration(secs * float64(time.Second))
		}
	}
	return time.Second
}

// BotInfo describes a verified Discord bot user.
type BotInfo struct {
	BotID         string `json:"bot_id"`
	Username      string `json:"username"`
	Discriminator string `json:"discriminator,omitempty"`
	APIBase       string `json:"api_base,omitempty"`
}

// TestCredentials verifies a Discord Bot Token by calling GET /users/@me.
// Secrets are scrubbed from any returned errors.
func TestCredentials(ctx context.Context, token, apiBase string, client *http.Client) (BotInfo, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return BotInfo{}, errors.New("discord bot token is required")
	}
	base := strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if base == "" {
		base = DefaultAPIBase
	}
	if client == nil {
		client = &http.Client{Timeout: callTimeout}
	}
	reqCtx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, base+"/users/@me", nil)
	if err != nil {
		return BotInfo{}, errors.New(strings.ReplaceAll(err.Error(), token, "***"))
	}
	req.Header.Set("Authorization", "Bot "+token)
	resp, err := client.Do(req)
	if err != nil {
		return BotInfo{}, errors.New(strings.ReplaceAll(err.Error(), token, "***"))
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := strings.TrimSpace(string(data))
		var ae apiError
		if json.Unmarshal(data, &ae) == nil && ae.Message != "" {
			msg = ae.Message
		}
		msg = strings.ReplaceAll(msg, token, "***")
		return BotInfo{}, fmt.Errorf("discord api: status %d: %s", resp.StatusCode, msg)
	}
	var user struct {
		ID            string `json:"id"`
		Username      string `json:"username"`
		Discriminator string `json:"discriminator"`
	}
	if err := json.Unmarshal(data, &user); err != nil || user.ID == "" {
		return BotInfo{}, fmt.Errorf("discord api: invalid /users/@me response")
	}
	return BotInfo{
		BotID:         user.ID,
		Username:      user.Username,
		Discriminator: user.Discriminator,
		APIBase:       base,
	}, nil
}
