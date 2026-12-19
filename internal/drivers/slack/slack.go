// Package slack implements the native Slack channel driver.
//
// Inbound events arrive via either:
//   - "socket" (default): Slack Socket Mode WebSocket (apps.connections.open
//     using the app-level xapp-... token). Requires no public callback URL.
//   - "events": Slack Events API HTTP webhook verified with HMAC-SHA256
//     (X-Slack-Signature / X-Slack-Request-Timestamp, 5-minute replay window).
//
// Outbound replies and file uploads use the Slack Web API (chat.postMessage
// and files.getUploadURLExternal / files.completeUploadExternal).
package slack

import (
	"bytes"
	"context"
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

// DefaultAPIBase is the Slack Web API base URL.
const DefaultAPIBase = "https://slack.com/api"

const (
	callTimeout           = 15 * time.Second
	uploadTimeout         = 60 * time.Second
	defaultMaxMediaBytes  = 8 << 20
	maxOutboundMediaBytes = 32 << 20
	signatureMaxSkew      = 5 * time.Minute
)

// Scene names matching gateway config.
const (
	SceneDM         = "dm"
	SceneMention    = "mention"
	SceneChannelAll = "channel_all"
)

// DefaultScenes enables DMs and @-mentions in channels.
var DefaultScenes = []string{SceneDM, SceneMention}

// Options configures a Slack driver instance.
type Options struct {
	BotToken        string
	AppToken        string // xapp-... required in socket mode
	SigningSecret   string // required in events mode
	Mode            string // "socket" (default) | "events"
	Path            string // HTTP path mounted in events mode
	PublicURL       string
	Scenes          []string
	APIBase         string
	Media           *media.Service
	HTTPClient      *http.Client // optional guarded client for Web API + Socket Mode WS
	MediaClient     *http.Client // optional guarded client for inbound/outbound media URL fetches
	DefaultUserUUID string       // core-owned tenant stamp (e.g. "cell:<cid>")
}

// Driver connects Sandclave to one Slack workspace bot app.
type Driver struct {
	name          string
	agent         string
	botToken      string
	appToken      string
	signingSecret string
	mode          string
	path          string
	publicURL     string
	scenes        map[string]bool
	apiBase       string

	media           *media.Service
	store           media.Store
	pol             media.Policy
	sink            router.Sink
	log             *slog.Logger
	client          *http.Client
	mediaClient     *http.Client
	defaultUserUUID string

	seen *dedup

	botMu     sync.Mutex
	botUserID string

	wsURL     string // test override
	retryBase time.Duration
	nowFunc   func() time.Time
}

// New constructs a Slack driver and mounts the Events API handler in events mode.
func New(name, agent string, opts Options, sink router.Sink, srv *httpd.Server, store media.Store, pol media.Policy, log *slog.Logger) *Driver {
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "socket"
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
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: uploadTimeout}
	}
	d := &Driver{
		name:            name,
		agent:           agent,
		botToken:        strings.TrimSpace(opts.BotToken),
		appToken:        strings.TrimSpace(opts.AppToken),
		signingSecret:   strings.TrimSpace(opts.SigningSecret),
		mode:            mode,
		path:            opts.Path,
		publicURL:       strings.TrimRight(opts.PublicURL, "/"),
		scenes:          scenes,
		apiBase:         base,
		media:           opts.Media,
		store:           store,
		pol:             pol,
		sink:            sink,
		log:             log.With("driver", "slack", "channel", name, "mode", mode),
		client:          client,
		mediaClient:     opts.MediaClient,
		defaultUserUUID: opts.DefaultUserUUID,
		seen:            newDedup(4096, 30*time.Minute),
		retryBase:       time.Second,
		nowFunc:         time.Now,
	}
	if mode == "events" {
		if d.path == "" {
			d.path = "/webhook/slack/"
		}
		if srv != nil {
			srv.Handle(d.path, d.handleEvents)
		}
	}
	return d
}

// Name returns the configured channel name.
func (d *Driver) Name() string { return d.name }

// ServeHTTP dispatches Slack Events API webhooks when mounted dynamically.
func (d *Driver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.handleEvents(w, r)
}

// Start begins Socket Mode WS streaming or logs Events API readiness.
func (d *Driver) Start(ctx context.Context) error {
	go d.refreshBotID(ctx)
	switch d.mode {
	case "socket":
		go d.runSocket(ctx)
		return nil
	case "events":
		if d.publicURL != "" {
			d.log.Info("slack events ready; set this Request URL in Slack App -> Event Subscriptions", "url", d.publicURL+d.path)
		} else {
			d.log.Info("slack events ready; set <public https url>"+d.path+" as the Request URL in Slack App -> Event Subscriptions", "path", d.path)
		}
		return nil
	default:
		return fmt.Errorf("slack: unknown mode %q (use socket or events)", d.mode)
	}
}

// Stop fulfills the driver lifecycle contract; ctx cancellation ends WS loops.
func (d *Driver) Stop(_ context.Context) {}

func (d *Driver) refreshBotID(ctx context.Context) {
	info, err := TestCredentials(ctx, d.botToken, d.apiBase, d.client)
	if err != nil {
		return
	}
	if info.UserID != "" {
		d.botMu.Lock()
		d.botUserID = info.UserID
		d.botMu.Unlock()
	}
}

func (d *Driver) callToken(ctx context.Context, tok, method string, in, out any) error {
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
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.apiBase+"/"+strings.TrimPrefix(method, "/"), body)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json; charset=utf-8")
		}
		resp, err := d.client.Do(req)
		if err != nil {
			return err
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()

		if resp.StatusCode == http.StatusTooManyRequests {
			wait := time.Second
			if h := resp.Header.Get("Retry-After"); h != "" {
				if secs, err := strconv.Atoi(strings.TrimSpace(h)); err == nil && secs > 0 {
					wait = time.Duration(secs) * time.Second
				}
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
				continue
			}
		}
		var env struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &env)
		if resp.StatusCode < 200 || resp.StatusCode > 299 || !env.OK {
			msg := env.Error
			if msg == "" {
				msg = strings.TrimSpace(string(data))
			}
			return fmt.Errorf("slack api %s (status %d): %s", method, resp.StatusCode, msg)
		}
		if out != nil && len(data) > 0 {
			if err := json.Unmarshal(data, out); err != nil {
				return fmt.Errorf("slack api %s: bad json: %w", method, err)
			}
		}
		return nil
	}
	return errors.New("slack api: rate limit retries exhausted")
}

// BotInfo describes a verified Slack bot token from auth.test.
type BotInfo struct {
	Team    string `json:"team,omitempty"`
	TeamID  string `json:"team_id,omitempty"`
	User    string `json:"user,omitempty"`
	UserID  string `json:"user_id,omitempty"`
	BotID   string `json:"bot_id,omitempty"`
	APIBase string `json:"api_base,omitempty"`
}

// TestCredentials verifies a Slack Bot Token via POST /auth.test (and drops
// secret tokens from any error messages).
func TestCredentials(ctx context.Context, botToken, apiBase string, client *http.Client) (BotInfo, error) {
	botToken = strings.TrimSpace(botToken)
	if botToken == "" {
		return BotInfo{}, errors.New("slack bot token is required")
	}
	base := strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if base == "" {
		base = DefaultAPIBase
	}
	if client == nil {
		client = &http.Client{Timeout: callTimeout}
	}
	scrub := func(err error) error {
		if err == nil {
			return nil
		}
		return errors.New(strings.ReplaceAll(err.Error(), botToken, "***"))
	}
	reqCtx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, base+"/auth.test", nil)
	if err != nil {
		return BotInfo{}, scrub(err)
	}
	req.Header.Set("Authorization", "Bearer "+botToken)
	resp, err := client.Do(req)
	if err != nil {
		return BotInfo{}, scrub(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var out struct {
		OK     bool   `json:"ok"`
		Error  string `json:"error"`
		Team   string `json:"team"`
		TeamID string `json:"team_id"`
		User   string `json:"user"`
		UserID string `json:"user_id"`
		BotID  string `json:"bot_id"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return BotInfo{}, scrub(fmt.Errorf("slack auth.test (status %d): %w", resp.StatusCode, err))
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 || !out.OK {
		msg := strings.ReplaceAll(out.Error, botToken, "***")
		if msg == "" {
			msg = fmt.Sprintf("status %d", resp.StatusCode)
		}
		return BotInfo{}, fmt.Errorf("slack auth.test failed: %s", msg)
	}
	return BotInfo{
		Team:    out.Team,
		TeamID:  out.TeamID,
		User:    out.User,
		UserID:  out.UserID,
		BotID:   out.BotID,
		APIBase: base,
	}, nil
}
