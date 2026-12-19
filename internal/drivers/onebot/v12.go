package onebot

import (
	"context"
	"fmt"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
)

// OneBot 12 scene names matching gateway config.
const (
	V12ScenePrivate    = "private"
	V12SceneGroup      = "group"
	V12SceneGroupAll   = "group_all"
	V12SceneChannel    = "channel"
	V12SceneChannelAll = "channel_all"
)

// V12DefaultScenes listens to private messages, @-mentions in groups, and
// @-mentions in guild channels.
var V12DefaultScenes = []string{V12ScenePrivate, V12SceneGroup, V12SceneChannel}

// V12Options configures a OneBot 12 driver instance.
type V12Options struct {
	Mode            string // "ws" (default) | "ws_reverse" | "webhook"
	APIBase         string // Forward WS URL or HTTP API base URL
	Path            string // HTTP/Reverse-WS path mounted on httpd
	PublicURL       string
	Token           string // OneBot access_token
	Scenes          []string
	Media           *media.Service
	HTTPClient      *http.Client // optional guarded client for HTTP actions + forward WS
	MediaClient     *http.Client // optional guarded client for inbound/outbound media URL fetches
	DefaultUserUUID string       // core-owned tenant stamp (e.g. "cell:<cid>")
	OriginOwner     string       // instance id for cross-pod WS reply relay
}

// V12Self identifies a bot instance in OneBot 12.
type V12Self struct {
	Platform string `json:"platform"`
	UserID   string `json:"user_id"`
}

func (s V12Self) Key() string {
	if s.Platform == "" && s.UserID == "" {
		return ""
	}
	return s.Platform + ":" + s.UserID
}

// V12BotStatus summarizes one bot account reported by get_status.
type V12BotStatus struct {
	Self   V12Self `json:"self"`
	Online bool    `json:"online"`
}

// V12BotInfo describes a verified OneBot 12 implementation.
type V12BotInfo struct {
	Impl          string         `json:"impl"`
	Version       string         `json:"version"`
	OneBotVersion string         `json:"onebot_version"`
	Good          bool           `json:"good,omitempty"`
	Bots          []V12BotStatus `json:"bots,omitempty"`
	APIBase       string         `json:"api_base,omitempty"`
}

// V12Driver connects Sandclave to a OneBot 12 implementation.
type V12Driver struct {
	name      string
	agent     string
	mode      string
	apiBase   string
	path      string
	publicURL string
	token     string
	scenes    map[string]bool

	media           *media.Service
	store           media.Store
	pol             media.Policy
	sink            router.Sink
	log             *slog.Logger
	mediaClient     *http.Client
	client          *http.Client
	defaultUserUUID string
	originOwner     string

	hub  *wsHub
	seen *dedup

	mu           sync.Mutex
	selfByTarget map[string]V12Self
	lastSelf     V12Self
	retryBase    time.Duration
}

// NewV12 constructs a OneBot 12 driver and mounts HTTP/Reverse-WS routes when needed.
func NewV12(name, agent string, opts V12Options, sink router.Sink, srv *httpd.Server, store media.Store, pol media.Policy, log *slog.Logger) *V12Driver {
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "ws"
	}
	base := strings.TrimRight(strings.TrimSpace(opts.APIBase), "/")
	scenes := map[string]bool{}
	rawScenes := opts.Scenes
	if len(rawScenes) == 0 {
		rawScenes = V12DefaultScenes
	}
	for _, s := range rawScenes {
		if v := strings.ToLower(strings.TrimSpace(s)); v != "" {
			scenes[v] = true
		}
	}
	if log == nil {
		log = slog.Default()
	}
	mediaClient := opts.MediaClient
	if mediaClient == nil {
		mediaClient = &http.Client{Timeout: uploadTimeout, Transport: (netguard.Policy{}).Transport()}
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: uploadTimeout}
	}
	d := &V12Driver{
		name:            name,
		agent:           agent,
		mode:            mode,
		apiBase:         base,
		path:            opts.Path,
		publicURL:       strings.TrimRight(opts.PublicURL, "/"),
		token:           opts.Token,
		scenes:          scenes,
		media:           opts.Media,
		store:           store,
		pol:             pol,
		sink:            sink,
		log:             log.With("driver", "onebot12", "channel", name, "mode", mode),
		mediaClient:     mediaClient,
		client:          client,
		defaultUserUUID: opts.DefaultUserUUID,
		originOwner:     opts.OriginOwner,
		hub:             newWSHub(),
		seen:            newDedup(4096, 30*time.Minute),
		selfByTarget:    make(map[string]V12Self),
		retryBase:       time.Second,
	}
	switch mode {
	case "ws_reverse":
		if d.path == "" {
			d.path = "/ws/onebot12/"
		}
		mountPath(srv, d.path, d.handleReverseWS)
	case "webhook":
		if d.path == "" {
			d.path = "/webhook/onebot12/"
		}
		mountPath(srv, d.path, d.handleWebhook)
	}
	return d
}

// ServeHTTP dispatches reverse-WS or webhook requests when mounted dynamically.
func (d *V12Driver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch d.mode {
	case "ws_reverse":
		d.handleReverseWS(w, r)
	case "webhook":
		d.handleWebhook(w, r)
	default:
		http.NotFound(w, r)
	}
}

// Close closes any active forward or reverse WebSocket connections.
func (d *V12Driver) Close() {
	if d != nil && d.hub != nil {
		d.hub.closeAll()
	}
}

// SetOriginOwner stamps inbound events with the owning instance id.
func (d *V12Driver) SetOriginOwner(owner string) {
	d.mu.Lock()
	d.originOwner = owner
	d.mu.Unlock()
}

// HasWaiter implements gateway.WaiterChecker for WS-backed delivery.
func (d *V12Driver) HasWaiter(_ string) bool {
	if d.mode == "webhook" {
		return true
	}
	return d.hub != nil && d.hub.pick("") != nil
}

// Name returns the configured channel name.
func (d *V12Driver) Name() string { return d.name }

// Start begins forward WS streaming or logs reverse-WS/webhook readiness.
func (d *V12Driver) Start(ctx context.Context) error {
	switch d.mode {
	case "ws":
		go d.runForwardWS(ctx)
		return nil
	case "ws_reverse":
		if d.publicURL != "" {
			wsURL, err := httpToWSURL(d.publicURL + d.path)
			if err == nil {
				d.log.Info("onebot12 reverse websocket ready", "url", wsURL)
				return nil
			}
		}
		d.log.Info("onebot12 reverse websocket ready", "path", d.path)
		return nil
	case "webhook":
		if d.publicURL != "" {
			d.log.Info("onebot12 webhook ready", "url", d.publicURL+d.path)
		} else {
			d.log.Info("onebot12 webhook ready", "path", d.path)
		}
		return nil
	default:
		return fmt.Errorf("onebot12: unknown mode %q (use ws, ws_reverse or webhook)", d.mode)
	}
}

// Stop closes active WebSocket connections.
func (d *V12Driver) Stop(_ context.Context) {
	d.hub.closeAll()
}

func (d *V12Driver) rememberSelf(target string, self V12Self) {
	if self.Platform == "" && self.UserID == "" {
		return
	}
	d.mu.Lock()
	d.lastSelf = self
	if target != "" {
		if len(d.selfByTarget) >= 4096 {
			d.selfByTarget = make(map[string]V12Self)
		}
		d.selfByTarget[target] = self
	}
	d.mu.Unlock()
}

func (d *V12Driver) selfForTarget(target string) V12Self {
	d.mu.Lock()
	defer d.mu.Unlock()
	if target != "" {
		if s, ok := d.selfByTarget[target]; ok {
			return s
		}
	}
	return d.lastSelf
}
