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

// OneBot 11 scene names matching gateway config.
const (
	V11ScenePrivate  = "private"
	V11SceneGroup    = "group"
	V11SceneGroupAll = "group_all"
)

// V11DefaultScenes listens to private messages and @-mentions in groups.
var V11DefaultScenes = []string{V11ScenePrivate, V11SceneGroup}

// V11Options configures a OneBot 11 driver instance.
type V11Options struct {
	Mode            string // "ws" (default) | "ws_reverse" | "webhook"
	APIBase         string // Forward WS URL or HTTP API base URL
	Path            string // HTTP/Reverse-WS path mounted on httpd
	PublicURL       string
	Token           string // OneBot access_token
	Secret          string // OneBot 11 HTTP POST X-Signature HMAC-SHA1 key
	Scenes          []string
	Media           *media.Service
	HTTPClient      *http.Client // optional guarded client for HTTP actions + forward WS
	MediaClient     *http.Client // optional guarded client for inbound/outbound media URL fetches
	DefaultUserUUID string       // core-owned tenant stamp (e.g. "cell:<cid>")
	OriginOwner     string       // instance id for cross-pod WS reply relay
}

// V11BotInfo describes a verified OneBot 11 implementation.
type V11BotInfo struct {
	UserID          int64  `json:"user_id"`
	Nickname        string `json:"nickname"`
	AppName         string `json:"app_name,omitempty"`
	AppVersion      string `json:"app_version,omitempty"`
	ProtocolVersion string `json:"protocol_version,omitempty"`
	APIBase         string `json:"api_base,omitempty"`
}

// V11Driver connects Sandclave to a OneBot 11 implementation.
type V11Driver struct {
	name      string
	agent     string
	mode      string
	apiBase   string
	path      string
	publicURL string
	token     string
	secret    string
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
	selfByTarget map[string]int64
	lastSelfID   int64
	retryBase    time.Duration
}

// NewV11 constructs a OneBot 11 driver and mounts HTTP/Reverse-WS routes when needed.
func NewV11(name, agent string, opts V11Options, sink router.Sink, srv *httpd.Server, store media.Store, pol media.Policy, log *slog.Logger) *V11Driver {
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "ws"
	}
	base := strings.TrimRight(strings.TrimSpace(opts.APIBase), "/")
	scenes := map[string]bool{}
	rawScenes := opts.Scenes
	if len(rawScenes) == 0 {
		rawScenes = V11DefaultScenes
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
	d := &V11Driver{
		name:            name,
		agent:           agent,
		mode:            mode,
		apiBase:         base,
		path:            opts.Path,
		publicURL:       strings.TrimRight(opts.PublicURL, "/"),
		token:           opts.Token,
		secret:          opts.Secret,
		scenes:          scenes,
		media:           opts.Media,
		store:           store,
		pol:             pol,
		sink:            sink,
		log:             log.With("driver", "onebot11", "channel", name, "mode", mode),
		mediaClient:     mediaClient,
		client:          client,
		defaultUserUUID: opts.DefaultUserUUID,
		originOwner:     opts.OriginOwner,
		hub:             newWSHub(),
		seen:            newDedup(4096, 30*time.Minute),
		selfByTarget:    make(map[string]int64),
		retryBase:       time.Second,
	}
	switch mode {
	case "ws_reverse":
		if d.path == "" {
			d.path = "/ws/onebot11/"
		}
		mountPath(srv, d.path, d.handleReverseWS)
	case "webhook":
		if d.path == "" {
			d.path = "/webhook/onebot11/"
		}
		mountPath(srv, d.path, d.handleWebhook)
	}
	return d
}

// ServeHTTP dispatches reverse-WS or webhook requests when mounted dynamically.
func (d *V11Driver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
func (d *V11Driver) Close() {
	if d != nil && d.hub != nil {
		d.hub.closeAll()
	}
}

// SetOriginOwner stamps inbound events with the owning instance id.
func (d *V11Driver) SetOriginOwner(owner string) {
	d.mu.Lock()
	d.originOwner = owner
	d.mu.Unlock()
}

// HasWaiter implements gateway.WaiterChecker for WS-backed delivery.
func (d *V11Driver) HasWaiter(_ string) bool {
	if d.mode == "webhook" {
		return true
	}
	return d.hub != nil && d.hub.pick("") != nil
}

// Name returns the configured channel name.
func (d *V11Driver) Name() string { return d.name }

// Start begins forward WS streaming or logs reverse-WS/webhook readiness.
func (d *V11Driver) Start(ctx context.Context) error {
	switch d.mode {
	case "ws":
		go d.runForwardWS(ctx)
		return nil
	case "ws_reverse":
		if d.publicURL != "" {
			wsURL, err := httpToWSURL(d.publicURL + d.path)
			if err == nil {
				d.log.Info("onebot11 reverse websocket ready", "url", wsURL)
				return nil
			}
		}
		d.log.Info("onebot11 reverse websocket ready", "path", d.path)
		return nil
	case "webhook":
		if d.publicURL != "" {
			d.log.Info("onebot11 webhook ready", "url", d.publicURL+d.path)
		} else {
			d.log.Info("onebot11 webhook ready", "path", d.path)
		}
		return nil
	default:
		return fmt.Errorf("onebot11: unknown mode %q (use ws, ws_reverse or webhook)", d.mode)
	}
}

// Stop closes active WebSocket connections.
func (d *V11Driver) Stop(_ context.Context) {
	d.hub.closeAll()
}

func (d *V11Driver) rememberSelf(target string, selfID int64) {
	if selfID == 0 {
		return
	}
	d.mu.Lock()
	d.lastSelfID = selfID
	if target != "" {
		if len(d.selfByTarget) >= 4096 {
			d.selfByTarget = make(map[string]int64)
		}
		d.selfByTarget[target] = selfID
	}
	d.mu.Unlock()
}

func (d *V11Driver) selfForTarget(target string) int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if target != "" {
		if id := d.selfByTarget[target]; id != 0 {
			return id
		}
	}
	return d.lastSelfID
}
