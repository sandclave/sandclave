package slack

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/core/session"
)

type slackFile struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Mimetype           string `json:"mimetype"`
	Size               int64  `json:"size"`
	URLPrivate         string `json:"url_private"`
	URLPrivateDownload string `json:"url_private_download"`
}

type slackEvent struct {
	Type        string      `json:"type"`
	Subtype     string      `json:"subtype"`
	User        string      `json:"user"`
	BotID       string      `json:"bot_id"`
	Channel     string      `json:"channel"`
	ChannelType string      `json:"channel_type"`
	Text        string      `json:"text"`
	TS          string      `json:"ts"`
	ThreadTS    string      `json:"thread_ts"`
	Files       []slackFile `json:"files"`
}

type eventCallbackEnvelope struct {
	Type      string          `json:"type"`
	EventID   string          `json:"event_id"`
	EventTime int64           `json:"event_time"`
	TeamID    string          `json:"team_id"`
	Challenge string          `json:"challenge"`
	Event     json.RawMessage `json:"event"`
}

var slackMentionRe = regexp.MustCompile(`<@([A-Za-z0-9_]+)(?:\|[^>]*)?>`)

func (d *Driver) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if d.signingSecret == "" {
		http.Error(w, "signing secret unavailable", http.StatusServiceUnavailable)
		return
	}
	tsStr := strings.TrimSpace(r.Header.Get("X-Slack-Request-Timestamp"))
	sigHex := strings.TrimSpace(r.Header.Get("X-Slack-Signature"))
	tsVal, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || tsStr == "" || sigHex == "" {
		http.Error(w, "missing signature headers", http.StatusUnauthorized)
		return
	}
	skew := d.nowFunc().Sub(time.Unix(tsVal, 0))
	if skew < 0 {
		skew = -skew
	}
	if skew > signatureMaxSkew {
		http.Error(w, "stale request timestamp", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	mac := hmac.New(sha256.New, []byte(d.signingSecret))
	_, _ = mac.Write([]byte("v0:" + tsStr + ":"))
	_, _ = mac.Write(body)
	expected := "v0=" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sigHex), []byte(expected)) {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	var probe struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if probe.Type == "url_verification" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"challenge": probe.Challenge})
		return
	}
	if probe.Type == "event_callback" {
		d.handleEventCallback(body)
	}
	w.WriteHeader(http.StatusOK)
}

func (d *Driver) handleEventCallback(raw json.RawMessage) {
	var env eventCallbackEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		d.log.Warn("slack: bad event envelope", "err", err)
		return
	}
	var ev slackEvent
	if err := json.Unmarshal(env.Event, &ev); err != nil {
		d.log.Warn("slack: bad event body", "err", err)
		return
	}
	if ev.Type != "message" && ev.Type != "app_mention" {
		return
	}
	if ev.BotID != "" || ev.User == "" || ev.Channel == "" {
		return
	}
	if ev.Subtype != "" && ev.Subtype != "file_share" && ev.Subtype != "thread_broadcast" {
		return
	}

	d.botMu.Lock()
	botUserID := d.botUserID
	d.botMu.Unlock()
	if botUserID != "" && ev.User == botUserID {
		return
	}

	isDM := ev.ChannelType == "im" || strings.HasPrefix(ev.Channel, "D")
	isAppMention := ev.Type == "app_mention"
	if !isAppMention && botUserID != "" && strings.Contains(ev.Text, "<@"+botUserID) {
		isAppMention = true
	}

	scene := SceneDM
	if !isDM {
		switch {
		case isAppMention && d.scenes[SceneMention]:
			scene = SceneMention
		case d.scenes[SceneChannelAll]:
			if isAppMention {
				scene = SceneMention
			} else {
				scene = SceneChannelAll
			}
		default:
			return
		}
	} else if !d.scenes[SceneDM] {
		return
	}

	// Slack delivers both "message" and "app_mention" for @mentions in channels.
	// Deduplicate on channel+ts first (or event_id fallback).
	dedupKey := ev.Channel + ":" + ev.TS
	if ev.TS == "" {
		dedupKey = env.EventID
	}
	if !d.seen.add(dedupKey) {
		return
	}

	text := ev.Text
	if botUserID != "" {
		text = slackMentionRe.ReplaceAllStringFunc(text, func(tok string) string {
			sub := slackMentionRe.FindStringSubmatch(tok)
			if len(sub) == 2 && sub[1] == botUserID {
				return ""
			}
			return tok
		})
	} else if ev.Type == "app_mention" {
		// Strip first leading bot mention if botUserID wasn't resolved yet.
		text = strings.TrimSpace(slackMentionRe.ReplaceAllString(text, ""))
	}
	text = strings.TrimSpace(text)

	atts := d.ingestMedia(ev.Files)
	if text == "" && len(atts) == 0 {
		return
	}

	target := ev.Channel
	threadTS := ev.ThreadTS
	if !isDM && threadTS == "" && ev.TS != "" {
		threadTS = ev.TS
	}
	if threadTS != "" {
		target = ev.Channel + ":" + threadTS
	}

	payload := map[string]any{
		"scene":      scene,
		"channel_id": ev.Channel,
		"chat_id":    target,
		"ts":         ev.TS,
	}
	if env.TeamID != "" {
		payload["team_id"] = env.TeamID
	}
	if threadTS != "" {
		payload["thread_ts"] = threadTS
	}

	msgID := env.EventID
	if msgID == "" {
		msgID = dedupKey
	}
	msgTs := env.EventTime
	if msgTs <= 0 {
		msgTs = time.Now().Unix()
	}

	var prov *session.Provenance
	if d.defaultUserUUID != "" {
		u := d.defaultUserUUID
		prov = &session.Provenance{Kind: "channel", Principal: "channel:" + d.name, UserUUID: &u}
	}
	d.sink.Submit(router.Inbound{
		Channel: d.name,
		Agent:   d.agent,
		Message: session.Message{
			ID:          "slack-" + msgID,
			Type:        "user",
			From:        "user:slack:" + ev.User,
			Provenance:  prov,
			Text:        text,
			Channel:     d.name,
			ReplyTo:     target,
			Attachments: atts,
			Ts:          msgTs,
			Payload:     payload,
		},
	})
}

func (d *Driver) ingestMedia(files []slackFile) []media.Part {
	if d.store == nil || !d.pol.Enabled() || len(files) == 0 {
		return nil
	}
	var parts []media.Part
	for _, f := range files {
		link := f.URLPrivateDownload
		if link == "" {
			link = f.URLPrivate
		}
		if link == "" {
			continue
		}
		mime := strings.TrimSpace(strings.Split(f.Mimetype, ";")[0])
		if mime == "" || !strings.Contains(mime, "/") {
			mime = "application/octet-stream"
		}
		if !d.pol.Allows(mime) {
			metrics.Inc("sandclave_media_unsupported")
			continue
		}
		limit := d.pol.MaxBytes
		if limit <= 0 {
			limit = defaultMaxMediaBytes
		}
		if f.Size > limit {
			metrics.Inc("sandclave_media_unsupported")
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), uploadTimeout)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
		if err != nil {
			cancel()
			continue
		}
		host := strings.ToLower(req.URL.Hostname())
		if req.URL.Scheme != "https" || !(host == "slack.com" || strings.HasSuffix(host, ".slack.com")) {
			cancel()
			continue
		}
		req.Header.Set("Authorization", "Bearer "+d.botToken)
		client := d.mediaClient
		if client == nil {
			client = &http.Client{Transport: (netguard.Policy{}).Transport(), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			cancel()
			continue
		}
		ref, err := d.store.Put(resp.Body, mime, d.pol)
		resp.Body.Close()
		cancel()
		if err != nil {
			continue
		}
		metrics.Add("sandclave_media_bytes", ref.Size)
		name := f.Name
		if name == "" {
			name = "attachment"
		}
		parts = append(parts, media.Part{Type: media.Classify(mime), MIME: mime, Handle: ref.Handle, Name: name})
	}
	if len(parts) > 0 {
		metrics.Inc("sandclave_media_ingested")
	}
	return parts
}

type dedup struct {
	mu    sync.Mutex
	max   int
	ttl   time.Duration
	items map[string]time.Time
	order []string
}

func newDedup(max int, ttl time.Duration) *dedup {
	return &dedup{max: max, ttl: ttl, items: make(map[string]time.Time)}
}

func (d *dedup) add(id string) bool {
	if id == "" {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if exp, ok := d.items[id]; ok && now.Before(exp) {
		return false
	}
	for len(d.order) >= d.max {
		old := d.order[0]
		d.order = d.order[1:]
		if exp, ok := d.items[old]; ok && now.After(exp) {
			delete(d.items, old)
		} else if len(d.items) >= d.max {
			delete(d.items, old)
		}
	}
	d.items[id] = now.Add(d.ttl)
	d.order = append(d.order, id)
	return true
}
