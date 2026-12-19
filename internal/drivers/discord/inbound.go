package discord

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

type gwAttachment struct {
	ID          string `json:"id"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Size        int64  `json:"size"`
	URL         string `json:"url"`
}

type gwUser struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	GlobalName    string `json:"global_name"`
	Discriminator string `json:"discriminator"`
	Bot           bool   `json:"bot"`
}

type gwMessage struct {
	ID               string         `json:"id"`
	ChannelID        string         `json:"channel_id"`
	GuildID          string         `json:"guild_id"`
	Author           gwUser         `json:"author"`
	Content          string         `json:"content"`
	Timestamp        string         `json:"timestamp"`
	Mentions         []gwUser       `json:"mentions"`
	Attachments      []gwAttachment `json:"attachments"`
	MessageReference *struct {
		MessageID string `json:"message_id"`
	} `json:"message_reference"`
}

var mentionRe = regexp.MustCompile(`<@!?([A-Za-z0-9_-]+)>`)

func (d *Driver) handleMessage(m gwMessage) {
	if m.Author.Bot || m.Author.ID == "" || m.ChannelID == "" {
		return
	}
	d.gwMu.Lock()
	botID := d.botID
	botName := d.botName
	d.gwMu.Unlock()
	if botID != "" && m.Author.ID == botID {
		return
	}

	isDM := m.GuildID == ""
	mentionedBot := false
	for _, u := range m.Mentions {
		if botID != "" && u.ID == botID {
			mentionedBot = true
			break
		}
	}

	scene := SceneDM
	if !isDM {
		if d.scenes[SceneGuildAll] {
			if mentionedBot {
				scene = SceneGuild
			} else {
				scene = SceneGuildAll
			}
		} else if d.scenes[SceneGuild] && mentionedBot {
			scene = SceneGuild
		} else {
			return
		}
	} else if !d.scenes[SceneDM] {
		return
	}

	if !d.seen.add(m.ID) {
		return
	}

	text := m.Content
	if botID != "" {
		text = mentionRe.ReplaceAllStringFunc(text, func(tok string) string {
			sub := mentionRe.FindStringSubmatch(tok)
			if len(sub) == 2 && sub[1] == botID {
				return ""
			}
			return tok
		})
	}
	text = strings.TrimSpace(text)

	atts := d.ingestMedia(m.Attachments)
	if text == "" && len(atts) == 0 {
		return
	}

	// Trigger typing indicator best-effort (do not block inbound dispatch on errors).
	go d.sendTyping(m.ChannelID)

	displayName := m.Author.GlobalName
	if displayName == "" {
		displayName = m.Author.Username
	}
	target := "channel:" + m.ChannelID
	payload := map[string]any{
		"scene":      scene,
		"channel_id": m.ChannelID,
		"chat_id":    target,
		"message_id": m.ID,
		"username":   m.Author.Username,
		"name":       displayName,
	}
	if m.GuildID != "" {
		payload["guild_id"] = m.GuildID
	}
	if botName != "" {
		payload["bot_username"] = botName
	}
	if m.MessageReference != nil && m.MessageReference.MessageID != "" {
		payload["reply_to_message_id"] = m.MessageReference.MessageID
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
			ID:          "discord-" + m.ID,
			Type:        "user",
			From:        "user:discord:" + m.Author.ID,
			Provenance:  prov,
			Text:        text,
			Channel:     d.name,
			ReplyTo:     target,
			Attachments: atts,
			Ts:          parseTimestamp(m.Timestamp),
			Payload:     payload,
		},
	})
}

func (d *Driver) sendTyping(channelID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = d.call(ctx, http.MethodPost, "/channels/"+channelID+"/typing", nil, nil)
}

func parseTimestamp(ts string) int64 {
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t.Unix()
	}
	return time.Now().Unix()
}

func (d *Driver) ingestMedia(list []gwAttachment) []media.Part {
	if d.store == nil || !d.pol.Enabled() || len(list) == 0 {
		return nil
	}
	var parts []media.Part
	for _, a := range list {
		if a.URL == "" {
			continue
		}
		mime := strings.TrimSpace(strings.Split(a.ContentType, ";")[0])
		if mime == "" || !strings.Contains(mime, "/") {
			mime = mimeFromName(a.Filename)
		}
		if !d.pol.Allows(mime) {
			metrics.Inc("sandclave_media_unsupported")
			continue
		}
		limit := d.pol.MaxBytes
		if limit <= 0 {
			limit = defaultMaxMediaBytes
		}
		if a.Size > limit {
			metrics.Inc("sandclave_media_unsupported")
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), uploadTimeout)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
		if err != nil {
			cancel()
			continue
		}
		var resp *http.Response
		if d.mediaClient != nil {
			resp, err = d.mediaClient.Do(req)
		} else {
			resp, err = netguard.Download(req, d.client)
		}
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
		name := a.Filename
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

func mimeFromName(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".png"):
		return "image/png"
	case strings.HasSuffix(lower, ".jpg"), strings.HasSuffix(lower, ".jpeg"):
		return "image/jpeg"
	case strings.HasSuffix(lower, ".gif"):
		return "image/gif"
	case strings.HasSuffix(lower, ".webp"):
		return "image/webp"
	case strings.HasSuffix(lower, ".pdf"):
		return "application/pdf"
	case strings.HasSuffix(lower, ".mp3"):
		return "audio/mpeg"
	case strings.HasSuffix(lower, ".ogg"):
		return "audio/ogg"
	case strings.HasSuffix(lower, ".mp4"):
		return "video/mp4"
	default:
		return "application/octet-stream"
	}
}

// handleInteractions serves Discord HTTP Interactions (Ed25519 verified).
func (d *Driver) handleInteractions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if len(d.pubKey) != ed25519.PublicKeySize {
		http.Error(w, "interactions public key unavailable", http.StatusServiceUnavailable)
		return
	}
	sigHex := r.Header.Get("X-Signature-Ed25519")
	ts := r.Header.Get("X-Signature-Timestamp")
	sig, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil || len(sig) != ed25519.SignatureSize || ts == "" {
		http.Error(w, "invalid signature header", http.StatusUnauthorized)
		return
	}
	tsInt, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		http.Error(w, "invalid signature timestamp", http.StatusUnauthorized)
		return
	}
	diff := time.Now().Unix() - tsInt
	if diff < -300 || diff > 300 {
		http.Error(w, "stale signature timestamp", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	signed := make([]byte, len(ts)+len(body))
	copy(signed, ts)
	copy(signed[len(ts):], body)
	if !ed25519.Verify(d.pubKey, signed, sig) {
		http.Error(w, "signature verification failed", http.StatusUnauthorized)
		return
	}

	var ix struct {
		ID        string `json:"id"`
		Type      int    `json:"type"`
		ChannelID string `json:"channel_id"`
		GuildID   string `json:"guild_id"`
		Member    *struct {
			User gwUser `json:"user"`
		} `json:"member"`
		User *gwUser `json:"user"`
		Data *struct {
			Name    string `json:"name"`
			Options []struct {
				Name  string `json:"name"`
				Value any    `json:"value"`
			} `json:"options"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &ix); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}

	// PING verification handshake.
	if ix.Type == 1 {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":1}`))
		return
	}

	// Slash command / Application Command -> acknowledge with deferred thinking state and dispatch async.
	if ix.Type == 2 && ix.ChannelID != "" && ix.Data != nil {
		sender := gwUser{}
		if ix.Member != nil && ix.Member.User.ID != "" {
			sender = ix.Member.User
		} else if ix.User != nil {
			sender = *ix.User
		}
		if sender.ID != "" && d.seen.add("ix-"+ix.ID) {
			var parts []string
			if ix.Data.Name != "" {
				parts = append(parts, "/"+ix.Data.Name)
			}
			for _, o := range ix.Data.Options {
				parts = append(parts, fmt.Sprintf("%s=%v", o.Name, o.Value))
			}
			text := strings.TrimSpace(strings.Join(parts, " "))
			target := "channel:" + ix.ChannelID
			d.sink.Submit(router.Inbound{
				Channel: d.name,
				Agent:   d.agent,
				Message: session.Message{
					ID:      "discord-ix-" + ix.ID,
					Type:    "user",
					From:    "user:discord:" + sender.ID,
					Text:    text,
					Channel: d.name,
					ReplyTo: target,
					Ts:      time.Now().Unix(),
					Payload: map[string]any{
						"interaction_id": ix.ID,
						"channel_id":     ix.ChannelID,
						"guild_id":       ix.GuildID,
						"chat_id":        target,
						"username":       sender.Username,
					},
				},
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":5}`))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"type":1}`))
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
