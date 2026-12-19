package onebot

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/core/session"
)

type v12Segment struct {
	Type string         `json:"type"`
	Data map[string]any `json:"data"`
}

type v12Event struct {
	ID         string       `json:"id"`
	Time       float64      `json:"time"`
	Type       string       `json:"type"`
	DetailType string       `json:"detail_type"`
	SubType    string       `json:"sub_type"`
	Self       V12Self      `json:"self"`
	MessageID  string       `json:"message_id"`
	UserID     string       `json:"user_id"`
	GroupID    string       `json:"group_id"`
	GuildID    string       `json:"guild_id"`
	ChannelID  string       `json:"channel_id"`
	Message    []v12Segment `json:"message"`
	AltMessage string       `json:"alt_message"`
	Status     *struct {
		Bots []V12BotStatus `json:"bots"`
	} `json:"status"`
}

type v12MediaCandidate struct {
	fileID   string
	url      string
	filename string
	hintMIME string
}

func (d *V12Driver) handleEvent(wc *wsConn, raw json.RawMessage) {
	var ev v12Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		return
	}
	if ev.Self.Key() != "" {
		d.rememberSelf("", ev.Self)
		if wc != nil {
			d.hub.bindSelf(ev.Self.Key(), wc)
		}
	}
	if ev.Type == "meta" && ev.DetailType == "status_update" && ev.Status != nil {
		for _, bot := range ev.Status.Bots {
			if bot.Self.Key() != "" {
				d.rememberSelf("", bot.Self)
				if wc != nil {
					d.hub.bindSelf(bot.Self.Key(), wc)
				}
			}
		}
		return
	}
	if ev.Type != "message" {
		return
	}
	if ev.UserID == "" || (ev.Self.UserID != "" && ev.UserID == ev.Self.UserID) {
		return
	}

	var textBuf strings.Builder
	var mentionedBot, mentionedAll bool
	var replyToMsgID string
	var mediaCandidates []v12MediaCandidate

	if len(ev.Message) == 0 && ev.AltMessage != "" {
		textBuf.WriteString(ev.AltMessage)
	} else {
		for _, seg := range ev.Message {
			switch seg.Type {
			case "text":
				textBuf.WriteString(segStr(seg.Data, "text"))
			case "mention":
				uid := segStr(seg.Data, "user_id")
				if ev.Self.UserID != "" && uid == ev.Self.UserID {
					mentionedBot = true
				} else if uid != "" {
					textBuf.WriteString("@" + uid + " ")
				}
			case "mention_all":
				mentionedAll = true
			case "reply":
				if id := segStr(seg.Data, "message_id"); id != "" {
					replyToMsgID = id
				}
			case "image", "voice", "audio", "video", "file":
				fid := segStr(seg.Data, "file_id")
				rawURL := segStr(seg.Data, "url")
				name := segStr(seg.Data, "name")
				if fid != "" || rawURL != "" {
					hint := ""
					switch seg.Type {
					case "image":
						hint = "image/png"
					case "voice", "audio":
						hint = "audio/ogg"
					case "video":
						hint = "video/mp4"
					}
					mediaCandidates = append(mediaCandidates, v12MediaCandidate{
						fileID:   fid,
						url:      rawURL,
						filename: name,
						hintMIME: hint,
					})
				}
			}
		}
	}

	var scene, target string
	switch ev.DetailType {
	case "private":
		if !d.scenes[V12ScenePrivate] {
			return
		}
		scene = V12ScenePrivate
		target = "private:" + ev.UserID
	case "group":
		if ev.GroupID == "" {
			return
		}
		if d.scenes[V12SceneGroupAll] {
			if mentionedBot {
				scene = V12SceneGroup
			} else {
				scene = V12SceneGroupAll
			}
		} else if d.scenes[V12SceneGroup] && mentionedBot {
			scene = V12SceneGroup
		} else {
			return
		}
		target = "group:" + ev.GroupID
	case "channel":
		if ev.GuildID == "" || ev.ChannelID == "" {
			return
		}
		if d.scenes[V12SceneChannelAll] {
			if mentionedBot {
				scene = V12SceneChannel
			} else {
				scene = V12SceneChannelAll
			}
		} else if d.scenes[V12SceneChannel] && mentionedBot {
			scene = V12SceneChannel
		} else {
			return
		}
		target = "channel:" + ev.GuildID + ":" + ev.ChannelID
	default:
		return
	}

	dedupKey := ev.ID
	if dedupKey == "" && ev.MessageID != "" {
		dedupKey = ev.Self.Key() + ":" + ev.MessageID
	}
	if dedupKey != "" && !d.seen.add(dedupKey) {
		return
	}

	d.rememberSelf(target, ev.Self)

	text := strings.TrimSpace(textBuf.String())
	atts := d.ingestMedia(ev.Self, mediaCandidates)
	if text == "" && len(atts) == 0 {
		return
	}

	from := "user:onebot12:" + ev.UserID
	if ev.Self.Platform != "" {
		from = "user:onebot12:" + ev.Self.Platform + ":" + ev.UserID
	}

	payload := map[string]any{
		"protocol":    "onebot12",
		"scene":       scene,
		"detail_type": ev.DetailType,
		"chat_id":     target,
		"user_id":     ev.UserID,
		"mentioned":   mentionedBot,
	}
	if mentionedAll {
		payload["mentioned_all"] = true
	}
	if ev.Self.Platform != "" {
		payload["platform"] = ev.Self.Platform
	}
	if ev.Self.UserID != "" {
		payload["self_id"] = ev.Self.UserID
	}
	if ev.GroupID != "" {
		payload["group_id"] = ev.GroupID
	}
	if ev.GuildID != "" {
		payload["guild_id"] = ev.GuildID
	}
	if ev.ChannelID != "" {
		payload["channel_id"] = ev.ChannelID
	}
	if ev.MessageID != "" {
		payload["message_id"] = ev.MessageID
	}
	if ev.ID != "" {
		payload["event_id"] = ev.ID
	}
	if replyToMsgID != "" {
		payload["reply_to_message_id"] = replyToMsgID
	}

	ts := int64(ev.Time)
	if ts <= 0 {
		ts = time.Now().Unix()
	}
	msgID := "onebot12-" + ev.ID
	if ev.ID == "" {
		if ev.MessageID != "" {
			msgID = "onebot12-" + ev.MessageID
		} else {
			msgID = fmt.Sprintf("onebot12-%d", time.Now().UnixNano())
		}
	}

	d.mu.Lock()
	origin := d.originOwner
	d.mu.Unlock()
	var prov *session.Provenance
	if d.defaultUserUUID != "" {
		u := d.defaultUserUUID
		prov = &session.Provenance{Kind: "channel", Principal: "channel:" + d.name, UserUUID: &u}
	}
	d.sink.Submit(router.Inbound{
		Channel: d.name,
		Agent:   d.agent,
		Message: session.Message{
			ID:          msgID,
			Type:        "user",
			From:        from,
			Provenance:  prov,
			Text:        text,
			Channel:     d.name,
			ReplyTo:     target,
			OriginOwner: origin,
			Attachments: atts,
			Ts:          ts,
			Payload:     payload,
		},
	})
}

func (d *V12Driver) ingestMedia(self V12Self, candidates []v12MediaCandidate) []media.Part {
	if d.store == nil || !d.pol.Enabled() || len(candidates) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), uploadTimeout)
	defer cancel()
	var parts []media.Part
	for _, c := range candidates {
		if c.url != "" {
			if part, ok := downloadMediaToStore(ctx, d.mediaClient, c.url, c.filename, c.hintMIME, d.store, d.pol); ok {
				parts = append(parts, part)
				continue
			}
		}
		if c.fileID == "" {
			continue
		}
		var urlRes struct {
			Name string `json:"name"`
			URL  string `json:"url"`
		}
		if err := d.callAction(ctx, self, "get_file", map[string]any{
			"file_id": c.fileID,
			"type":    "url",
		}, &urlRes); err == nil && urlRes.URL != "" {
			name := c.filename
			if name == "" {
				name = urlRes.Name
			}
			if part, ok := downloadMediaToStore(ctx, d.mediaClient, urlRes.URL, name, c.hintMIME, d.store, d.pol); ok {
				parts = append(parts, part)
				continue
			}
		}

		var dataRes struct {
			Name string `json:"name"`
			Data string `json:"data"`
		}
		if err := d.callAction(ctx, self, "get_file", map[string]any{
			"file_id": c.fileID,
			"type":    "data",
		}, &dataRes); err == nil && dataRes.Data != "" {
			rawBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(dataRes.Data))
			if err != nil {
				continue
			}
			name := c.filename
			if name == "" {
				name = dataRes.Name
			}
			if part, ok := putMediaBytesToStore(rawBytes, name, c.hintMIME, d.store, d.pol); ok {
				parts = append(parts, part)
			}
		}
	}
	if len(parts) > 0 {
		metrics.Inc("sandclave_media_ingested")
	}
	return parts
}
