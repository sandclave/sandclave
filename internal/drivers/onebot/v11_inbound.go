package onebot

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/core/session"
)

type v11Segment struct {
	Type string         `json:"type"`
	Data map[string]any `json:"data"`
}

type v11Event struct {
	Time        int64           `json:"time"`
	SelfID      int64           `json:"self_id"`
	PostType    string          `json:"post_type"`
	MessageType string          `json:"message_type"`
	SubType     string          `json:"sub_type"`
	MessageID   int64           `json:"message_id"`
	UserID      int64           `json:"user_id"`
	GroupID     int64           `json:"group_id"`
	Message     json.RawMessage `json:"message"`
	RawMessage  string          `json:"raw_message"`
	Sender      struct {
		UserID   int64  `json:"user_id"`
		Nickname string `json:"nickname"`
		Card     string `json:"card"`
		Role     string `json:"role"`
	} `json:"sender"`
}

type v11MediaCandidate struct {
	url      string
	filename string
	hintMIME string
}

func (d *V11Driver) handleEvent(raw json.RawMessage) {
	var ev v11Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		return
	}
	if ev.SelfID != 0 {
		d.rememberSelf("", ev.SelfID)
	}
	if ev.PostType != "message" {
		return
	}
	if ev.UserID == 0 || (ev.SelfID != 0 && ev.UserID == ev.SelfID) {
		return
	}

	segs := parseV11Message(ev.Message, ev.RawMessage)
	selfStr := strconv.FormatInt(ev.SelfID, 10)
	var textBuf strings.Builder
	var mentionedBot, mentionedAll bool
	var replyToMsgID string
	var mediaCandidates []v11MediaCandidate

	for _, seg := range segs {
		switch seg.Type {
		case "text":
			textBuf.WriteString(segStr(seg.Data, "text"))
		case "at":
			qq := segStr(seg.Data, "qq")
			if ev.SelfID != 0 && qq == selfStr {
				mentionedBot = true
			} else if qq == "all" {
				mentionedAll = true
			} else if qq != "" {
				textBuf.WriteString("@" + qq + " ")
			}
		case "reply":
			if id := segStr(seg.Data, "id"); id != "" {
				replyToMsgID = id
			}
		case "image", "record", "video", "file":
			rawURL := segStr(seg.Data, "url")
			fileVal := segStr(seg.Data, "file")
			if rawURL == "" && (strings.HasPrefix(fileVal, "http://") || strings.HasPrefix(fileVal, "https://")) {
				rawURL = fileVal
			}
			if rawURL != "" {
				name := segStr(seg.Data, "name")
				if name == "" && fileVal != "" && !strings.HasPrefix(fileVal, "http://") && !strings.HasPrefix(fileVal, "https://") {
					name = fileVal
				}
				hint := ""
				switch seg.Type {
				case "image":
					hint = "image/png"
				case "record":
					hint = "audio/ogg"
				case "video":
					hint = "video/mp4"
				}
				mediaCandidates = append(mediaCandidates, v11MediaCandidate{
					url:      rawURL,
					filename: name,
					hintMIME: hint,
				})
			}
		}
	}

	var scene, target string
	switch ev.MessageType {
	case "private":
		if !d.scenes[V11ScenePrivate] {
			return
		}
		scene = V11ScenePrivate
		target = "private:" + strconv.FormatInt(ev.UserID, 10)
	case "group":
		if ev.GroupID == 0 {
			return
		}
		if d.scenes[V11SceneGroupAll] {
			if mentionedBot {
				scene = V11SceneGroup
			} else {
				scene = V11SceneGroupAll
			}
		} else if d.scenes[V11SceneGroup] && mentionedBot {
			scene = V11SceneGroup
		} else {
			return
		}
		target = "group:" + strconv.FormatInt(ev.GroupID, 10)
	default:
		return
	}

	if ev.MessageID != 0 {
		dedupKey := fmt.Sprintf("%d:%d", ev.SelfID, ev.MessageID)
		if !d.seen.add(dedupKey) {
			return
		}
	}

	text := strings.TrimSpace(textBuf.String())
	atts := d.ingestMedia(mediaCandidates)
	if text == "" && len(atts) == 0 {
		return
	}

	d.rememberSelf(target, ev.SelfID)

	displayName := ev.Sender.Card
	if displayName == "" {
		displayName = ev.Sender.Nickname
	}
	payload := map[string]any{
		"protocol":     "onebot11",
		"scene":        scene,
		"message_type": ev.MessageType,
		"chat_id":      target,
		"self_id":      ev.SelfID,
		"user_id":      ev.UserID,
		"message_id":   ev.MessageID,
		"mentioned":    mentionedBot,
	}
	if mentionedAll {
		payload["mentioned_all"] = true
	}
	if ev.GroupID != 0 {
		payload["group_id"] = ev.GroupID
	}
	if displayName != "" {
		payload["name"] = displayName
	}
	if ev.Sender.Nickname != "" {
		payload["nickname"] = ev.Sender.Nickname
	}
	if ev.Sender.Card != "" {
		payload["card"] = ev.Sender.Card
	}
	if replyToMsgID != "" {
		payload["reply_to_message_id"] = replyToMsgID
	}

	ts := ev.Time
	if ts <= 0 {
		ts = time.Now().Unix()
	}
	msgID := fmt.Sprintf("onebot11-%d-%d", ev.SelfID, ev.MessageID)
	if ev.MessageID == 0 {
		msgID = fmt.Sprintf("onebot11-%d-%d", ev.SelfID, time.Now().UnixNano())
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
			From:        "user:onebot11:" + strconv.FormatInt(ev.UserID, 10),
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

func (d *V11Driver) ingestMedia(candidates []v11MediaCandidate) []media.Part {
	if d.store == nil || !d.pol.Enabled() || len(candidates) == 0 {
		return nil
	}
	ctx := context.Background()
	var parts []media.Part
	for _, c := range candidates {
		if part, ok := downloadMediaToStore(ctx, d.mediaClient, c.url, c.filename, c.hintMIME, d.store, d.pol); ok {
			parts = append(parts, part)
		}
	}
	if len(parts) > 0 {
		metrics.Inc("sandclave_media_ingested")
	}
	return parts
}

func parseV11Message(raw json.RawMessage, fallback string) []v11Segment {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed != "" && trimmed != "null" {
		if strings.HasPrefix(trimmed, "[") {
			var arr []v11Segment
			if json.Unmarshal(raw, &arr) == nil {
				return arr
			}
		}
		if strings.HasPrefix(trimmed, "\"") {
			var s string
			if json.Unmarshal(raw, &s) == nil {
				return parseCQCode(s)
			}
		}
	}
	if fallback != "" {
		return parseCQCode(fallback)
	}
	return nil
}

// parseCQCode parses a OneBot 11 string-encoded message containing [CQ:type,k=v,...]
// segments into structured v11Segment items.
func parseCQCode(raw string) []v11Segment {
	var out []v11Segment
	for len(raw) > 0 {
		start := strings.Index(raw, "[CQ:")
		if start < 0 {
			out = append(out, v11Segment{Type: "text", Data: map[string]any{"text": unescapeCQText(raw)}})
			break
		}
		if start > 0 {
			out = append(out, v11Segment{Type: "text", Data: map[string]any{"text": unescapeCQText(raw[:start])}})
		}
		end := strings.IndexByte(raw[start:], ']')
		if end < 0 {
			out = append(out, v11Segment{Type: "text", Data: map[string]any{"text": unescapeCQText(raw[start:])}})
			break
		}
		body := raw[start+4 : start+end]
		raw = raw[start+end+1:]

		parts := strings.Split(body, ",")
		segType := strings.TrimSpace(parts[0])
		if segType == "" {
			continue
		}
		data := make(map[string]any, len(parts)-1)
		for _, kv := range parts[1:] {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			data[strings.TrimSpace(k)] = unescapeCQParam(v)
		}
		out = append(out, v11Segment{Type: segType, Data: data})
	}
	return out
}

func unescapeCQText(s string) string {
	s = strings.ReplaceAll(s, "&#91;", "[")
	s = strings.ReplaceAll(s, "&#93;", "]")
	return strings.ReplaceAll(s, "&amp;", "&")
}

func unescapeCQParam(s string) string {
	s = strings.ReplaceAll(s, "&#44;", ",")
	s = strings.ReplaceAll(s, "&#91;", "[")
	s = strings.ReplaceAll(s, "&#93;", "]")
	return strings.ReplaceAll(s, "&amp;", "&")
}

func segStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case int64:
		return strconv.FormatInt(x, 10)
	case int:
		return strconv.Itoa(x)
	default:
		return fmt.Sprint(x)
	}
}
