package onebot

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/sandclave/sandclave/internal/core/media"
)

type v12Target struct {
	detailType string
	userID     string
	groupID    string
	guildID    string
	channelID  string
	base       string
	self       V12Self
}

func parseV12Target(replyTo string) (v12Target, error) {
	raw := strings.TrimSpace(replyTo)
	if raw == "" {
		return v12Target{}, errors.New("onebot12: empty reply target")
	}
	var explicitSelf V12Self
	if prefix, rest, hasPipe := strings.Cut(raw, "|"); hasPipe && rest != "" {
		plat, uid, ok := strings.Cut(prefix, "/")
		if ok {
			explicitSelf = V12Self{Platform: plat, UserID: uid}
			raw = rest
		}
	}
	kind, rest, ok := strings.Cut(raw, ":")
	if !ok || rest == "" {
		return v12Target{}, fmt.Errorf("onebot12: reply target %q must be private:<id>, group:<id>, or channel:<guild_id>:<channel_id>", replyTo)
	}
	switch kind {
	case "private":
		return v12Target{detailType: "private", userID: rest, base: raw, self: explicitSelf}, nil
	case "group":
		return v12Target{detailType: "group", groupID: rest, base: raw, self: explicitSelf}, nil
	case "channel":
		guildID, channelID, ok := strings.Cut(rest, ":")
		if !ok || guildID == "" || channelID == "" {
			return v12Target{}, fmt.Errorf("onebot12: channel target %q must be channel:<guild_id>:<channel_id>", replyTo)
		}
		return v12Target{detailType: "channel", guildID: guildID, channelID: channelID, base: raw, self: explicitSelf}, nil
	default:
		return v12Target{}, fmt.Errorf("onebot12: unsupported reply target kind %q", kind)
	}
}

// Deliver implements gateway.Driver: sends text chunks and uploaded file
// attachments via OneBot 12 send_message.
func (d *V12Driver) Deliver(replyTo, text string, attachments []media.Part) error {
	target, err := parseV12Target(replyTo)
	if err != nil {
		return err
	}
	self := target.self
	if self.Key() == "" {
		self = d.selfForTarget(target.base)
	}

	ctx, cancel := context.WithTimeout(context.Background(), uploadTimeout)
	defer cancel()

	var mediaSegs []v12Segment
	for _, att := range attachments {
		seg, err := d.uploadAndSegment(ctx, self, att)
		if err != nil {
			return err
		}
		mediaSegs = append(mediaSegs, seg)
	}

	sendSegs := func(segs []v12Segment) error {
		if len(segs) == 0 {
			return nil
		}
		params := map[string]any{
			"detail_type": target.detailType,
			"message":     segs,
		}
		switch target.detailType {
		case "private":
			params["user_id"] = target.userID
		case "group":
			params["group_id"] = target.groupID
		case "channel":
			params["guild_id"] = target.guildID
			params["channel_id"] = target.channelID
		}
		return d.callAction(ctx, self, "send_message", params, nil)
	}

	if strings.TrimSpace(text) != "" {
		chunks := splitText(text, maxTextRunes)
		for i, chunk := range chunks {
			segs := []v12Segment{{Type: "text", Data: map[string]any{"text": chunk}}}
			if i == len(chunks)-1 && len(mediaSegs) > 0 {
				segs = append(segs, mediaSegs...)
			}
			if err := sendSegs(segs); err != nil {
				return err
			}
		}
		return nil
	}
	if len(mediaSegs) > 0 {
		return sendSegs(mediaSegs)
	}
	return nil
}

func (d *V12Driver) uploadAndSegment(ctx context.Context, self V12Self, att media.Part) (v12Segment, error) {
	segType := "file"
	switch att.Type {
	case "image":
		segType = "image"
	case "audio", "voice":
		segType = "audio"
	case "video":
		segType = "video"
	}

	var upParams map[string]any
	if att.URL != "" && att.Handle == "" && att.Data == "" &&
		(strings.HasPrefix(att.URL, "http://") || strings.HasPrefix(att.URL, "https://")) {
		name := att.Name
		if name == "" {
			name = defaultExtForType(att.Type)
		}
		upParams = map[string]any{
			"type": "url",
			"name": name,
			"url":  att.URL,
		}
	} else {
		scope := media.ScopeMaintenance
		if d.defaultUserUUID != "" {
			scope = d.defaultUserUUID
		}
		raw, name, err := materializeOutboundBytes(ctx, att, d.media, d.store, scope, d.mediaClient)
		if err != nil {
			return v12Segment{}, err
		}
		upParams = map[string]any{
			"type": "data",
			"name": name,
			"data": base64.StdEncoding.EncodeToString(raw),
		}
	}

	var res struct {
		FileID string `json:"file_id"`
	}
	if err := d.callAction(ctx, self, "upload_file", upParams, &res); err != nil {
		return v12Segment{}, err
	}
	if res.FileID == "" {
		return v12Segment{}, errors.New("onebot12 upload_file returned empty file_id")
	}
	return v12Segment{
		Type: segType,
		Data: map[string]any{"file_id": res.FileID},
	}, nil
}

func (d *V12Driver) callAction(ctx context.Context, self V12Self, action string, params, out any) error {
	if wc := d.hub.pick(self.Key()); wc != nil {
		return v12CallWS(ctx, wc, self, action, params, out)
	}
	if d.apiBase != "" && !isWSURL(d.apiBase) {
		return v12CallHTTP(ctx, d.client, d.apiBase, d.token, self, action, params, out)
	}
	return errors.New("onebot12: no active websocket connection and no HTTP api_base configured")
}

type v12ActionRequest struct {
	Action string   `json:"action"`
	Params any      `json:"params,omitempty"`
	Self   *V12Self `json:"self,omitempty"`
	Echo   string   `json:"echo,omitempty"`
}

type v12Response struct {
	Status  string          `json:"status"`
	Retcode int             `json:"retcode"`
	Data    json.RawMessage `json:"data"`
	Message string          `json:"message"`
}

func decodeV12Response(action string, raw []byte, out any) error {
	var resp v12Response
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("onebot12 %s: bad json response: %w", action, err)
	}
	if resp.Status != "ok" || resp.Retcode != 0 {
		msg := resp.Message
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("onebot12 %s: retcode %d: %s", action, resp.Retcode, msg)
	}
	if out != nil && len(resp.Data) > 0 && string(resp.Data) != "null" {
		if err := json.Unmarshal(resp.Data, out); err != nil {
			return fmt.Errorf("onebot12 %s: decode data: %w", action, err)
		}
	}
	return nil
}

func v12CallWS(ctx context.Context, wc *wsConn, self V12Self, action string, params, out any) error {
	echo := uuid.NewString()
	req := v12ActionRequest{
		Action: action,
		Params: params,
		Echo:   echo,
	}
	if self.Platform != "" || self.UserID != "" {
		s := self
		req.Self = &s
	}
	raw, err := wc.call(ctx, req, echo)
	if err != nil {
		return fmt.Errorf("onebot12 %s: %w", action, err)
	}
	return decodeV12Response(action, raw, out)
}

func v12CallHTTP(ctx context.Context, client *http.Client, apiBase, token string, self V12Self, action string, params, out any) error {
	payload := v12ActionRequest{
		Action: action,
		Params: params,
	}
	if self.Platform != "" || self.UserID != "" {
		s := self
		payload.Self = &s
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(apiBase, "/"), bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("onebot12 %s: http status %d: %s", action, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return decodeV12Response(action, data, out)
}
