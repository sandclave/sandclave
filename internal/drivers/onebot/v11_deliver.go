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
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/sandclave/sandclave/internal/core/media"
)

func parseV11Target(replyTo string) (kind string, id int64, err error) {
	kind, rawID, ok := strings.Cut(strings.TrimSpace(replyTo), ":")
	if !ok || rawID == "" {
		return "", 0, fmt.Errorf("onebot11: reply target %q must be private:<id> or group:<id>", replyTo)
	}
	if kind != "private" && kind != "group" {
		return "", 0, fmt.Errorf("onebot11: unsupported reply target kind %q (want private or group)", kind)
	}
	id, err = strconv.ParseInt(rawID, 10, 64)
	if err != nil || id == 0 {
		return "", 0, fmt.Errorf("onebot11: invalid numeric id %q in target %q", rawID, replyTo)
	}
	return kind, id, nil
}

// Deliver implements gateway.Driver: sends text chunks and attachments to the
// target private user or group.
func (d *V11Driver) Deliver(replyTo, text string, attachments []media.Part) error {
	kind, id, err := parseV11Target(replyTo)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), uploadTimeout)
	defer cancel()

	var mediaSegs []v11Segment
	for _, att := range attachments {
		seg, err := d.buildOutboundSegment(ctx, att)
		if err != nil {
			return err
		}
		mediaSegs = append(mediaSegs, seg)
	}

	selfID := d.selfForTarget(replyTo)
	selfKey := ""
	if selfID != 0 {
		selfKey = strconv.FormatInt(selfID, 10)
	}

	sendSegs := func(segs []v11Segment) error {
		if len(segs) == 0 {
			return nil
		}
		action := "send_private_msg"
		params := map[string]any{"message": segs}
		if kind == "private" {
			params["user_id"] = id
		} else {
			action = "send_group_msg"
			params["group_id"] = id
		}
		return d.callAction(ctx, selfKey, action, params, nil)
	}

	if strings.TrimSpace(text) != "" {
		chunks := splitText(text, maxTextRunes)
		for i, chunk := range chunks {
			segs := []v11Segment{{Type: "text", Data: map[string]any{"text": chunk}}}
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

func (d *V11Driver) buildOutboundSegment(ctx context.Context, att media.Part) (v11Segment, error) {
	segType := "file"
	switch att.Type {
	case "image":
		segType = "image"
	case "audio", "voice":
		segType = "record"
	case "video":
		segType = "video"
	}

	if att.URL != "" && att.Handle == "" && att.Data == "" &&
		(strings.HasPrefix(att.URL, "http://") || strings.HasPrefix(att.URL, "https://")) {
		data := map[string]any{"file": att.URL}
		if att.Name != "" && segType == "file" {
			data["name"] = att.Name
		}
		return v11Segment{Type: segType, Data: data}, nil
	}

	scope := media.ScopeMaintenance
	if d.defaultUserUUID != "" {
		scope = d.defaultUserUUID
	}
	raw, name, err := materializeOutboundBytes(ctx, att, d.media, d.store, scope, d.mediaClient)
	if err != nil {
		return v11Segment{}, err
	}
	data := map[string]any{
		"file": "base64://" + base64.StdEncoding.EncodeToString(raw),
	}
	if name != "" && segType == "file" {
		data["name"] = name
	}
	return v11Segment{Type: segType, Data: data}, nil
}

func (d *V11Driver) callAction(ctx context.Context, selfKey, action string, params, out any) error {
	if wc := d.hub.pick(selfKey); wc != nil {
		return v11CallWS(ctx, wc, action, params, out)
	}
	if d.apiBase != "" && !isWSURL(d.apiBase) {
		return v11CallHTTP(ctx, d.client, d.apiBase, d.token, action, params, out)
	}
	return errors.New("onebot11: no active websocket connection and no HTTP api_base configured")
}

type v11WSRequest struct {
	Action string `json:"action"`
	Params any    `json:"params,omitempty"`
	Echo   string `json:"echo"`
}

type v11Response struct {
	Status  string          `json:"status"`
	Retcode int             `json:"retcode"`
	Data    json.RawMessage `json:"data"`
	Msg     string          `json:"msg"`
	Wording string          `json:"wording"`
}

func decodeV11Response(action string, raw []byte, out any) error {
	var resp v11Response
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("onebot11 %s: bad json response: %w", action, err)
	}
	if resp.Status != "ok" && resp.Status != "async" && resp.Retcode != 0 {
		msg := resp.Wording
		if msg == "" {
			msg = resp.Msg
		}
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("onebot11 %s: retcode %d: %s", action, resp.Retcode, msg)
	}
	if out != nil && len(resp.Data) > 0 && string(resp.Data) != "null" {
		if err := json.Unmarshal(resp.Data, out); err != nil {
			return fmt.Errorf("onebot11 %s: decode data: %w", action, err)
		}
	}
	return nil
}

func v11CallWS(ctx context.Context, wc *wsConn, action string, params, out any) error {
	echo := uuid.NewString()
	raw, err := wc.call(ctx, v11WSRequest{
		Action: action,
		Params: params,
		Echo:   echo,
	}, echo)
	if err != nil {
		return fmt.Errorf("onebot11 %s: %w", action, err)
	}
	return decodeV11Response(action, raw, out)
}

func v11CallHTTP(ctx context.Context, client *http.Client, apiBase, token, action string, params, out any) error {
	var body io.Reader
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	} else {
		body = bytes.NewReader([]byte(`{}`))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(apiBase, "/")+"/"+action, body)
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
		return fmt.Errorf("onebot11 %s: http status %d: %s", action, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return decodeV11Response(action, data, out)
}
