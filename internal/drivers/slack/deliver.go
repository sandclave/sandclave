package slack

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/sandclave/sandclave/internal/core/media"
)

const maxTextRunes = 3900

func (d *Driver) resolveTarget(ctx context.Context, replyTo string) (channelID, threadTS string, err error) {
	if prefix, rest, ok := strings.Cut(replyTo, ":"); ok && rest != "" {
		switch prefix {
		case "user", "dm":
			var out struct {
				Channel struct {
					ID string `json:"id"`
				} `json:"channel"`
			}
			if err := d.callToken(ctx, d.botToken, "conversations.open", map[string]string{"users": rest}, &out); err != nil {
				return "", "", err
			}
			if out.Channel.ID == "" {
				return "", "", fmt.Errorf("slack: conversations.open returned empty channel")
			}
			return out.Channel.ID, "", nil
		default:
			// <channel>:<thread_ts>
			return prefix, rest, nil
		}
	}
	s := strings.TrimSpace(replyTo)
	if s == "" {
		return "", "", fmt.Errorf("slack: empty reply target")
	}
	return s, "", nil
}

// Deliver implements gateway.Driver via chat.postMessage and Slack external upload v2.
func (d *Driver) Deliver(replyTo, text string, attachments []media.Part) error {
	ctx, cancel := context.WithTimeout(context.Background(), uploadTimeout)
	defer cancel()

	channelID, threadTS, err := d.resolveTarget(ctx, replyTo)
	if err != nil {
		return err
	}

	if strings.TrimSpace(text) != "" {
		for _, chunk := range splitText(text, maxTextRunes) {
			req := map[string]any{
				"channel": channelID,
				"text":    chunk,
			}
			if threadTS != "" {
				req["thread_ts"] = threadTS
			}
			if err := d.callToken(ctx, d.botToken, "chat.postMessage", req, nil); err != nil {
				return err
			}
		}
	}
	for _, att := range attachments {
		if err := d.uploadFile(ctx, channelID, threadTS, att); err != nil {
			return err
		}
	}
	return nil
}

func (d *Driver) uploadFile(ctx context.Context, channelID, threadTS string, att media.Part) error {
	raw, filename, err := d.materializeBytes(ctx, att)
	if err != nil {
		return err
	}
	var upURL struct {
		UploadURL string `json:"upload_url"`
		FileID    string `json:"file_id"`
	}
	if err := d.callToken(ctx, d.botToken, "files.getUploadURLExternal", map[string]any{
		"filename": filename,
		"length":   len(raw),
	}, &upURL); err != nil {
		return err
	}
	if upURL.UploadURL == "" || upURL.FileID == "" {
		return fmt.Errorf("slack: files.getUploadURLExternal returned incomplete response")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upURL.UploadURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("slack: upload bytes status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	completeReq := map[string]any{
		"files":      []map[string]string{{"id": upURL.FileID, "title": filename}},
		"channel_id": channelID,
	}
	if threadTS != "" {
		completeReq["thread_ts"] = threadTS
	}
	return d.callToken(ctx, d.botToken, "files.completeUploadExternal", completeReq, nil)
}

func (d *Driver) materializeBytes(ctx context.Context, att media.Part) ([]byte, string, error) {
	name := att.Name
	if name == "" {
		if att.Type == "image" {
			name = "image.png"
		} else {
			name = "attachment.bin"
		}
	}
	if d.media != nil {
		scope := media.ScopeMaintenance
		if d.defaultUserUUID != "" {
			scope = d.defaultUserUUID
		}
		blob, err := d.media.MaterializeBytes(ctx, scope, att, media.TargetSpec{
			MaxBytes:      maxOutboundMediaBytes,
			AllowURLFetch: true,
			HTTPClient:    d.mediaClient,
		})
		if err != nil {
			return nil, "", fmt.Errorf("slack: media %q: %w", name, err)
		}
		if blob.Name != "" {
			name = blob.Name
		}
		return blob.Bytes, name, nil
	}
	switch {
	case att.Handle != "" && d.store != nil:
		b, err := d.store.ReadAll(att.Handle, maxOutboundMediaBytes)
		if err != nil {
			return nil, "", fmt.Errorf("slack: read handle %q: %w", att.Handle, err)
		}
		return b, name, nil
	case att.Data != "":
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(att.Data))
		if err != nil {
			return nil, "", fmt.Errorf("slack: decode base64: %w", err)
		}
		return b, name, nil
	default:
		return nil, "", fmt.Errorf("slack: attachment %q has no resolvable content", name)
	}
}

func splitText(s string, maxRunes int) []string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return []string{s}
	}
	var out []string
	var cur strings.Builder
	count := 0
	for _, r := range s {
		if count >= maxRunes {
			out = append(out, cur.String())
			cur.Reset()
			count = 0
		}
		cur.WriteRune(r)
		count++
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}
