package discord

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/sandclave/sandclave/internal/core/media"
)

const maxTextRunes = 2000

func (d *Driver) resolveChannelID(ctx context.Context, replyTo string) (string, error) {
	if kind, id, ok := strings.Cut(replyTo, ":"); ok && id != "" {
		switch kind {
		case "channel", "guild":
			return id, nil
		case "dm", "user":
			var ch struct {
				ID string `json:"id"`
			}
			if err := d.call(ctx, http.MethodPost, "/users/@me/channels", map[string]string{"recipient_id": id}, &ch); err != nil {
				return "", err
			}
			if ch.ID == "" {
				return "", fmt.Errorf("discord: create DM returned empty channel id")
			}
			return ch.ID, nil
		default:
			return "", fmt.Errorf("discord: unknown reply target prefix %q", kind)
		}
	}
	if strings.TrimSpace(replyTo) == "" {
		return "", fmt.Errorf("discord: empty reply target")
	}
	return strings.TrimSpace(replyTo), nil
}

// Deliver implements gateway.Driver: sends text chunks (<=2000 runes) and attachments.
func (d *Driver) Deliver(replyTo, text string, attachments []media.Part) error {
	ctx, cancel := context.WithTimeout(context.Background(), uploadTimeout)
	defer cancel()

	channelID, err := d.resolveChannelID(ctx, replyTo)
	if err != nil {
		return err
	}

	if strings.TrimSpace(text) != "" {
		chunks := splitText(text, maxTextRunes)
		for i, chunk := range chunks {
			// Attach media to the final text chunk if possible, else send separately.
			if i == len(chunks)-1 && len(attachments) > 0 {
				if err := d.sendWithAttachments(ctx, channelID, chunk, attachments); err != nil {
					return err
				}
				return nil
			}
			if err := d.call(ctx, http.MethodPost, "/channels/"+channelID+"/messages", map[string]any{"content": chunk}, nil); err != nil {
				return err
			}
		}
		return nil
	}
	if len(attachments) > 0 {
		return d.sendWithAttachments(ctx, channelID, "", attachments)
	}
	return nil
}

func (d *Driver) sendWithAttachments(ctx context.Context, channelID, text string, attachments []media.Part) error {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	payload := map[string]any{}
	if text != "" {
		payload["content"] = text
	}
	var attachMeta []map[string]any
	type blobFile struct {
		name string
		data []byte
	}
	var files []blobFile
	for i, att := range attachments {
		raw, name, err := d.materializeBytes(ctx, att)
		if err != nil {
			return err
		}
		files = append(files, blobFile{name: name, data: raw})
		attachMeta = append(attachMeta, map[string]any{"id": i, "filename": name})
	}
	payload["attachments"] = attachMeta
	pj, _ := json.Marshal(payload)
	if err := mw.WriteField("payload_json", string(pj)); err != nil {
		return err
	}
	for i, f := range files {
		fw, err := mw.CreateFormFile(fmt.Sprintf("files[%d]", i), f.name)
		if err != nil {
			return err
		}
		if _, err := fw.Write(f.data); err != nil {
			return err
		}
	}
	if err := mw.Close(); err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.apiBase+"/channels/"+channelID+"/messages", &body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bot "+d.token)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("discord api: status %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return nil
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
			return nil, "", fmt.Errorf("discord: media %q: %w", name, err)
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
			return nil, "", fmt.Errorf("discord: read handle %q: %w", att.Handle, err)
		}
		return b, name, nil
	case att.Data != "":
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(att.Data))
		if err != nil {
			return nil, "", fmt.Errorf("discord: decode base64: %w", err)
		}
		return b, name, nil
	default:
		return nil, "", fmt.Errorf("discord: attachment %q has no resolvable content", name)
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
