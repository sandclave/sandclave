package cells

import (
	"encoding/json"
	"strings"

	"github.com/sandclave/sandclave/internal/config"
)

// StoredChannelConfig is stored in cell_channels.config_json for all generic
// virtual-cell channels (every type except Telegram webhook/managed bots, which
// stay on telegram.ManagedBotConfig for backwards compatibility).
// Secret values are never written here; they live in credentials.Store under
// SystemCredBucket(cellID) with key ChannelSecretService(channelID, field).
type StoredChannelConfig struct {
	Config       config.Channel `json:"config"`
	SecretFields []string       `json:"secret_fields,omitempty"`
}

// ChannelSecretService returns the credentials.Store service key for a generic
// virtual-cell channel secret field.
func ChannelSecretService(channelID, field string) string {
	return "ch:" + channelID + ":" + field
}

// NormalizeChannelType canonicalizes channel type aliases ("openai" -> "chat").
func NormalizeChannelType(raw string) string {
	t := strings.ToLower(strings.TrimSpace(raw))
	if t == "openai" {
		return "chat"
	}
	return t
}

// IsLegacyTelegramChannel reports whether a ChannelRecord uses the dedicated
// telegram.ManagedDriver ("/webhook/tg/" + "tgm:" prefix).
func IsLegacyTelegramChannel(rec ChannelRecord) bool {
	if NormalizeChannelType(rec.Type) != "telegram" {
		return false
	}
	if rec.Source == ChannelSourceManaged {
		return true
	}
	var sc StoredChannelConfig
	if json.Unmarshal([]byte(rec.ConfigJSON), &sc) == nil && sc.Config.Type != "" {
		return strings.EqualFold(strings.TrimSpace(sc.Config.Mode), "webhook")
	}
	return true
}

// ChannelModeIsHTTP reports whether a (type, mode) pair serves an HTTP or
// reverse-WebSocket endpoint under runtime.cells.channel_webhook_prefix.
func ChannelModeIsHTTP(chType, mode string) bool {
	t := NormalizeChannelType(chType)
	m := strings.ToLower(strings.TrimSpace(mode))
	switch t {
	case "webhook", "github", "chat", "wecom":
		return true
	case "telegram":
		return m == "" || m == "webhook" || m == "auto"
	case "discord":
		return m == "interactions"
	case "slack":
		return m == "events"
	case "qq", "feishu":
		return m == "webhook"
	case "onebot11", "onebot12":
		return m == "webhook" || m == "ws_reverse"
	case "email":
		return false
	default:
		return false
	}
}

// ChannelModeIsStateful reports whether a (type, mode) pair maintains a
// long-lived outbound connection (WS, Socket, Gateway, polling, or IMAP).
func ChannelModeIsStateful(chType, mode string) bool {
	t := NormalizeChannelType(chType)
	m := strings.ToLower(strings.TrimSpace(mode))
	switch t {
	case "telegram":
		return m == "polling"
	case "discord":
		return m == "" || m == "gateway"
	case "slack":
		return m == "" || m == "socket"
	case "qq", "feishu":
		return m == "" || m == "websocket"
	case "onebot11", "onebot12":
		return m == "" || m == "ws"
	case "email":
		return true
	default:
		return false
	}
}

// AllGenericSecretFields lists every secret field supported by StoredChannelConfig.
var AllGenericSecretFields = []string{
	"token",
	"secret",
	"secret_token",
	"app_token",
	"encrypt_key",
	"public_key",
	"password",
	"smtp_password",
	"keys",
}

// DecodeStoredChannelConfig decodes a generic virtual-cell ChannelRecord.
func DecodeStoredChannelConfig(rec ChannelRecord) (StoredChannelConfig, error) {
	var sc StoredChannelConfig
	if err := DecodeJSONConfig(rec.ConfigJSON, &sc); err != nil {
		return StoredChannelConfig{}, err
	}
	sc.Config.Type = NormalizeChannelType(sc.Config.Type)
	if sc.Config.Type == "" {
		sc.Config.Type = NormalizeChannelType(rec.Type)
	}
	if sc.Config.Name == "" {
		sc.Config.Name = rec.Name
	}
	return sc, nil
}
