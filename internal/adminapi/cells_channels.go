package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/drivers/telegram"
)

func (u *UI) testTelegramToken(ctx context.Context, cellID, token, apiBase string) (telegram.BotInfo, error) {
	if u.deps.TestTelegramToken != nil {
		return u.deps.TestTelegramToken(ctx, token, apiBase)
	}
	return telegram.TestToken(ctx, token, apiBase, u.channelTestClientForCell(ctx, cellID))
}

func (u *UI) registerTelegramWebhook(ctx context.Context, cellID, token, apiBase, hookURL, secretToken string) error {
	if u.deps.RegisterTelegramWebhook != nil {
		return u.deps.RegisterTelegramWebhook(ctx, token, hookURL, secretToken)
	}
	return telegram.RegisterWebhook(ctx, token, apiBase, hookURL, secretToken, u.channelTestClientForCell(ctx, cellID))
}

func (u *UI) deleteTelegramWebhook(ctx context.Context, cellID, token string) error {
	if u.deps.DeleteTelegramWebhook != nil {
		return u.deps.DeleteTelegramWebhook(ctx, token)
	}
	return telegram.RemoveWebhook(ctx, token, "", u.channelTestClientForCell(ctx, cellID))
}

func cellDraftHasForbiddenRef(d studio.ChannelDraft) bool {
	if cellHasForbiddenRef(
		d.Name, d.Type, d.Agent, d.Mode, d.Path,
		d.Token, d.Secret, d.SecretToken,
		d.Auth, d.Timeout, d.AppID, d.CorpID,
		d.EncryptKey, d.AppToken, d.PublicKey, d.APIBase,
		d.IMAPHost, d.SMTPHost, d.Username, d.Password,
		d.SMTPUsername, d.SMTPPassword, d.FromAddress, d.Mailbox,
		d.PollInterval, d.Journal,
	) {
		return true
	}
	if cellHasForbiddenRef(d.Agents...) ||
		cellHasForbiddenRef(d.Protocols...) ||
		cellHasForbiddenRef(d.Keys...) ||
		cellHasForbiddenRef(d.Scenes...) ||
		cellHasForbiddenRef(d.AllowFrom...) ||
		cellHasForbiddenRef(d.AllowDomains...) ||
		cellHasForbiddenRef(d.MediaAllow...) {
		return true
	}
	return false
}

func isAllowedCellChannelType(t string) bool {
	switch t {
	case "telegram", "webhook", "github", "chat", "discord", "slack", "qq", "feishu", "wecom", "onebot11", "onebot12", "email":
		return true
	default:
		return false
	}
}

func decodeCellKeys(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	if json.Unmarshal([]byte(raw), &out) == nil {
		cleaned := make([]string, 0, len(out))
		for _, k := range out {
			if s := strings.TrimSpace(k); s != "" {
				cleaned = append(cleaned, s)
			}
		}
		return cleaned
	}
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func trimNonEmptySlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if v := strings.TrimSpace(s); v != "" {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func cellChannelConfigFromDraft(chType string, d studio.ChannelDraft, existing *config.Channel) config.Channel {
	ch := config.Channel{
		Name:            strings.TrimSpace(d.Name),
		Type:            chType,
		Agent:           strings.TrimSpace(d.Agent),
		Agents:          trimNonEmptySlice(d.Agents),
		Protocols:       trimNonEmptySlice(d.Protocols),
		Mode:            strings.ToLower(strings.TrimSpace(d.Mode)),
		Timeout:         strings.TrimSpace(d.Timeout),
		Async:           d.Async,
		AllowUsers:      d.AllowUsers,
		AppID:           strings.TrimSpace(d.AppID),
		CorpID:          strings.TrimSpace(d.CorpID),
		AgentID:         d.AgentID,
		PublicKey:       strings.TrimSpace(d.PublicKey),
		Scenes:          trimNonEmptySlice(d.Scenes),
		APIBase:         strings.TrimSpace(d.APIBase),
		Markdown:        d.Markdown,
		IMAPHost:        strings.TrimSpace(d.IMAPHost),
		IMAPPort:        d.IMAPPort,
		SMTPHost:        strings.TrimSpace(d.SMTPHost),
		SMTPPort:        d.SMTPPort,
		Username:        strings.TrimSpace(d.Username),
		SMTPUsername:    strings.TrimSpace(d.SMTPUsername),
		FromAddress:     strings.TrimSpace(d.FromAddress),
		Mailbox:         strings.TrimSpace(d.Mailbox),
		PollInterval:    strings.TrimSpace(d.PollInterval),
		AllowFrom:       trimNonEmptySlice(d.AllowFrom),
		AllowDomains:    trimNonEmptySlice(d.AllowDomains),
		Auth:            strings.ToLower(strings.TrimSpace(d.Auth)),
		MaxRequestBytes: d.MaxRequestBytes,
		ExposeReasoning: d.ExposeReasoning,
		Journal:         strings.ToLower(strings.TrimSpace(d.Journal)),
		Media:           config.ChannelMedia{Allow: trimNonEmptySlice(d.MediaAllow), MaxBytes: d.MediaMaxBytes},
	}
	if d.MarkSeen != nil {
		ms := *d.MarkSeen
		ch.MarkSeen = &ms
	}
	if chType == "chat" {
		if len(ch.Agents) > 0 {
			ch.Agent = ""
		}
		if d.Protocols == nil && existing != nil && existing.IsChat() {
			ch.Protocols = existing.Protocols
		}
	}
	if ch.Journal == "" && existing != nil && cells.NormalizeChannelType(existing.Type) == chType {
		ch.Journal = existing.Journal
	}
	return ch
}

func (u *UI) cellChannelHasSecret(ctx context.Context, cellID, channelID, field string) bool {
	return strings.TrimSpace(u.cellChannelSecret(ctx, cellID, channelID, field)) != ""
}

func (u *UI) cellChannelView(ctx context.Context, cellID string, rec cells.ChannelRecord) studio.ChannelView {
	if cells.IsLegacyTelegramChannel(rec) {
		var cfg telegram.ManagedBotConfig
		_ = cells.DecodeJSONConfig(rec.ConfigJSON, &cfg)
		path := ""
		if rec.WebhookPathKey != "" {
			path = u.deps.CellsCfg.WebhookPrefix() + rec.WebhookPathKey
		}
		hasTok := false
		hasWhSec := false
		if u.deps.Creds != nil {
			if rec.SecretService != "" {
				if sec, found, err := u.deps.Creds.Get(ctx, cells.SystemCredBucket(cellID), rec.SecretService); err == nil && found && sec.Value != "" {
					hasTok = true
				}
			}
			if rec.WebhookSecretService != "" {
				if sec, found, err := u.deps.Creds.Get(ctx, cells.SystemCredBucket(cellID), rec.WebhookSecretService); err == nil && found && sec.Value != "" {
					hasWhSec = true
				}
			}
		}
		src := rec.Source
		if src == "" {
			src = cells.ChannelSourceBYO
		}
		botID := rec.TelegramBotID
		if botID == 0 {
			botID = cfg.BotID
		}
		return studio.ChannelView{
			Name:          rec.Name,
			Type:          rec.Type,
			Agent:         rec.Agent,
			Mode:          "webhook",
			Path:          path,
			APIBase:       cfg.APIBase,
			AllowUsers:    cfg.AllowUsers,
			MediaAllow:    cfg.MediaAllow,
			MediaMaxBytes: cfg.MediaMaxBytes,
			HasToken:      hasTok,
			HasSecretTok:  hasWhSec,
			Live:          rec.Status == cells.StatusActive,
			Source:        src,
			BotID:         botID,
			BotUsername:   cfg.BotUsername,
		}
	}

	sc, _ := cells.DecodeStoredChannelConfig(rec)
	ch := sc.Config
	path := ""
	if rec.WebhookPathKey != "" {
		path = u.deps.CellsCfg.ChannelPrefix() + rec.WebhookPathKey + "/"
	}
	chType := cells.NormalizeChannelType(ch.Type)
	if chType == "" {
		chType = cells.NormalizeChannelType(rec.Type)
	}
	agent := ch.Agent
	if agent == "" && chType != "chat" {
		agent = rec.Agent
	}
	return studio.ChannelView{
		Name:            rec.Name,
		Type:            chType,
		Agent:           agent,
		Agents:          ch.Agents,
		Protocols:       ch.Protocols,
		Mode:            ch.Mode,
		Path:            path,
		Timeout:         ch.Timeout,
		Async:           ch.Async,
		AppID:           ch.AppID,
		CorpID:          ch.CorpID,
		AgentID:         ch.AgentID,
		PublicKey:       ch.PublicKey,
		Scenes:          ch.Scenes,
		APIBase:         ch.APIBase,
		Markdown:        ch.Markdown,
		IMAPHost:        ch.IMAPHost,
		IMAPPort:        ch.IMAPPort,
		SMTPHost:        ch.SMTPHost,
		SMTPPort:        ch.SMTPPort,
		Username:        ch.Username,
		SMTPUsername:    ch.SMTPUsername,
		FromAddress:     ch.FromAddress,
		Mailbox:         ch.Mailbox,
		PollInterval:    ch.PollInterval,
		MarkSeen:        ch.MarkSeen,
		AllowFrom:       ch.AllowFrom,
		AllowDomains:    ch.AllowDomains,
		Auth:            ch.Auth,
		MaxRequestBytes: ch.MaxRequestBytes,
		ExposeReasoning: ch.ExposeReasoning,
		Journal:         ch.Journal,
		AllowUsers:      ch.AllowUsers,
		MediaAllow:      ch.Media.Allow,
		MediaMaxBytes:   ch.Media.MaxBytes,
		HasToken:        u.cellChannelHasSecret(ctx, cellID, rec.ID, "token"),
		HasSecret:       u.cellChannelHasSecret(ctx, cellID, rec.ID, "secret"),
		HasSecretTok:    u.cellChannelHasSecret(ctx, cellID, rec.ID, "secret_token"),
		HasEncryptKey:   u.cellChannelHasSecret(ctx, cellID, rec.ID, "encrypt_key"),
		HasAppToken:     u.cellChannelHasSecret(ctx, cellID, rec.ID, "app_token"),
		HasPassword:     u.cellChannelHasSecret(ctx, cellID, rec.ID, "password"),
		HasSMTPPassword: u.cellChannelHasSecret(ctx, cellID, rec.ID, "smtp_password"),
		HasKeys:         len(decodeCellKeys(u.cellChannelSecret(ctx, cellID, rec.ID, "keys"))) > 0,
		Live:            rec.Status == cells.StatusActive,
		Source:          cells.ChannelSourceBYO,
	}
}

func (u *UI) cellChannelList(ctx context.Context, cellID string) (studio.ChannelList, error) {
	recs, err := u.deps.Cells.ListChannels(ctx, cellID)
	if err != nil {
		return studio.ChannelList{}, err
	}
	views := make([]studio.ChannelView, 0, len(recs))
	for i, rec := range recs {
		v := u.cellChannelView(ctx, cellID, rec)
		v.Index = i
		views = append(views, v)
	}
	return studio.ChannelList{
		Mode:     "cell",
		Editable: true,
		Channels: views,
		Note:     "Virtual-cell channels (HTTP/webhook, chat, and live outbound connections) apply dynamically without restarting.",
	}, nil
}

func (u *UI) handleCellStudioChannels(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	list, err := u.cellChannelList(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, channelsResult(list, false, ""))
}

func (u *UI) loadExistingCellSecrets(ctx context.Context, cellID string, rec cells.ChannelRecord) map[string]string {
	out := map[string]string{}
	if u.deps.Creds == nil {
		return out
	}
	if cells.IsLegacyTelegramChannel(rec) {
		if rec.SecretService != "" {
			if sec, found, err := u.deps.Creds.Get(ctx, cells.SystemCredBucket(cellID), rec.SecretService); err == nil && found && strings.TrimSpace(sec.Value) != "" {
				out["token"] = sec.Value
			}
		}
		if rec.WebhookSecretService != "" {
			if sec, found, err := u.deps.Creds.Get(ctx, cells.SystemCredBucket(cellID), rec.WebhookSecretService); err == nil && found && strings.TrimSpace(sec.Value) != "" {
				out["secret_token"] = sec.Value
			}
		}
		return out
	}
	for _, field := range cells.AllGenericSecretFields {
		if v := u.cellChannelSecret(ctx, cellID, rec.ID, field); strings.TrimSpace(v) != "" {
			out[field] = v
		}
	}
	return out
}

func (u *UI) validateCellChannelDraft(ctx context.Context, cellID string, idx int, d studio.ChannelDraft) []string {
	var errs []string
	chType := cells.NormalizeChannelType(d.Type)
	if !isAllowedCellChannelType(chType) {
		errs = append(errs, fmt.Sprintf("unsupported channel type %q", d.Type))
	}
	name := strings.TrimSpace(d.Name)
	if name == "" {
		errs = append(errs, "channel name is required")
	} else if !cells.ValidResourceName(name) {
		errs = append(errs, "channel name must be 1-64 chars of letters, digits, ., _, or -")
	}
	if cellDraftHasForbiddenRef(d) {
		errs = append(errs, "${ENV_VAR} and cred: references are not allowed in virtual cell channels")
	}
	if chType == "telegram" && strings.TrimSpace(d.APIBase) != "" {
		errs = append(errs, "custom Telegram endpoints are unavailable in cells")
	}

	var existing []cells.ChannelRecord
	var curRec *cells.ChannelRecord
	var prevCfg *config.Channel
	prevSecrets := map[string]string{}
	if recs, err := u.deps.Cells.ListChannels(ctx, cellID); err == nil {
		existing = recs
		if idx < 0 {
			if cell, cerr := u.deps.Cells.GetCell(ctx, cellID); cerr == nil && cell.MaxChannels > 0 && len(existing) >= cell.MaxChannels {
				errs = append(errs, fmt.Sprintf("cell channel limit reached (%d)", cell.MaxChannels))
			}
			for _, ex := range existing {
				if ex.Name == name {
					errs = append(errs, fmt.Sprintf("channel name %q is already in use", name))
					break
				}
			}
		} else if idx >= len(existing) {
			errs = append(errs, "channel index out of range")
		} else {
			r := existing[idx]
			curRec = &r
			prevSecrets = u.loadExistingCellSecrets(ctx, cellID, r)
			if !cells.IsLegacyTelegramChannel(r) {
				if sc, derr := cells.DecodeStoredChannelConfig(r); derr == nil {
					c := sc.Config
					prevCfg = &c
				}
			} else {
				var tgCfg telegram.ManagedBotConfig
				_ = cells.DecodeJSONConfig(r.ConfigJSON, &tgCfg)
				c := config.Channel{
					Name:       r.Name,
					Type:       "telegram",
					Agent:      r.Agent,
					Mode:       "webhook",
					APIBase:    tgCfg.APIBase,
					AllowUsers: tgCfg.AllowUsers,
					Media:      config.ChannelMedia{Allow: tgCfg.MediaAllow, MaxBytes: tgCfg.MediaMaxBytes},
				}
				prevCfg = &c
			}
			for i, ex := range existing {
				if i != idx && ex.Name == name {
					errs = append(errs, fmt.Sprintf("channel name %q is already in use", name))
					break
				}
			}
		}
	}

	if curRec != nil && curRec.Source == cells.ChannelSourceManaged {
		if chType != "telegram" {
			errs = append(errs, "managed Telegram channel type cannot be changed")
		}
		mode := strings.ToLower(strings.TrimSpace(d.Mode))
		if mode != "" && mode != "webhook" {
			errs = append(errs, "managed Telegram channel mode cannot be changed")
		}
		if strings.TrimSpace(d.Token) != "" || d.ClearToken ||
			strings.TrimSpace(d.SecretToken) != "" || d.ClearSecretTok ||
			(strings.TrimSpace(d.APIBase) != "" && (prevCfg == nil || strings.TrimSpace(d.APIBase) != prevCfg.APIBase)) {
			errs = append(errs, "managed channel credentials and endpoint cannot be edited")
		}
	}

	// Verify referenced cell agents exist.
	agentNames := map[string]config.Agent{}
	if chType == "chat" {
		exposed := trimNonEmptySlice(d.Agents)
		if len(exposed) == 0 && strings.TrimSpace(d.Agent) != "" {
			exposed = []string{strings.TrimSpace(d.Agent)}
		}
		if len(exposed) == 0 {
			errs = append(errs, "at least one agent is required for chat channels")
		} else {
			for _, a := range exposed {
				if _, err := u.deps.Cells.GetAgent(ctx, cellID, a); err != nil {
					errs = append(errs, fmt.Sprintf("agent %q does not exist in this cell", a))
				} else {
					agentNames[a] = config.Agent{}
				}
			}
		}
	} else {
		if strings.TrimSpace(d.Agent) == "" {
			errs = append(errs, "agent is required")
		} else if _, err := u.deps.Cells.GetAgent(ctx, cellID, strings.TrimSpace(d.Agent)); err != nil {
			errs = append(errs, fmt.Sprintf("agent %q does not exist in this cell", d.Agent))
		} else {
			agentNames[strings.TrimSpace(d.Agent)] = config.Agent{}
		}
	}

	if !isAllowedCellChannelType(chType) || len(agentNames) == 0 {
		return errs
	}

	ch := cellChannelConfigFromDraft(chType, d, prevCfg)
	sameDriver := prevCfg != nil && cells.NormalizeChannelType(prevCfg.Type) == chType
	apiBaseChanged := sameDriver && strings.TrimSpace(ch.APIBase) != strings.TrimSpace(prevCfg.APIBase)
	imapChanged := sameDriver && chType == "email" && (ch.IMAPHost != strings.TrimSpace(prevCfg.IMAPHost) || ch.IMAPPort != prevCfg.IMAPPort)
	smtpChanged := sameDriver && chType == "email" && (ch.SMTPHost != strings.TrimSpace(prevCfg.SMTPHost) || ch.SMTPPort != prevCfg.SMTPPort)

	effectiveSecret := func(field, supplied string, cleared bool, allowReuse bool) string {
		if strings.TrimSpace(supplied) != "" {
			return strings.TrimSpace(supplied)
		}
		if cleared || !allowReuse {
			return ""
		}
		return strings.TrimSpace(prevSecrets[field])
	}

	effToken := effectiveSecret("token", d.Token, d.ClearToken, sameDriver && !apiBaseChanged)
	effSecret := effectiveSecret("secret", d.Secret, d.ClearSecret, sameDriver && !apiBaseChanged)
	effAppToken := effectiveSecret("app_token", d.AppToken, d.ClearAppToken, sameDriver && !apiBaseChanged)
	effSecretTok := effectiveSecret("secret_token", d.SecretToken, d.ClearSecretTok, sameDriver)
	effEncryptKey := effectiveSecret("encrypt_key", d.EncryptKey, d.ClearEncryptKey, sameDriver)
	effPassword := effectiveSecret("password", d.Password, d.ClearPassword, sameDriver && !imapChanged && (!smtpChanged || strings.TrimSpace(prevSecrets["smtp_password"]) != ""))
	effSMTPPassword := effectiveSecret("smtp_password", d.SMTPPassword, d.ClearSMTPPassword, sameDriver && !smtpChanged)
	effKeys := trimNonEmptySlice(d.Keys)
	if len(effKeys) == 0 && !d.ClearKeys && sameDriver {
		effKeys = decodeCellKeys(prevSecrets["keys"])
	}

	// Enforce anti-exfil when endpoints change without re-entering secrets.
	if apiBaseChanged {
		if (d.Token == "" && prevSecrets["token"] != "") || (d.Secret == "" && prevSecrets["secret"] != "") || (d.AppToken == "" && prevSecrets["app_token"] != "") {
			errs = append(errs, "re-enter credentials when changing api_base")
		}
	}
	if chType == "email" && (imapChanged || smtpChanged) {
		if (imapChanged && d.Password == "" && prevSecrets["password"] != "") ||
			(smtpChanged && d.SMTPPassword == "" && !d.ClearSMTPPassword && prevSecrets["smtp_password"] != "") ||
			(smtpChanged && d.Password == "" && prevSecrets["password"] != "" && prevSecrets["smtp_password"] == "") {
			errs = append(errs, "re-enter passwords when changing mail endpoints")
		}
	}

	// Virtual-cell mandatory auth rules.
	mode := ch.Mode
	switch chType {
	case "telegram":
		if mode == "" {
			mode = "webhook"
		}
		if mode != "webhook" && mode != "polling" {
			errs = append(errs, fmt.Sprintf("telegram mode %q is not supported in virtual cells (use webhook or polling)", mode))
		}
		if effToken == "" && (curRec == nil || curRec.Source != cells.ChannelSourceManaged) {
			errs = append(errs, "telegram bot token is required")
		}
		ch.Mode = mode
	case "webhook":
		if effToken == "" {
			errs = append(errs, "webhook channel in virtual cells requires a bearer token")
		}
	case "github":
		if effSecret == "" {
			errs = append(errs, "github channel in virtual cells requires a webhook secret")
		}
	case "chat":
		if ch.Auth != "key" {
			errs = append(errs, "chat channel in virtual cells requires auth: key")
		}
		if len(effKeys) == 0 {
			errs = append(errs, "chat channel in virtual cells requires at least one API key")
		}
	case "onebot11":
		if mode == "" {
			mode = "ws"
		}
		if mode == "ws_reverse" && effToken == "" {
			errs = append(errs, "onebot11 ws_reverse mode in virtual cells requires a token")
		}
		if mode == "webhook" && effToken == "" && effSecret == "" {
			errs = append(errs, "onebot11 webhook mode in virtual cells requires a token or secret")
		}
	case "onebot12":
		if mode == "" {
			mode = "ws"
		}
		if (mode == "ws_reverse" || mode == "webhook") && effToken == "" {
			errs = append(errs, fmt.Sprintf("onebot12 %s mode in virtual cells requires a token", mode))
		}
	}

	// Run shared config validator using placeholder values for present secrets
	// (avoid echoing secret material and ignore client-supplied path).
	vch := ch
	vch.Path = ""
	if effToken != "" {
		vch.Token = "present"
	}
	if effSecret != "" {
		vch.Secret = "present"
	}
	if effAppToken != "" {
		vch.AppToken = "present"
	}
	if effSecretTok != "" {
		vch.SecretToken = "present"
	}
	if effEncryptKey != "" {
		vch.EncryptKey = effEncryptKey
	}
	if effPassword != "" {
		vch.Password = "present"
	}
	if effSMTPPassword != "" {
		vch.SMTPPassword = "present"
	}
	if chType == "chat" && ch.Auth == "key" && len(effKeys) > 0 {
		vch.Keys = []string{"present"}
	}
	cellCfg := &config.Config{
		Agents: agentNames,
		Gateway: config.Gateway{
			Listen:    "0.0.0.0:8080",
			PublicURL: "https://cell.local",
		},
	}
	if verr := config.ValidateStudioChannels(cellCfg, []config.Channel{vch}); verr != nil {
		errs = append(errs, verr.Error())
	}
	return errs
}

func (u *UI) handleCellStudioChannelValidate(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	var req channelRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	errs := u.validateCellChannelDraft(r.Context(), cellID, req.Index, req.Channel)
	writeJSON(w, http.StatusOK, map[string]any{"ok": len(errs) == 0, "errors": errs})
}

func (u *UI) saveCellChannel(w http.ResponseWriter, r *http.Request, cellID string, idx int) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	var req struct {
		Channel studio.ChannelDraft `json:"channel"`
		MTime   int64               `json:"mtime"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	d := req.Channel
	chType := cells.NormalizeChannelType(d.Type)
	mode := strings.ToLower(strings.TrimSpace(d.Mode))
	if idx >= 0 {
		if recs, lerr := u.deps.Cells.ListChannels(r.Context(), cellID); lerr == nil && idx < len(recs) {
			existing := recs[idx]
			if existing.Source == cells.ChannelSourceManaged {
				var prevCfg telegram.ManagedBotConfig
				_ = cells.DecodeJSONConfig(existing.ConfigJSON, &prevCfg)
				if chType != "telegram" || (mode != "" && mode != "webhook") ||
					strings.TrimSpace(d.Token) != "" || d.ClearToken ||
					strings.TrimSpace(d.SecretToken) != "" || d.ClearSecretTok ||
					(strings.TrimSpace(d.APIBase) != "" && strings.TrimSpace(d.APIBase) != prevCfg.APIBase) {
					writeErr(w, http.StatusForbidden, "managed channel credentials and endpoint cannot be edited")
					return
				}
			}
		}
	}
	if errs := u.validateCellChannelDraft(r.Context(), cellID, idx, d); len(errs) > 0 {
		writeErr(w, http.StatusBadRequest, strings.Join(errs, "; "))
		return
	}
	if u.deps.Creds == nil {
		writeErr(w, http.StatusServiceUnavailable, "credentials store is required for managed channels")
		return
	}
	recs, err := u.deps.Cells.ListChannels(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var rec cells.ChannelRecord
	existingManaged := false
	wasLegacyTG := false
	var prevSecrets map[string]string
	if idx >= 0 {
		if idx >= len(recs) {
			writeErr(w, 400, "channel index out of range")
			return
		}
		rec = recs[idx]
		existingManaged = rec.Source == cells.ChannelSourceManaged
		wasLegacyTG = cells.IsLegacyTelegramChannel(rec)
		prevSecrets = u.loadExistingCellSecrets(r.Context(), cellID, rec)
	} else {
		rec.CellID = cellID
		rec.Source = cells.ChannelSourceBYO
	}
	if rec.Source == "" {
		rec.Source = cells.ChannelSourceBYO
	}
	if rec.ID == "" {
		// Pre-assign stable ID before writing secrets so secret keys align.
		randID, _ := cells.NewRandomKey(9)
		rec.ID = "ch_" + strings.ReplaceAll(strings.ReplaceAll(randID, "-", "a"), "_", "b")
	}

	isLegacyTG := chType == "telegram" && (existingManaged || mode == "" || mode == "webhook")
	if isLegacyTG {
		var prevCfg telegram.ManagedBotConfig
		if wasLegacyTG {
			_ = cells.DecodeJSONConfig(rec.ConfigJSON, &prevCfg)
			if rec.Source == cells.ChannelSourceManaged {
				if strings.TrimSpace(d.Token) != "" || d.ClearToken ||
					strings.TrimSpace(d.SecretToken) != "" || d.ClearSecretTok ||
					(strings.TrimSpace(d.APIBase) != "" && strings.TrimSpace(d.APIBase) != prevCfg.APIBase) {
					writeErr(w, http.StatusForbidden, "managed channel credentials and endpoint cannot be edited")
					return
				}
			}
		} else {
			pathKey, gerr := cells.NewRandomKey(24)
			if gerr != nil {
				writeErr(w, http.StatusInternalServerError, gerr.Error())
				return
			}
			rec.WebhookPathKey = pathKey
		}
		if rec.WebhookPathKey == "" {
			pathKey, gerr := cells.NewRandomKey(24)
			if gerr != nil {
				writeErr(w, http.StatusInternalServerError, gerr.Error())
				return
			}
			rec.WebhookPathKey = pathKey
		}
		rec.Name = strings.TrimSpace(d.Name)
		rec.Type = "telegram"
		rec.Agent = strings.TrimSpace(d.Agent)
		if rec.SecretService == "" {
			rec.SecretService = "tg:" + rec.ID + ":token"
		}
		if rec.WebhookSecretService == "" {
			rec.WebhookSecretService = "tg:" + rec.ID + ":webhook"
		}

		rawToken := strings.TrimSpace(d.Token)
		tokenChanged := false
		if d.ClearToken {
			if rec.Source == cells.ChannelSourceManaged {
				writeErr(w, http.StatusBadRequest, "managed Telegram bot tokens cannot be cleared; use Rotate Token or delete the channel")
				return
			}
			if rawToken == "" {
				writeErr(w, http.StatusBadRequest, "telegram bot token is required (cannot clear token without providing a replacement)")
				return
			}
			tokenChanged = true
		} else if rawToken != "" {
			tokenChanged = true
		} else if sec, found, err := u.deps.Creds.Get(r.Context(), cells.SystemCredBucket(cellID), rec.SecretService); err == nil && found {
			rawToken = strings.TrimSpace(sec.Value)
		} else if idx >= 0 && !wasLegacyTG {
			// Carry over token when switching BYO Telegram polling -> webhook.
			rawToken = strings.TrimSpace(prevSecrets["token"])
			if rawToken != "" {
				tokenChanged = true
			}
		}
		if rawToken == "" {
			writeErr(w, http.StatusBadRequest, "telegram bot token is required")
			return
		}

		cfg := prevCfg
		cfg.AllowUsers = d.AllowUsers
		cfg.MediaAllow = d.MediaAllow
		cfg.MediaMaxBytes = d.MediaMaxBytes
		if rec.Source != cells.ChannelSourceManaged {
			cfg.APIBase = strings.TrimSpace(d.APIBase)
		}

		if tokenChanged && rec.Source != cells.ChannelSourceManaged {
			info, err := u.testTelegramToken(r.Context(), cellID, rawToken, cfg.APIBase)
			if err != nil {
				writeErr(w, http.StatusBadRequest, netguard.SanitizeError(err).Error())
				return
			}
			cfg.BotID = info.BotID
			cfg.BotUsername = info.Username
			cfg.CanReadAllGroupMessages = info.CanReadAllGroupMessages
			rec.TelegramBotID = info.BotID
			if err := u.deps.Creds.Put(r.Context(), cells.SystemCredBucket(cellID), rec.SecretService, "telegram_token", rawToken, "", ""); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		}

		whSecret := strings.TrimSpace(d.SecretToken)
		if rec.Source != cells.ChannelSourceManaged {
			if whSecret == "" {
				if d.ClearSecretTok {
					_ = u.deps.Creds.Delete(r.Context(), cells.SystemCredBucket(cellID), rec.WebhookSecretService)
					gen, gerr := cells.NewRandomKey(32)
					if gerr != nil {
						writeErr(w, http.StatusInternalServerError, gerr.Error())
						return
					}
					whSecret = gen
				} else if sec, found, err := u.deps.Creds.Get(r.Context(), cells.SystemCredBucket(cellID), rec.WebhookSecretService); err == nil && found && sec.Value != "" {
					whSecret = sec.Value
				} else {
					gen, gerr := cells.NewRandomKey(32)
					if gerr != nil {
						writeErr(w, http.StatusInternalServerError, gerr.Error())
						return
					}
					whSecret = gen
				}
			}
			if err := u.deps.Creds.Put(r.Context(), cells.SystemCredBucket(cellID), rec.WebhookSecretService, "telegram_webhook_secret", whSecret, "", ""); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		}

		cfgJSON, err := cells.MarshalJSONConfig(cfg)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		rec.ConfigJSON = cfgJSON
		rec.Status = cells.StatusActive
		rec.LastError = ""

		savedNote := "saved and live via managed webhook"
		if rec.Source != cells.ChannelSourceManaged {
			if pub := strings.TrimRight(strings.TrimSpace(u.deps.PublicURL), "/"); pub != "" {
				hookURL := pub + u.deps.CellsCfg.WebhookPrefix() + rec.WebhookPathKey
				if err := u.registerTelegramWebhook(r.Context(), cellID, rawToken, cfg.APIBase, hookURL, whSecret); err != nil {
					cleanErr := netguard.SanitizeError(err)
					rec.Status = "error"
					rec.LastError = cleanErr.Error()
					savedNote = "saved, but setWebhook failed: " + cleanErr.Error()
				}
			} else {
				savedNote = "saved in database (set gateway.public_url to auto-register Telegram webhook)"
			}
		}

		if rec.Source == cells.ChannelSourceManaged && rec.TelegramBotID > 0 && u.deps.TelegramManager != nil {
			_ = u.deps.TelegramManager.SyncBotAccessSettings(r.Context(), rec.TelegramBotID, cfg.AllowUsers)
		}

		if idx >= 0 && !wasLegacyTG {
			bucket := cells.SystemCredBucket(cellID)
			for _, field := range cells.AllGenericSecretFields {
				_ = u.deps.Creds.Delete(r.Context(), bucket, cells.ChannelSecretService(rec.ID, field))
			}
		}

		if _, err := u.deps.Cells.PutChannel(r.Context(), rec); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if u.deps.OnCellChannelMutated != nil {
			u.deps.OnCellChannelMutated(r.Context(), cellID, rec.ID)
		}
		list, err := u.cellChannelList(r.Context(), cellID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, channelsResult(list, false, savedNote))
		return
	}

	// Generic virtual-cell channel path (all 11 non-Telegram types + BYO Telegram polling).
	var prevCfg *config.Channel
	if idx >= 0 && !wasLegacyTG {
		if sc, derr := cells.DecodeStoredChannelConfig(rec); derr == nil {
			c := sc.Config
			prevCfg = &c
		}
	}
	if wasLegacyTG && chType == "telegram" && mode == "polling" {
		if tok := strings.TrimSpace(prevSecrets["token"]); tok != "" {
			_ = u.deleteTelegramWebhook(r.Context(), cellID, tok)
		}
		if rec.SecretService != "" {
			_ = u.deps.Creds.Delete(r.Context(), cells.SystemCredBucket(cellID), rec.SecretService)
		}
		if rec.WebhookSecretService != "" {
			_ = u.deps.Creds.Delete(r.Context(), cells.SystemCredBucket(cellID), rec.WebhookSecretService)
		}
		rec.WebhookPathKey = ""
	}

	ch := cellChannelConfigFromDraft(chType, d, prevCfg)
	if chType == "telegram" {
		ch.Mode = "polling"
	}
	// Never trust client-supplied path on virtual cells.
	ch.Path = ""
	// Zero secret fields on stored config.Channel (stored separately in Creds).
	ch.Token, ch.Secret, ch.SecretToken, ch.AppToken, ch.EncryptKey, ch.Password, ch.SMTPPassword = "", "", "", "", "", "", ""
	ch.Keys = nil

	rec.Name = ch.Name
	rec.Type = chType
	if chType == "chat" {
		if len(ch.Agents) > 0 {
			rec.Agent = ch.Agents[0]
		} else {
			rec.Agent = ch.Agent
		}
	} else {
		rec.Agent = ch.Agent
	}
	rec.SecretService = ""
	rec.WebhookSecretService = ""
	if cells.ChannelModeIsHTTP(chType, ch.Mode) {
		if rec.WebhookPathKey == "" || wasLegacyTG {
			pathKey, gerr := cells.NewRandomKey(24)
			if gerr != nil {
				writeErr(w, http.StatusInternalServerError, gerr.Error())
				return
			}
			rec.WebhookPathKey = pathKey
		}
	} else {
		rec.WebhookPathKey = ""
	}

	sameDriver := prevCfg != nil && cells.NormalizeChannelType(prevCfg.Type) == chType
	if wasLegacyTG && chType == "telegram" {
		sameDriver = true
	}
	apiBaseChanged := sameDriver && prevCfg != nil && strings.TrimSpace(ch.APIBase) != strings.TrimSpace(prevCfg.APIBase)
	imapChanged := sameDriver && prevCfg != nil && chType == "email" && (ch.IMAPHost != strings.TrimSpace(prevCfg.IMAPHost) || ch.IMAPPort != prevCfg.IMAPPort)
	smtpChanged := sameDriver && prevCfg != nil && chType == "email" && (ch.SMTPHost != strings.TrimSpace(prevCfg.SMTPHost) || ch.SMTPPort != prevCfg.SMTPPort)

	nextSecrets := map[string]string{}
	keep := func(field string, allow bool) {
		if allow && strings.TrimSpace(prevSecrets[field]) != "" {
			nextSecrets[field] = prevSecrets[field]
		}
	}
	if sameDriver {
		keep("token", !apiBaseChanged)
		keep("secret", !apiBaseChanged)
		keep("app_token", !apiBaseChanged)
		keep("secret_token", true)
		keep("encrypt_key", true)
		if chType == "email" {
			keep("password", !imapChanged && (!smtpChanged || strings.TrimSpace(prevSecrets["smtp_password"]) != ""))
			keep("smtp_password", !smtpChanged)
		}
		if chType == "chat" && ch.Auth == "key" {
			keep("keys", true)
		}
	}
	applyStr := func(field, val string, clear bool) {
		if strings.TrimSpace(val) != "" {
			nextSecrets[field] = strings.TrimSpace(val)
		} else if clear {
			delete(nextSecrets, field)
		}
	}
	applyStr("token", d.Token, d.ClearToken)
	applyStr("secret", d.Secret, d.ClearSecret)
	applyStr("secret_token", d.SecretToken, d.ClearSecretTok)
	applyStr("app_token", d.AppToken, d.ClearAppToken)
	applyStr("encrypt_key", d.EncryptKey, d.ClearEncryptKey)
	applyStr("password", d.Password, d.ClearPassword)
	applyStr("smtp_password", d.SMTPPassword, d.ClearSMTPPassword)
	if chType == "chat" && ch.Auth == "key" {
		if ks := trimNonEmptySlice(d.Keys); len(ks) > 0 {
			kb, _ := json.Marshal(ks)
			nextSecrets["keys"] = string(kb)
		} else if d.ClearKeys {
			delete(nextSecrets, "keys")
		}
	} else {
		delete(nextSecrets, "keys")
	}

	bucket := cells.SystemCredBucket(cellID)
	var secretFields []string
	for _, field := range cells.AllGenericSecretFields {
		svc := cells.ChannelSecretService(rec.ID, field)
		if val, ok := nextSecrets[field]; ok && strings.TrimSpace(val) != "" {
			if err := u.deps.Creds.Put(r.Context(), bucket, svc, "channel_"+field, val, "", ""); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			secretFields = append(secretFields, field)
		} else {
			_ = u.deps.Creds.Delete(r.Context(), bucket, svc)
		}
	}

	cfgJSON, err := cells.MarshalJSONConfig(cells.StoredChannelConfig{
		Config:       ch,
		SecretFields: secretFields,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	rec.ConfigJSON = cfgJSON
	rec.Status = cells.StatusActive
	rec.LastError = ""
	if _, err := u.deps.Cells.PutChannel(r.Context(), rec); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if u.deps.OnCellChannelMutated != nil {
		u.deps.OnCellChannelMutated(r.Context(), cellID, rec.ID)
	}
	list, err := u.cellChannelList(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	savedNote := "saved and active"
	if cells.ChannelModeIsStateful(chType, ch.Mode) {
		savedNote = "saved; live connection reconciling"
	} else if rec.WebhookPathKey != "" {
		savedNote = "saved and live at " + u.deps.CellsCfg.ChannelPrefix() + rec.WebhookPathKey + "/"
	}
	writeJSON(w, http.StatusOK, channelsResult(list, false, savedNote))
}

func (u *UI) handleCellStudioChannelDelete(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	idx, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || idx < 0 {
		writeErr(w, http.StatusBadRequest, "invalid channel index")
		return
	}
	recs, err := u.deps.Cells.ListChannels(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if idx >= len(recs) {
		writeErr(w, http.StatusBadRequest, "channel index out of range")
		return
	}
	rec := recs[idx]
	if u.deps.Creds != nil {
		bucket := cells.SystemCredBucket(cellID)
		if cells.IsLegacyTelegramChannel(rec) {
			if rec.SecretService != "" {
				if sec, found, gerr := u.deps.Creds.Get(r.Context(), bucket, rec.SecretService); gerr == nil && found && sec.Value != "" {
					_ = u.deleteTelegramWebhook(r.Context(), cellID, sec.Value)
				}
				_ = u.deps.Creds.Delete(r.Context(), bucket, rec.SecretService)
			}
			if rec.WebhookSecretService != "" {
				_ = u.deps.Creds.Delete(r.Context(), bucket, rec.WebhookSecretService)
			}
		}
		for _, field := range cells.AllGenericSecretFields {
			_ = u.deps.Creds.Delete(r.Context(), bucket, cells.ChannelSecretService(rec.ID, field))
		}
	}
	if err := u.deps.Cells.DeleteChannel(r.Context(), cellID, rec.ID); err != nil && !errors.Is(err, cells.ErrNotFound) {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if u.deps.OnCellChannelMutated != nil {
		u.deps.OnCellChannelMutated(r.Context(), cellID, rec.ID)
	}
	list, err := u.cellChannelList(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, channelsResult(list, false, "channel removed"))
}

func (u *UI) handleCellStudioTelegramTest(w http.ResponseWriter, r *http.Request, cellID string) {
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	var req struct {
		Index   *int   `json:"index,omitempty"`
		Token   string `json:"token,omitempty"`
		APIBase string `json:"api_base,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	tok := strings.TrimSpace(req.Token)
	apiBase := strings.TrimSpace(req.APIBase)
	if apiBase != "" {
		writeErr(w, 400, "custom Telegram endpoints are unavailable in cells")
		return
	}
	if cellHasForbiddenRef(tok, apiBase) {
		writeErr(w, http.StatusBadRequest, "${ENV_VAR} and cred: references are not allowed")
		return
	}
	if tok == "" && req.Index != nil && *req.Index >= 0 {
		recs, err := u.deps.Cells.ListChannels(r.Context(), cellID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if *req.Index >= len(recs) {
			writeErr(w, http.StatusBadRequest, "channel index out of range")
			return
		}
		rec := recs[*req.Index]
		if rec.Source == cells.ChannelSourceManaged {
			writeErr(w, 403, "managed channel credentials cannot be reused")
			return
		}
		if u.deps.Creds != nil {
			svc := rec.SecretService
			if svc == "" {
				svc = cells.ChannelSecretService(rec.ID, "token")
			}
			if sec, found, err := u.deps.Creds.Get(r.Context(), cells.SystemCredBucket(cellID), svc); err == nil && found {
				tok = strings.TrimSpace(sec.Value)
			}
		}
	}
	if tok == "" {
		writeErr(w, http.StatusBadRequest, "enter a Telegram bot token first")
		return
	}
	info, err := u.testTelegramToken(r.Context(), cellID, tok, apiBase)
	if err != nil {
		writeErr(w, http.StatusBadRequest, netguard.SanitizeError(err).Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "bot": info})
}

func (u *UI) handleStudioTelegramManagedInit(w http.ResponseWriter, r *http.Request) {
	cellID := cellIDFromReq(r)
	if cellID == "" {
		writeErr(w, http.StatusForbidden, "managed Telegram bot creation is available in virtual cell mode")
		return
	}
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	if u.deps.TelegramManager == nil {
		writeErr(w, http.StatusServiceUnavailable, "telegram managed bots are not enabled on this runtime")
		return
	}
	var req struct {
		Name              string   `json:"name"`
		Agent             string   `json:"agent"`
		SuggestedName     string   `json:"suggested_name"`
		SuggestedUsername string   `json:"suggested_username"`
		AllowUsers        []int64  `json:"allow_users"`
		MediaAllow        []string `json:"media_allow"`
		MediaMaxBytes     int      `json:"media_max_bytes"`
		ForceStartFlow    bool     `json:"force_start_flow"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.MediaMaxBytes < 0 {
		writeErr(w, http.StatusBadRequest, "media_max_bytes must be >= 0")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Agent = strings.TrimSpace(req.Agent)
	if req.Name == "" || !cells.ValidResourceName(req.Name) {
		writeErr(w, http.StatusBadRequest, "channel name must be 1-64 chars of letters, digits, ., _, or -")
		return
	}
	if req.Agent == "" {
		writeErr(w, http.StatusBadRequest, "agent is required")
		return
	}
	if _, err := u.deps.Cells.GetAgent(r.Context(), cellID, req.Agent); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("agent %q does not exist in this cell", req.Agent))
		return
	}
	cell, _ := u.deps.Cells.GetCell(r.Context(), cellID)
	existing, err := u.deps.Cells.ListChannels(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if cell.MaxChannels > 0 && len(existing) >= cell.MaxChannels {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("cell channel limit reached (%d)", cell.MaxChannels))
		return
	}
	for _, ex := range existing {
		if ex.Name == req.Name {
			writeErr(w, http.StatusConflict, fmt.Sprintf("channel name %q is already in use", req.Name))
			return
		}
	}
	claim, deepLink, flow, mgrUser, err := u.deps.TelegramManager.InitClaim(r.Context(), telegram.InitClaimInput{
		CellID:            cellID,
		ChannelName:       req.Name,
		Agent:             req.Agent,
		SuggestedName:     req.SuggestedName,
		SuggestedUsername: req.SuggestedUsername,
		AllowUsers:        req.AllowUsers,
		MediaAllow:        req.MediaAllow,
		MediaMaxBytes:     req.MediaMaxBytes,
		ForceStartFlow:    req.ForceStartFlow,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                   true,
		"claim_id":             claim.ID,
		"deep_link":            deepLink,
		"flow":                 flow,
		"manager_bot_username": mgrUser,
		"suggested_username":   claim.SuggestedUsername,
		"suggested_name":       claim.SuggestedName,
		"expires_at":           claim.ExpiresAt,
	})
}

func (u *UI) handleStudioTelegramManagedClaim(w http.ResponseWriter, r *http.Request) {
	cellID := cellIDFromReq(r)
	if cellID == "" {
		writeErr(w, http.StatusForbidden, "endpoint requires a virtual cell token")
		return
	}
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	claim, err := u.deps.Cells.GetTelegramClaim(r.Context(), r.PathValue("id"))
	if err != nil || claim.CellID != cellID {
		writeErr(w, http.StatusNotFound, "telegram claim not found")
		return
	}
	out := map[string]any{
		"ok":           true,
		"claim_id":     claim.ID,
		"status":       claim.Status,
		"channel_name": claim.ChannelName,
		"agent":        claim.Agent,
		"bot_id":       claim.BotID,
		"bot_username": claim.BotUsername,
		"error":        claim.Error,
		"expires_at":   claim.ExpiresAt,
	}
	if claim.Status == cells.ClaimStatusReady {
		if list, lerr := u.cellChannelList(r.Context(), cellID); lerr == nil {
			out["channels"] = channelsResult(list, false, "managed telegram bot is live")
			for i, ch := range list.Channels {
				if ch.BotID == claim.BotID || ch.Name == claim.ChannelName {
					v := ch
					v.Index = i
					out["channel"] = v
					break
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (u *UI) handleStudioChannelRotateToken(w http.ResponseWriter, r *http.Request) {
	cellID := cellIDFromReq(r)
	if cellID == "" {
		writeErr(w, http.StatusForbidden, "token rotation is only available for managed Telegram bots in virtual cell mode")
		return
	}
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	if u.deps.TelegramManager == nil {
		writeErr(w, http.StatusServiceUnavailable, "telegram managed bots are not enabled on this runtime")
		return
	}
	idx, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || idx < 0 {
		writeErr(w, http.StatusBadRequest, "invalid channel index")
		return
	}
	recs, err := u.deps.Cells.ListChannels(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if idx >= len(recs) {
		writeErr(w, http.StatusBadRequest, "channel index out of range")
		return
	}
	if _, err := u.deps.TelegramManager.RotateChannelToken(r.Context(), cellID, recs[idx]); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	list, err := u.cellChannelList(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, channelsResult(list, false, "managed bot token rotated and webhook updated"))
}

// handleHostCellTelegramManaged lets an external control plane provision or sync
// a Telegram Managed Bot directly into a cell across multi-cluster deployments.
func (u *UI) handleHostCellTelegramManaged(w http.ResponseWriter, r *http.Request) {
	cellID := r.PathValue("id")
	if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
		return
	}
	var req struct {
		Name          string   `json:"name"`
		Agent         string   `json:"agent"`
		BotID         int64    `json:"bot_id"`
		BotUsername   string   `json:"bot_username"`
		OwnerTGUserID int64    `json:"owner_tg_user_id"`
		Token         string   `json:"token"`
		AllowUsers    []int64  `json:"allow_users"`
		MediaAllow    []string `json:"media_allow"`
		MediaMaxBytes int      `json:"media_max_bytes"`
		APIBase       string   `json:"api_base"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.BotID <= 0 {
		writeErr(w, http.StatusBadRequest, "bot_id is required")
		return
	}
	if strings.TrimSpace(req.Agent) == "" {
		writeErr(w, http.StatusBadRequest, "agent is required")
		return
	}
	if _, err := u.deps.Cells.GetAgent(r.Context(), cellID, req.Agent); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("agent %q does not exist in this cell", req.Agent))
		return
	}

	mgr := u.deps.TelegramManager
	if mgr == nil {
		if strings.TrimSpace(req.Token) == "" {
			writeErr(w, http.StatusServiceUnavailable, "token is required when telegram_manager is not configured on this runtime")
			return
		}
		mgr = telegram.NewManager(telegram.ManagerOptions{
			PublicURL:     u.deps.PublicURL,
			WebhookPrefix: u.deps.CellsCfg.WebhookPrefix(),
		}, u.deps.Cells, u.deps.Creds, nil, nil, nil)
		mgr.OnCellChannelMutated = u.deps.OnCellChannelMutated
	}
	rec, note, err := mgr.ProvisionManagedChannel(r.Context(), telegram.ProvisionParams{
		CellID:        cellID,
		Name:          req.Name,
		Agent:         req.Agent,
		BotID:         req.BotID,
		BotUsername:   req.BotUsername,
		OwnerTGUserID: req.OwnerTGUserID,
		Token:         req.Token,
		AllowUsers:    req.AllowUsers,
		MediaAllow:    req.MediaAllow,
		MediaMaxBytes: req.MediaMaxBytes,
		APIBase:       req.APIBase,
	})
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, cells.ErrConflict) {
			status = http.StatusConflict
		}
		writeErr(w, status, err.Error())
		return
	}
	view := u.cellChannelView(r.Context(), cellID, rec)
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":      true,
		"channel": view,
		"note":    note,
	})
}
