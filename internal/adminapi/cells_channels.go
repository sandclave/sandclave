package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/sandclave/sandclave/internal/core/cells"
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

func (u *UI) cellChannelView(ctx context.Context, cellID string, rec cells.ChannelRecord) studio.ChannelView {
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
		Note:     "Managed channels bind dynamically over shared webhooks; saves take effect immediately without restarting.",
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

func (u *UI) validateCellChannelDraft(ctx context.Context, cellID string, idx int, d studio.ChannelDraft) []string {
	var errs []string
	if strings.TrimSpace(d.Type) != "telegram" {
		errs = append(errs, "managed virtual cells currently support telegram channels")
	}
	if strings.TrimSpace(d.Name) == "" {
		errs = append(errs, "channel name is required")
	} else if !cells.ValidResourceName(d.Name) {
		errs = append(errs, "channel name must be 1-64 chars of letters, digits, ., _, or -")
	}
	if strings.TrimSpace(d.Agent) == "" {
		errs = append(errs, "agent is required")
	} else if _, err := u.deps.Cells.GetAgent(ctx, cellID, d.Agent); err != nil {
		errs = append(errs, fmt.Sprintf("agent %q does not exist in this cell", d.Agent))
	}
	if strings.TrimSpace(d.APIBase) != "" {
		errs = append(errs, "custom Telegram endpoints are unavailable in cells")
	}
	if cells.HasEnvRef(d.Token) || cells.HasEnvRef(d.SecretToken) || cells.HasEnvRef(d.APIBase) {
		errs = append(errs, "${ENV_VAR} references are not allowed in virtual cell channels")
	}
	if idx < 0 && strings.TrimSpace(d.Token) == "" {
		errs = append(errs, "telegram bot token is required")
	}
	if existing, err := u.deps.Cells.ListChannels(ctx, cellID); err == nil {
		if idx < 0 {
			if cell, cerr := u.deps.Cells.GetCell(ctx, cellID); cerr == nil && cell.MaxChannels > 0 && len(existing) >= cell.MaxChannels {
				errs = append(errs, fmt.Sprintf("cell channel limit reached (%d)", cell.MaxChannels))
			}
			for _, ex := range existing {
				if ex.Name == d.Name {
					errs = append(errs, fmt.Sprintf("channel name %q is already in use", d.Name))
					break
				}
			}
		} else if idx >= len(existing) {
			errs = append(errs, "channel index out of range")
		} else {
			for i, ex := range existing {
				if i != idx && ex.Name == d.Name {
					errs = append(errs, fmt.Sprintf("channel name %q is already in use", d.Name))
					break
				}
			}
		}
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
	var prevCfg telegram.ManagedBotConfig
	if idx >= 0 {
		if idx >= len(recs) {
			writeErr(w, 400, "channel index out of range")
			return
		}
		rec = recs[idx]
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
		pathKey, err := cells.NewRandomKey(24)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		rec.CellID = cellID
		rec.WebhookPathKey = pathKey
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
			writeErr(w, http.StatusBadRequest, err.Error())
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
				rec.Status = "error"
				rec.LastError = err.Error()
				savedNote = "saved, but setWebhook failed: " + err.Error()
			}
		} else {
			savedNote = "saved in database (set gateway.public_url to auto-register Telegram webhook)"
		}
	}

	if rec.Source == cells.ChannelSourceManaged && rec.TelegramBotID > 0 && u.deps.TelegramManager != nil {
		_ = u.deps.TelegramManager.SyncBotAccessSettings(r.Context(), rec.TelegramBotID, cfg.AllowUsers)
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
		if rec.SecretService != "" {
			if sec, found, gerr := u.deps.Creds.Get(r.Context(), cells.SystemCredBucket(cellID), rec.SecretService); gerr == nil && found && sec.Value != "" {
				_ = u.deleteTelegramWebhook(r.Context(), cellID, sec.Value)
			}
			_ = u.deps.Creds.Delete(r.Context(), cells.SystemCredBucket(cellID), rec.SecretService)
		}
		if rec.WebhookSecretService != "" {
			_ = u.deps.Creds.Delete(r.Context(), cells.SystemCredBucket(cellID), rec.WebhookSecretService)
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
	if cells.HasEnvRef(tok) || cells.HasEnvRef(apiBase) {
		writeErr(w, http.StatusBadRequest, "${ENV_VAR} references are not allowed")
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
		if u.deps.Creds != nil && rec.SecretService != "" {
			if sec, found, err := u.deps.Creds.Get(r.Context(), cells.SystemCredBucket(cellID), rec.SecretService); err == nil && found {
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
		writeErr(w, http.StatusBadRequest, err.Error())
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
