package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/drivers/discord"
	"github.com/sandclave/sandclave/internal/drivers/email"
	"github.com/sandclave/sandclave/internal/drivers/feishu"
	"github.com/sandclave/sandclave/internal/drivers/onebot"
	"github.com/sandclave/sandclave/internal/drivers/qqbot"
	"github.com/sandclave/sandclave/internal/drivers/slack"
	"github.com/sandclave/sandclave/internal/drivers/telegram"
)

func (u *UI) channelTestClient() *http.Client {
	return u.channelTestClientFor(false)
}

func (u *UI) channelTestClientFor(isCell bool) *http.Client {
	if u.channelTestHTTP != nil {
		return u.channelTestHTTP
	}
	pol := u.deps.NetPolicy
	if isCell {
		pol = pol.ForcePublicOnly()
	}
	return &http.Client{Transport: pol.Transport(), Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (u *UI) channelTestClientForCell(ctx context.Context, cellID string) *http.Client {
	if u.channelTestHTTP != nil {
		return u.channelTestHTTP
	}
	if u.deps.CellHTTPClient != nil && cellID != "" {
		if c := u.deps.CellHTTPClient(ctx, cellID); c != nil {
			return c
		}
	}
	return u.channelTestClientFor(true)
}

func (u *UI) cellNetPolicy(ctx context.Context, cellID string) netguard.Policy {
	if u.deps.CellNetPolicy != nil && cellID != "" {
		return u.deps.CellNetPolicy(ctx, cellID).ForcePublicOnly()
	}
	return u.deps.NetPolicy.ForcePublicOnly()
}

func cellHasForbiddenRef(vals ...string) bool {
	for _, s := range vals {
		if cells.HasEnvRef(s) {
			return true
		}
		lo := strings.ToLower(strings.TrimSpace(s))
		if strings.HasPrefix(lo, "cred:") || strings.HasPrefix(lo, "credential:") {
			return true
		}
	}
	return false
}

func (u *UI) cellChannelForTest(w http.ResponseWriter, r *http.Request, cellID string, idx int, wantType string) (cells.ChannelRecord, cells.StoredChannelConfig, bool) {
	if u.deps.Cells == nil {
		writeErr(w, http.StatusServiceUnavailable, "virtual cells store is not enabled")
		return cells.ChannelRecord{}, cells.StoredChannelConfig{}, false
	}
	recs, err := u.deps.Cells.ListChannels(r.Context(), cellID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return cells.ChannelRecord{}, cells.StoredChannelConfig{}, false
	}
	if idx < 0 || idx >= len(recs) {
		writeErr(w, http.StatusBadRequest, "channel index out of range")
		return cells.ChannelRecord{}, cells.StoredChannelConfig{}, false
	}
	rec := recs[idx]
	if cells.NormalizeChannelType(rec.Type) != cells.NormalizeChannelType(wantType) {
		writeErr(w, http.StatusBadRequest, "channel index does not match requested channel type")
		return cells.ChannelRecord{}, cells.StoredChannelConfig{}, false
	}
	sc, err := cells.DecodeStoredChannelConfig(rec)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return cells.ChannelRecord{}, cells.StoredChannelConfig{}, false
	}
	return rec, sc, true
}

func (u *UI) cellChannelSecret(ctx context.Context, cellID, channelID, field string) string {
	if u.deps.Creds == nil || channelID == "" {
		return ""
	}
	sec, found, err := u.deps.Creds.Get(ctx, cells.SystemCredBucket(cellID), cells.ChannelSecretService(channelID, field))
	if err != nil || !found {
		return ""
	}
	return sec.Value
}

var testEmailConnection = email.TestConnection

func expandChannelField(s string) string {
	return strings.TrimSpace(string(config.ExpandEnv([]byte(s))))
}

// channelResponse flattens the channel list and adds the outcome of the write.
type channelResponse struct {
	studio.ChannelList
	OK              bool   `json:"ok"`
	RestartRequired bool   `json:"restart_required"`
	SavedNote       string `json:"saved_note,omitempty"`
}

func (u *UI) channelsReady(w http.ResponseWriter) (*studio.Channels, bool) {
	if u.deps.Channels == nil {
		writeErr(w, http.StatusServiceUnavailable, "the studio channels API is not enabled on this instance")
		return nil, false
	}
	return u.deps.Channels, true
}

func channelsResult(list studio.ChannelList, restartRequired bool, note string) channelResponse {
	return channelResponse{ChannelList: list, OK: true, RestartRequired: restartRequired, SavedNote: note}
}

func channelsNeedRestart(ch *studio.Channels, list studio.ChannelList) bool {
	if ch != nil && ch.PendingRestart() {
		return true
	}
	for _, c := range list.Channels {
		if !c.Live {
			return true
		}
	}
	return false
}

// handleStudioChannels lists the persisted channels. Secrets are never sent;
// Has* and the env/credential reference are.
func (u *UI) handleStudioChannels(w http.ResponseWriter, r *http.Request) {
	if cid := cellIDFromReq(r); cid != "" {
		u.handleCellStudioChannels(w, r, cid)
		return
	}
	ch, ok := u.channelsReady(w)
	if !ok {
		return
	}
	list, err := ch.List()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, channelsResult(list, channelsNeedRestart(ch, list), ""))
}

type channelRequest struct {
	Index   int                 `json:"index"`
	Channel studio.ChannelDraft `json:"channel"`
}

// handleStudioChannelValidate dry-runs a draft against the deployment. It
// returns every error rather than only the first so the form can show them.
func (u *UI) handleStudioChannelValidate(w http.ResponseWriter, r *http.Request) {
	if cid := cellIDFromReq(r); cid != "" {
		u.handleCellStudioChannelValidate(w, r, cid)
		return
	}
	ch, ok := u.channelsReady(w)
	if !ok {
		return
	}
	var req channelRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	errs := ch.Validate(req.Index, req.Channel)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     len(errs) == 0,
		"errors": errs,
	})
}

// handleStudioChannelCreate appends a channel.
func (u *UI) handleStudioChannelCreate(w http.ResponseWriter, r *http.Request) {
	u.saveChannel(w, r, -1)
}

// handleStudioChannelPut replaces the channel at the index.
func (u *UI) handleStudioChannelPut(w http.ResponseWriter, r *http.Request) {
	idx, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || idx < 0 {
		writeErr(w, http.StatusBadRequest, "invalid channel index")
		return
	}
	u.saveChannel(w, r, idx)
}

func (u *UI) saveChannel(w http.ResponseWriter, r *http.Request, idx int) {
	if cid := cellIDFromReq(r); cid != "" {
		u.saveCellChannel(w, r, cid, idx)
		return
	}
	ch, ok := u.channelsReady(w)
	if !ok {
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
	list, outcome, err := ch.SaveLive(idx, req.Channel, req.MTime)
	if err != nil {
		if errors.Is(err, studio.ErrChannelConflict) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	note := outcome.Note
	if note == "" {
		note = "saved; restart sandclave to bind the new channel set"
		if idx < 0 {
			note = "saved; restart sandclave to bind the new channel"
		}
	}
	u.notifyConfigMutated("studio", "channel saved")
	writeJSON(w, http.StatusOK, channelsResult(list, !outcome.Applied || channelsNeedRestart(ch, list), note))
}

// handleStudioChannelDelete removes the channel at the index.
func (u *UI) handleStudioChannelDelete(w http.ResponseWriter, r *http.Request) {
	if cid := cellIDFromReq(r); cid != "" {
		u.handleCellStudioChannelDelete(w, r, cid)
		return
	}
	ch, ok := u.channelsReady(w)
	if !ok {
		return
	}
	idx, err := strconv.Atoi(r.PathValue("index"))
	if err != nil || idx < 0 {
		writeErr(w, http.StatusBadRequest, "invalid channel index")
		return
	}
	mtime, _ := strconv.ParseInt(r.URL.Query().Get("mtime"), 10, 64)
	list, outcome, err := ch.DeleteLive(idx, mtime)
	if err != nil {
		if errors.Is(err, studio.ErrChannelConflict) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	note := outcome.Note
	if note == "" {
		note = "deleted; restart sandclave to drop the channel"
	}
	u.notifyConfigMutated("studio", "channel deleted")
	writeJSON(w, http.StatusOK, channelsResult(list, !outcome.Applied || channelsNeedRestart(ch, list), note))
}

// handleStudioTelegramTest checks a candidate or stored Telegram bot token via
// getMe and returns bot identity and privacy-mode diagnostics without storing
// or echoing the secret token.
func (u *UI) handleStudioTelegramTest(w http.ResponseWriter, r *http.Request) {
	if cid := cellIDFromReq(r); cid != "" {
		u.handleCellStudioTelegramTest(w, r, cid)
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
	rawTok := strings.TrimSpace(req.Token)
	apiBase := strings.TrimSpace(req.APIBase)
	if rawTok == "" && req.Index != nil && *req.Index >= 0 {
		ch, ok := u.channelsReady(w)
		if !ok {
			return
		}
		storedTok, storedBase, err := ch.RawToken(*req.Index)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		rawTok = strings.TrimSpace(storedTok)
		if strings.TrimSpace(req.Token) == "" && apiBase != "" && apiBase != expandChannelField(storedBase) {
			writeErr(w, 400, "re-enter the secret when changing endpoint")
			return
		}
		if apiBase == "" {
			apiBase = expandChannelField(storedBase)
		}
	}
	if rawTok == "" {
		writeErr(w, http.StatusBadRequest, "enter a Telegram bot token first")
		return
	}
	apiBase = strings.TrimSpace(apiBase)
	tok := rawTok
	if strings.TrimSpace(req.Token) == "" && u.deps.ResolveSecret != nil {
		resolved, ok := u.deps.ResolveSecret(r.Context(), rawTok)
		if !ok || strings.TrimSpace(resolved) == "" {
			writeErr(w, http.StatusBadRequest, "bot token credential could not be resolved")
			return
		}
		tok = strings.TrimSpace(resolved)
	}
	info, err := telegram.TestToken(r.Context(), tok, apiBase, u.channelTestClient())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":  true,
		"bot": info,
	})
}

// handleStudioQQTest verifies QQ Bot AppID + AppSecret by exchanging for an
// access token and checking /gateway/bot without storing or echoing secrets.
func (u *UI) handleStudioQQTest(w http.ResponseWriter, r *http.Request) {
	cellID := cellIDFromReq(r)
	if cellID != "" {
		if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
			return
		}
	}
	var req struct {
		Index   *int   `json:"index,omitempty"`
		AppID   string `json:"app_id,omitempty"`
		Secret  string `json:"secret,omitempty"`
		APIBase string `json:"api_base,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	appID := strings.TrimSpace(req.AppID)
	rawSecret := strings.TrimSpace(req.Secret)
	apiBase := strings.TrimSpace(req.APIBase)
	if cellID != "" && cellHasForbiddenRef(appID, rawSecret, apiBase) {
		writeErr(w, http.StatusBadRequest, "${ENV_VAR} and cred: references are not allowed in virtual cells")
		return
	}
	if (appID == "" || rawSecret == "") && req.Index != nil && *req.Index >= 0 {
		if cellID != "" {
			rec, sc, ok := u.cellChannelForTest(w, r, cellID, *req.Index, "qq")
			if !ok {
				return
			}
			storedBase := strings.TrimSpace(sc.Config.APIBase)
			if rawSecret == "" && apiBase != "" && apiBase != storedBase {
				writeErr(w, 400, "re-enter the secret when changing endpoint")
				return
			}
			if appID == "" {
				appID = strings.TrimSpace(sc.Config.AppID)
			}
			if rawSecret == "" {
				rawSecret = strings.TrimSpace(u.cellChannelSecret(r.Context(), cellID, rec.ID, "secret"))
			}
			if apiBase == "" {
				apiBase = storedBase
			}
		} else {
			ch, ok := u.channelsReady(w)
			if !ok {
				return
			}
			storedAppID, storedSecret, storedBase, err := ch.RawQQCredentials(*req.Index)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if appID == "" {
				appID = expandChannelField(storedAppID)
			}
			if rawSecret == "" {
				rawSecret = strings.TrimSpace(storedSecret)
			}
			if strings.TrimSpace(req.Secret) == "" && apiBase != "" && apiBase != expandChannelField(storedBase) {
				writeErr(w, 400, "re-enter the secret when changing endpoint")
				return
			}
			if apiBase == "" {
				apiBase = expandChannelField(storedBase)
			}
		}
	}
	if appID == "" {
		writeErr(w, http.StatusBadRequest, "enter a QQ AppID first")
		return
	}
	apiBase = strings.TrimSpace(apiBase)
	if rawSecret == "" {
		writeErr(w, http.StatusBadRequest, "enter a QQ AppSecret first")
		return
	}
	secret := rawSecret
	if cellID == "" && strings.TrimSpace(req.Secret) == "" && u.deps.ResolveSecret != nil {
		resolved, ok := u.deps.ResolveSecret(r.Context(), rawSecret)
		if !ok || strings.TrimSpace(resolved) == "" {
			writeErr(w, http.StatusBadRequest, "app secret credential could not be resolved")
			return
		}
		secret = strings.TrimSpace(resolved)
	}
	client := u.channelTestClient()
	if cellID != "" {
		client = u.channelTestClientForCell(r.Context(), cellID)
	}
	info, err := qqbot.TestCredentials(r.Context(), appID, secret, apiBase, client)
	if err != nil {
		if cellID != "" {
			err = netguard.SanitizeError(err)
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":  true,
		"bot": info,
	})
}

// handleStudioFeishuTest verifies Feishu/Lark AppID + AppSecret by exchanging
// for a tenant_access_token and querying bot info without returning secrets.
func (u *UI) handleStudioFeishuTest(w http.ResponseWriter, r *http.Request) {
	cellID := cellIDFromReq(r)
	if cellID != "" {
		if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
			return
		}
	}
	var req struct {
		Index   *int   `json:"index,omitempty"`
		AppID   string `json:"app_id,omitempty"`
		Secret  string `json:"secret,omitempty"`
		APIBase string `json:"api_base,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	appID := strings.TrimSpace(req.AppID)
	rawSecret := strings.TrimSpace(req.Secret)
	apiBase := strings.TrimSpace(req.APIBase)
	if cellID != "" && cellHasForbiddenRef(appID, rawSecret, apiBase) {
		writeErr(w, http.StatusBadRequest, "${ENV_VAR} and cred: references are not allowed in virtual cells")
		return
	}
	if (appID == "" || rawSecret == "") && req.Index != nil && *req.Index >= 0 {
		if cellID != "" {
			rec, sc, ok := u.cellChannelForTest(w, r, cellID, *req.Index, "feishu")
			if !ok {
				return
			}
			storedBase := strings.TrimSpace(sc.Config.APIBase)
			if rawSecret == "" && apiBase != "" && apiBase != storedBase {
				writeErr(w, 400, "re-enter the secret when changing endpoint")
				return
			}
			if appID == "" {
				appID = strings.TrimSpace(sc.Config.AppID)
			}
			if rawSecret == "" {
				rawSecret = strings.TrimSpace(u.cellChannelSecret(r.Context(), cellID, rec.ID, "secret"))
			}
			if apiBase == "" {
				apiBase = storedBase
			}
		} else {
			ch, ok := u.channelsReady(w)
			if !ok {
				return
			}
			storedAppID, storedSecret, storedBase, err := ch.RawFeishuCredentials(*req.Index)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if appID == "" {
				appID = expandChannelField(storedAppID)
			}
			if rawSecret == "" {
				rawSecret = strings.TrimSpace(storedSecret)
			}
			if strings.TrimSpace(req.Secret) == "" && apiBase != "" && apiBase != expandChannelField(storedBase) {
				writeErr(w, 400, "re-enter the secret when changing endpoint")
				return
			}
			if apiBase == "" {
				apiBase = expandChannelField(storedBase)
			}
		}
	}
	if appID == "" {
		writeErr(w, http.StatusBadRequest, "enter a Feishu AppID first")
		return
	}
	apiBase = strings.TrimSpace(apiBase)
	if rawSecret == "" {
		writeErr(w, http.StatusBadRequest, "enter a Feishu AppSecret first")
		return
	}
	secret := rawSecret
	if cellID == "" && strings.TrimSpace(req.Secret) == "" && u.deps.ResolveSecret != nil {
		resolved, ok := u.deps.ResolveSecret(r.Context(), rawSecret)
		if !ok || strings.TrimSpace(resolved) == "" {
			writeErr(w, http.StatusBadRequest, "app secret credential could not be resolved")
			return
		}
		secret = strings.TrimSpace(resolved)
	}
	client := u.channelTestClient()
	if cellID != "" {
		client = u.channelTestClientForCell(r.Context(), cellID)
	}
	info, err := feishu.TestCredentials(r.Context(), appID, secret, apiBase, client)
	if err != nil {
		if cellID != "" {
			err = netguard.SanitizeError(err)
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":  true,
		"bot": info,
	})
}

// handleStudioDiscordTest checks a candidate or stored Discord Bot Token via GET /users/@me.
func (u *UI) handleStudioDiscordTest(w http.ResponseWriter, r *http.Request) {
	cellID := cellIDFromReq(r)
	if cellID != "" {
		if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
			return
		}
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
	rawTok := strings.TrimSpace(req.Token)
	apiBase := strings.TrimSpace(req.APIBase)
	if cellID != "" && cellHasForbiddenRef(rawTok, apiBase) {
		writeErr(w, http.StatusBadRequest, "${ENV_VAR} and cred: references are not allowed in virtual cells")
		return
	}
	if rawTok == "" && req.Index != nil && *req.Index >= 0 {
		if cellID != "" {
			rec, sc, ok := u.cellChannelForTest(w, r, cellID, *req.Index, "discord")
			if !ok {
				return
			}
			storedBase := strings.TrimSpace(sc.Config.APIBase)
			if apiBase != "" && apiBase != storedBase {
				writeErr(w, 400, "re-enter the secret when changing endpoint")
				return
			}
			rawTok = strings.TrimSpace(u.cellChannelSecret(r.Context(), cellID, rec.ID, "token"))
			if apiBase == "" {
				apiBase = storedBase
			}
		} else {
			ch, ok := u.channelsReady(w)
			if !ok {
				return
			}
			storedTok, storedBase, err := ch.RawDiscordCredentials(*req.Index)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			rawTok = strings.TrimSpace(storedTok)
			if strings.TrimSpace(req.Token) == "" && apiBase != "" && apiBase != expandChannelField(storedBase) {
				writeErr(w, 400, "re-enter the secret when changing endpoint")
				return
			}
			if apiBase == "" {
				apiBase = expandChannelField(storedBase)
			}
		}
	}
	if rawTok == "" {
		writeErr(w, http.StatusBadRequest, "enter a Discord bot token first")
		return
	}
	apiBase = strings.TrimSpace(apiBase)
	tok := rawTok
	if cellID == "" && strings.TrimSpace(req.Token) == "" && u.deps.ResolveSecret != nil {
		resolved, ok := u.deps.ResolveSecret(r.Context(), rawTok)
		if !ok || strings.TrimSpace(resolved) == "" {
			writeErr(w, http.StatusBadRequest, "bot token credential could not be resolved")
			return
		}
		tok = strings.TrimSpace(resolved)
	}
	client := u.channelTestClient()
	if cellID != "" {
		client = u.channelTestClientForCell(r.Context(), cellID)
	}
	info, err := discord.TestCredentials(r.Context(), tok, apiBase, client)
	if err != nil {
		if cellID != "" {
			err = netguard.SanitizeError(err)
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "bot": info})
}

// handleStudioSlackTest checks a candidate or stored Slack Bot Token via auth.test.
func (u *UI) handleStudioSlackTest(w http.ResponseWriter, r *http.Request) {
	cellID := cellIDFromReq(r)
	if cellID != "" {
		if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
			return
		}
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
	rawTok := strings.TrimSpace(req.Token)
	apiBase := strings.TrimSpace(req.APIBase)
	if cellID != "" && cellHasForbiddenRef(rawTok, apiBase) {
		writeErr(w, http.StatusBadRequest, "${ENV_VAR} and cred: references are not allowed in virtual cells")
		return
	}
	if rawTok == "" && req.Index != nil && *req.Index >= 0 {
		if cellID != "" {
			rec, sc, ok := u.cellChannelForTest(w, r, cellID, *req.Index, "slack")
			if !ok {
				return
			}
			storedBase := strings.TrimSpace(sc.Config.APIBase)
			if apiBase != "" && apiBase != storedBase {
				writeErr(w, 400, "re-enter the secret when changing endpoint")
				return
			}
			rawTok = strings.TrimSpace(u.cellChannelSecret(r.Context(), cellID, rec.ID, "token"))
			if apiBase == "" {
				apiBase = storedBase
			}
		} else {
			ch, ok := u.channelsReady(w)
			if !ok {
				return
			}
			storedTok, storedBase, err := ch.RawSlackCredentials(*req.Index)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			rawTok = strings.TrimSpace(storedTok)
			if strings.TrimSpace(req.Token) == "" && apiBase != "" && apiBase != expandChannelField(storedBase) {
				writeErr(w, 400, "re-enter the secret when changing endpoint")
				return
			}
			if apiBase == "" {
				apiBase = expandChannelField(storedBase)
			}
		}
	}
	if rawTok == "" {
		writeErr(w, http.StatusBadRequest, "enter a Slack bot token first")
		return
	}
	apiBase = strings.TrimSpace(apiBase)
	tok := rawTok
	if cellID == "" && strings.TrimSpace(req.Token) == "" && u.deps.ResolveSecret != nil {
		resolved, ok := u.deps.ResolveSecret(r.Context(), rawTok)
		if !ok || strings.TrimSpace(resolved) == "" {
			writeErr(w, http.StatusBadRequest, "bot token credential could not be resolved")
			return
		}
		tok = strings.TrimSpace(resolved)
	}
	client := u.channelTestClient()
	if cellID != "" {
		client = u.channelTestClientForCell(r.Context(), cellID)
	}
	info, err := slack.TestCredentials(r.Context(), tok, apiBase, client)
	if err != nil {
		if cellID != "" {
			err = netguard.SanitizeError(err)
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "bot": info})
}

func (u *UI) resolveOneBotTestInput(w http.ResponseWriter, r *http.Request, cellID, wantType string) (apiBase, token string, ok bool) {
	var req struct {
		Index   *int   `json:"index,omitempty"`
		APIBase string `json:"api_base,omitempty"`
		Token   string `json:"token,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return "", "", false
	}
	apiBase = strings.TrimSpace(req.APIBase)
	rawTok := req.Token
	if cellID != "" && cellHasForbiddenRef(apiBase, rawTok) {
		writeErr(w, http.StatusBadRequest, "${ENV_VAR} and cred: references are not allowed in virtual cells")
		return "", "", false
	}
	if (apiBase == "" || rawTok == "") && req.Index != nil && *req.Index >= 0 {
		if cellID != "" {
			rec, sc, ready := u.cellChannelForTest(w, r, cellID, *req.Index, wantType)
			if !ready {
				return "", "", false
			}
			storedBase := strings.TrimSpace(sc.Config.APIBase)
			if strings.TrimSpace(req.Token) == "" && apiBase != "" && apiBase != storedBase {
				writeErr(w, 400, "re-enter the secret when changing endpoint")
				return "", "", false
			}
			if apiBase == "" {
				apiBase = storedBase
			}
			if rawTok == "" {
				rawTok = u.cellChannelSecret(r.Context(), cellID, rec.ID, "token")
			}
		} else {
			ch, ready := u.channelsReady(w)
			if !ready {
				return "", "", false
			}
			storedBase, storedTok, _, err := ch.RawOneBotCredentials(*req.Index)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return "", "", false
			}
			if strings.TrimSpace(req.Token) == "" && apiBase != "" && apiBase != expandChannelField(storedBase) {
				writeErr(w, 400, "re-enter the secret when changing endpoint")
				return "", "", false
			}
			if apiBase == "" {
				apiBase = expandChannelField(storedBase)
			}
			if rawTok == "" {
				rawTok = storedTok
			}
		}
	}
	if apiBase == "" {
		writeErr(w, http.StatusBadRequest, "enter an endpoint URL (api_base) first")
		return "", "", false
	}
	token = rawTok
	if cellID == "" && token != "" && strings.TrimSpace(req.Token) == "" && u.deps.ResolveSecret != nil {
		resolved, rok := u.deps.ResolveSecret(r.Context(), token)
		if !rok || resolved == "" {
			writeErr(w, http.StatusBadRequest, "access token credential could not be resolved")
			return "", "", false
		}
		token = resolved
	}
	return apiBase, token, true
}

// handleStudioOneBot11Test verifies a OneBot 11 HTTP or WebSocket endpoint via get_login_info.
func (u *UI) handleStudioOneBot11Test(w http.ResponseWriter, r *http.Request) {
	cellID := cellIDFromReq(r)
	if cellID != "" {
		if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
			return
		}
	}
	apiBase, token, ok := u.resolveOneBotTestInput(w, r, cellID, "onebot11")
	if !ok {
		return
	}
	client := u.channelTestClient()
	if cellID != "" {
		client = u.channelTestClientForCell(r.Context(), cellID)
	}
	info, err := onebot.TestV11Credentials(r.Context(), apiBase, token, client)
	if err != nil {
		if cellID != "" {
			err = netguard.SanitizeError(err)
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "bot": info})
}

// handleStudioOneBot12Test verifies a OneBot 12 HTTP or WebSocket endpoint via get_version.
func (u *UI) handleStudioOneBot12Test(w http.ResponseWriter, r *http.Request) {
	cellID := cellIDFromReq(r)
	if cellID != "" {
		if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
			return
		}
	}
	apiBase, token, ok := u.resolveOneBotTestInput(w, r, cellID, "onebot12")
	if !ok {
		return
	}
	client := u.channelTestClient()
	if cellID != "" {
		client = u.channelTestClientForCell(r.Context(), cellID)
	}
	info, err := onebot.TestV12Credentials(r.Context(), apiBase, token, client)
	if err != nil {
		if cellID != "" {
			err = netguard.SanitizeError(err)
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "bot": info})
}

func scrubEmailSecret(err error, secrets ...string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	for _, sec := range secrets {
		if sec != "" {
			msg = strings.ReplaceAll(msg, sec, "[redacted]")
		}
	}
	return msg
}

// handleStudioEmailTest verifies IMAP login/mailbox select and SMTP
// authentication without altering mailbox flags or echoing stored secrets.
func (u *UI) handleStudioEmailTest(w http.ResponseWriter, r *http.Request) {
	cellID := cellIDFromReq(r)
	if cellID != "" {
		if _, ok := u.requireActiveCell(w, r.Context(), cellID); !ok {
			return
		}
	}
	var req struct {
		Index             *int   `json:"index,omitempty"`
		IMAPHost          string `json:"imap_host,omitempty"`
		IMAPPort          int    `json:"imap_port,omitempty"`
		SMTPHost          string `json:"smtp_host,omitempty"`
		SMTPPort          int    `json:"smtp_port,omitempty"`
		Username          string `json:"username,omitempty"`
		Password          string `json:"password,omitempty"`
		SMTPUsername      string `json:"smtp_username,omitempty"`
		SMTPPassword      string `json:"smtp_password,omitempty"`
		ClearSMTPPassword bool   `json:"clear_smtp_password,omitempty"`
		Mailbox           string `json:"mailbox,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	imapHost := strings.TrimSpace(req.IMAPHost)
	imapPort := req.IMAPPort
	smtpHost := strings.TrimSpace(req.SMTPHost)
	smtpPort := req.SMTPPort
	username := strings.TrimSpace(req.Username)
	rawPass := strings.TrimSpace(req.Password)
	smtpUser := strings.TrimSpace(req.SMTPUsername)
	rawSMTPPass := strings.TrimSpace(req.SMTPPassword)
	mailbox := strings.TrimSpace(req.Mailbox)

	if cellID != "" && cellHasForbiddenRef(imapHost, smtpHost, username, rawPass, smtpUser, rawSMTPPass, mailbox) {
		writeErr(w, http.StatusBadRequest, "${ENV_VAR} and cred: references are not allowed in virtual cells")
		return
	}

	if req.Index != nil && *req.Index >= 0 {
		if cellID != "" {
			rec, sc, ok := u.cellChannelForTest(w, r, cellID, *req.Index, "email")
			if !ok {
				return
			}
			storedIMAPHost := strings.TrimSpace(sc.Config.IMAPHost)
			storedSMTPHost := strings.TrimSpace(sc.Config.SMTPHost)
			if (rawPass == "" || rawSMTPPass == "") &&
				((imapHost != "" && imapHost != storedIMAPHost) ||
					(smtpHost != "" && smtpHost != storedSMTPHost) ||
					(imapPort > 0 && imapPort != sc.Config.IMAPPort) ||
					(smtpPort > 0 && smtpPort != sc.Config.SMTPPort)) {
				writeErr(w, 400, "re-enter passwords when changing mail endpoints")
				return
			}
			if imapHost == "" {
				imapHost = storedIMAPHost
			}
			if imapPort <= 0 {
				imapPort = sc.Config.IMAPPort
			}
			if smtpHost == "" {
				smtpHost = storedSMTPHost
			}
			if smtpPort <= 0 {
				smtpPort = sc.Config.SMTPPort
			}
			if username == "" {
				username = strings.TrimSpace(sc.Config.Username)
			}
			if rawPass == "" {
				rawPass = strings.TrimSpace(u.cellChannelSecret(r.Context(), cellID, rec.ID, "password"))
			}
			if smtpUser == "" {
				smtpUser = strings.TrimSpace(sc.Config.SMTPUsername)
			}
			if rawSMTPPass == "" && !req.ClearSMTPPassword {
				rawSMTPPass = strings.TrimSpace(u.cellChannelSecret(r.Context(), cellID, rec.ID, "smtp_password"))
			}
			if mailbox == "" {
				mailbox = strings.TrimSpace(sc.Config.Mailbox)
			}
		} else {
			ch, ok := u.channelsReady(w)
			if !ok {
				return
			}
			stored, err := ch.RawEmailCredentials(*req.Index)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if (rawPass == "" || rawSMTPPass == "") && ((imapHost != "" && imapHost != expandChannelField(stored.IMAPHost)) || (smtpHost != "" && smtpHost != expandChannelField(stored.SMTPHost)) || (imapPort > 0 && imapPort != stored.IMAPPort) || (smtpPort > 0 && smtpPort != stored.SMTPPort)) {
				writeErr(w, 400, "re-enter passwords when changing mail endpoints")
				return
			}
			if imapHost == "" {
				imapHost = expandChannelField(stored.IMAPHost)
			}
			if imapPort <= 0 {
				imapPort = stored.IMAPPort
			}
			if smtpHost == "" {
				smtpHost = expandChannelField(stored.SMTPHost)
			}
			if smtpPort <= 0 {
				smtpPort = stored.SMTPPort
			}
			if username == "" {
				username = expandChannelField(stored.Username)
			}
			if rawPass == "" {
				rawPass = strings.TrimSpace(stored.Password)
			}
			if smtpUser == "" {
				smtpUser = expandChannelField(stored.SMTPUsername)
			}
			if rawSMTPPass == "" && !req.ClearSMTPPassword {
				rawSMTPPass = strings.TrimSpace(stored.SMTPPassword)
			}
			if mailbox == "" {
				mailbox = expandChannelField(stored.Mailbox)
			}
		}
	}

	if imapHost == "" {
		writeErr(w, http.StatusBadRequest, "enter an IMAP host first")
		return
	}
	if smtpHost == "" {
		writeErr(w, http.StatusBadRequest, "enter an SMTP host first")
		return
	}
	if username == "" {
		writeErr(w, http.StatusBadRequest, "enter a mailbox username first")
		return
	}
	smtpUser = strings.TrimSpace(smtpUser)
	mailbox = strings.TrimSpace(mailbox)
	if rawPass == "" {
		writeErr(w, http.StatusBadRequest, "enter an IMAP password first")
		return
	}

	password := rawPass
	if cellID == "" && strings.TrimSpace(req.Password) == "" && u.deps.ResolveSecret != nil {
		resolved, ok := u.deps.ResolveSecret(r.Context(), rawPass)
		if !ok || strings.TrimSpace(resolved) == "" {
			writeErr(w, http.StatusBadRequest, "email password credential could not be resolved")
			return
		}
		password = strings.TrimSpace(resolved)
	}
	smtpPassword := rawSMTPPass
	if cellID == "" && req.SMTPPassword == "" && rawSMTPPass != "" && u.deps.ResolveSecret != nil {
		resolved, ok := u.deps.ResolveSecret(r.Context(), rawSMTPPass)
		if !ok || strings.TrimSpace(resolved) == "" {
			writeErr(w, http.StatusBadRequest, "SMTP password credential could not be resolved")
			return
		}
		smtpPassword = strings.TrimSpace(resolved)
	}

	netPol := u.deps.NetPolicy
	if cellID != "" {
		netPol = u.cellNetPolicy(r.Context(), cellID)
	}
	info, err := testEmailConnection(r.Context(), email.TestOptions{
		IMAPHost:     imapHost,
		IMAPPort:     imapPort,
		SMTPHost:     smtpHost,
		SMTPPort:     smtpPort,
		Username:     username,
		Password:     password,
		SMTPUsername: smtpUser,
		SMTPPassword: smtpPassword,
		Mailbox:      mailbox,
		NetPolicy:    &netPol,
	})
	if err != nil {
		if cellID != "" {
			err = netguard.SanitizeError(err)
		}
		writeErr(w, http.StatusBadRequest, scrubEmailSecret(err, password, smtpPassword, rawPass, rawSMTPPass))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"email": info,
	})
}
