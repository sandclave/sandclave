package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/drivers/discord"
	"github.com/sandclave/sandclave/internal/drivers/email"
	"github.com/sandclave/sandclave/internal/drivers/qqbot"
	"github.com/sandclave/sandclave/internal/drivers/slack"
	"github.com/sandclave/sandclave/internal/drivers/telegram"
)

func channelAPIFixture(t *testing.T) (*UI, string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("system.yaml", `
version: "1"
models:
  default: { provider: openai, model: gpt-4o-mini, base_url: http://127.0.0.1:11434/v1 }
gateway:
  listen: ":0"
runtime:
  studio: { enabled: true }
`)
	write("profiles/base.yaml", "name: base\nloop: ./base.ts\n")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, err := config.LoadDir(dir, log)
	if err != nil {
		t.Fatal(err)
	}
	ch := studio.NewChannels(cfg, dir, "", func() []string { return []string{"base"} }, log)
	ui := New(Deps{ConfigDir: dir, Cfg: cfg, Channels: ch})
	ui.channelTestHTTP = &http.Client{Timeout: 10 * time.Second}
	return ui, dir
}

type channelListResponse struct {
	studio.ChannelList
	RestartRequired bool `json:"restart_required"`
}

func decodeChannels(t *testing.T, body []byte) channelListResponse {
	t.Helper()
	var out channelListResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode: %v\n%s", err, body)
	}
	return out
}

func TestStudioChannelsAPI(t *testing.T) {
	ui, dir := channelAPIFixture(t)

	rec := do(t, ui.API(), http.MethodGet, "/admin/api/studio/channels", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET: %d %s", rec.Code, rec.Body.String())
	}
	list := decodeChannels(t, rec.Body.Bytes())
	if !list.Editable || list.Mode != "configdir" || len(list.Channels) != 0 {
		t.Fatalf("initial list = %+v", list)
	}

	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels", map[string]any{
		"channel": map[string]any{
			"name": "wh", "type": "webhook", "agent": "base", "path": "/hook/",
			"token": "super-secret",
		},
		"mtime": list.MTime,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "super-secret") {
		t.Fatalf("API leaked the inline token: %s", rec.Body.String())
	}
	list = decodeChannels(t, rec.Body.Bytes())
	if len(list.Channels) != 1 || !list.Channels[0].HasToken || !list.RestartRequired {
		t.Fatalf("created list = %+v", list)
	}
	if list.Channels[0].Live {
		t.Fatal("a newly persisted channel must not be marked live")
	}

	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/validate", map[string]any{
		"index": -1,
		"channel": map[string]any{
			"name": "bad", "type": "webhook", "agent": "missing",
		},
	})
	var verr struct {
		OK     bool     `json:"ok"`
		Errors []string `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &verr); err != nil {
		t.Fatal(err)
	}
	if verr.OK || len(verr.Errors) == 0 {
		t.Fatalf("unknown agent accepted: %s", rec.Body.String())
	}

	rec = do(t, ui.API(), http.MethodPut, "/admin/api/studio/channels/0", map[string]any{
		"channel": map[string]any{
			"name": "wh", "type": "webhook", "agent": "base", "path": "/hook2/",
		},
		"mtime": list.MTime,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update: %d %s", rec.Code, rec.Body.String())
	}
	list = decodeChannels(t, rec.Body.Bytes())
	if len(list.Channels) != 1 || list.Channels[0].Path != "/hook2/" {
		t.Fatalf("updated list = %+v", list)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "channels.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "super-secret") {
		t.Fatalf("blank secret field did not preserve the stored token:\n%s", raw)
	}
	if !strings.Contains(string(raw), "/hook2/") {
		t.Fatalf("update not persisted:\n%s", raw)
	}

	rec = do(t, ui.API(), http.MethodDelete, "/admin/api/studio/channels/0?mtime="+strconv.FormatInt(list.MTime, 10), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	list = decodeChannels(t, rec.Body.Bytes())
	if len(list.Channels) != 0 {
		t.Fatalf("after delete = %+v", list.Channels)
	}
}

func TestStudioTelegramTestEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/botsecret-tok-xyz/getMe":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true,
				"result": map[string]any{
					"id":                          9901,
					"is_bot":                      true,
					"first_name":                  "Group Helper",
					"username":                    "group_helper_bot",
					"can_join_groups":             true,
					"can_read_all_group_messages": false,
				},
			})
		case "/botbad-secret-tok/getMe":
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "description": "Unauthorized: bad-secret-tok"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ui, _ := channelAPIFixture(t)
	ui.deps.ResolveSecret = func(_ context.Context, raw string) (string, bool) {
		if raw == "credential:tg" {
			return "secret-tok-xyz", true
		}
		return raw, true
	}

	// Save one telegram channel referencing credential:tg.
	rec := do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels", map[string]any{
		"channel": map[string]any{
			"name": "tg-group", "type": "telegram", "agent": "base", "mode": "polling",
			"token": "credential:tg",
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("save telegram channel: %d %s", rec.Code, rec.Body.String())
	}

	// 1. Test using inline credential ref.
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/telegram/test", map[string]any{
		"token":    "secret-tok-xyz",
		"api_base": srv.URL,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("inline test: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK  bool             `json:"ok"`
		Bot telegram.BotInfo `json:"bot"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Bot.Username != "group_helper_bot" || !resp.Bot.PrivacyModeEnabled || resp.Bot.BotID != 9901 {
		t.Fatalf("unexpected bot info: %+v", resp)
	}

	// 2. Test using stored channel index (blank token resolved via ResolveSecret) without leaking token.
	idx := 0
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/telegram/test", map[string]any{
		"index":    idx,
		"api_base": srv.URL,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected rejection of stored secret with changed endpoint: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "secret-tok-xyz") {
		t.Fatalf("response leaked resolved token: %s", rec.Body.String())
	}

	// 3. Invalid token scrubs secret from error text.
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/telegram/test", map[string]any{
		"token":    "bad-secret-tok",
		"api_base": srv.URL,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad token, got %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "bad-secret-tok") {
		t.Fatalf("error leaked token: %s", rec.Body.String())
	}
}

func TestStudioQQTestEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app/getAppAccessToken":
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in["appId"] == "102999" && in["clientSecret"] == "qq-secret-xyz" {
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "qq-tok-1", "expires_in": "7200"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 100016, "message": "invalid secret " + in["clientSecret"]})
		case "/gateway/bot":
			_ = json.NewEncoder(w).Encode(map[string]any{"url": "wss://api.bot.qq.com/websocket", "shards": 1})
		case "/users/@me":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "qq-bot-1", "username": "QQGroupStarter"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ui, _ := channelAPIFixture(t)
	ui.deps.ResolveSecret = func(_ context.Context, raw string) (string, bool) {
		if raw == "credential:qq" {
			return "qq-secret-xyz", true
		}
		return raw, true
	}

	rec := do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels", map[string]any{
		"channel": map[string]any{
			"name": "qq-group", "type": "qq", "agent": "base", "mode": "websocket",
			"app_id": "102999", "secret": "credential:qq", "scenes": []string{"group", "c2c"},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("save qq channel: %d %s", rec.Code, rec.Body.String())
	}

	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/qq/test", map[string]any{
		"app_id":   "102999",
		"secret":   "qq-secret-xyz",
		"api_base": srv.URL,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("inline qq test: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK  bool          `json:"ok"`
		Bot qqbot.BotInfo `json:"bot"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Bot.Username != "QQGroupStarter" || resp.Bot.Shards != 1 {
		t.Fatalf("unexpected qq bot info: %+v", resp)
	}

	idx := 0
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/qq/test", map[string]any{
		"index":    idx,
		"api_base": srv.URL,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected rejection of qq stored secret with changed endpoint: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "qq-secret-xyz") {
		t.Fatalf("response leaked resolved qq secret: %s", rec.Body.String())
	}

	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/qq/test", map[string]any{
		"app_id":   "102999",
		"secret":   "bad-qq-secret",
		"api_base": srv.URL,
	})
	if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "bad-qq-secret") {
		t.Fatalf("expected 400 scrubbed error, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestStudioEmailTestEndpoint(t *testing.T) {
	orig := testEmailConnection
	t.Cleanup(func() { testEmailConnection = orig })

	testEmailConnection = func(_ context.Context, opts email.TestOptions) (email.ConnectionInfo, error) {
		if opts.Password == "bad-email-secret" {
			return email.ConnectionInfo{}, errors.New("login failed with bad-email-secret")
		}
		if opts.IMAPHost != "imap.example.com" || opts.SMTPHost != "smtp.example.com" || opts.Username != "bot@example.com" || opts.Password != "real-imap-pw" {
			return email.ConnectionInfo{}, errors.New("unexpected options passed to TestConnection")
		}
		return email.ConnectionInfo{
			IMAPHost:    opts.IMAPHost,
			IMAPPort:    993,
			SMTPHost:    opts.SMTPHost,
			SMTPPort:    465,
			Username:    opts.Username,
			Mailbox:     opts.Mailbox,
			Messages:    12,
			IDLESupport: true,
			IMAPOK:      true,
			SMTPOK:      true,
		}, nil
	}

	ui, _ := channelAPIFixture(t)
	ui.deps.ResolveSecret = func(_ context.Context, raw string) (string, bool) {
		switch raw {
		case "credential:mail-pw":
			return "real-imap-pw", true
		case "credential:smtp-pw":
			return "real-smtp-pw", true
		case "credential:missing":
			return "", false
		default:
			return raw, true
		}
	}

	rec := do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels", map[string]any{
		"channel": map[string]any{
			"name": "support-mail", "type": "email", "agent": "base", "mode": "idle",
			"imap_host": "imap.example.com", "imap_port": 993,
			"smtp_host": "smtp.example.com", "smtp_port": 465,
			"username": "bot@example.com", "password": "credential:mail-pw",
			"smtp_password": "credential:smtp-pw",
			"mailbox":       "INBOX", "allow_domains": []string{"example.com"},
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("save email channel: %d %s", rec.Code, rec.Body.String())
	}

	// Inline test with direct secrets.
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/email/test", map[string]any{
		"imap_host": "imap.example.com",
		"smtp_host": "smtp.example.com",
		"username":  "bot@example.com",
		"password":  "real-imap-pw",
		"mailbox":   "INBOX",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("inline email test: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK    bool                 `json:"ok"`
		Email email.ConnectionInfo `json:"email"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || !resp.Email.IMAPOK || !resp.Email.SMTPOK || !resp.Email.IDLESupport || resp.Email.Messages != 12 {
		t.Fatalf("unexpected email test info: %+v", resp)
	}

	// Saved-index test falls back to persisted secrets/refs without echoing them.
	idx := 0
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/email/test", map[string]any{
		"index": idx,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("saved index email test: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "real-imap-pw") || strings.Contains(rec.Body.String(), "real-smtp-pw") {
		t.Fatalf("response leaked resolved secrets: %s", rec.Body.String())
	}

	// Missing required fields -> 400.
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/email/test", map[string]any{
		"smtp_host": "smtp.example.com",
		"username":  "bot@example.com",
		"password":  "real-imap-pw",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing imap_host, got %d %s", rec.Code, rec.Body.String())
	}

	// Unresolvable credential ref -> 400.
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/email/test", map[string]any{
		"imap_host": "imap.example.com",
		"smtp_host": "smtp.example.com",
		"username":  "bot@example.com",
		"password":  "credential:missing",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unresolved credential, got %d %s", rec.Code, rec.Body.String())
	}

	// Secret scrubbed from error output.
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/email/test", map[string]any{
		"imap_host": "imap.example.com",
		"smtp_host": "smtp.example.com",
		"username":  "bot@example.com",
		"password":  "bad-email-secret",
	})
	if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "bad-email-secret") {
		t.Fatalf("expected 400 scrubbed error, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestStudioFeishuTestEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-apis/auth/v3/tenant_access_token/internal":
			var body struct {
				AppID     string `json:"app_id"`
				AppSecret string `json:"app_secret"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.AppID != "cli_fs" || body.AppSecret != "real-feishu-sec" {
				_, _ = w.Write([]byte(`{"code":10003,"msg":"bad secret ` + body.AppSecret + `"}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"tenant_access_token":"t-fs-ok","expire":7200}`))
		case "/open-apis/bot/v3/info":
			_, _ = w.Write([]byte(`{"code":0,"bot":{"open_id":"ou_fs_bot","app_name":"Feishu Helper"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ui, _ := channelAPIFixture(t)
	ui.deps.ResolveSecret = func(_ context.Context, raw string) (string, bool) {
		if raw == "credential:feishu-sec" {
			return "real-feishu-sec", true
		}
		if raw == "credential:missing" {
			return "", false
		}
		return raw, true
	}

	rec := do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels", map[string]any{
		"channel": map[string]any{
			"name": "lark-main", "type": "feishu", "agent": "base",
			"app_id": "cli_fs", "secret": "credential:feishu-sec", "api_base": srv.URL,
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create feishu channel: %d %s", rec.Code, rec.Body.String())
	}

	idx := 0
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/feishu/test", map[string]any{"index": idx})
	if rec.Code != http.StatusOK {
		t.Fatalf("saved index feishu test: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Feishu Helper") || strings.Contains(rec.Body.String(), "real-feishu-sec") {
		t.Fatalf("unexpected feishu test body: %s", rec.Body.String())
	}

	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/feishu/test", map[string]any{
		"app_id": "cli_fs", "secret": "bad-fs-secret", "api_base": srv.URL,
	})
	if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "bad-fs-secret") {
		t.Fatalf("expected 400 scrubbed error, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestStudioDiscordAndSlackTestEndpoints(t *testing.T) {
	dcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/users/@me" && r.Header.Get("Authorization") == "Bot dc-real-tok" {
			_, _ = w.Write([]byte(`{"id":"dc_1","username":"DiscordHelper"}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"unauthorized"}`))
	}))
	defer dcSrv.Close()

	slSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth.test" && r.Header.Get("Authorization") == "Bearer xoxb-real-tok" {
			_, _ = w.Write([]byte(`{"ok":true,"team":"Acme","team_id":"T1","user":"SlackHelper","user_id":"U1"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_auth ` + r.Header.Get("Authorization") + `"}`))
	}))
	defer slSrv.Close()

	ui, _ := channelAPIFixture(t)
	ui.deps.ResolveSecret = func(_ context.Context, raw string) (string, bool) {
		switch raw {
		case "credential:dc-tok":
			return "dc-real-tok", true
		case "credential:sl-tok":
			return "xoxb-real-tok", true
		case "credential:sl-app":
			return "xapp-real-tok", true
		default:
			return raw, true
		}
	}

	// Create both channels.
	rec := do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels", map[string]any{
		"channel": map[string]any{
			"name": "dc-main", "type": "discord", "agent": "base",
			"token": "credential:dc-tok", "api_base": dcSrv.URL,
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create discord: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels", map[string]any{
		"channel": map[string]any{
			"name": "sl-main", "type": "slack", "agent": "base",
			"token": "credential:sl-tok", "app_token": "credential:sl-app", "api_base": slSrv.URL,
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create slack: %d %s", rec.Code, rec.Body.String())
	}

	idx0, idx1 := 0, 1
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/discord/test", map[string]any{"index": idx0})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "DiscordHelper") || strings.Contains(rec.Body.String(), "dc-real-tok") {
		t.Fatalf("discord saved test: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/slack/test", map[string]any{"index": idx1})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SlackHelper") || strings.Contains(rec.Body.String(), "xoxb-real-tok") {
		t.Fatalf("slack saved test: %d %s", rec.Code, rec.Body.String())
	}

	// Scrubbing check.
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/slack/test", map[string]any{
		"token": "xoxb-bad-secret", "api_base": slSrv.URL,
	})
	if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "xoxb-bad-secret") {
		t.Fatalf("slack scrub failed: %d %s", rec.Code, rec.Body.String())
	}
	// Verify unused driver imports work cleanly.
	_ = discord.DefaultAPIBase
	_ = slack.DefaultAPIBase
}

func TestStudioOneBotChannelTestEndpoints(t *testing.T) {
	ob11Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ob11-real-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/get_login_info" {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "retcode": 0, "data": map[string]any{"user_id": 1001, "nickname": "OB11Bot"}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "retcode": 0, "data": map[string]any{"app_name": "NapCat"}})
	}))
	defer ob11Srv.Close()

	ob12Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ob12-real-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var body struct {
			Action string `json:"action"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Action == "get_version" {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "retcode": 0, "data": map[string]any{"impl": "go-ob12", "version": "1.0.0", "onebot_version": "12"}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "retcode": 0, "data": map[string]any{"good": true}})
	}))
	defer ob12Srv.Close()

	ui, _ := channelAPIFixture(t)
	ui.deps.ResolveSecret = func(_ context.Context, raw string) (string, bool) {
		switch raw {
		case "credential:ob11":
			return "ob11-real-tok", true
		case "credential:ob12":
			return "ob12-real-tok", true
		default:
			return raw, true
		}
	}

	rec := do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels", map[string]any{
		"channel": map[string]any{
			"name": "ob11-main", "type": "onebot11", "agent": "base",
			"mode": "ws", "api_base": ob11Srv.URL, "token": "credential:ob11",
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create onebot11: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels", map[string]any{
		"channel": map[string]any{
			"name": "ob12-main", "type": "onebot12", "agent": "base",
			"mode": "ws", "api_base": ob12Srv.URL, "token": "credential:ob12",
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("create onebot12: %d %s", rec.Code, rec.Body.String())
	}

	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/onebot11/test", map[string]any{"index": 0})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "OB11Bot") || strings.Contains(rec.Body.String(), "ob11-real-tok") {
		t.Fatalf("onebot11 saved test: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/onebot12/test", map[string]any{"index": 1})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "go-ob12") || strings.Contains(rec.Body.String(), "ob12-real-tok") {
		t.Fatalf("onebot12 saved test: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/onebot12/test", map[string]any{
		"api_base": ob12Srv.URL, "token": "bad-ob12-secret",
	})
	if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "bad-ob12-secret") {
		t.Fatalf("onebot12 scrub failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestStudioChannelsDeleteNonLiveKeepsRestartRequired(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sandclave.yaml")
	const initialYAML = `version: "2"
models:
  default:
    provider: openai
    model: gpt-4o-mini
    api_key: sk-test
gateway:
  listen: "127.0.0.1:8080"
  channels:
    - name: hook
      type: webhook
      agent: bot
      path: /hooks/bot/
agents:
  bot:
    loop: ./loop.ts
`
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ch := studio.NewChannels(cfg, "", cfgPath, func() []string { return []string{"bot"} }, log)
	ui := New(Deps{ConfigPath: cfgPath, Cfg: cfg, Channels: ch})
	ui.channelTestHTTP = &http.Client{Timeout: 10 * time.Second}

	rec := do(t, ui.API(), http.MethodDelete, "/admin/api/studio/channels/0?mtime=0", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete webhook channel: %d %s", rec.Code, rec.Body.String())
	}
	var delResp channelResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &delResp); err != nil {
		t.Fatalf("decode delete: %v", err)
	}
	if !delResp.RestartRequired {
		t.Fatalf("expected restart_required=true after deleting webhook channel")
	}

	// Subsequent GET /admin/api/studio/channels must still report restart_required=true.
	rec = do(t, ui.API(), http.MethodGet, "/admin/api/studio/channels", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get channels: %d %s", rec.Code, rec.Body.String())
	}
	var getResp channelResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &getResp); err != nil {
		t.Fatalf("decode get: %v", err)
	}
	if !getResp.RestartRequired {
		t.Fatalf("expected GET /admin/api/studio/channels to preserve restart_required=true after non-live delete")
	}
}

func TestStudioQQEnvPlaceholderLiveAndTestEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app/getAppAccessToken":
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in["appId"] == "102999" && in["clientSecret"] == "qq-secret-xyz" {
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "qq-tok-1", "expires_in": "7200"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 100016, "message": "invalid appId " + in["appId"]})
		case "/gateway/bot":
			_ = json.NewEncoder(w).Encode(map[string]any{"url": "wss://api.bot.qq.com/websocket", "shards": 1})
		case "/users/@me":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "qq-bot-1", "username": "QQEnvBot"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	t.Setenv("QQ_APP_ID", "102999")
	t.Setenv("QQ_APP_SECRET", "qq-secret-xyz")
	t.Setenv("QQ_API_BASE", srv.URL)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sandclave.yaml")
	const initialYAML = `version: "2"
models:
  default:
    provider: openai
    model: gpt-4o-mini
    api_key: sk-test
gateway:
  channels:
    - name: qq
      type: qq
      agent: bot
      mode: websocket
      app_id: "${QQ_APP_ID}"
      secret: "${QQ_APP_SECRET}"
      api_base: "${QQ_API_BASE}"
      scenes: [c2c, group]
agents:
  bot:
    loop: ./loop.ts
`
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ch := studio.NewChannels(cfg, "", cfgPath, func() []string { return []string{"bot"} }, log)
	resolver := &config.Resolver{}
	ui := New(Deps{ConfigPath: cfgPath, Cfg: cfg, Channels: ch, ResolveSecret: resolver.Resolve})
	ui.channelTestHTTP = &http.Client{Timeout: 10 * time.Second}

	rec := do(t, ui.API(), http.MethodGet, "/admin/api/studio/channels", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET channels: %d %s", rec.Code, rec.Body.String())
	}
	list := decodeChannels(t, rec.Body.Bytes())
	if len(list.Channels) != 1 || !list.Channels[0].Live || list.RestartRequired {
		t.Fatalf("expected Live=true and RestartRequired=false for env-templated QQ channel, got %+v", list)
	}
	if list.Channels[0].AppID != "${QQ_APP_ID}" {
		t.Fatalf("expected raw AppID placeholder in view, got %q", list.Channels[0].AppID)
	}

	rec = do(t, ui.API(), http.MethodPost, "/admin/api/studio/channels/qq/test", map[string]any{
		"index": 0,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("QQ test with env placeholders failed: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "QQEnvBot") {
		t.Fatalf("expected QQEnvBot in response, got %s", rec.Body.String())
	}
}
