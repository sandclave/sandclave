package studio

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/sandclave/sandclave/internal/config"
)

// ErrChannelConflict means the channels file changed since the caller read it.
var ErrChannelConflict = errors.New("the channels file changed on disk since it was read; reload before saving")

// ChannelDraft is the editable shape of one channel. Secret fields are write
// only: an empty value keeps the stored one, and the Clear flags remove it.
type ChannelDraft struct {
	Name              string   `json:"name"`
	Type              string   `json:"type"`
	Agent             string   `json:"agent"`
	Agents            []string `json:"agents,omitempty"`
	Protocols         []string `json:"protocols,omitempty"`
	Mode              string   `json:"mode,omitempty"`
	Path              string   `json:"path,omitempty"`
	Token             string   `json:"token,omitempty"`
	Secret            string   `json:"secret,omitempty"`
	SecretToken       string   `json:"secret_token,omitempty"`
	ClearToken        bool     `json:"clear_token,omitempty"`
	ClearSecret       bool     `json:"clear_secret,omitempty"`
	ClearSecretTok    bool     `json:"clear_secret_token,omitempty"`
	Auth              string   `json:"auth,omitempty"`
	Keys              []string `json:"keys,omitempty"`
	ClearKeys         bool     `json:"clear_keys,omitempty"`
	MaxRequestBytes   int      `json:"max_request_bytes,omitempty"`
	ExposeReasoning   bool     `json:"expose_reasoning,omitempty"`
	Journal           string   `json:"journal,omitempty"`
	AllowUsers        []int64  `json:"allow_users,omitempty"`
	Timeout           string   `json:"timeout,omitempty"`
	Async             bool     `json:"async,omitempty"`
	AppID             string   `json:"app_id,omitempty"`
	CorpID            string   `json:"corp_id,omitempty"`
	AgentID           int64    `json:"agent_id,omitempty"`
	EncryptKey        string   `json:"encrypt_key,omitempty"`
	ClearEncryptKey   bool     `json:"clear_encrypt_key,omitempty"`
	AppToken          string   `json:"app_token,omitempty"`
	ClearAppToken     bool     `json:"clear_app_token,omitempty"`
	PublicKey         string   `json:"public_key,omitempty"`
	Scenes            []string `json:"scenes,omitempty"`
	APIBase           string   `json:"api_base,omitempty"`
	Markdown          bool     `json:"markdown,omitempty"`
	IMAPHost          string   `json:"imap_host,omitempty"`
	IMAPPort          int      `json:"imap_port,omitempty"`
	SMTPHost          string   `json:"smtp_host,omitempty"`
	SMTPPort          int      `json:"smtp_port,omitempty"`
	Username          string   `json:"username,omitempty"`
	Password          string   `json:"password,omitempty"`
	ClearPassword     bool     `json:"clear_password,omitempty"`
	SMTPUsername      string   `json:"smtp_username,omitempty"`
	SMTPPassword      string   `json:"smtp_password,omitempty"`
	ClearSMTPPassword bool     `json:"clear_smtp_password,omitempty"`
	FromAddress       string   `json:"from_address,omitempty"`
	Mailbox           string   `json:"mailbox,omitempty"`
	PollInterval      string   `json:"poll_interval,omitempty"`
	MarkSeen          *bool    `json:"mark_seen,omitempty"`
	AllowFrom         []string `json:"allow_from,omitempty"`
	AllowDomains      []string `json:"allow_domains,omitempty"`
	MediaAllow        []string `json:"media_allow,omitempty"`
	MediaMaxBytes     int      `json:"media_max_bytes,omitempty"`
}

// ChannelView is a channel as the editor sees it. Secrets are never included;
// Has* says whether one is stored, and *Ref carries an env/credential
// placeholder verbatim because it reveals nothing and is useful to audit.
type ChannelView struct {
	Index           int      `json:"index"`
	Name            string   `json:"name"`
	Type            string   `json:"type"`
	Agent           string   `json:"agent"`
	Agents          []string `json:"agents,omitempty"`
	Protocols       []string `json:"protocols,omitempty"`
	Mode            string   `json:"mode,omitempty"`
	Path            string   `json:"path,omitempty"`
	Timeout         string   `json:"timeout,omitempty"`
	Async           bool     `json:"async,omitempty"`
	AppID           string   `json:"app_id,omitempty"`
	CorpID          string   `json:"corp_id,omitempty"`
	AgentID         int64    `json:"agent_id,omitempty"`
	PublicKey       string   `json:"public_key,omitempty"`
	Scenes          []string `json:"scenes,omitempty"`
	APIBase         string   `json:"api_base,omitempty"`
	Markdown        bool     `json:"markdown,omitempty"`
	IMAPHost        string   `json:"imap_host,omitempty"`
	IMAPPort        int      `json:"imap_port,omitempty"`
	SMTPHost        string   `json:"smtp_host,omitempty"`
	SMTPPort        int      `json:"smtp_port,omitempty"`
	Username        string   `json:"username,omitempty"`
	SMTPUsername    string   `json:"smtp_username,omitempty"`
	FromAddress     string   `json:"from_address,omitempty"`
	Mailbox         string   `json:"mailbox,omitempty"`
	PollInterval    string   `json:"poll_interval,omitempty"`
	MarkSeen        *bool    `json:"mark_seen,omitempty"`
	AllowFrom       []string `json:"allow_from,omitempty"`
	AllowDomains    []string `json:"allow_domains,omitempty"`
	Auth            string   `json:"auth,omitempty"`
	MaxRequestBytes int      `json:"max_request_bytes,omitempty"`
	ExposeReasoning bool     `json:"expose_reasoning,omitempty"`
	Journal         string   `json:"journal,omitempty"`
	AllowUsers      []int64  `json:"allow_users,omitempty"`
	MediaAllow      []string `json:"media_allow,omitempty"`
	MediaMaxBytes   int      `json:"media_max_bytes,omitempty"`
	HasToken        bool     `json:"has_token"`
	HasSecret       bool     `json:"has_secret"`
	HasSecretTok    bool     `json:"has_secret_token"`
	HasEncryptKey   bool     `json:"has_encrypt_key"`
	HasAppToken     bool     `json:"has_app_token"`
	HasPassword     bool     `json:"has_password"`
	HasSMTPPassword bool     `json:"has_smtp_password"`
	HasKeys         bool     `json:"has_keys"`
	TokenRef        string   `json:"token_ref,omitempty"`
	SecretRef       string   `json:"secret_ref,omitempty"`
	SecretTokRef    string   `json:"secret_token_ref,omitempty"`
	EncryptKeyRef   string   `json:"encrypt_key_ref,omitempty"`
	AppTokenRef     string   `json:"app_token_ref,omitempty"`
	PasswordRef     string   `json:"password_ref,omitempty"`
	SMTPPasswordRef string   `json:"smtp_password_ref,omitempty"`
	KeyRefs         []string `json:"key_refs,omitempty"`
	Live            bool     `json:"live"`
	Source          string   `json:"source,omitempty"`
	BotID           int64    `json:"bot_id,omitempty"`
	BotUsername     string   `json:"bot_username,omitempty"`
}

// ChannelList is the list response: the current source and the channels in it.
type ChannelList struct {
	Mode     string        `json:"mode"` // configdir | file
	Path     string        `json:"path,omitempty"`
	Editable bool          `json:"editable"`
	MTime    int64         `json:"mtime,omitempty"`
	Channels []ChannelView `json:"channels"`
	Note     string        `json:"note"`
}

// ChannelHooks connects persisted Studio channel edits to runtime drivers
// that support hot reload (such as Telegram long polling).
type ChannelHooks struct {
	Apply  func(saved []config.Channel, changed *config.Channel, deletedName string) (bool, error)
	IsLive func(index int, ch config.Channel) (live bool, known bool)
}

// ChannelApplyResult reports whether a saved edit took effect without restart.
type ChannelApplyResult struct {
	Applied bool
	Note    string
}

// Channels persists the deployment's gateway channels. Channels bind at boot,
// so a save is durable but does not change the running listeners: the API
// reports restart_required, and the desktop app says so.
type Channels struct {
	mu             sync.Mutex
	cfg            *config.Config
	configDir      string
	configPath     string
	agentNames     func() []string
	log            *slog.Logger
	hooks          ChannelHooks
	pendingRestart bool
}

// PendingRestart reports whether a prior channel save/delete in this process
// could not be applied live and still requires a runtime restart.
func (c *Channels) PendingRestart() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pendingRestart
}

// SetHooks installs runtime hooks for live-reloading supported channels.
func (c *Channels) SetHooks(h ChannelHooks) {
	c.mu.Lock()
	c.hooks = h
	c.mu.Unlock()
}

// RawToken returns the persisted token and optional API base for one channel
// so an authenticated admin test endpoint can check a saved bot token without
// returning the secret to the client.
func (c *Channels) RawToken(index int) (token, apiBase string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, err := c.readRaw()
	if err != nil {
		return "", "", err
	}
	if index < 0 || index >= len(raw) {
		return "", "", fmt.Errorf("channel #%d does not exist", index+1)
	}
	return raw[index].Token, raw[index].APIBase, nil
}

// RawQQCredentials returns the persisted AppID, Secret, and optional APIBase
// for one QQ channel so an authenticated admin test endpoint can verify stored
// credentials without returning secrets to the client.
func (c *Channels) RawQQCredentials(index int) (appID, secret, apiBase string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, err := c.readRaw()
	if err != nil {
		return "", "", "", err
	}
	if index < 0 || index >= len(raw) {
		return "", "", "", fmt.Errorf("channel #%d does not exist", index+1)
	}
	return raw[index].AppID, raw[index].Secret, raw[index].APIBase, nil
}

// RawFeishuCredentials returns the persisted AppID, Secret, and optional
// APIBase for one Feishu/Lark channel so the admin test endpoint can verify
// stored credentials without returning secrets to the client.
func (c *Channels) RawFeishuCredentials(index int) (appID, secret, apiBase string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, err := c.readRaw()
	if err != nil {
		return "", "", "", err
	}
	if index < 0 || index >= len(raw) {
		return "", "", "", fmt.Errorf("channel #%d does not exist", index+1)
	}
	return raw[index].AppID, raw[index].Secret, raw[index].APIBase, nil
}

// RawDiscordCredentials returns the persisted Bot Token and optional APIBase
// for one Discord channel.
func (c *Channels) RawDiscordCredentials(index int) (token, apiBase string, err error) {
	return c.RawToken(index)
}

// RawSlackCredentials returns the persisted Bot Token and optional APIBase for
// one Slack channel.
func (c *Channels) RawSlackCredentials(index int) (token, apiBase string, err error) {
	return c.RawToken(index)
}

// RawOneBotCredentials returns the persisted APIBase, Token, and Secret for
// one OneBot v11 or v12 channel so the admin test endpoint can verify stored
// credentials without returning secrets to the client.
func (c *Channels) RawOneBotCredentials(index int) (apiBase, token, secret string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, err := c.readRaw()
	if err != nil {
		return "", "", "", err
	}
	if index < 0 || index >= len(raw) {
		return "", "", "", fmt.Errorf("channel #%d does not exist", index+1)
	}
	return raw[index].APIBase, raw[index].Token, raw[index].Secret, nil
}

// EmailCredentials carries the persisted non-public connection settings and
// secret references for one email channel so the admin test endpoint can test
// stored credentials without exposing secrets to the browser.
type EmailCredentials struct {
	IMAPHost     string
	IMAPPort     int
	SMTPHost     string
	SMTPPort     int
	Username     string
	Password     string
	SMTPUsername string
	SMTPPassword string
	Mailbox      string
}

// RawEmailCredentials returns the persisted email connection settings and
// secrets/refs for one channel so an authenticated admin test endpoint can
// verify stored credentials without returning secrets to the client.
func (c *Channels) RawEmailCredentials(index int) (EmailCredentials, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, err := c.readRaw()
	if err != nil {
		return EmailCredentials{}, err
	}
	if index < 0 || index >= len(raw) {
		return EmailCredentials{}, fmt.Errorf("channel #%d does not exist", index+1)
	}
	ch := raw[index]
	return EmailCredentials{
		IMAPHost:     ch.IMAPHost,
		IMAPPort:     ch.IMAPPort,
		SMTPHost:     ch.SMTPHost,
		SMTPPort:     ch.SMTPPort,
		Username:     ch.Username,
		Password:     ch.Password,
		SMTPUsername: ch.SMTPUsername,
		SMTPPassword: ch.SMTPPassword,
		Mailbox:      ch.Mailbox,
	}, nil
}

// NewChannels builds the store. agentNames should return the live agent names
// (not spawn templates), so a channel can target an agent created in Studio
// since boot; nil falls back to the boot config's agents.
func NewChannels(cfg *config.Config, configDir, configPath string, agentNames func() []string, log *slog.Logger) *Channels {
	if log == nil {
		log = slog.Default()
	}
	if abs, err := filepath.Abs(configDir); err == nil && configDir != "" {
		configDir = abs
	}
	if abs, err := filepath.Abs(configPath); err == nil && configPath != "" {
		configPath = abs
	}
	return &Channels{cfg: cfg, configDir: configDir, configPath: configPath, agentNames: agentNames, log: log}
}

// sourcePath returns the file the store edits, or "" when the instance has no
// editable config source.
func (c *Channels) sourcePath() string {
	if c.configDir != "" {
		return filepath.Join(c.configDir, "channels.yaml")
	}
	return c.configPath
}

// List reads the channels currently persisted in the source.
func (c *Channels) List() (ChannelList, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.listLocked()
}

func (c *Channels) listLocked() (ChannelList, error) {
	path := c.sourcePath()
	out := ChannelList{
		Mode:     "file",
		Path:     path,
		Editable: path != "",
		Note:     "Polling, WebSocket, Gateway, Socket, and Email channels hot-reload on save; HTTP webhook paths apply on restart.",
	}
	if c.configDir != "" {
		out.Mode = "configdir"
	}
	if path == "" {
		out.Editable = false
		return out, nil
	}
	raw, err := c.readRaw()
	if err != nil {
		return out, err
	}
	if st, err := os.Stat(path); err == nil {
		out.MTime = st.ModTime().UnixNano()
	}
	out.Channels = make([]ChannelView, 0, len(raw))
	for i, ch := range raw {
		out.Channels = append(out.Channels, c.view(i, ch))
	}
	return out, nil
}

func (c *Channels) view(i int, ch config.Channel) ChannelView {
	v := ChannelView{
		Index: i, Name: ch.Name, Type: ch.Type, Agent: ch.Agent, Agents: ch.Agents, Protocols: ch.ChatProtocols(),
		Mode: ch.Mode, Path: ch.Path, Timeout: ch.Timeout, Async: ch.Async,
		AppID: ch.AppID, CorpID: ch.CorpID, AgentID: ch.AgentID,
		PublicKey: ch.PublicKey, Scenes: ch.Scenes, APIBase: ch.APIBase, Markdown: ch.Markdown,
		IMAPHost: ch.IMAPHost, IMAPPort: ch.IMAPPort, SMTPHost: ch.SMTPHost, SMTPPort: ch.SMTPPort,
		Username: ch.Username, SMTPUsername: ch.SMTPUsername, FromAddress: ch.FromAddress,
		Mailbox: ch.Mailbox, PollInterval: ch.PollInterval,
		AllowFrom: ch.AllowFrom, AllowDomains: ch.AllowDomains,
		Auth: ch.Auth, MaxRequestBytes: ch.MaxRequestBytes, ExposeReasoning: ch.ExposeReasoning,
		Journal:    ch.Journal,
		AllowUsers: ch.AllowUsers, MediaAllow: ch.Media.Allow, MediaMaxBytes: ch.Media.MaxBytes,
		HasToken: ch.Token != "", HasSecret: ch.Secret != "", HasSecretTok: ch.SecretToken != "",
		HasEncryptKey: ch.EncryptKey != "", HasAppToken: ch.AppToken != "", HasPassword: ch.Password != "", HasSMTPPassword: ch.SMTPPassword != "",
		TokenRef: secretRef(ch.Token), SecretRef: secretRef(ch.Secret), SecretTokRef: secretRef(ch.SecretToken),
		EncryptKeyRef: secretRef(ch.EncryptKey), AppTokenRef: secretRef(ch.AppToken), PasswordRef: secretRef(ch.Password), SMTPPasswordRef: secretRef(ch.SMTPPassword),
	}
	if ch.Type == "email" {
		ms := ch.EmailMarkSeen()
		v.MarkSeen = &ms
	}
	for _, k := range ch.Keys {
		v.HasKeys = true
		if ref := secretRef(k); ref != "" {
			v.KeyRefs = append(v.KeyRefs, ref)
		}
	}
	v.Live = c.live(i, ch)
	return v
}

func expandChannelsEnv(list []config.Channel) []config.Channel {
	out := make([]config.Channel, len(list))
	for i, ch := range list {
		out[i] = config.ExpandChannelEnv(ch)
	}
	return out
}

// live reports whether the boot-time channel at this index still matches the
// persisted definition. Secrets cannot be compared (the boot config has them
// resolved), so a secret-only edit is covered by the list's restart note.
func (c *Channels) live(i int, raw config.Channel) bool {
	expanded := config.ExpandChannelEnv(raw)
	if c.hooks.IsLive != nil {
		if live, known := c.hooks.IsLive(i, expanded); known {
			return live
		}
	}
	if c.cfg == nil || i >= len(c.cfg.Gateway.Channels) {
		return false
	}
	l := c.cfg.Gateway.Channels[i]
	return l.Name == expanded.Name && l.Type == expanded.Type && l.Agent == expanded.Agent &&
		equalStrings(l.ChatProtocols(), expanded.ChatProtocols()) &&
		equalStrings(l.Agents, expanded.Agents) && l.Auth == expanded.Auth &&
		l.Journal == expanded.Journal && l.MaxRequestBytes == expanded.MaxRequestBytes &&
		l.ExposeReasoning == expanded.ExposeReasoning &&
		l.Mode == expanded.Mode && l.Path == expanded.Path && l.Timeout == expanded.Timeout &&
		l.Async == expanded.Async &&
		l.AppID == expanded.AppID && l.CorpID == expanded.CorpID && l.AgentID == expanded.AgentID &&
		equalStrings(l.Scenes, expanded.Scenes) && l.APIBase == expanded.APIBase && l.Markdown == expanded.Markdown &&
		l.PublicKey == expanded.PublicKey &&
		l.IMAPHost == expanded.IMAPHost && l.IMAPPort == expanded.IMAPPort &&
		l.SMTPHost == expanded.SMTPHost && l.SMTPPort == expanded.SMTPPort &&
		l.Username == expanded.Username && l.SMTPUsername == expanded.SMTPUsername &&
		l.FromAddress == expanded.FromAddress && l.Mailbox == expanded.Mailbox &&
		l.PollInterval == expanded.PollInterval && l.EmailMarkSeen() == expanded.EmailMarkSeen() &&
		equalStrings(l.AllowFrom, expanded.AllowFrom) && equalStrings(l.AllowDomains, expanded.AllowDomains) &&
		equalInts(l.AllowUsers, expanded.AllowUsers) &&
		equalStrings(l.Media.Allow, expanded.Media.Allow) && l.Media.MaxBytes == expanded.Media.MaxBytes
}

func equalInts(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// secretRef returns a raw value only when it is a reference, never an inline
// secret.
func secretRef(raw string) string {
	if strings.HasPrefix(raw, "cred:") {
		return raw
	}
	if strings.HasPrefix(raw, "${") && strings.HasSuffix(raw, "}") {
		return raw
	}
	return ""
}

// Validate checks one draft against the deployment without writing.
func (c *Channels) Validate(index int, d ChannelDraft) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, err := c.readRaw()
	if err != nil {
		return []string{err.Error()}
	}
	list, err := c.merged(raw, index, d)
	if err != nil {
		return []string{err.Error()}
	}
	if err := config.ValidateStudioChannels(c.validationConfig(), expandChannelsEnv(list)); err != nil {
		return []string{err.Error()}
	}
	return nil
}

// Save replaces (index >= 0) or appends (index < 0) a channel and persists the
// list. expectMTime guards against clobbering a hand edit.
func (c *Channels) Save(index int, d ChannelDraft, expectMTime int64) (ChannelList, error) {
	list, _, err := c.SaveLive(index, d, expectMTime)
	return list, err
}

// SaveLive validates, writes, and notifies runtime channel hooks when supported.
func (c *Channels) SaveLive(index int, d ChannelDraft, expectMTime int64) (ChannelList, ChannelApplyResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	path := c.sourcePath()
	if path == "" {
		return ChannelList{}, ChannelApplyResult{}, errors.New("this instance has no editable config file")
	}
	if expectMTime > 0 {
		if st, err := os.Stat(path); err == nil && st.ModTime().UnixNano() != expectMTime {
			return ChannelList{}, ChannelApplyResult{}, ErrChannelConflict
		} else if err != nil && !os.IsNotExist(err) {
			return ChannelList{}, ChannelApplyResult{}, err
		}
	}
	raw, err := c.readRaw()
	if err != nil {
		return ChannelList{}, ChannelApplyResult{}, err
	}
	list, err := c.merged(raw, index, d)
	if err != nil {
		return ChannelList{}, ChannelApplyResult{}, err
	}
	expandedList := expandChannelsEnv(list)
	if err := config.ValidateStudioChannels(c.validationConfig(), expandedList); err != nil {
		return ChannelList{}, ChannelApplyResult{}, err
	}
	if err := c.write(list); err != nil {
		return ChannelList{}, ChannelApplyResult{}, err
	}
	var outcome ChannelApplyResult
	if c.hooks.Apply != nil && len(expandedList) > 0 {
		pos := index
		if pos < 0 || pos >= len(expandedList) {
			pos = len(expandedList) - 1
		}
		changed := expandedList[pos]
		applied, applyErr := c.hooks.Apply(expandedList, &changed, "")
		if applyErr != nil {
			c.log.Warn("channel live apply failed", "channel", changed.Name, "err", applyErr)
			outcome.Note = "saved to config, but live activation failed: " + applyErr.Error()
		} else if applied {
			outcome.Applied = true
			outcome.Note = "saved and active now"
		}
	}
	if !outcome.Applied {
		c.pendingRestart = true
	}
	outList, err := c.listLocked()
	return outList, outcome, err
}

// Delete removes a channel by index and persists the remaining list.
func (c *Channels) Delete(index int, expectMTime int64) (ChannelList, error) {
	list, _, err := c.DeleteLive(index, expectMTime)
	return list, err
}

// DeleteLive removes a channel by index, persists the list, and stops live
// listeners for supported channels.
func (c *Channels) DeleteLive(index int, expectMTime int64) (ChannelList, ChannelApplyResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	path := c.sourcePath()
	if path == "" {
		return ChannelList{}, ChannelApplyResult{}, errors.New("this instance has no editable config file")
	}
	if expectMTime > 0 {
		if st, err := os.Stat(path); err == nil && st.ModTime().UnixNano() != expectMTime {
			return ChannelList{}, ChannelApplyResult{}, ErrChannelConflict
		} else if err != nil && !os.IsNotExist(err) {
			return ChannelList{}, ChannelApplyResult{}, err
		}
	}
	raw, err := c.readRaw()
	if err != nil {
		return ChannelList{}, ChannelApplyResult{}, err
	}
	if index < 0 || index >= len(raw) {
		return ChannelList{}, ChannelApplyResult{}, fmt.Errorf("channel #%d does not exist", index+1)
	}
	deletedCh := config.ExpandChannelEnv(raw[index])
	deletedName := deletedCh.Name
	if deletedName == "" {
		deletedName = fmt.Sprintf("%s-%d", deletedCh.Type, index)
	}
	list := append(append([]config.Channel(nil), raw[:index]...), raw[index+1:]...)
	expandedList := expandChannelsEnv(list)
	if err := config.ValidateStudioChannels(c.validationConfig(), expandedList); err != nil {
		return ChannelList{}, ChannelApplyResult{}, err
	}
	if err := c.write(list); err != nil {
		return ChannelList{}, ChannelApplyResult{}, err
	}
	var outcome ChannelApplyResult
	if c.hooks.Apply != nil {
		applied, applyErr := c.hooks.Apply(expandedList, nil, deletedName)
		if applyErr != nil {
			c.log.Warn("channel live delete failed", "channel", deletedName, "err", applyErr)
			outcome.Note = "deleted from config; live stop failed: " + applyErr.Error()
		} else if applied {
			outcome.Applied = true
			outcome.Note = "stopped and deleted"
		}
	}
	if !outcome.Applied {
		c.pendingRestart = true
	}
	outList, err := c.listLocked()
	return outList, outcome, err
}

// merged applies the draft to the raw list, preserving secrets that the draft
// leaves untouched.
func (c *Channels) merged(raw []config.Channel, index int, d ChannelDraft) ([]config.Channel, error) {
	list := append([]config.Channel(nil), raw...)
	var existing *config.Channel
	if index >= 0 {
		if index >= len(list) {
			return nil, fmt.Errorf("channel #%d does not exist", index+1)
		}
		existing = &list[index]
	}
	ch := channelFromDraft(d, existing)
	if index >= 0 {
		list[index] = ch
	} else {
		list = append(list, ch)
	}
	return list, nil
}

func channelFromDraft(d ChannelDraft, existing *config.Channel) config.Channel {
	ch := config.Channel{
		Name: strings.TrimSpace(d.Name), Type: strings.TrimSpace(d.Type),
		Agent: strings.TrimSpace(d.Agent), Agents: d.Agents, Protocols: d.Protocols, Mode: strings.TrimSpace(d.Mode),
		Path: strings.TrimSpace(d.Path), Timeout: strings.TrimSpace(d.Timeout),
		Async: d.Async, AllowUsers: d.AllowUsers,
		AppID: strings.TrimSpace(d.AppID), CorpID: strings.TrimSpace(d.CorpID), AgentID: d.AgentID,
		PublicKey: strings.TrimSpace(d.PublicKey), Scenes: d.Scenes, APIBase: strings.TrimSpace(d.APIBase), Markdown: d.Markdown,
		IMAPHost: strings.TrimSpace(d.IMAPHost), IMAPPort: d.IMAPPort,
		SMTPHost: strings.TrimSpace(d.SMTPHost), SMTPPort: d.SMTPPort,
		Username: strings.TrimSpace(d.Username), SMTPUsername: strings.TrimSpace(d.SMTPUsername),
		FromAddress: strings.TrimSpace(d.FromAddress), Mailbox: strings.TrimSpace(d.Mailbox),
		PollInterval: strings.TrimSpace(d.PollInterval),
		AllowFrom:    d.AllowFrom, AllowDomains: d.AllowDomains,
		Auth: strings.TrimSpace(d.Auth), MaxRequestBytes: d.MaxRequestBytes,
		ExposeReasoning: d.ExposeReasoning, Journal: strings.TrimSpace(d.Journal),
		Media: config.ChannelMedia{Allow: d.MediaAllow, MaxBytes: d.MediaMaxBytes},
	}
	if d.MarkSeen != nil {
		ms := *d.MarkSeen
		ch.MarkSeen = &ms
	}
	if existing != nil {
		sameDriver := existing.Type == ch.Type || (existing.IsChat() && ch.IsChat())
		if existing.IsChat() && ch.IsChat() && d.Protocols == nil {
			// Older editors omit this field. Never widen an existing selection.
			ch.Protocols = existing.Protocols
		}
		if sameDriver {
			apiBaseChanged := ch.APIBase != strings.TrimSpace(existing.APIBase)
			if !apiBaseChanged {
				ch.Token, ch.Secret, ch.AppToken = existing.Token, existing.Secret, existing.AppToken
			}
			ch.SecretToken, ch.EncryptKey = existing.SecretToken, existing.EncryptKey
			if ch.Type == "email" {
				imapChanged := ch.IMAPHost != strings.TrimSpace(existing.IMAPHost) || ch.IMAPPort != existing.IMAPPort
				smtpChanged := ch.SMTPHost != strings.TrimSpace(existing.SMTPHost) || ch.SMTPPort != existing.SMTPPort
				if !imapChanged && !smtpChanged {
					ch.Password = existing.Password
				} else if !imapChanged && strings.TrimSpace(existing.SMTPPassword) != "" {
					// Keep IMAP password when only SMTP changed if SMTP had its own distinct password.
					ch.Password = existing.Password
				}
				if !smtpChanged {
					ch.SMTPPassword = existing.SMTPPassword
				}
			} else {
				ch.Password, ch.SMTPPassword = existing.Password, existing.SMTPPassword
			}
			ch.Keys = existing.Keys
		}
		// A draft that does not mention the audit mode keeps the stored one.
		// The setting exists on every channel type, but an editor may only
		// show it for some: saving a webhook from a form with no journal field
		// must not quietly turn its journal back to full.
		if ch.Journal == "" && sameDriver {
			ch.Journal = existing.Journal
		}
	}
	if d.Token != "" {
		ch.Token = d.Token
	} else if d.ClearToken {
		ch.Token = ""
	}
	if d.Secret != "" {
		ch.Secret = d.Secret
	} else if d.ClearSecret {
		ch.Secret = ""
	}
	if d.SecretToken != "" {
		ch.SecretToken = d.SecretToken
	} else if d.ClearSecretTok {
		ch.SecretToken = ""
	}
	if d.EncryptKey != "" {
		ch.EncryptKey = d.EncryptKey
	} else if d.ClearEncryptKey {
		ch.EncryptKey = ""
	}
	if d.AppToken != "" {
		ch.AppToken = d.AppToken
	} else if d.ClearAppToken {
		ch.AppToken = ""
	}
	if d.Password != "" {
		ch.Password = d.Password
	} else if d.ClearPassword {
		ch.Password = ""
	}
	if d.SMTPPassword != "" {
		ch.SMTPPassword = d.SMTPPassword
	} else if d.ClearSMTPPassword {
		ch.SMTPPassword = ""
	}
	if len(d.Keys) > 0 {
		ch.Keys = d.Keys
	} else if d.ClearKeys {
		ch.Keys = nil
	}
	// Shared keys mean something only to a chat channel with auth: key.
	// Left behind after a switch to another auth mode they would sit in the
	// file as live-looking secrets that nothing reads.
	if !ch.IsChat() || ch.Auth != "key" {
		ch.Keys = nil
	}
	return ch
}

// validationConfig replaces the boot agent set with the live one, so a channel
// can reference an agent created in Studio since startup.
func (c *Channels) validationConfig() *config.Config {
	if c.cfg == nil {
		return &config.Config{}
	}
	clone := *c.cfg
	agents := map[string]config.Agent{}
	for name := range c.cfg.Agents {
		agents[name] = config.Agent{}
	}
	if c.agentNames != nil {
		for _, name := range c.agentNames() {
			agents[name] = config.Agent{}
		}
	}
	clone.Agents = agents
	return &clone
}

func (c *Channels) readRaw() ([]config.Channel, error) {
	if c.configDir != "" {
		b, err := os.ReadFile(filepath.Join(c.configDir, "channels.yaml"))
		if os.IsNotExist(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		var frag struct {
			Channels []config.Channel `yaml:"channels"`
		}
		if err := yaml.Unmarshal(b, &frag); err != nil {
			return nil, fmt.Errorf("channels.yaml: %w", err)
		}
		return frag.Channels, nil
	}
	if c.configPath == "" {
		return nil, nil
	}
	b, err := os.ReadFile(c.configPath)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	root, err := config.MappingRoot(&doc)
	if err != nil {
		return nil, err
	}
	gw := config.MapValue(root, "gateway")
	if gw == nil {
		return nil, nil
	}
	chNode := config.MapValue(gw, "channels")
	if chNode == nil {
		return nil, nil
	}
	var out []config.Channel
	if err := chNode.Decode(&out); err != nil {
		return nil, fmt.Errorf("gateway.channels: %w", err)
	}
	return out, nil
}

func (c *Channels) write(list []config.Channel) error {
	if c.configDir != "" {
		return c.writeDir(list)
	}
	return c.writeFile(list)
}

func marshalChannels(list []config.Channel) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	frag := struct {
		Channels []config.Channel `yaml:"channels"`
	}{Channels: list}
	if err := enc.Encode(frag); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (c *Channels) writeDir(list []config.Channel) error {
	path := filepath.Join(c.configDir, "channels.yaml")
	out, err := marshalChannels(list)
	if err != nil {
		return err
	}
	old, oldErr := os.ReadFile(path)
	if oldErr != nil && !os.IsNotExist(oldErr) {
		return oldErr
	}
	restore := func() {
		if oldErr == nil {
			_ = os.WriteFile(path, old, 0o600)
		} else {
			_ = os.Remove(path)
		}
	}
	if oldErr == nil {
		if err := os.WriteFile(path+".bak", old, 0o600); err != nil {
			return fmt.Errorf("backup: %w", err)
		}
	}
	tmp, err := os.CreateTemp(c.configDir, ".channels-*.yaml")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		// Windows rename-over-existing can fail; fall back to a direct write.
		if err2 := os.WriteFile(path, out, 0o600); err2 != nil {
			return fmt.Errorf("replace channels.yaml: %w (fallback: %v)", err, err2)
		}
	}
	// Best effort on platforms without POSIX modes.
	_ = os.Chmod(path, 0o600)
	// The whole directory must still load: this catches a channel pointing at
	// an agent that no longer exists, a malformed sibling fragment, and so on.
	if _, err := config.LoadDir(c.configDir, c.log); err != nil {
		restore()
		return fmt.Errorf("channels.yaml does not validate: %w", err)
	}
	return nil
}

func (c *Channels) writeFile(list []config.Channel) error {
	b, err := os.ReadFile(c.configPath)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	root, err := config.MappingRoot(&doc)
	if err != nil {
		return err
	}
	frag, err := marshalChannels(list)
	if err != nil {
		return err
	}
	var wrap yaml.Node
	if err := yaml.Unmarshal(frag, &wrap); err != nil {
		return err
	}
	if len(wrap.Content) == 0 || len(wrap.Content[0].Content) < 2 {
		return fmt.Errorf("internal: encoded channels fragment is malformed")
	}
	seq := config.MapValue(wrap.Content[0], "channels")
	if seq == nil {
		return fmt.Errorf("internal: encoded channels fragment has no channels key")
	}
	gw := config.MapValue(root, "gateway")
	if gw == nil {
		gw = &yaml.Node{Kind: yaml.MappingNode}
		config.SetMapKey(root, "gateway", gw)
	}
	config.SetMapKey(gw, "channels", seq)
	candidate, err := config.MarshalDocument(&doc)
	if err != nil {
		return err
	}
	return config.ValidateAndSwap(c.configPath, candidate)
}
