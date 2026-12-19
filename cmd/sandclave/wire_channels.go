package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/identity"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/router"
	"github.com/sandclave/sandclave/internal/core/runtime"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/core/studio"
	"github.com/sandclave/sandclave/internal/drivers/discord"
	"github.com/sandclave/sandclave/internal/drivers/email"
	"github.com/sandclave/sandclave/internal/drivers/feishu"
	"github.com/sandclave/sandclave/internal/drivers/httpd"
	"github.com/sandclave/sandclave/internal/drivers/onebot"
	"github.com/sandclave/sandclave/internal/drivers/qqbot"
	"github.com/sandclave/sandclave/internal/drivers/slack"
	"github.com/sandclave/sandclave/internal/drivers/telegram"
)

type channelWiring struct {
	ctx                 context.Context
	cfg                 *config.Config
	rtStore             runtime.Store
	credResolver        *config.Resolver
	mediaStore          media.Store
	mediaSvc            *media.Service
	httpSrv             *httpd.Server
	gw                  *gateway.Registry
	sink                router.Sink
	journalSink         runtime.Journal
	journalModeFor      func(string) session.JournalMode
	identReg            *identity.Registry
	channelsStore       *studio.Channels
	journalModesMu      *sync.RWMutex
	journalModes        *map[string]session.JournalMode
	liveMu              *sync.Mutex
	liveTG              map[string]liveDriverEntry
	liveQQ              map[string]liveDriverEntry
	liveEmail           map[string]liveDriverEntry
	liveFeishu          map[string]liveDriverEntry
	liveDiscord         map[string]liveDriverEntry
	liveSlack           map[string]liveDriverEntry
	liveOneBot11        map[string]liveDriverEntry
	liveOneBot12        map[string]liveDriverEntry
	startManagedChannel func(context.Context, string, func(context.Context) error) (context.CancelFunc, error)
	mediaPol            func(config.Channel) (media.Policy, bool)
	netPolicy           netguard.Policy
	log                 *slog.Logger
}

func (cw *channelWiring) channelHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: cw.netPolicy.Transport(),
		Timeout:   timeout,
	}
}

func (cw *channelWiring) mediaHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: cw.netPolicy.ForcePublicOnly().Transport(),
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || req.URL == nil || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

type tgBootEntry struct {
	name string
	ch   config.Channel
	d    *telegram.Driver
}
type qqBootEntry struct {
	name string
	ch   config.Channel
	d    *qqbot.Driver
}
type emailBootEntry struct {
	name string
	ch   config.Channel
	d    *email.Driver
}
type feishuBootEntry struct {
	name string
	ch   config.Channel
	d    *feishu.Driver
}
type discordBootEntry struct {
	name string
	ch   config.Channel
	d    *discord.Driver
}
type slackBootEntry struct {
	name string
	ch   config.Channel
	d    *slack.Driver
}
type onebot11BootEntry struct {
	name string
	ch   config.Channel
	d    *onebot.V11Driver
}
type onebot12BootEntry struct {
	name string
	ch   config.Channel
	d    *onebot.V12Driver
}
type liveDriverEntry struct {
	ch     config.Channel
	cancel context.CancelFunc
}

func isTGPolling(ch config.Channel) bool {
	return ch.Type == "telegram" && (ch.Mode == "" || ch.Mode == "polling")
}
func isQQWebsocket(ch config.Channel) bool {
	return ch.Type == "qq" && (ch.Mode == "" || ch.Mode == "websocket")
}
func isFeishuWebsocket(ch config.Channel) bool {
	return ch.Type == "feishu" && (ch.Mode == "" || ch.Mode == "websocket")
}
func isDiscordGateway(ch config.Channel) bool {
	return ch.Type == "discord" && (ch.Mode == "" || ch.Mode == "gateway")
}
func isSlackSocket(ch config.Channel) bool {
	return ch.Type == "slack" && (ch.Mode == "" || ch.Mode == "socket")
}
func isOneBot11WS(ch config.Channel) bool {
	return ch.Type == "onebot11" && (ch.Mode == "" || ch.Mode == "ws")
}
func isOneBot12WS(ch config.Channel) bool {
	return ch.Type == "onebot12" && (ch.Mode == "" || ch.Mode == "ws")
}
func isEmailChannel(ch config.Channel) bool {
	return ch.Type == "email"
}
func channelNameAt(i int, ch config.Channel) string {
	if ch.Name != "" {
		return ch.Name
	}
	return fmt.Sprintf("%s-%d", ch.Type, i)
}
func (cw *channelWiring) makeAllowlistDropHook() func(channel, agent, chatID, sender, text, reason string) {
	if !cw.cfg.Audit.AuditEnabled() {
		return nil
	}
	return func(channel, agent, chatID, sender, text, reason string) {
		mode := cw.journalModeFor(channel)
		if mode == session.JournalOff {
			return
		}
		t := text
		if !mode.AllowsText() {
			t = ""
		}
		_ = cw.journalSink.RecordMessage(cw.ctx, runtime.JournalEntry{
			ID:        uuid.NewString(),
			Direction: "in",
			Status:    "dropped_allowlist",
			Channel:   channel,
			Chat:      chatID,
			Sender:    sender,
			Agent:     agent,
			Text:      t,
			TextBytes: len(text),
			Err:       reason,
		})
	}
}
func (cw *channelWiring) buildTelegramDriver(name string, ch config.Channel) (*telegram.Driver, string, bool) {
	token, ok := cw.credResolver.Resolve(cw.ctx, ch.Token)
	if !ok {
		return nil, "token", false
	}
	secretToken, ok := cw.credResolver.Resolve(cw.ctx, ch.SecretToken)
	if !ok {
		return nil, "secret_token", false
	}
	mpol, mok := cw.mediaPol(ch)
	var mstore media.Store
	if mok {
		mstore = cw.mediaStore
	}
	d := telegram.New(name, token, ch.Agent, ch.Mode, ch.AllowUsers, ch.Path, cw.cfg.Gateway.PublicURL, secretToken, cw.sink, cw.httpSrv, mstore, mpol, cw.log)
	d.SetHTTPClient(cw.channelHTTPClient(40 * time.Second))
	d.SetMedia(cw.mediaSvc)
	d.OnDrop = cw.makeAllowlistDropHook()
	return d, "", true
}
func (cw *channelWiring) buildQQDriver(name string, ch config.Channel) (*qqbot.Driver, bool) {
	secret, ok := cw.credResolver.Resolve(cw.ctx, ch.Secret)
	if !ok {
		return nil, false
	}
	mpol, mok := cw.mediaPol(ch)
	var mstore media.Store
	if mok {
		mstore = cw.mediaStore
	}
	var qqMedia *media.Service
	if cw.mediaSvc != nil && cw.mediaSvc.CanPresign() {
		qqMedia = cw.mediaSvc
	} else {
		cw.log.Warn("qq channel starting without public media URLs; outbound media attachments require media.backend: s3 or media.temp_url.enabled: true",
			"channel", name)
	}
	d := qqbot.New(name, ch.Agent, qqbot.Options{
		AppID:       ch.AppID,
		Secret:      secret,
		Mode:        ch.Mode,
		Path:        ch.QQPath(),
		PublicURL:   cw.cfg.Gateway.PublicURL,
		Scenes:      ch.Scenes,
		APIBase:     ch.APIBase,
		Markdown:    ch.Markdown,
		Media:       qqMedia,
		PresignTTL:  cw.cfg.Media.EffectivePresignTTL(),
		HTTPClient:  cw.channelHTTPClient(60 * time.Second),
		MediaClient: cw.mediaHTTPClient(60 * time.Second),
	}, cw.sink, cw.httpSrv, mstore, mpol, cw.log)
	return d, true
}
func (cw *channelWiring) buildEmailDriver(name string, ch config.Channel) (*email.Driver, string, bool) {
	password, ok := cw.credResolver.Resolve(cw.ctx, ch.Password)
	if !ok {
		return nil, "password", false
	}
	var smtpPassword string
	if ch.SMTPPassword != "" {
		v, ok := cw.credResolver.Resolve(cw.ctx, ch.SMTPPassword)
		if !ok {
			return nil, "smtp_password", false
		}
		smtpPassword = v
	}
	var pollInterval time.Duration
	if ch.PollInterval != "" {
		pollInterval, _ = time.ParseDuration(ch.PollInterval) // validated at config load
	}
	mpol, mok := cw.mediaPol(ch)
	var mstore media.Store
	if mok {
		mstore = cw.mediaStore
	}
	d := email.New(name, ch.Agent, email.Options{
		IMAPHost:     ch.IMAPHost,
		IMAPPort:     ch.IMAPPort,
		SMTPHost:     ch.SMTPHost,
		SMTPPort:     ch.SMTPPort,
		Username:     ch.Username,
		Password:     password,
		SMTPUsername: ch.SMTPUsername,
		SMTPPassword: smtpPassword,
		FromAddress:  ch.FromAddress,
		Mailbox:      ch.Mailbox,
		Mode:         ch.Mode,
		PollInterval: pollInterval,
		MarkSeen:     ch.EmailMarkSeen(),
		AllowFrom:    ch.AllowFrom,
		AllowDomains: ch.AllowDomains,
		Media:        cw.mediaSvc,
		KV:           runtime.MediaKV(cw.rtStore),
		NetPolicy:    &cw.netPolicy,
		HTTPClient:   cw.mediaHTTPClient(60 * time.Second),
	}, cw.sink, mstore, mpol, cw.log)
	d.OnDrop = cw.makeAllowlistDropHook()
	return d, "", true
}

func (cw *channelWiring) buildFeishuDriver(name string, ch config.Channel) (*feishu.Driver, string, bool) {
	resolveOpt := func(field, raw string, required bool) (string, bool) {
		if raw == "" {
			return "", !required
		}
		v, ok := cw.credResolver.Resolve(cw.ctx, raw)
		if !ok {
			return "", false
		}
		return v, true
	}
	secret, ok := resolveOpt("secret", ch.Secret, true)
	if !ok {
		return nil, "secret", false
	}
	token, ok := resolveOpt("token", ch.Token, false)
	if !ok {
		return nil, "token", false
	}
	encryptKey, ok := resolveOpt("encrypt_key", ch.EncryptKey, false)
	if !ok {
		return nil, "encrypt_key", false
	}
	mpol, _ := cw.mediaPol(ch)
	d := feishu.New(name, ch.Agent, feishu.Options{
		AppID:       ch.AppID,
		Secret:      secret,
		Token:       token,
		EncryptKey:  encryptKey,
		Mode:        ch.Mode,
		Path:        ch.FeishuPath(),
		PublicURL:   cw.cfg.Gateway.PublicURL,
		Scenes:      ch.Scenes,
		APIBase:     ch.APIBase,
		Markdown:    ch.Markdown,
		Media:       cw.mediaSvc,
		HTTPClient:  cw.channelHTTPClient(60 * time.Second),
		MediaClient: cw.mediaHTTPClient(60 * time.Second),
	}, cw.sink, cw.httpSrv, cw.mediaStore, mpol, cw.log)
	return d, "", true
}

func (cw *channelWiring) buildDiscordDriver(name string, ch config.Channel) (*discord.Driver, string, bool) {
	token, ok := cw.credResolver.Resolve(cw.ctx, ch.Token)
	if !ok {
		return nil, "token", false
	}
	pubKey := ch.PublicKey
	if pubKey != "" {
		v, ok := cw.credResolver.Resolve(cw.ctx, pubKey)
		if !ok {
			return nil, "public_key", false
		}
		pubKey = v
	}
	mpol, mok := cw.mediaPol(ch)
	var mstore media.Store
	if mok {
		mstore = cw.mediaStore
	}
	d := discord.New(name, ch.Agent, discord.Options{
		Token:       token,
		AppID:       ch.AppID,
		PublicKey:   pubKey,
		Mode:        ch.Mode,
		Path:        ch.DiscordPath(),
		PublicURL:   cw.cfg.Gateway.PublicURL,
		Scenes:      ch.Scenes,
		APIBase:     ch.APIBase,
		Media:       cw.mediaSvc,
		HTTPClient:  cw.channelHTTPClient(60 * time.Second),
		MediaClient: cw.mediaHTTPClient(60 * time.Second),
	}, cw.sink, cw.httpSrv, mstore, mpol, cw.log)
	return d, "", true
}
func (cw *channelWiring) buildSlackDriver(name string, ch config.Channel) (*slack.Driver, string, bool) {
	token, ok := cw.credResolver.Resolve(cw.ctx, ch.Token)
	if !ok {
		return nil, "token", false
	}
	var appToken string
	if ch.AppToken != "" {
		v, ok := cw.credResolver.Resolve(cw.ctx, ch.AppToken)
		if !ok {
			return nil, "app_token", false
		}
		appToken = v
	}
	var secret string
	if ch.Secret != "" {
		v, ok := cw.credResolver.Resolve(cw.ctx, ch.Secret)
		if !ok {
			return nil, "secret", false
		}
		secret = v
	}
	mpol, mok := cw.mediaPol(ch)
	var mstore media.Store
	if mok {
		mstore = cw.mediaStore
	}
	d := slack.New(name, ch.Agent, slack.Options{
		BotToken:      token,
		AppToken:      appToken,
		SigningSecret: secret,
		Mode:          ch.Mode,
		Path:          ch.SlackPath(),
		PublicURL:     cw.cfg.Gateway.PublicURL,
		Scenes:        ch.Scenes,
		APIBase:       ch.APIBase,
		Media:         cw.mediaSvc,
		HTTPClient:    cw.channelHTTPClient(60 * time.Second),
		MediaClient:   cw.mediaHTTPClient(60 * time.Second),
	}, cw.sink, cw.httpSrv, mstore, mpol, cw.log)
	return d, "", true
}
func (cw *channelWiring) buildOneBot11Driver(name string, ch config.Channel) (*onebot.V11Driver, string, bool) {
	var token string
	if ch.Token != "" {
		v, ok := cw.credResolver.Resolve(cw.ctx, ch.Token)
		if !ok {
			return nil, "token", false
		}
		token = v
	}
	var secret string
	if ch.Secret != "" {
		v, ok := cw.credResolver.Resolve(cw.ctx, ch.Secret)
		if !ok {
			return nil, "secret", false
		}
		secret = v
	}
	mpol, mok := cw.mediaPol(ch)
	var mstore media.Store
	if mok {
		mstore = cw.mediaStore
	}
	d := onebot.NewV11(name, ch.Agent, onebot.V11Options{
		Mode:        ch.Mode,
		APIBase:     ch.APIBase,
		Path:        ch.OneBot11Path(),
		PublicURL:   cw.cfg.Gateway.PublicURL,
		Token:       token,
		Secret:      secret,
		Scenes:      ch.Scenes,
		Media:       cw.mediaSvc,
		HTTPClient:  cw.channelHTTPClient(60 * time.Second),
		MediaClient: cw.mediaHTTPClient(60 * time.Second),
	}, cw.sink, cw.httpSrv, mstore, mpol, cw.log)
	return d, "", true
}
func (cw *channelWiring) buildOneBot12Driver(name string, ch config.Channel) (*onebot.V12Driver, string, bool) {
	var token string
	if ch.Token != "" {
		v, ok := cw.credResolver.Resolve(cw.ctx, ch.Token)
		if !ok {
			return nil, "token", false
		}
		token = v
	}
	mpol, mok := cw.mediaPol(ch)
	var mstore media.Store
	if mok {
		mstore = cw.mediaStore
	}
	d := onebot.NewV12(name, ch.Agent, onebot.V12Options{
		Mode:        ch.Mode,
		APIBase:     ch.APIBase,
		Path:        ch.OneBot12Path(),
		PublicURL:   cw.cfg.Gateway.PublicURL,
		Token:       token,
		Scenes:      ch.Scenes,
		Media:       cw.mediaSvc,
		HTTPClient:  cw.channelHTTPClient(60 * time.Second),
		MediaClient: cw.mediaHTTPClient(60 * time.Second),
	}, cw.sink, cw.httpSrv, mstore, mpol, cw.log)
	return d, "", true
}

func (cw *channelWiring) installHooks() {
	if cw.channelsStore == nil {
		return
	}
	normTGMode := func(m string) string {
		if m == "" {
			return "polling"
		}
		return m
	}
	normQQMode := func(m string) string {
		if m == "" {
			return "websocket"
		}
		return m
	}
	normFeishuMode := func(m string) string {
		if m == "" {
			return "websocket"
		}
		return m
	}
	normDiscordMode := func(m string) string {
		if m == "" {
			return "gateway"
		}
		return m
	}
	normSlackMode := func(m string) string {
		if m == "" {
			return "socket"
		}
		return m
	}
	normEmailMode := func(m string) string {
		if m == "" {
			return "idle"
		}
		return m
	}
	normOneBotMode := func(m string) string {
		if m == "" {
			return "ws"
		}
		return m
	}
	cw.channelsStore.SetHooks(studio.ChannelHooks{
		Apply: func(saved []config.Channel, changed *config.Channel, deletedName string) (bool, error) {
			cw.journalModesMu.Lock()
			nextModes := make(map[string]session.JournalMode, len(saved))
			for i, c := range saved {
				nextModes[channelNameAt(i, c)] = session.ParseJournalMode(c.JournalMode())
			}
			*cw.journalModes = nextModes
			cw.journalModesMu.Unlock()

			if cw.identReg != nil {
				nextTraits := make(map[string]identity.ChannelTraits, len(saved))
				for i, c := range saved {
					nextTraits[channelNameAt(i, c)] = identity.Traits(c.Type)
				}
				if err := cw.identReg.SetChannelTraits(nextTraits); err != nil {
					cw.log.Warn("refresh identity channel traits failed", "err", err)
				}
			}

			cw.liveMu.Lock()
			defer cw.liveMu.Unlock()
			desiredTG := make(map[string]config.Channel)
			desiredQQ := make(map[string]config.Channel)
			desiredFeishu := make(map[string]config.Channel)
			desiredDiscord := make(map[string]config.Channel)
			desiredSlack := make(map[string]config.Channel)
			desiredEmail := make(map[string]config.Channel)
			desiredOneBot11 := make(map[string]config.Channel)
			desiredOneBot12 := make(map[string]config.Channel)
			changedName := ""
			for i, c := range saved {
				n := channelNameAt(i, c)
				if isTGPolling(c) {
					desiredTG[n] = c
				}
				if isQQWebsocket(c) {
					desiredQQ[n] = c
				}
				if isFeishuWebsocket(c) {
					desiredFeishu[n] = c
				}
				if isDiscordGateway(c) {
					desiredDiscord[n] = c
				}
				if isSlackSocket(c) {
					desiredSlack[n] = c
				}
				if isEmailChannel(c) {
					desiredEmail[n] = c
				}
				if isOneBot11WS(c) {
					desiredOneBot11[n] = c
				}
				if isOneBot12WS(c) {
					desiredOneBot12[n] = c
				}
				if changed != nil && changed.Name != "" && n == changed.Name {
					changedName = n
				}
			}
			if changedName == "" && changed != nil {
				changedName = changed.Name
			}
			stopRemoved := func(live map[string]liveDriverEntry, desired map[string]config.Channel) bool {
				var removedDeleted bool
				for name, cur := range live {
					if _, keep := desired[name]; !keep {
						cur.cancel()
						cw.gw.Unregister(name)
						delete(live, name)
						if deletedName != "" && name == deletedName {
							removedDeleted = true
						}
					}
				}
				return removedDeleted
			}
			stoppedDeleted := stopRemoved(cw.liveTG, desiredTG)
			if stopRemoved(cw.liveQQ, desiredQQ) {
				stoppedDeleted = true
			}
			if stopRemoved(cw.liveFeishu, desiredFeishu) {
				stoppedDeleted = true
			}
			if stopRemoved(cw.liveDiscord, desiredDiscord) {
				stoppedDeleted = true
			}
			if stopRemoved(cw.liveSlack, desiredSlack) {
				stoppedDeleted = true
			}
			if stopRemoved(cw.liveEmail, desiredEmail) {
				stoppedDeleted = true
			}
			if stopRemoved(cw.liveOneBot11, desiredOneBot11) {
				stoppedDeleted = true
			}
			if stopRemoved(cw.liveOneBot12, desiredOneBot12) {
				stoppedDeleted = true
			}
			if changed == nil {
				return stoppedDeleted, nil
			}
			switch {
			case isTGPolling(*changed):
				if cur, ok := cw.liveTG[changedName]; ok {
					cur.cancel()
					cw.gw.Unregister(changedName)
					delete(cw.liveTG, changedName)
				}
				d, missingField, ok := cw.buildTelegramDriver(changedName, *changed)
				if !ok {
					return false, fmt.Errorf("unresolved %s credential for telegram channel %q", missingField, changedName)
				}
				cw.gw.Register(d)
				tgCancel, err := cw.startManagedChannel(cw.ctx, changedName, d.Start)
				if err != nil {
					cw.gw.Unregister(changedName)
					return false, err
				}
				cw.liveTG[changedName] = liveDriverEntry{ch: *changed, cancel: tgCancel}
				return true, nil
			case isQQWebsocket(*changed):
				if cur, ok := cw.liveQQ[changedName]; ok {
					cur.cancel()
					cw.gw.Unregister(changedName)
					delete(cw.liveQQ, changedName)
				}
				d, ok := cw.buildQQDriver(changedName, *changed)
				if !ok {
					return false, fmt.Errorf("unresolved secret credential for qq channel %q", changedName)
				}
				cw.gw.Register(d)
				qqCancel, err := cw.startManagedChannel(cw.ctx, changedName, d.Start)
				if err != nil {
					cw.gw.Unregister(changedName)
					return false, err
				}
				cw.liveQQ[changedName] = liveDriverEntry{ch: *changed, cancel: qqCancel}
				return true, nil
			case isFeishuWebsocket(*changed):
				if cur, ok := cw.liveFeishu[changedName]; ok {
					cur.cancel()
					cw.gw.Unregister(changedName)
					delete(cw.liveFeishu, changedName)
				}
				d, missingField, ok := cw.buildFeishuDriver(changedName, *changed)
				if !ok {
					return false, fmt.Errorf("unresolved %s credential for feishu channel %q", missingField, changedName)
				}
				cw.gw.Register(d)
				fsCancel, err := cw.startManagedChannel(cw.ctx, changedName, d.Start)
				if err != nil {
					cw.gw.Unregister(changedName)
					return false, err
				}
				cw.liveFeishu[changedName] = liveDriverEntry{ch: *changed, cancel: fsCancel}
				return true, nil
			case isDiscordGateway(*changed):
				if cur, ok := cw.liveDiscord[changedName]; ok {
					cur.cancel()
					cw.gw.Unregister(changedName)
					delete(cw.liveDiscord, changedName)
				}
				d, missingField, ok := cw.buildDiscordDriver(changedName, *changed)
				if !ok {
					return false, fmt.Errorf("unresolved %s credential for discord channel %q", missingField, changedName)
				}
				cw.gw.Register(d)
				dcCancel, err := cw.startManagedChannel(cw.ctx, changedName, d.Start)
				if err != nil {
					cw.gw.Unregister(changedName)
					return false, err
				}
				cw.liveDiscord[changedName] = liveDriverEntry{ch: *changed, cancel: dcCancel}
				return true, nil
			case isSlackSocket(*changed):
				if cur, ok := cw.liveSlack[changedName]; ok {
					cur.cancel()
					cw.gw.Unregister(changedName)
					delete(cw.liveSlack, changedName)
				}
				d, missingField, ok := cw.buildSlackDriver(changedName, *changed)
				if !ok {
					return false, fmt.Errorf("unresolved %s credential for slack channel %q", missingField, changedName)
				}
				cw.gw.Register(d)
				slCancel, err := cw.startManagedChannel(cw.ctx, changedName, d.Start)
				if err != nil {
					cw.gw.Unregister(changedName)
					return false, err
				}
				cw.liveSlack[changedName] = liveDriverEntry{ch: *changed, cancel: slCancel}
				return true, nil
			case isEmailChannel(*changed):
				if cur, ok := cw.liveEmail[changedName]; ok {
					cur.cancel()
					cw.gw.Unregister(changedName)
					delete(cw.liveEmail, changedName)
				}
				d, missingField, ok := cw.buildEmailDriver(changedName, *changed)
				if !ok {
					return false, fmt.Errorf("unresolved %s credential for email channel %q", missingField, changedName)
				}
				cw.gw.Register(d)
				emCancel, err := cw.startManagedChannel(cw.ctx, changedName, d.Start)
				if err != nil {
					cw.gw.Unregister(changedName)
					return false, err
				}
				cw.liveEmail[changedName] = liveDriverEntry{ch: *changed, cancel: emCancel}
				return true, nil
			case isOneBot11WS(*changed):
				if cur, ok := cw.liveOneBot11[changedName]; ok {
					cur.cancel()
					cw.gw.Unregister(changedName)
					delete(cw.liveOneBot11, changedName)
				}
				d, missingField, ok := cw.buildOneBot11Driver(changedName, *changed)
				if !ok {
					return false, fmt.Errorf("unresolved %s credential for onebot11 channel %q", missingField, changedName)
				}
				cw.gw.Register(d)
				obCancel, err := cw.startManagedChannel(cw.ctx, changedName, d.Start)
				if err != nil {
					cw.gw.Unregister(changedName)
					return false, err
				}
				cw.liveOneBot11[changedName] = liveDriverEntry{ch: *changed, cancel: obCancel}
				return true, nil
			case isOneBot12WS(*changed):
				if cur, ok := cw.liveOneBot12[changedName]; ok {
					cur.cancel()
					cw.gw.Unregister(changedName)
					delete(cw.liveOneBot12, changedName)
				}
				d, missingField, ok := cw.buildOneBot12Driver(changedName, *changed)
				if !ok {
					return false, fmt.Errorf("unresolved %s credential for onebot12 channel %q", missingField, changedName)
				}
				cw.gw.Register(d)
				obCancel, err := cw.startManagedChannel(cw.ctx, changedName, d.Start)
				if err != nil {
					cw.gw.Unregister(changedName)
					return false, err
				}
				cw.liveOneBot12[changedName] = liveDriverEntry{ch: *changed, cancel: obCancel}
				return true, nil
			default:
				return false, nil
			}
		},
		IsLive: func(index int, ch config.Channel) (bool, bool) {
			name := channelNameAt(index, ch)
			if isTGPolling(ch) {
				cw.liveMu.Lock()
				cur, ok := cw.liveTG[name]
				cw.liveMu.Unlock()
				if !ok {
					return false, true
				}
				match := cur.ch.Name == ch.Name &&
					cur.ch.Agent == ch.Agent &&
					normTGMode(cur.ch.Mode) == normTGMode(ch.Mode) &&
					cur.ch.Journal == ch.Journal &&
					slices.Equal(cur.ch.AllowUsers, ch.AllowUsers) &&
					slices.Equal(cur.ch.Media.Allow, ch.Media.Allow) &&
					cur.ch.Media.MaxBytes == ch.Media.MaxBytes
				return match, true
			}
			if isQQWebsocket(ch) {
				cw.liveMu.Lock()
				cur, ok := cw.liveQQ[name]
				cw.liveMu.Unlock()
				if !ok {
					return false, true
				}
				match := cur.ch.Name == ch.Name &&
					cur.ch.Agent == ch.Agent &&
					normQQMode(cur.ch.Mode) == normQQMode(ch.Mode) &&
					cur.ch.AppID == ch.AppID &&
					cur.ch.APIBase == ch.APIBase &&
					cur.ch.Markdown == ch.Markdown &&
					cur.ch.Journal == ch.Journal &&
					slices.Equal(cur.ch.Scenes, ch.Scenes) &&
					slices.Equal(cur.ch.Media.Allow, ch.Media.Allow) &&
					cur.ch.Media.MaxBytes == ch.Media.MaxBytes
				return match, true
			}
			if isFeishuWebsocket(ch) {
				cw.liveMu.Lock()
				cur, ok := cw.liveFeishu[name]
				cw.liveMu.Unlock()
				if !ok {
					return false, true
				}
				match := cur.ch.Name == ch.Name &&
					cur.ch.Agent == ch.Agent &&
					normFeishuMode(cur.ch.Mode) == normFeishuMode(ch.Mode) &&
					cur.ch.AppID == ch.AppID &&
					cur.ch.APIBase == ch.APIBase &&
					cur.ch.Markdown == ch.Markdown &&
					cur.ch.Journal == ch.Journal &&
					slices.Equal(cur.ch.Scenes, ch.Scenes) &&
					slices.Equal(cur.ch.Media.Allow, ch.Media.Allow) &&
					cur.ch.Media.MaxBytes == ch.Media.MaxBytes
				return match, true
			}
			if isDiscordGateway(ch) {
				cw.liveMu.Lock()
				cur, ok := cw.liveDiscord[name]
				cw.liveMu.Unlock()
				if !ok {
					return false, true
				}
				match := cur.ch.Name == ch.Name &&
					cur.ch.Agent == ch.Agent &&
					normDiscordMode(cur.ch.Mode) == normDiscordMode(ch.Mode) &&
					cur.ch.AppID == ch.AppID &&
					cur.ch.APIBase == ch.APIBase &&
					cur.ch.Journal == ch.Journal &&
					slices.Equal(cur.ch.Scenes, ch.Scenes) &&
					slices.Equal(cur.ch.Media.Allow, ch.Media.Allow) &&
					cur.ch.Media.MaxBytes == ch.Media.MaxBytes
				return match, true
			}
			if isSlackSocket(ch) {
				cw.liveMu.Lock()
				cur, ok := cw.liveSlack[name]
				cw.liveMu.Unlock()
				if !ok {
					return false, true
				}
				match := cur.ch.Name == ch.Name &&
					cur.ch.Agent == ch.Agent &&
					normSlackMode(cur.ch.Mode) == normSlackMode(ch.Mode) &&
					cur.ch.APIBase == ch.APIBase &&
					cur.ch.Journal == ch.Journal &&
					slices.Equal(cur.ch.Scenes, ch.Scenes) &&
					slices.Equal(cur.ch.Media.Allow, ch.Media.Allow) &&
					cur.ch.Media.MaxBytes == ch.Media.MaxBytes
				return match, true
			}
			if isEmailChannel(ch) {
				cw.liveMu.Lock()
				cur, ok := cw.liveEmail[name]
				cw.liveMu.Unlock()
				if !ok {
					return false, true
				}
				match := cur.ch.Name == ch.Name &&
					cur.ch.Agent == ch.Agent &&
					normEmailMode(cur.ch.Mode) == normEmailMode(ch.Mode) &&
					cur.ch.IMAPHost == ch.IMAPHost &&
					cur.ch.IMAPPort == ch.IMAPPort &&
					cur.ch.SMTPHost == ch.SMTPHost &&
					cur.ch.SMTPPort == ch.SMTPPort &&
					cur.ch.Username == ch.Username &&
					cur.ch.SMTPUsername == ch.SMTPUsername &&
					cur.ch.FromAddress == ch.FromAddress &&
					cur.ch.Mailbox == ch.Mailbox &&
					cur.ch.PollInterval == ch.PollInterval &&
					cur.ch.EmailMarkSeen() == ch.EmailMarkSeen() &&
					cur.ch.Journal == ch.Journal &&
					slices.Equal(cur.ch.AllowFrom, ch.AllowFrom) &&
					slices.Equal(cur.ch.AllowDomains, ch.AllowDomains) &&
					slices.Equal(cur.ch.Media.Allow, ch.Media.Allow) &&
					cur.ch.Media.MaxBytes == ch.Media.MaxBytes
				return match, true
			}
			if isOneBot11WS(ch) {
				cw.liveMu.Lock()
				cur, ok := cw.liveOneBot11[name]
				cw.liveMu.Unlock()
				if !ok {
					return false, true
				}
				match := cur.ch.Name == ch.Name &&
					cur.ch.Agent == ch.Agent &&
					normOneBotMode(cur.ch.Mode) == normOneBotMode(ch.Mode) &&
					cur.ch.APIBase == ch.APIBase &&
					cur.ch.Journal == ch.Journal &&
					slices.Equal(cur.ch.Scenes, ch.Scenes) &&
					slices.Equal(cur.ch.Media.Allow, ch.Media.Allow) &&
					cur.ch.Media.MaxBytes == ch.Media.MaxBytes
				return match, true
			}
			if isOneBot12WS(ch) {
				cw.liveMu.Lock()
				cur, ok := cw.liveOneBot12[name]
				cw.liveMu.Unlock()
				if !ok {
					return false, true
				}
				match := cur.ch.Name == ch.Name &&
					cur.ch.Agent == ch.Agent &&
					normOneBotMode(cur.ch.Mode) == normOneBotMode(ch.Mode) &&
					cur.ch.APIBase == ch.APIBase &&
					cur.ch.Journal == ch.Journal &&
					slices.Equal(cur.ch.Scenes, ch.Scenes) &&
					slices.Equal(cur.ch.Media.Allow, ch.Media.Allow) &&
					cur.ch.Media.MaxBytes == ch.Media.MaxBytes
				return match, true
			}
			return false, false
		},
	})
}
