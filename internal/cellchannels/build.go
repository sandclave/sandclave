package cellchannels

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/cells"
	"github.com/sandclave/sandclave/internal/core/gateway"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/drivers/chatapi"
	"github.com/sandclave/sandclave/internal/drivers/discord"
	"github.com/sandclave/sandclave/internal/drivers/email"
	"github.com/sandclave/sandclave/internal/drivers/feishu"
	"github.com/sandclave/sandclave/internal/drivers/github"
	"github.com/sandclave/sandclave/internal/drivers/onebot"
	"github.com/sandclave/sandclave/internal/drivers/qqbot"
	"github.com/sandclave/sandclave/internal/drivers/slack"
	"github.com/sandclave/sandclave/internal/drivers/telegram"
	"github.com/sandclave/sandclave/internal/drivers/webhook"
	"github.com/sandclave/sandclave/internal/drivers/wecom"
)

func (m *Manager) resolveSecrets(ctx context.Context, rec cells.ChannelRecord, sc cells.StoredChannelConfig) (map[string]string, error) {
	out := make(map[string]string, len(sc.SecretFields))
	if m.opts.Creds == nil {
		return out, nil
	}
	bucket := cells.SystemCredBucket(rec.CellID)
	for _, field := range sc.SecretFields {
		svc := cells.ChannelSecretService(rec.ID, field)
		sec, found, err := m.opts.Creds.Get(ctx, bucket, svc)
		if err != nil {
			return nil, err
		}
		if found {
			out[field] = sec.Value
		}
	}
	return out, nil
}

func (m *Manager) mediaPolFor(ch config.Channel) (media.Policy, media.Store) {
	if len(ch.Media.Allow) == 0 || m.opts.MediaStore == nil {
		return media.Policy{}, nil
	}
	maxBytes := int64(ch.Media.MaxBytes)
	if maxBytes <= 0 {
		maxBytes = 8 << 20
	}
	return media.Policy{Allow: ch.Media.Allow, MaxBytes: maxBytes}, m.opts.MediaStore
}

func (m *Manager) buildEntry(ctx context.Context, rec cells.ChannelRecord, cell cells.Cell, pol netguard.Policy) (*managedEntry, error) {
	sc, err := cells.DecodeStoredChannelConfig(rec)
	if err != nil {
		return nil, fmt.Errorf("decode cell channel config: %w", err)
	}
	ch := sc.Config
	ch.Type = cells.NormalizeChannelType(ch.Type)
	secrets, err := m.resolveSecrets(ctx, rec, sc)
	if err != nil {
		return nil, err
	}
	chanName := cells.GenericChannelName(rec.CellID, rec.ID)
	tenantUUID := cells.TenantID(rec.CellID)
	qAgent := cells.Qualify(rec.CellID, ch.Agent)
	path := ""
	if rec.WebhookPathKey != "" {
		path = m.opts.Prefix + rec.WebhookPathKey + "/"
	}
	mpol, mstore := m.mediaPolFor(ch)
	httpClient := m.httpClientForCell(ctx, rec.CellID, 60*time.Second)
	mediaClient := m.mediaClientForCell(ctx, rec.CellID, 60*time.Second)
	log := m.log.With("cell", rec.CellID, "channel_id", rec.ID, "type", ch.Type)

	var (
		drv     gateway.Driver
		handler http.Handler
		closer  func()
		startFn func(context.Context) error
	)

	switch ch.Type {
	case "webhook":
		tok := strings.TrimSpace(secrets["token"])
		if tok == "" {
			return nil, fmt.Errorf("webhook channel in virtual cell requires token")
		}
		var timeout time.Duration
		if ch.Timeout != "" {
			timeout, _ = time.ParseDuration(ch.Timeout)
		}
		d := webhook.New(chanName, path, qAgent, m.opts.Sink, nil, mstore, mpol, webhook.Options{
			Token:           tok,
			Timeout:         timeout,
			Async:           ch.Async,
			DefaultUserUUID: tenantUUID,
		}, pol, log)
		if m.opts.OriginOwner != "" {
			d.SetOriginOwner(m.opts.OriginOwner)
		}
		if ch.Async && m.opts.WebhookStoreTarget != "" {
			if err := d.SetStore(m.opts.WebhookStoreTarget); err != nil {
				log.Warn("cell webhook store unavailable", "err", err)
			} else {
				closer = func() { _ = d.Close() }
			}
		}
		drv, handler = d, d

	case "github":
		sec := strings.TrimSpace(secrets["secret"])
		if sec == "" {
			return nil, fmt.Errorf("github channel in virtual cell requires secret")
		}
		d := github.New(chanName, path, qAgent, sec, m.opts.Sink, nil, log)
		d.SetDefaultUserUUID(tenantUUID)
		drv, handler = d, d

	case "chat":
		keys := decodeKeys(secrets["keys"])
		if len(keys) == 0 {
			return nil, fmt.Errorf("chat channel in virtual cell requires auth: key with at least one key")
		}
		agents := ch.Agents
		if len(agents) == 0 && ch.Agent != "" {
			agents = []string{ch.Agent}
		}
		var timeout time.Duration
		if ch.Timeout != "" {
			timeout, _ = time.ParseDuration(ch.Timeout)
		}
		d := chatapi.New(chanName, chatapi.Options{
			Path:            path,
			Agents:          agents,
			Protocols:       ch.Protocols,
			Auth:            "key",
			Keys:            keys,
			Timeout:         timeout,
			MaxRequestBytes: ch.MaxRequestBytes,
			ExposeReasoning: ch.ExposeReasoning,
			Ready:           m.opts.Ready,
			StopSession:     m.opts.StopSession,
			Store:           mstore,
			Media:           m.opts.MediaSvc,
			Policy:          mpol,
			Requests:        m.opts.ChatRequests,
			OriginOwner:     m.opts.OriginOwner,
			DefaultUserUUID: tenantUUID,
			QualifyAgent: func(a string) string {
				return cells.Qualify(rec.CellID, a)
			},
		}, m.opts.Sink, nil, log)
		drv, handler = d, d

	case "telegram":
		tok := strings.TrimSpace(secrets["token"])
		if tok == "" {
			return nil, fmt.Errorf("telegram channel requires token")
		}
		d := telegram.New(chanName, tok, qAgent, "polling", ch.AllowUsers, "", m.opts.PublicURL, "", m.opts.Sink, nil, mstore, mpol, log)
		d.SetHTTPClient(httpClient)
		d.SetMedia(m.opts.MediaSvc)
		d.SetDefaultUserUUID(tenantUUID)
		if m.opts.OnDrop != nil {
			d.OnDrop = m.opts.OnDrop
		}
		drv = d
		startFn = d.Start

	case "discord":
		tok := strings.TrimSpace(secrets["token"])
		pubKey := strings.TrimSpace(ch.PublicKey)
		if pubKey == "" {
			pubKey = strings.TrimSpace(secrets["public_key"])
		}
		d := discord.New(chanName, qAgent, discord.Options{
			Token:           tok,
			AppID:           ch.AppID,
			PublicKey:       pubKey,
			Mode:            ch.Mode,
			Path:            path,
			PublicURL:       m.opts.PublicURL,
			Scenes:          ch.Scenes,
			APIBase:         ch.APIBase,
			Media:           m.opts.MediaSvc,
			HTTPClient:      httpClient,
			MediaClient:     mediaClient,
			DefaultUserUUID: tenantUUID,
		}, m.opts.Sink, nil, mstore, mpol, log)
		drv = d
		if strings.EqualFold(ch.Mode, "interactions") {
			handler = d
		} else {
			startFn = d.Start
		}

	case "slack":
		d := slack.New(chanName, qAgent, slack.Options{
			BotToken:        secrets["token"],
			AppToken:        secrets["app_token"],
			SigningSecret:   secrets["secret"],
			Mode:            ch.Mode,
			Path:            path,
			PublicURL:       m.opts.PublicURL,
			Scenes:          ch.Scenes,
			APIBase:         ch.APIBase,
			Media:           m.opts.MediaSvc,
			HTTPClient:      httpClient,
			MediaClient:     mediaClient,
			DefaultUserUUID: tenantUUID,
		}, m.opts.Sink, nil, mstore, mpol, log)
		drv = d
		if strings.EqualFold(ch.Mode, "events") {
			handler = d
		} else {
			startFn = d.Start
		}

	case "qq":
		var qqMedia *media.Service
		if m.opts.MediaSvc != nil && m.opts.MediaSvc.CanPresign() {
			qqMedia = m.opts.MediaSvc
		}
		d := qqbot.New(chanName, qAgent, qqbot.Options{
			AppID:           ch.AppID,
			Secret:          secrets["secret"],
			Mode:            ch.Mode,
			Path:            path,
			PublicURL:       m.opts.PublicURL,
			Scenes:          ch.Scenes,
			APIBase:         ch.APIBase,
			Markdown:        ch.Markdown,
			Media:           qqMedia,
			PresignTTL:      m.opts.PresignTTL,
			HTTPClient:      httpClient,
			MediaClient:     mediaClient,
			DefaultUserUUID: tenantUUID,
		}, m.opts.Sink, nil, mstore, mpol, log)
		drv = d
		if strings.EqualFold(ch.Mode, "webhook") {
			handler = d
		} else {
			startFn = d.Start
		}

	case "feishu":
		d := feishu.New(chanName, qAgent, feishu.Options{
			AppID:           ch.AppID,
			Secret:          secrets["secret"],
			Token:           secrets["token"],
			EncryptKey:      secrets["encrypt_key"],
			Mode:            ch.Mode,
			Path:            path,
			PublicURL:       m.opts.PublicURL,
			Scenes:          ch.Scenes,
			APIBase:         ch.APIBase,
			Markdown:        ch.Markdown,
			Media:           m.opts.MediaSvc,
			HTTPClient:      httpClient,
			MediaClient:     mediaClient,
			DefaultUserUUID: tenantUUID,
		}, m.opts.Sink, nil, mstore, mpol, log)
		drv = d
		if strings.EqualFold(ch.Mode, "webhook") {
			handler = d
		} else {
			startFn = d.Start
		}

	case "wecom":
		d := wecom.New(chanName, qAgent, wecom.Options{
			CorpID:          ch.CorpID,
			AgentID:         ch.AgentID,
			Secret:          secrets["secret"],
			Token:           secrets["token"],
			EncryptKey:      secrets["encrypt_key"],
			Path:            path,
			PublicURL:       m.opts.PublicURL,
			APIBase:         ch.APIBase,
			Markdown:        ch.Markdown,
			Media:           m.opts.MediaSvc,
			HTTPClient:      httpClient,
			MediaClient:     mediaClient,
			DefaultUserUUID: tenantUUID,
		}, m.opts.Sink, nil, mstore, mpol, log)
		drv, handler = d, d

	case "onebot11":
		mode := strings.ToLower(strings.TrimSpace(ch.Mode))
		if mode == "" {
			mode = "ws"
		}
		if (mode == "ws_reverse" && strings.TrimSpace(secrets["token"]) == "") ||
			(mode == "webhook" && strings.TrimSpace(secrets["token"]) == "" && strings.TrimSpace(secrets["secret"]) == "") {
			return nil, fmt.Errorf("onebot11 %s in virtual cell requires token or secret", mode)
		}
		d := onebot.NewV11(chanName, qAgent, onebot.V11Options{
			Mode:            mode,
			APIBase:         ch.APIBase,
			Path:            path,
			PublicURL:       m.opts.PublicURL,
			Token:           secrets["token"],
			Secret:          secrets["secret"],
			Scenes:          ch.Scenes,
			Media:           m.opts.MediaSvc,
			HTTPClient:      httpClient,
			MediaClient:     mediaClient,
			DefaultUserUUID: tenantUUID,
			OriginOwner:     m.opts.OriginOwner,
		}, m.opts.Sink, nil, mstore, mpol, log)
		drv, closer = d, d.Close
		if mode == "webhook" || mode == "ws_reverse" {
			handler = d
		} else {
			startFn = d.Start
		}

	case "onebot12":
		mode := strings.ToLower(strings.TrimSpace(ch.Mode))
		if mode == "" {
			mode = "ws"
		}
		if (mode == "ws_reverse" || mode == "webhook") && strings.TrimSpace(secrets["token"]) == "" {
			return nil, fmt.Errorf("onebot12 %s in virtual cell requires token", mode)
		}
		d := onebot.NewV12(chanName, qAgent, onebot.V12Options{
			Mode:            mode,
			APIBase:         ch.APIBase,
			Path:            path,
			PublicURL:       m.opts.PublicURL,
			Token:           secrets["token"],
			Scenes:          ch.Scenes,
			Media:           m.opts.MediaSvc,
			HTTPClient:      httpClient,
			MediaClient:     mediaClient,
			DefaultUserUUID: tenantUUID,
			OriginOwner:     m.opts.OriginOwner,
		}, m.opts.Sink, nil, mstore, mpol, log)
		drv, closer = d, d.Close
		if mode == "webhook" || mode == "ws_reverse" {
			handler = d
		} else {
			startFn = d.Start
		}

	case "email":
		var poll time.Duration
		if ch.PollInterval != "" {
			poll, _ = time.ParseDuration(ch.PollInterval)
		}
		polCopy := pol
		d := email.New(chanName, qAgent, email.Options{
			IMAPHost:        ch.IMAPHost,
			IMAPPort:        ch.IMAPPort,
			SMTPHost:        ch.SMTPHost,
			SMTPPort:        ch.SMTPPort,
			Username:        ch.Username,
			Password:        secrets["password"],
			SMTPUsername:    ch.SMTPUsername,
			SMTPPassword:    secrets["smtp_password"],
			FromAddress:     ch.FromAddress,
			Mailbox:         ch.Mailbox,
			Mode:            ch.Mode,
			PollInterval:    poll,
			MarkSeen:        ch.EmailMarkSeen(),
			AllowFrom:       ch.AllowFrom,
			AllowDomains:    ch.AllowDomains,
			Media:           m.opts.MediaSvc,
			KV:              m.opts.KV,
			NetPolicy:       &polCopy,
			HTTPClient:      mediaClient,
			DefaultUserUUID: tenantUUID,
		}, m.opts.Sink, mstore, mpol, log)
		if m.opts.OnDrop != nil {
			d.OnDrop = m.opts.OnDrop
		}
		drv = d
		startFn = d.Start

	default:
		return nil, fmt.Errorf("unsupported cell channel type %q", ch.Type)
	}

	ent := &managedEntry{
		driver:     drv,
		handler:    handler,
		closer:     closer,
		record:     rec,
		journal:    journalModeForConfig(ch),
		policyHash: pol.Digest(),
		expiresAt:  time.Now().Add(m.opts.CacheTTL),
	}
	_ = cell
	if startFn != nil {
		ent.startFn = startFn
	}
	return ent, nil
}
