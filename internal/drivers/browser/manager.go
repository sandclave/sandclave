package browser

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/netguard"
)

const (
	defaultMaxChars = 20000
	hardMaxChars    = 2 << 20
	maxLinks        = 500
)

// ErrUnavailable indicates that the browser engine is not configured.
var ErrUnavailable = errors.New("browser engine is not configured (set browser.enabled: true, ws_endpoint, or cdp_url)")

type managedPage struct {
	id       string
	owner    string
	page     Page
	policy   netguard.Policy
	lastUsed time.Time
}

// Manager owns active Playwright browser handles, enforces per-session ownership,
// concurrency caps, netguard URL filtering, and idle handle eviction.
type Manager struct {
	cfg            config.Browser
	policy         netguard.Policy
	log            *slog.Logger
	backendFactory func() (Backend, error)

	mu        sync.Mutex
	backend   Backend
	pages     map[string]*managedPage
	inFlight  int
	closed    bool
	stopReap  chan struct{}
	closeOnce sync.Once
}

// NewManager creates a Playwright browser manager from configuration.
// If cfg is not configured, browser operations return ErrUnavailable cleanly.
func NewManager(cfg config.Browser, policy netguard.Policy, log *slog.Logger) *Manager {
	m := &Manager{
		cfg:    cfg,
		policy: policy,
		log:    log,
		pages:  map[string]*managedPage{},
	}
	if cfg.Configured() {
		m.backendFactory = func() (Backend, error) {
			return newPlaywrightBackend(cfg, policy, log)
		}
		m.startReaper()
	}
	return m
}

// NewManagerWithBackend creates a Manager backed by a custom Backend (for tests).
func NewManagerWithBackend(cfg config.Browser, policy netguard.Policy, b Backend) *Manager {
	cfg.Enabled = true
	m := &Manager{
		cfg:     cfg,
		policy:  policy,
		log:     slog.Default(),
		backend: b,
		pages:   map[string]*managedPage{},
		backendFactory: func() (Backend, error) {
			return b, nil
		},
	}
	m.startReaper()
	return m
}

// Configured reports whether the manager has a configured browser backend.
func (m *Manager) Configured() bool {
	return m != nil && m.backendFactory != nil
}

func (m *Manager) startReaper() {
	idle := m.cfg.IdleTimeoutD()
	if idle <= 0 {
		return
	}
	m.stopReap = make(chan struct{})
	interval := idle / 2
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-m.stopReap:
				return
			case <-t.C:
				m.reapIdle(idle)
			}
		}
	}()
}

func (m *Manager) reapIdle(idle time.Duration) {
	now := time.Now()
	var stale []*managedPage
	m.mu.Lock()
	if !m.closed {
		for id, mp := range m.pages {
			if now.Sub(mp.lastUsed) >= idle {
				delete(m.pages, id)
				stale = append(stale, mp)
			}
		}
	}
	m.mu.Unlock()
	for _, mp := range stale {
		_ = mp.page.Close()
		if m.log != nil {
			m.log.Debug("closed idle browser session", "handle", mp.id, "owner", mp.owner)
		}
	}
}

func (m *Manager) ensureBackend() (Backend, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, errors.New("browser manager is closed")
	}
	if m.backendFactory == nil {
		return nil, ErrUnavailable
	}
	if m.backend != nil {
		return m.backend, nil
	}
	b, err := m.backendFactory()
	if err != nil {
		return nil, err
	}
	m.backend = b
	return b, nil
}

// CheckURL verifies that rawURL uses http or https and satisfies policy's host,
// port, CIDR, and non-public IP ACLs.
func CheckURL(ctx context.Context, policy netguard.Policy, rawURL string, allowData bool) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return errors.New("browser: url is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("browser: invalid url %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if allowData && (scheme == "about" || scheme == "data" || scheme == "blob") {
		if policy.DenyAll {
			return policy.CheckHost("")
		}
		return nil
	}
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("browser: scheme %q is not allowed (must be http or https)", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("browser: url %q has no host", rawURL)
	}
	port := uint16(80)
	if scheme == "https" {
		port = 443
	}
	if pStr := u.Port(); pStr != "" {
		n, perr := strconv.ParseUint(pStr, 10, 16)
		if perr != nil || n == 0 {
			return fmt.Errorf("browser: invalid port %q in url %q", pStr, rawURL)
		}
		port = uint16(n)
	}
	if err := policy.CheckHostPort(host, port); err != nil {
		return err
	}
	if policy.AllowPrivate && len(policy.DenyCIDRs) == 0 {
		return nil
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return policy.Check(ip)
	}
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return policy.Check(netip.AddrFrom4([4]byte{127, 0, 0, 1}))
	}
	if policy.UsesProxyDNSFor(host) {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ips, err := policy.Resolver().LookupNetIP(ctx, "ip", host)
	if err != nil {
		return fmt.Errorf("browser: resolve %q: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("browser: resolve %q returned no addresses", host)
	}
	for _, ip := range ips {
		if err := policy.Check(ip); err != nil {
			return err
		}
	}
	return nil
}

// Open starts a new isolated browser page owned by owner.
func (m *Manager) Open(ctx context.Context, owner string, opts OpenOpts) (PageInfo, error) {
	if m == nil || !m.Configured() {
		return PageInfo{}, ErrUnavailable
	}
	effectivePol := m.policy
	if opts.Policy != nil {
		effectivePol = m.policy.Narrow(*opts.Policy)
		if opts.Policy.EgressOverride {
			effectivePol.Egress = opts.Policy.Egress.Clone()
			effectivePol.EgressOverride = true
		}
	}
	optsCopy := opts
	optsCopy.Policy = &effectivePol

	if opts.URL != "" {
		if err := CheckURL(ctx, effectivePol, opts.URL, false); err != nil {
			return PageInfo{}, err
		}
	}
	b, err := m.ensureBackend()
	if err != nil {
		return PageInfo{}, err
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return PageInfo{}, errors.New("browser manager is closed")
	}
	maxSess := m.cfg.MaxSessionsN()
	if len(m.pages)+m.inFlight >= maxSess {
		m.mu.Unlock()
		return PageInfo{}, fmt.Errorf("browser: max concurrent sessions (%d) reached; close an open page first", maxSess)
	}
	m.inFlight++
	m.mu.Unlock()

	page, info, err := b.Open(ctx, optsCopy)

	m.mu.Lock()
	m.inFlight--
	if err != nil {
		m.mu.Unlock()
		return PageInfo{}, err
	}
	if m.closed {
		m.mu.Unlock()
		_ = page.Close()
		return PageInfo{}, errors.New("browser manager is closed")
	}
	id := "br_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	m.pages[id] = &managedPage{
		id:       id,
		owner:    owner,
		page:     page,
		policy:   effectivePol,
		lastUsed: time.Now(),
	}
	m.mu.Unlock()

	info.ID = id
	return info, nil
}

func (m *Manager) lookupManaged(owner, handleID string) (*managedPage, error) {
	if m == nil || !m.Configured() {
		return nil, ErrUnavailable
	}
	id := strings.TrimSpace(handleID)
	if id == "" {
		return nil, errors.New("browser: handle is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, errors.New("browser manager is closed")
	}
	mp, ok := m.pages[id]
	if !ok {
		return nil, fmt.Errorf("browser: handle %q not found or expired", id)
	}
	if mp.owner != owner {
		return nil, fmt.Errorf("browser: handle %q is owned by another session", id)
	}
	mp.lastUsed = time.Now()
	return mp, nil
}

func (m *Manager) lookup(owner, handleID string) (Page, error) {
	mp, err := m.lookupManaged(owner, handleID)
	if err != nil {
		return nil, err
	}
	return mp.page, nil
}

// Goto navigates an open page to targetURL, enforcing that page's narrowed ACL.
func (m *Manager) Goto(ctx context.Context, owner, handleID, targetURL string, opts GotoOpts) (GotoResult, error) {
	mp, err := m.lookupManaged(owner, handleID)
	if err != nil {
		return GotoResult{}, err
	}
	if err := CheckURL(ctx, mp.policy, targetURL, false); err != nil {
		return GotoResult{}, err
	}
	return mp.page.Goto(ctx, targetURL, opts)
}

// Click clicks selector on an open page.
func (m *Manager) Click(ctx context.Context, owner, handleID, selector string, opts ClickOpts) error {
	if strings.TrimSpace(selector) == "" {
		return errors.New("browser.click: selector is required")
	}
	p, err := m.lookup(owner, handleID)
	if err != nil {
		return err
	}
	return p.Click(ctx, selector, opts)
}

// Fill fills value into selector on an open page.
func (m *Manager) Fill(ctx context.Context, owner, handleID, selector, value string, opts FillOpts) error {
	if strings.TrimSpace(selector) == "" {
		return errors.New("browser.fill: selector is required")
	}
	p, err := m.lookup(owner, handleID)
	if err != nil {
		return err
	}
	return p.Fill(ctx, selector, value, opts)
}

// Type types text key-by-key into selector on an open page.
func (m *Manager) Type(ctx context.Context, owner, handleID, selector, text string, opts TypeOpts) error {
	if strings.TrimSpace(selector) == "" {
		return errors.New("browser.type: selector is required")
	}
	p, err := m.lookup(owner, handleID)
	if err != nil {
		return err
	}
	return p.Type(ctx, selector, text, opts)
}

// Press sends a key press event to selector on an open page.
func (m *Manager) Press(ctx context.Context, owner, handleID, selector, key string, opts PressOpts) error {
	if strings.TrimSpace(selector) == "" {
		return errors.New("browser.press: selector is required")
	}
	if strings.TrimSpace(key) == "" {
		return errors.New("browser.press: key is required")
	}
	p, err := m.lookup(owner, handleID)
	if err != nil {
		return err
	}
	return p.Press(ctx, selector, key, opts)
}

// WaitFor waits for selector to satisfy opts.State.
func (m *Manager) WaitFor(ctx context.Context, owner, handleID, selector string, opts WaitOpts) error {
	if strings.TrimSpace(selector) == "" {
		return errors.New("browser.wait_for: selector is required")
	}
	p, err := m.lookup(owner, handleID)
	if err != nil {
		return err
	}
	return p.WaitFor(ctx, selector, opts)
}

// Content reads normalized text, html, markdown, or links from an open page.
func (m *Manager) Content(ctx context.Context, owner, handleID string, opts ContentOpts) (ContentResult, error) {
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "text"
	}
	if !ModeValid(mode) {
		return ContentResult{}, fmt.Errorf("browser.content: unknown mode %q (want text, html, markdown, or links)", opts.Mode)
	}
	p, err := m.lookup(owner, handleID)
	if err != nil {
		return ContentResult{}, err
	}
	res, err := p.Content(ctx, mode)
	if err != nil {
		return ContentResult{}, err
	}
	res.Mode = mode
	limit := defaultMaxChars
	if opts.MaxChars != nil {
		if *opts.MaxChars <= 0 {
			limit = hardMaxChars
		} else if *opts.MaxChars < hardMaxChars {
			limit = *opts.MaxChars
		} else {
			limit = hardMaxChars
		}
	}

	switch mode {
	case "text":
		res.Chars = len(res.Text)
		if len(res.Text) > limit {
			res.Text = strings.ToValidUTF8(res.Text[:limit], "")
			res.Truncated = true
		}
	case "html":
		res.Chars = len(res.HTML)
		if len(res.HTML) > limit {
			res.HTML = strings.ToValidUTF8(res.HTML[:limit], "")
			res.Truncated = true
		}
	case "markdown":
		res.Chars = len(res.Markdown)
		if len(res.Markdown) > limit {
			res.Markdown = strings.ToValidUTF8(res.Markdown[:limit], "")
			res.Truncated = true
		}
	case "links":
		res.Count = len(res.Links)
		if len(res.Links) > maxLinks {
			res.Links = res.Links[:maxLinks]
			res.Truncated = true
		}
	}
	return res, nil
}

// Screenshot captures a PNG or JPEG screenshot of an open page.
func (m *Manager) Screenshot(ctx context.Context, owner, handleID string, opts ScreenshotOpts) (ScreenshotResult, error) {
	p, err := m.lookup(owner, handleID)
	if err != nil {
		return ScreenshotResult{}, err
	}
	if opts.Format == "" {
		opts.Format = "png"
	}
	return p.Screenshot(ctx, opts)
}

// Eval runs a JavaScript expression inside the page context.
func (m *Manager) Eval(ctx context.Context, owner, handleID, expression string, arg any) (any, error) {
	if strings.TrimSpace(expression) == "" {
		return nil, errors.New("browser.eval: expression is required")
	}
	p, err := m.lookup(owner, handleID)
	if err != nil {
		return nil, err
	}
	return p.Eval(ctx, expression, arg)
}

// CloseHandle closes one open browser page owned by owner.
func (m *Manager) CloseHandle(owner, handleID string) error {
	if m == nil {
		return nil
	}
	id := strings.TrimSpace(handleID)
	if id == "" {
		return errors.New("browser.close: handle is required")
	}
	m.mu.Lock()
	mp, ok := m.pages[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("browser: handle %q not found", id)
	}
	if mp.owner != owner {
		m.mu.Unlock()
		return fmt.Errorf("browser: handle %q is owned by another session", id)
	}
	delete(m.pages, id)
	m.mu.Unlock()
	return mp.page.Close()
}

// CloseOwner closes every open browser handle owned by owner.
func (m *Manager) CloseOwner(owner string) {
	if m == nil {
		return
	}
	var owned []*managedPage
	m.mu.Lock()
	for id, mp := range m.pages {
		if mp.owner == owner {
			delete(m.pages, id)
			owned = append(owned, mp)
		}
	}
	m.mu.Unlock()
	for _, mp := range owned {
		_ = mp.page.Close()
	}
}

// Close shuts down the reaper, all open pages, and the Playwright backend.
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	var firstErr error
	m.closeOnce.Do(func() {
		if m.stopReap != nil {
			close(m.stopReap)
		}
		m.mu.Lock()
		m.closed = true
		pages := make([]*managedPage, 0, len(m.pages))
		for id, mp := range m.pages {
			delete(m.pages, id)
			pages = append(pages, mp)
		}
		b := m.backend
		m.backend = nil
		m.mu.Unlock()

		for _, mp := range pages {
			if err := mp.page.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if b != nil {
			if err := b.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}
