package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/playwright-community/playwright-go"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/netguard"
)

type playwrightBackend struct {
	cfg     config.Browser
	policy  netguard.Policy
	log     *slog.Logger
	pw      *playwright.Playwright
	browser playwright.Browser
	proxy   *netguard.EgressProxy
	mu      sync.Mutex
	closed  bool
}

func newPlaywrightBackend(cfg config.Browser, policy netguard.Policy, log *slog.Logger) (*playwrightBackend, error) {
	if cfg.EngineName() == "webkit" && (!policy.AllowPrivate || !policy.Egress.IsZero() || len(policy.AllowHosts) > 0 || len(policy.DenyHosts) > 0 || len(policy.DenyCIDRs) > 0 || len(policy.AllowPorts) > 0 || len(policy.DenyPorts) > 0 || policy.DenyAll) {
		return nil, fmt.Errorf("playwright: webkit engine does not support egress proxy isolation; use chromium or firefox")
	}
	if strings.TrimSpace(cfg.WSEndpoint) != "" && !policy.Egress.IsZero() {
		return nil, fmt.Errorf("playwright: remote ws_endpoint cannot enforce configured net.egress policy")
	}
	if strings.TrimSpace(cfg.CDPURL) != "" && !policy.Egress.IsZero() {
		return nil, fmt.Errorf("playwright: remote cdp_url cannot enforce configured net.egress policy")
	}

	runOpts := &playwright.RunOptions{}
	if strings.TrimSpace(cfg.DriverDir) != "" {
		runOpts.DriverDirectory = cfg.DriverDir
	}
	pw, err := playwright.Run(runOpts)
	if err != nil {
		return nil, fmt.Errorf("playwright start: %w", err)
	}

	var bt playwright.BrowserType
	switch cfg.EngineName() {
	case "firefox":
		bt = pw.Firefox
	case "webkit":
		bt = pw.WebKit
	default:
		bt = pw.Chromium
	}

	var br playwright.Browser
	var proxy *netguard.EgressProxy
	switch {
	case strings.TrimSpace(cfg.WSEndpoint) != "":
		if log != nil {
			log.Warn("browser connected via ws_endpoint: netguard enforced via request routing rather than local dial proxy")
		}
		br, err = bt.Connect(cfg.WSEndpoint)
	case strings.TrimSpace(cfg.CDPURL) != "":
		if log != nil {
			log.Warn("browser connected via cdp_url: netguard enforced via request routing rather than local dial proxy")
		}
		br, err = pw.Chromium.ConnectOverCDP(cfg.CDPURL)
	default:
		proxy, err = netguard.NewEgressProxy(log)
		if err != nil {
			_ = pw.Stop()
			return nil, fmt.Errorf("playwright egress proxy: %w", err)
		}
		launchOpts := playwright.BrowserTypeLaunchOptions{
			Headless: playwright.Bool(cfg.IsHeadless()),
		}
		if cfg.EngineName() == "" || cfg.EngineName() == "chromium" {
			launchOpts.Args = []string{
				"--proxy-bypass-list=<-loopback>",
				"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
				"--disable-background-networking",
				"--disable-quic",
				"--dns-prefetch-disable",
				"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
				"--disable-features=AsyncDns,DnsOverHttps,WebTransport",
			}
		}
		if cfg.EngineName() == "firefox" {
			launchOpts.FirefoxUserPrefs = map[string]interface{}{
				"network.proxy.allow_hijacking_localhost": true,
				"network.proxy.no_proxies_on":             "",
				"network.dns.disablePrefetch":             true,
				"network.prefetch-next":                   false,
				"network.http.http3.enable":               false,
				"network.trr.mode":                        5,
				"media.peerconnection.enabled":            false,
			}
		}
		if strings.TrimSpace(cfg.ExecutablePath) != "" {
			launchOpts.ExecutablePath = playwright.String(cfg.ExecutablePath)
		}
		br, err = bt.Launch(launchOpts)
	}
	if err != nil {
		if proxy != nil {
			_ = proxy.Close()
		}
		_ = pw.Stop()
		return nil, fmt.Errorf("playwright launch/connect (%s): %w", cfg.EngineName(), err)
	}

	return &playwrightBackend{
		cfg:     cfg,
		policy:  policy,
		log:     log,
		pw:      pw,
		browser: br,
		proxy:   proxy,
	}, nil
}

func (b *playwrightBackend) defaultTimeoutMS(overrideMS int) float64 {
	if overrideMS > 0 {
		return float64(overrideMS)
	}
	return float64(b.cfg.TimeoutD().Milliseconds())
}

func (b *playwrightBackend) Open(ctx context.Context, opts OpenOpts) (Page, PageInfo, error) {
	pagePolicy := b.policy
	if opts.Policy != nil {
		pagePolicy = *opts.Policy
	}

	ctxOpts := playwright.BrowserNewContextOptions{}
	if opts.ViewportWidth > 0 && opts.ViewportHeight > 0 {
		ctxOpts.Viewport = &playwright.Size{
			Width:  opts.ViewportWidth,
			Height: opts.ViewportHeight,
		}
	}
	if strings.TrimSpace(opts.UserAgent) != "" {
		ctxOpts.UserAgent = playwright.String(opts.UserAgent)
	}
	var unregProxy func()
	if b.proxy != nil {
		tok, unreg := b.proxy.Register(pagePolicy)
		unregProxy = unreg
		ctxOpts.Proxy = &playwright.Proxy{
			Server:   b.proxy.URL(),
			Bypass:   playwright.String("<-loopback>"),
			Username: playwright.String(tok),
			Password: playwright.String(tok),
		}
	} else if !pagePolicy.Egress.IsZero() {
		return nil, PageInfo{}, fmt.Errorf("playwright: remote browser backend cannot enforce configured net.egress policy")
	}

	bctx, err := b.browser.NewContext(ctxOpts)
	if err != nil {
		if unregProxy != nil {
			unregProxy()
		}
		return nil, PageInfo{}, fmt.Errorf("playwright new context: %w", err)
	}

	if err := bctx.Route("**/*", func(route playwright.Route) {
		reqURL := route.Request().URL()
		if err := CheckURL(context.Background(), pagePolicy, reqURL, true); err != nil {
			if b.log != nil {
				b.log.Warn("browser blocked request by netguard", "url", reqURL, "err", err)
			}
			_ = route.Abort("accessdenied")
			return
		}
		_ = route.Continue()
	}); err != nil {
		_ = bctx.Close()
		if unregProxy != nil {
			unregProxy()
		}
		return nil, PageInfo{}, fmt.Errorf("playwright route guard: %w", err)
	}

	if err := bctx.RouteWebSocket("**/*", func(ws playwright.WebSocketRoute) {
		// Check the HTTP upgrade endpoint before establishing a server socket.
		raw := ws.URL()
		target := "http" + strings.TrimPrefix(raw, "ws")
		if !(strings.HasPrefix(raw, "ws://") || strings.HasPrefix(raw, "wss://")) || CheckURL(context.Background(), pagePolicy, target, false) != nil {
			ws.Close()
			return
		}
		if _, err := ws.ConnectToServer(); err != nil {
			ws.Close()
		}
	}); err != nil {
		_ = bctx.Close()
		if unregProxy != nil {
			unregProxy()
		}
		return nil, PageInfo{}, fmt.Errorf("playwright websocket guard: %w", err)
	}
	pg, err := bctx.NewPage()
	if err != nil {
		_ = bctx.Close()
		if unregProxy != nil {
			unregProxy()
		}
		return nil, PageInfo{}, fmt.Errorf("playwright new page: %w", err)
	}

	defaultMS := b.defaultTimeoutMS(opts.TimeoutMS)
	pg.SetDefaultTimeout(defaultMS)

	pwPage := &playwrightPage{
		backend:         b,
		ctx:             bctx,
		page:            pg,
		unregisterProxy: unregProxy,
	}

	info := PageInfo{URL: pg.URL()}
	if opts.URL != "" {
		gres, err := pwPage.Goto(ctx, opts.URL, GotoOpts{
			WaitUntil: opts.WaitUntil,
			TimeoutMS: opts.TimeoutMS,
		})
		if err != nil {
			_ = pwPage.Close()
			return nil, PageInfo{}, err
		}
		info.URL = gres.URL
		info.Title = gres.Title
		info.Status = gres.Status
	}
	return pwPage, info, nil
}

func (b *playwrightBackend) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	b.mu.Unlock()

	var firstErr error
	if b.browser != nil {
		if err := b.browser.Close(); err != nil {
			firstErr = err
		}
	}
	if b.proxy != nil {
		if err := b.proxy.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if b.pw != nil {
		if err := b.pw.Stop(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

type playwrightPage struct {
	backend         *playwrightBackend
	ctx             playwright.BrowserContext
	page            playwright.Page
	unregisterProxy func()
	closeOnce       sync.Once
}

func parseWaitUntil(raw string) *playwright.WaitUntilState {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "load":
		return playwright.WaitUntilStateLoad
	case "domcontentloaded":
		return playwright.WaitUntilStateDomcontentloaded
	case "networkidle", "networkidle0", "networkidle2":
		return playwright.WaitUntilStateNetworkidle
	case "commit":
		return playwright.WaitUntilStateCommit
	default:
		return playwright.WaitUntilStateLoad
	}
}

func (p *playwrightPage) Goto(_ context.Context, rawURL string, opts GotoOpts) (GotoResult, error) {
	timeoutMS := p.backend.defaultTimeoutMS(opts.TimeoutMS)
	resp, err := p.page.Goto(rawURL, playwright.PageGotoOptions{
		WaitUntil: parseWaitUntil(opts.WaitUntil),
		Timeout:   playwright.Float(timeoutMS),
	})
	if err != nil {
		return GotoResult{}, fmt.Errorf("browser.goto: %w", err)
	}
	title, _ := p.page.Title()
	status := 0
	if resp != nil {
		status = resp.Status()
	}
	return GotoResult{
		URL:    p.page.URL(),
		Title:  title,
		Status: status,
	}, nil
}

func (p *playwrightPage) Click(_ context.Context, selector string, opts ClickOpts) error {
	co := playwright.PageClickOptions{
		Timeout: playwright.Float(p.backend.defaultTimeoutMS(opts.TimeoutMS)),
	}
	switch strings.ToLower(strings.TrimSpace(opts.Button)) {
	case "right":
		co.Button = playwright.MouseButtonRight
	case "middle":
		co.Button = playwright.MouseButtonMiddle
	case "left":
		co.Button = playwright.MouseButtonLeft
	}
	if opts.ClickCount > 0 {
		co.ClickCount = playwright.Int(opts.ClickCount)
	}
	return p.page.Click(selector, co)
}

func (p *playwrightPage) Fill(_ context.Context, selector, value string, opts FillOpts) error {
	return p.page.Fill(selector, value, playwright.PageFillOptions{
		Timeout: playwright.Float(p.backend.defaultTimeoutMS(opts.TimeoutMS)),
	})
}

func (p *playwrightPage) Type(_ context.Context, selector, text string, opts TypeOpts) error {
	to := playwright.PageTypeOptions{
		Timeout: playwright.Float(p.backend.defaultTimeoutMS(opts.TimeoutMS)),
	}
	if opts.DelayMS > 0 {
		to.Delay = playwright.Float(float64(opts.DelayMS))
	}
	return p.page.Type(selector, text, to)
}

func (p *playwrightPage) Press(_ context.Context, selector, key string, opts PressOpts) error {
	return p.page.Press(selector, key, playwright.PagePressOptions{
		Timeout: playwright.Float(p.backend.defaultTimeoutMS(opts.TimeoutMS)),
	})
}

func (p *playwrightPage) WaitFor(_ context.Context, selector string, opts WaitOpts) error {
	wo := playwright.PageWaitForSelectorOptions{
		Timeout: playwright.Float(p.backend.defaultTimeoutMS(opts.TimeoutMS)),
	}
	switch strings.ToLower(strings.TrimSpace(opts.State)) {
	case "attached":
		wo.State = playwright.WaitForSelectorStateAttached
	case "detached":
		wo.State = playwright.WaitForSelectorStateDetached
	case "hidden":
		wo.State = playwright.WaitForSelectorStateHidden
	case "visible", "":
		wo.State = playwright.WaitForSelectorStateVisible
	}
	_, err := p.page.WaitForSelector(selector, wo)
	return err
}

const domToMarkdownJS = `() => {
  const blocks = [];
  const skip = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "SVG"]);
  function textOf(el) {
    return (el.innerText || el.textContent || "").replace(/\s+/g, " ").trim();
  }
  function walk(node) {
    if (!node || node.nodeType !== 1) return;
    if (skip.has(node.tagName)) return;
    const tag = node.tagName;
    if (/^H[1-6]$/.test(tag)) {
      const t = textOf(node);
      if (t) blocks.push("#".repeat(Number(tag[1])) + " " + t);
      return;
    }
    if (tag === "PRE") {
      const t = (node.innerText || node.textContent || "").trimEnd();
      const fence = String.fromCharCode(96).repeat(3);
      if (t) blocks.push(fence + "\n" + t + "\n" + fence);
      return;
    }
    if (tag === "LI") {
      const t = textOf(node);
      if (t) blocks.push("- " + t);
      return;
    }
    if (tag === "P" || tag === "BLOCKQUOTE") {
      const t = textOf(node);
      if (t) blocks.push(tag === "BLOCKQUOTE" ? "> " + t : t);
      return;
    }
    for (const child of node.children) walk(child);
  }
  const root = document.body || document.documentElement;
  walk(root);
  if (blocks.length === 0 && root) {
    return (root.innerText || root.textContent || "").trim();
  }
  return blocks.join("\n\n");
}`

const extractLinksJS = `() => {
  return Array.from(document.querySelectorAll("a[href]")).map((a) => ({
    text: (a.innerText || a.textContent || "").replace(/\s+/g, " ").trim().slice(0, 200),
    href: String(a.href || ""),
  })).filter((l) => l.href);
}`

func (p *playwrightPage) Content(_ context.Context, mode string) (ContentResult, error) {
	title, _ := p.page.Title()
	out := ContentResult{
		URL:   p.page.URL(),
		Title: title,
		Mode:  mode,
	}
	switch mode {
	case "html":
		html, err := p.page.Content()
		if err != nil {
			return ContentResult{}, err
		}
		out.HTML = html
	case "text":
		val, err := p.page.Evaluate(`() => document.body ? (document.body.innerText || document.body.textContent || "") : ""`)
		if err != nil {
			return ContentResult{}, err
		}
		out.Text, _ = val.(string)
	case "markdown":
		val, err := p.page.Evaluate(domToMarkdownJS)
		if err != nil {
			return ContentResult{}, err
		}
		out.Markdown, _ = val.(string)
	case "links":
		val, err := p.page.Evaluate(extractLinksJS)
		if err != nil {
			return ContentResult{}, err
		}
		b, err := json.Marshal(val)
		if err != nil {
			return ContentResult{}, err
		}
		var links []Link
		if err := json.Unmarshal(b, &links); err != nil {
			return ContentResult{}, err
		}
		out.Links = links
	}
	return out, nil
}

func (p *playwrightPage) Screenshot(_ context.Context, opts ScreenshotOpts) (ScreenshotResult, error) {
	format := strings.ToLower(strings.TrimSpace(opts.Format))
	if format == "" {
		format = "png"
	}
	so := playwright.PageScreenshotOptions{
		FullPage: playwright.Bool(opts.FullPage),
		Timeout:  playwright.Float(p.backend.defaultTimeoutMS(opts.TimeoutMS)),
	}
	mime := "image/png"
	if format == "jpeg" || format == "jpg" {
		format = "jpeg"
		mime = "image/jpeg"
		so.Type = playwright.ScreenshotTypeJpeg
	} else {
		format = "png"
		so.Type = playwright.ScreenshotTypePng
	}
	data, err := p.page.Screenshot(so)
	if err != nil {
		return ScreenshotResult{}, err
	}
	return ScreenshotResult{
		URL:    p.page.URL(),
		Format: format,
		Mime:   mime,
		Data:   data,
	}, nil
}

func (p *playwrightPage) Eval(_ context.Context, expression string, arg any) (any, error) {
	if arg != nil {
		return p.page.Evaluate(expression, arg)
	}
	return p.page.Evaluate(expression)
}

func (p *playwrightPage) Close() error {
	var firstErr error
	p.closeOnce.Do(func() {
		if p.page != nil {
			if err := p.page.Close(); err != nil {
				firstErr = err
			}
		}
		if p.ctx != nil {
			if err := p.ctx.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if p.unregisterProxy != nil {
			p.unregisterProxy()
		}
	})
	return firstErr
}
