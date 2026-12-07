package caps

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/drivers/browser"
)

type capFakePage struct {
	url    string
	closed atomic.Bool
}

func (p *capFakePage) Goto(_ context.Context, url string, _ browser.GotoOpts) (browser.GotoResult, error) {
	p.url = url
	return browser.GotoResult{URL: url, Title: "Nav", Status: 200}, nil
}
func (p *capFakePage) Click(context.Context, string, browser.ClickOpts) error         { return nil }
func (p *capFakePage) Fill(context.Context, string, string, browser.FillOpts) error   { return nil }
func (p *capFakePage) Type(context.Context, string, string, browser.TypeOpts) error   { return nil }
func (p *capFakePage) Press(context.Context, string, string, browser.PressOpts) error { return nil }
func (p *capFakePage) WaitFor(context.Context, string, browser.WaitOpts) error        { return nil }
func (p *capFakePage) Content(_ context.Context, mode string) (browser.ContentResult, error) {
	return browser.ContentResult{
		URL:      p.url,
		Title:    "Title",
		Mode:     mode,
		Text:     "Body text",
		Markdown: "# Title",
		HTML:     "<h1>Title</h1>",
		Links:    []browser.Link{{Text: "Home", Href: p.url}},
	}, nil
}
func (p *capFakePage) Screenshot(context.Context, browser.ScreenshotOpts) (browser.ScreenshotResult, error) {
	return browser.ScreenshotResult{URL: p.url, Format: "png", Mime: "image/png", Data: []byte("PNG")}, nil
}
func (p *capFakePage) Eval(_ context.Context, expr string, _ any) (any, error) { return expr, nil }
func (p *capFakePage) Close() error                                            { p.closed.Store(true); return nil }

type capFakeBackend struct{ last *capFakePage }

func (b *capFakeBackend) Open(_ context.Context, opts browser.OpenOpts) (browser.Page, browser.PageInfo, error) {
	p := &capFakePage{url: opts.URL}
	b.last = p
	return p, browser.PageInfo{URL: opts.URL, Title: "Title", Status: 200}, nil
}
func (b *capFakeBackend) Close() error { return nil }

func TestBrowserHandlers(t *testing.T) {
	mgr := browser.NewManagerWithBackend(config.Browser{}, netguard.Policy{AllowPrivate: true}, &capFakeBackend{})
	defer mgr.Close()

	h := BrowserHandlers(mgr, nil, "bot", nil)
	ctx := session.WithOwner(context.Background(), "sess-1")

	resp, ok := h["browser.open"](ctx, session.Op{URL: "https://example.com"})
	if !ok {
		t.Fatalf("browser.open failed: %s", resp)
	}
	var openOut map[string]any
	if err := json.Unmarshal([]byte(resp), &openOut); err != nil {
		t.Fatal(err)
	}
	handle := openOut["handle"].(string)

	for _, tc := range []struct {
		op   string
		body session.Op
	}{
		{"browser.goto", session.Op{BrowserHandle: handle, URL: "https://example.com/2"}},
		{"browser.click", session.Op{BrowserHandle: handle, Selector: "#btn"}},
		{"browser.fill", session.Op{BrowserHandle: handle, Selector: "#in", Value: "hi"}},
		{"browser.type", session.Op{BrowserHandle: handle, Selector: "#in", Text: "yo"}},
		{"browser.press", session.Op{BrowserHandle: handle, Selector: "#in", KeyName: "Enter"}},
		{"browser.wait_for", session.Op{BrowserHandle: handle, Selector: "#done", State: "visible"}},
		{"browser.content", session.Op{BrowserHandle: handle, Mode: "markdown"}},
		{"browser.screenshot", session.Op{BrowserHandle: handle, ReturnBase64: true}},
		{"browser.eval", session.Op{BrowserHandle: handle, Expression: "() => 1"}},
		{"browser.close", session.Op{BrowserHandle: handle}},
	} {
		r, ok := h[tc.op](ctx, tc.body)
		if !ok {
			t.Fatalf("%s failed: %s", tc.op, r)
		}
	}

	// Gate checks net.browser capability cleanly.
	gated := Gate(h, "net.browser", "bot", map[string]bool{})
	r, ok := gated["browser.open"](ctx, session.Op{URL: "https://example.com"})
	if ok || !strings.Contains(r, "lacks the net.browser capability") {
		t.Fatalf("expected net.browser Gate refusal, got (%v, %s)", ok, r)
	}

	// BrowserHandlersWithPolicy enforces agent host/port ACLs on open and goto.
	aclHandlers := BrowserHandlersWithPolicy(mgr, nil, "bot", nil, netguard.Policy{
		Default:      "deny",
		AllowHosts:   []string{"docs.example.com"},
		AllowPorts:   []uint16{443},
		AllowPrivate: true,
	})
	if badResp, ok := aclHandlers["browser.open"](ctx, session.Op{URL: "https://evil.org"}); ok || !strings.Contains(badResp, "not in allow_hosts") {
		t.Fatalf("expected allow_hosts refusal on browser.open, got (%v, %s)", ok, badResp)
	}
	goodResp, ok := aclHandlers["browser.open"](ctx, session.Op{URL: "https://docs.example.com/start"})
	if !ok {
		t.Fatalf("expected docs.example.com browser.open to pass, got %s", goodResp)
	}
	var goodOut map[string]any
	_ = json.Unmarshal([]byte(goodResp), &goodOut)
	gid := goodOut["handle"].(string)
	if badGoto, ok := aclHandlers["browser.goto"](ctx, session.Op{BrowserHandle: gid, URL: "http://docs.example.com/insecure"}); ok || !strings.Contains(badGoto, "allow_ports") {
		t.Fatalf("expected port 80 refusal on browser.goto, got (%v, %s)", ok, badGoto)
	}
}
