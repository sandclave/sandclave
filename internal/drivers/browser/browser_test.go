package browser

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/netguard"
)

type fakePage struct {
	url    string
	title  string
	text   string
	html   string
	md     string
	links  []Link
	shot   []byte
	closed atomic.Bool
	clicks int
	fills  map[string]string
	types  map[string]string
	press  []string
	waits  []string
}

func (p *fakePage) Goto(_ context.Context, url string, _ GotoOpts) (GotoResult, error) {
	p.url = url
	return GotoResult{URL: p.url, Title: p.title, Status: 200}, nil
}

func (p *fakePage) Click(_ context.Context, selector string, _ ClickOpts) error {
	p.clicks++
	return nil
}

func (p *fakePage) Fill(_ context.Context, selector, value string, _ FillOpts) error {
	if p.fills == nil {
		p.fills = map[string]string{}
	}
	p.fills[selector] = value
	return nil
}

func (p *fakePage) Type(_ context.Context, selector, text string, _ TypeOpts) error {
	if p.types == nil {
		p.types = map[string]string{}
	}
	p.types[selector] += text
	return nil
}

func (p *fakePage) Press(_ context.Context, selector, key string, _ PressOpts) error {
	p.press = append(p.press, selector+":"+key)
	return nil
}

func (p *fakePage) WaitFor(_ context.Context, selector string, opts WaitOpts) error {
	p.waits = append(p.waits, selector+":"+opts.State)
	return nil
}

func (p *fakePage) Content(_ context.Context, mode string) (ContentResult, error) {
	return ContentResult{
		URL:      p.url,
		Title:    p.title,
		Mode:     mode,
		Text:     p.text,
		HTML:     p.html,
		Markdown: p.md,
		Links:    p.links,
	}, nil
}

func (p *fakePage) Screenshot(_ context.Context, opts ScreenshotOpts) (ScreenshotResult, error) {
	fmtName := opts.Format
	if fmtName == "" {
		fmtName = "png"
	}
	return ScreenshotResult{
		URL:    p.url,
		Format: fmtName,
		Mime:   "image/" + fmtName,
		Data:   p.shot,
	}, nil
}

func (p *fakePage) Eval(_ context.Context, expression string, arg any) (any, error) {
	return map[string]any{"expr": expression, "arg": arg}, nil
}

func (p *fakePage) Close() error {
	p.closed.Store(true)
	return nil
}

type fakeBackend struct {
	pages  []*fakePage
	closed atomic.Bool
}

func (b *fakeBackend) Open(_ context.Context, opts OpenOpts) (Page, PageInfo, error) {
	p := &fakePage{
		url:   opts.URL,
		title: "Example Page",
		text:  "Hello world from Playwright",
		html:  "<html><body><h1>Hello</h1></body></html>",
		md:    "# Hello",
		links: []Link{{Text: "Docs", Href: "https://example.com/docs"}},
		shot:  []byte{0x89, 'P', 'N', 'G'},
	}
	b.pages = append(b.pages, p)
	return p, PageInfo{URL: p.url, Title: p.title, Status: 200}, nil
}

func (b *fakeBackend) Close() error {
	b.closed.Store(true)
	return nil
}

func TestUnconfiguredManagerReturnsUnavailable(t *testing.T) {
	m := NewManager(config.Browser{}, netguard.Policy{}, nil)
	defer m.Close()
	if m.Configured() {
		t.Fatal("empty config should report Configured=false")
	}
	_, err := m.Open(context.Background(), "s1", OpenOpts{URL: "https://example.com"})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("got %v; want ErrUnavailable", err)
	}
}

func TestManagerLifecycleIsolationAndTruncation(t *testing.T) {
	fb := &fakeBackend{}
	m := NewManagerWithBackend(config.Browser{MaxSessions: 2}, netguard.Policy{AllowPrivate: true}, fb)
	defer m.Close()

	info, err := m.Open(context.Background(), "sess-a", OpenOpts{URL: "https://example.com"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !strings.HasPrefix(info.ID, "br_") {
		t.Fatalf("expected br_ handle prefix, got %q", info.ID)
	}

	// Cross-session access must be refused.
	if err := m.Click(context.Background(), "sess-b", info.ID, "#go", ClickOpts{}); err == nil || !strings.Contains(err.Error(), "another session") {
		t.Fatalf("expected ownership error, got %v", err)
	}

	if err := m.Fill(context.Background(), "sess-a", info.ID, "input[name=q]", "sandclave", FillOpts{}); err != nil {
		t.Fatal(err)
	}
	if err := m.Type(context.Background(), "sess-a", info.ID, "input[name=q]", "!", TypeOpts{DelayMS: 5}); err != nil {
		t.Fatal(err)
	}
	if err := m.Press(context.Background(), "sess-a", info.ID, "input[name=q]", "Enter", PressOpts{}); err != nil {
		t.Fatal(err)
	}
	if err := m.WaitFor(context.Background(), "sess-a", info.ID, "#results", WaitOpts{State: "visible"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Goto(context.Background(), "sess-a", info.ID, "https://example.com/next", GotoOpts{}); err != nil {
		t.Fatal(err)
	}

	// Truncation check.
	fb.pages[0].text = strings.Repeat("a", 50)
	maxTen := 10
	cres, err := m.Content(context.Background(), "sess-a", info.ID, ContentOpts{Mode: "text", MaxChars: &maxTen})
	if err != nil {
		t.Fatal(err)
	}
	if cres.Chars != 50 || !cres.Truncated || len(cres.Text) != 10 {
		t.Fatalf("unexpected truncation result: %+v", cres)
	}

	linksRes, err := m.Content(context.Background(), "sess-a", info.ID, ContentOpts{Mode: "links"})
	if err != nil || linksRes.Count != 1 || len(linksRes.Links) != 1 {
		t.Fatalf("unexpected links result: %+v, err=%v", linksRes, err)
	}

	shot, err := m.Screenshot(context.Background(), "sess-a", info.ID, ScreenshotOpts{})
	if err != nil || shot.Mime != "image/png" || len(shot.Data) == 0 {
		t.Fatalf("unexpected screenshot result: %+v, err=%v", shot, err)
	}

	ev, err := m.Eval(context.Background(), "sess-a", info.ID, "() => 42", map[string]any{"x": 1})
	if err != nil || ev == nil {
		t.Fatalf("eval failed: %v", err)
	}

	// Enforce max_sessions=2.
	info2, err := m.Open(context.Background(), "sess-b", OpenOpts{URL: "https://example.com/2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Open(context.Background(), "sess-c", OpenOpts{URL: "https://example.com/3"}); err == nil || !strings.Contains(err.Error(), "max concurrent sessions") {
		t.Fatalf("expected max_sessions refusal, got %v", err)
	}

	m.CloseOwner("sess-a")
	if !fb.pages[0].closed.Load() {
		t.Fatal("CloseOwner did not close sess-a page")
	}
	if fb.pages[1].closed.Load() {
		t.Fatal("CloseOwner closed another session's page")
	}

	if err := m.CloseHandle("sess-b", info2.ID); err != nil {
		t.Fatal(err)
	}
	if !fb.pages[1].closed.Load() {
		t.Fatal("CloseHandle did not close page")
	}
}

func TestManagerSSRFGuardBlocksPrivateAndNonHTTP(t *testing.T) {
	fb := &fakeBackend{}
	m := NewManagerWithBackend(config.Browser{}, netguard.Policy{AllowPrivate: false}, fb)
	defer m.Close()

	for _, bad := range []string{
		"http://127.0.0.1:8080/",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/",
		"http://localhost:3000/",
		"file:///etc/passwd",
		"javascript:alert(1)",
	} {
		if _, err := m.Open(context.Background(), "sess", OpenOpts{URL: bad}); err == nil {
			t.Fatalf("expected SSRF/scheme guard to reject %q", bad)
		}
	}
}

func TestManagerPerPageACLChecksOpenAndGoto(t *testing.T) {
	fb := &fakeBackend{}
	// Manager permits hosts on ports 80/443 under AllowPrivate (no DenyCIDRs on domain subtests so DNS stays hermetic).
	m := NewManagerWithBackend(config.Browser{}, netguard.Policy{
		AllowPrivate: true,
		AllowPorts:   []uint16{80, 443},
	}, fb)
	defer m.Close()

	// Page 1 narrows to *.example.com:443 only and forbids admin.example.com + 169.254.169.254/32.
	pagePol := netguard.Policy{
		Default:      "deny",
		AllowHosts:   []string{"example.com", "*.example.com"},
		DenyHosts:    []string{"admin.example.com"},
		DenyCIDRs:    []netip.Prefix{netip.MustParsePrefix("169.254.169.254/32")},
		AllowPorts:   []uint16{443},
		AllowPrivate: true,
	}

	if _, err := m.Open(context.Background(), "sess", OpenOpts{
		URL:    "https://evil.org/",
		Policy: &pagePol,
	}); err == nil {
		t.Fatal("expected Open to reject unlisted host evil.org")
	}
	if _, err := m.Open(context.Background(), "sess", OpenOpts{
		URL:    "http://example.com/",
		Policy: &pagePol,
	}); err == nil {
		t.Fatal("expected Open to reject port 80 when pagePolicy AllowPorts=[443]")
	}
	if _, err := m.Open(context.Background(), "sess", OpenOpts{
		URL:    "https://169.254.169.254/",
		Policy: &pagePol,
	}); err == nil {
		t.Fatal("expected Open to reject DenyCIDRs metadata IP")
	}

	// Open with blank URL so Goto exercises the narrowed page policy directly (hermetic, no DNS needed).
	info, err := m.Open(context.Background(), "sess", OpenOpts{
		Policy: &pagePol,
	})
	if err != nil {
		t.Fatalf("Open blank page failed: %v", err)
	}

	// Goto on that handle enforces the narrowed pagePolicy (not just manager policy).
	if _, err := m.Goto(context.Background(), "sess", info.ID, "https://admin.example.com/", GotoOpts{}); err == nil {
		t.Fatal("expected Goto to reject DenyHosts admin.example.com")
	}
	if _, err := m.Goto(context.Background(), "sess", info.ID, "https://other.org/", GotoOpts{}); err == nil {
		t.Fatal("expected Goto to reject unlisted other.org")
	}
	if _, err := m.Goto(context.Background(), "sess", info.ID, "https://169.254.169.254/", GotoOpts{}); err == nil {
		t.Fatal("expected Goto to reject DenyCIDRs IP literal")
	}
	// Verify allowed localhost/IP navigation with AllowHosts:["127.0.0.1"] succeeds without external DNS.
	loopPol := netguard.Policy{
		Default:      "deny",
		AllowHosts:   []string{"127.0.0.1"},
		AllowPorts:   []uint16{443},
		AllowPrivate: true,
	}
	info2, err := m.Open(context.Background(), "sess", OpenOpts{
		URL:    "https://127.0.0.1/",
		Policy: &loopPol,
	})
	if err != nil {
		t.Fatalf("expected Open 127.0.0.1 to pass under AllowHosts=[127.0.0.1], got %v", err)
	}
	if _, err := m.Goto(context.Background(), "sess", info2.ID, "https://127.0.0.1/next", GotoOpts{}); err != nil {
		t.Fatalf("expected Goto 127.0.0.1 to pass, got %v", err)
	}
}

func TestManagerIdleReaperClosesExpiredPages(t *testing.T) {
	fb := &fakeBackend{}
	m := NewManagerWithBackend(config.Browser{IdleTimeout: "80ms"}, netguard.Policy{AllowPrivate: true}, fb)
	defer m.Close()

	info, err := m.Open(context.Background(), "sess", OpenOpts{})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if fb.pages[0].closed.Load() {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !fb.pages[0].closed.Load() {
		t.Fatal("idle reaper did not close expired page")
	}
	if err := m.Click(context.Background(), "sess", info.ID, "#x", ClickOpts{}); err == nil {
		t.Fatal("expected expired handle lookup to fail")
	}
}

func TestPlaywrightLiveIntegration(t *testing.T) {
	if os.Getenv("AF_BROWSER_LIVE") == "" {
		t.Skip("set AF_BROWSER_LIVE=1 to run live Chromium Playwright integration test")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<html><title>Live Test</title><body><h1 id="h">Initial</h1><button id="b" onclick="document.getElementById('h').innerText='Clicked'">Go</button><a href="/about">About</a></body></html>`)
	}))
	defer srv.Close()

	m := NewManager(config.Browser{Enabled: true}, netguard.Policy{AllowPrivate: true}, nil)
	defer m.Close()

	info, err := m.Open(context.Background(), "live", OpenOpts{URL: srv.URL})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if info.Title != "Live Test" {
		t.Fatalf("title = %q; want Live Test", info.Title)
	}
	if err := m.Click(context.Background(), "live", info.ID, "#b", ClickOpts{}); err != nil {
		t.Fatal(err)
	}
	res, err := m.Content(context.Background(), "live", info.ID, ContentOpts{Mode: "text"})
	if err != nil || !strings.Contains(res.Text, "Clicked") {
		t.Fatalf("content after click = %+v, err=%v", res, err)
	}
	shot, err := m.Screenshot(context.Background(), "live", info.ID, ScreenshotOpts{})
	if err != nil || len(shot.Data) < 100 {
		t.Fatalf("screenshot failed: len=%d err=%v", len(shot.Data), err)
	}
}
