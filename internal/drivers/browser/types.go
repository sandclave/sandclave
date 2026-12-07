// Package browser provides a Playwright-backed headless browser engine for
// stateful agent loop navigation, DOM interaction, content extraction, JS
// evaluation, and screenshots, guarded by netguard outbound policy.
package browser

import (
	"context"
	"strings"

	"github.com/sandclave/sandclave/internal/core/netguard"
)

// OpenOpts configures opening a new isolated browser context and page.
type OpenOpts struct {
	URL            string
	WaitUntil      string
	TimeoutMS      int
	UserAgent      string
	ViewportWidth  int
	ViewportHeight int
	// Policy optionally narrows the browser manager's default netguard ACL for
	// this page/context (e.g., per-agent host/port/CIDR rules).
	Policy *netguard.Policy
}

// PageInfo describes an opened or navigated browser page handle.
type PageInfo struct {
	ID     string `json:"id"`
	URL    string `json:"url,omitempty"`
	Title  string `json:"title,omitempty"`
	Status int    `json:"status,omitempty"`
}

// GotoOpts configures page navigation.
type GotoOpts struct {
	WaitUntil string
	TimeoutMS int
}

// GotoResult describes the outcome of navigating a page.
type GotoResult struct {
	URL    string `json:"url"`
	Title  string `json:"title,omitempty"`
	Status int    `json:"status,omitempty"`
}

// ClickOpts configures clicking a selector.
type ClickOpts struct {
	Button     string
	ClickCount int
	TimeoutMS  int
}

// FillOpts configures filling an input selector.
type FillOpts struct {
	TimeoutMS int
}

// TypeOpts configures typing keystrokes into a selector.
type TypeOpts struct {
	DelayMS   int
	TimeoutMS int
}

// PressOpts configures pressing a key on a selector.
type PressOpts struct {
	TimeoutMS int
}

// WaitOpts configures waiting for a selector state.
type WaitOpts struct {
	State     string
	TimeoutMS int
}

// ContentOpts configures reading content from a page.
type ContentOpts struct {
	Mode     string // text (default) | html | markdown | links
	MaxChars *int   // nil = default (20000); 0 = uncapped (up to hard ceiling)
}

// Link represents an anchor element extracted from a page.
type Link struct {
	Text string `json:"text"`
	Href string `json:"href"`
}

// ContentResult is the normalized output of Content.
type ContentResult struct {
	URL       string `json:"url"`
	Title     string `json:"title,omitempty"`
	Mode      string `json:"mode"`
	Text      string `json:"text,omitempty"`
	HTML      string `json:"html,omitempty"`
	Markdown  string `json:"markdown,omitempty"`
	Links     []Link `json:"links,omitempty"`
	Count     int    `json:"count,omitempty"`
	Chars     int    `json:"chars,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// ScreenshotOpts configures capturing a page screenshot.
type ScreenshotOpts struct {
	FullPage  bool
	Format    string // png (default) | jpeg
	TimeoutMS int
}

// ScreenshotResult contains captured image bytes and metadata.
type ScreenshotResult struct {
	URL    string
	Format string
	Mime   string
	Data   []byte
}

// Page represents a single isolated browser page held by a handle.
type Page interface {
	Goto(ctx context.Context, url string, opts GotoOpts) (GotoResult, error)
	Click(ctx context.Context, selector string, opts ClickOpts) error
	Fill(ctx context.Context, selector, value string, opts FillOpts) error
	Type(ctx context.Context, selector, text string, opts TypeOpts) error
	Press(ctx context.Context, selector, key string, opts PressOpts) error
	WaitFor(ctx context.Context, selector string, opts WaitOpts) error
	Content(ctx context.Context, mode string) (ContentResult, error)
	Screenshot(ctx context.Context, opts ScreenshotOpts) (ScreenshotResult, error)
	Eval(ctx context.Context, expression string, arg any) (any, error)
	Close() error
}

// Backend creates browser contexts/pages and shuts down the underlying engine.
type Backend interface {
	Open(ctx context.Context, opts OpenOpts) (Page, PageInfo, error)
	Close() error
}

// ModeValid reports whether a content extraction mode is supported.
func ModeValid(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "text", "html", "markdown", "links":
		return true
	default:
		return false
	}
}
