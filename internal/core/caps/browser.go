package caps

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/metrics"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/session"
	"github.com/sandclave/sandclave/internal/drivers/browser"
)

const maxScreenshotBase64Bytes = 2 << 20

// BrowserHandlers returns the per-agent Playwright browser op handler map,
// gated under capability "net.browser", using the manager's configured policy.
func BrowserHandlers(mgr *browser.Manager, fm *files.Manager, agent string, mediaSvc *media.Service) map[string]session.OpHandler {
	return browserHandlers(mgr, fm, agent, mediaSvc, nil)
}

// BrowserHandlersWithPolicy returns the per-agent Playwright browser op handler
// map, gated under capability "net.browser" and narrowing every browser page to policy.
func BrowserHandlersWithPolicy(mgr *browser.Manager, fm *files.Manager, agent string, mediaSvc *media.Service, policy netguard.Policy) map[string]session.OpHandler {
	polCopy := policy
	return browserHandlers(mgr, fm, agent, mediaSvc, &polCopy)
}

func browserHandlers(mgr *browser.Manager, fm *files.Manager, agent string, mediaSvc *media.Service, policyPtr *netguard.Policy) map[string]session.OpHandler {
	requireMgr := func(opName string) error {
		if mgr == nil || !mgr.Configured() {
			return browser.ErrUnavailable
		}
		return nil
	}
	scope := func(ctx context.Context) string {
		if p := session.ScopePrefixFromCtx(ctx); p != "" {
			return p
		}
		if agent != "" {
			return "agent:" + agent
		}
		return ""
	}
	grantScratch := func(ctx context.Context, owner, name, contentType string, data []byte) (map[string]any, error) {
		if fm == nil {
			return nil, errors.New("files store unavailable (disabled at boot)")
		}
		clean := path.Clean("/" + strings.TrimSpace(name))
		clean = strings.TrimPrefix(clean, "/")
		if clean == "" || clean == "." {
			return nil, errors.New("invalid save_to scratch file name")
		}
		entry, err := fm.ScratchPut(ctx, owner, clean, bytes.NewReader(data), contentType)
		if err != nil {
			return nil, err
		}
		if mediaSvc != nil {
			if sc := scope(ctx); sc != "" {
				_ = mediaSvc.Grant(ctx, sc, entry.Handle, "browser")
			}
		}
		return map[string]any{
			"name":   entry.Path,
			"handle": entry.Handle,
			"size":   entry.Size,
		}, nil
	}

	return map[string]session.OpHandler{
		"browser.open": func(ctx context.Context, op session.Op) (string, bool) {
			if err := requireMgr("browser.open"); err != nil {
				return opFail(err)
			}
			owner, err := opOwned(ctx, "browser.open")
			if err != nil {
				return opFail(err)
			}
			info, err := mgr.Open(ctx, owner, browser.OpenOpts{
				URL:            strings.TrimSpace(op.URL),
				WaitUntil:      op.WaitUntil,
				TimeoutMS:      op.TimeoutMS,
				UserAgent:      op.UserAgent,
				ViewportWidth:  op.ViewportWidth,
				ViewportHeight: op.ViewportHeight,
				Policy:         policyPtr,
			})
			if err != nil {
				if netguard.IsBlocked(err) {
					metrics.Inc("sandclave_net_egress_blocked")
				}
				return opFail(err)
			}
			return opOKJSON(map[string]any{
				"ok":     true,
				"handle": info.ID,
				"id":     info.ID,
				"url":    info.URL,
				"title":  info.Title,
				"status": info.Status,
			})
		},

		"browser.goto": func(ctx context.Context, op session.Op) (string, bool) {
			if err := requireMgr("browser.goto"); err != nil {
				return opFail(err)
			}
			owner, err := opOwned(ctx, "browser.goto")
			if err != nil {
				return opFail(err)
			}
			res, err := mgr.Goto(ctx, owner, op.BrowserHandle, strings.TrimSpace(op.URL), browser.GotoOpts{
				WaitUntil: op.WaitUntil,
				TimeoutMS: op.TimeoutMS,
			})
			if err != nil {
				if netguard.IsBlocked(err) {
					metrics.Inc("sandclave_net_egress_blocked")
				}
				return opFail(err)
			}
			return opOKJSON(map[string]any{
				"ok":     true,
				"url":    res.URL,
				"title":  res.Title,
				"status": res.Status,
			})
		},

		"browser.click": func(ctx context.Context, op session.Op) (string, bool) {
			if err := requireMgr("browser.click"); err != nil {
				return opFail(err)
			}
			owner, err := opOwned(ctx, "browser.click")
			if err != nil {
				return opFail(err)
			}
			if err := mgr.Click(ctx, owner, op.BrowserHandle, op.Selector, browser.ClickOpts{
				Button:     op.Button,
				ClickCount: op.ClickCount,
				TimeoutMS:  op.TimeoutMS,
			}); err != nil {
				return opFail(err)
			}
			return opOKJSON(map[string]any{"ok": true})
		},

		"browser.fill": func(ctx context.Context, op session.Op) (string, bool) {
			if err := requireMgr("browser.fill"); err != nil {
				return opFail(err)
			}
			owner, err := opOwned(ctx, "browser.fill")
			if err != nil {
				return opFail(err)
			}
			val := ""
			if s, ok := op.Value.(string); ok {
				val = s
			} else if op.Text != "" {
				val = op.Text
			} else if op.Value != nil {
				val = fmt.Sprint(op.Value)
			}
			if err := mgr.Fill(ctx, owner, op.BrowserHandle, op.Selector, val, browser.FillOpts{
				TimeoutMS: op.TimeoutMS,
			}); err != nil {
				return opFail(err)
			}
			return opOKJSON(map[string]any{"ok": true})
		},

		"browser.type": func(ctx context.Context, op session.Op) (string, bool) {
			if err := requireMgr("browser.type"); err != nil {
				return opFail(err)
			}
			owner, err := opOwned(ctx, "browser.type")
			if err != nil {
				return opFail(err)
			}
			if err := mgr.Type(ctx, owner, op.BrowserHandle, op.Selector, op.Text, browser.TypeOpts{
				DelayMS:   op.DelayMS,
				TimeoutMS: op.TimeoutMS,
			}); err != nil {
				return opFail(err)
			}
			return opOKJSON(map[string]any{"ok": true})
		},

		"browser.press": func(ctx context.Context, op session.Op) (string, bool) {
			if err := requireMgr("browser.press"); err != nil {
				return opFail(err)
			}
			owner, err := opOwned(ctx, "browser.press")
			if err != nil {
				return opFail(err)
			}
			if err := mgr.Press(ctx, owner, op.BrowserHandle, op.Selector, op.KeyName, browser.PressOpts{
				TimeoutMS: op.TimeoutMS,
			}); err != nil {
				return opFail(err)
			}
			return opOKJSON(map[string]any{"ok": true})
		},

		"browser.wait_for": func(ctx context.Context, op session.Op) (string, bool) {
			if err := requireMgr("browser.wait_for"); err != nil {
				return opFail(err)
			}
			owner, err := opOwned(ctx, "browser.wait_for")
			if err != nil {
				return opFail(err)
			}
			if err := mgr.WaitFor(ctx, owner, op.BrowserHandle, op.Selector, browser.WaitOpts{
				State:     op.State,
				TimeoutMS: op.TimeoutMS,
			}); err != nil {
				return opFail(err)
			}
			return opOKJSON(map[string]any{"ok": true})
		},

		"browser.content": func(ctx context.Context, op session.Op) (string, bool) {
			if err := requireMgr("browser.content"); err != nil {
				return opFail(err)
			}
			owner, err := opOwned(ctx, "browser.content")
			if err != nil {
				return opFail(err)
			}
			res, err := mgr.Content(ctx, owner, op.BrowserHandle, browser.ContentOpts{
				Mode:     op.Mode,
				MaxChars: op.MaxChars,
			})
			if err != nil {
				return opFail(err)
			}
			out := map[string]any{
				"ok":    true,
				"url":   res.URL,
				"title": res.Title,
				"mode":  res.Mode,
			}
			if res.Truncated {
				out["truncated"] = true
			}
			if res.Chars > 0 {
				out["chars"] = res.Chars
			}
			var saveBytes []byte
			saveMime := "text/plain; charset=utf-8"
			switch res.Mode {
			case "text":
				out["text"] = res.Text
				saveBytes = []byte(res.Text)
			case "html":
				out["html"] = res.HTML
				saveBytes = []byte(res.HTML)
				saveMime = "text/html; charset=utf-8"
			case "markdown":
				out["markdown"] = res.Markdown
				saveBytes = []byte(res.Markdown)
				saveMime = "text/markdown; charset=utf-8"
			case "links":
				out["links"] = res.Links
				out["count"] = res.Count
			}
			if op.SaveTo != "" && len(saveBytes) > 0 {
				saved, sErr := grantScratch(ctx, owner, op.SaveTo, saveMime, saveBytes)
				if sErr != nil {
					out["save_error"] = sErr.Error()
				} else {
					out["saved"] = saved
				}
			}
			return opOKJSON(out)
		},

		"browser.screenshot": func(ctx context.Context, op session.Op) (string, bool) {
			if err := requireMgr("browser.screenshot"); err != nil {
				return opFail(err)
			}
			owner, err := opOwned(ctx, "browser.screenshot")
			if err != nil {
				return opFail(err)
			}
			res, err := mgr.Screenshot(ctx, owner, op.BrowserHandle, browser.ScreenshotOpts{
				FullPage:  op.FullPage,
				Format:    op.Format,
				TimeoutMS: op.TimeoutMS,
			})
			if err != nil {
				return opFail(err)
			}
			out := map[string]any{
				"ok":     true,
				"url":    res.URL,
				"format": res.Format,
				"mime":   res.Mime,
				"size":   len(res.Data),
			}
			saveName := strings.TrimSpace(op.SaveTo)
			if saveName == "" && fm != nil {
				ext := res.Format
				if ext == "" {
					ext = "png"
				}
				saveName = fmt.Sprintf("screenshot-%s.%s", strings.TrimPrefix(op.BrowserHandle, "br_"), ext)
			}
			if saveName != "" {
				saved, sErr := grantScratch(ctx, owner, saveName, res.Mime, res.Data)
				if sErr != nil {
					out["save_error"] = sErr.Error()
				} else {
					out["saved"] = saved
					out["handle"] = saved["handle"]
					out["path"] = saved["name"]
				}
			}
			if op.ReturnBase64 {
				if len(res.Data) <= maxScreenshotBase64Bytes {
					out["data_base64"] = base64.StdEncoding.EncodeToString(res.Data)
				} else {
					out["base64_truncated"] = true
				}
			}
			return opOKJSON(out)
		},

		"browser.eval": func(ctx context.Context, op session.Op) (string, bool) {
			if err := requireMgr("browser.eval"); err != nil {
				return opFail(err)
			}
			owner, err := opOwned(ctx, "browser.eval")
			if err != nil {
				return opFail(err)
			}
			val, err := mgr.Eval(ctx, owner, op.BrowserHandle, op.Expression, op.Arg)
			if err != nil {
				return opFail(err)
			}
			return opOKJSON(map[string]any{
				"ok":    true,
				"value": val,
			})
		},

		"browser.close": func(ctx context.Context, op session.Op) (string, bool) {
			if err := requireMgr("browser.close"); err != nil {
				return opFail(err)
			}
			owner, err := opOwned(ctx, "browser.close")
			if err != nil {
				return opFail(err)
			}
			if err := mgr.CloseHandle(owner, op.BrowserHandle); err != nil {
				return opFail(err)
			}
			return opOKJSON(map[string]any{"ok": true})
		},
	}
}
