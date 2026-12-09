package caps

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/core/credentials"
	"github.com/sandclave/sandclave/internal/core/files"
	"github.com/sandclave/sandclave/internal/core/hosthttp"
	"github.com/sandclave/sandclave/internal/core/media"
	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/core/session"
)

// HTTPConfig configures the per-agent HTTP op handlers.
type HTTPConfig struct {
	Log                        *slog.Logger
	Creds                      *credentials.Store
	Policy                     netguard.Policy
	Files                      *files.Manager
	Agent                      string
	Media                      *media.Service
	DisableOSEnv               bool
	AuthBucket                 string
	AllowedCredentials         []string
	RequireCredentialAllowlist bool
}

// HTTPHandlers returns the per-agent HTTP op handler map. Two ops:
//   - http.request: issue a single HTTP request, return {ok,status,headers,body}
//   - os.env: read a process environment variable (for API keys in headers)
//
// creds is the encrypted per-tenant credential store; when non-nil, the
// http.request op resolves an `auth={service=...}` reference into a request
// header at call time. When nil, auth references fail with a clear error.
//
// policy governs where a connection may go and is enforced inside hosthttp.Client.
func HTTPHandlers(log *slog.Logger, creds *credentials.Store, policy netguard.Policy, fm *files.Manager) map[string]session.OpHandler {
	return HTTPHandlersWithMedia(log, creds, policy, fm, "", nil)
}

// HTTPHandlersWithMedia exposes http.request and os.env and grants save_to
// scratch handles under the acting scope so loops can forward them cleanly.
func HTTPHandlersWithMedia(log *slog.Logger, creds *credentials.Store, policy netguard.Policy, fm *files.Manager, agent string, mediaSvc *media.Service) map[string]session.OpHandler {
	return HTTPHandlersWithConfig(HTTPConfig{
		Log:    log,
		Creds:  creds,
		Policy: policy,
		Files:  fm,
		Agent:  agent,
		Media:  mediaSvc,
	})
}

// HTTPHandlersWithConfig exposes http.request and os.env under explicit
// host-boundary controls (such as disabling os.env and pinning AuthBucket /
// AllowedCredentials for multi-tenant virtual cells).
func HTTPHandlersWithConfig(cfg HTTPConfig) map[string]session.OpHandler {
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	logger := log.With("module", "caps.http")
	client := hosthttp.New(log, cfg.Creds, cfg.Policy)
	fm := cfg.Files
	mediaSvc := cfg.Media
	agent := cfg.Agent
	scope := func(ctx context.Context) string {
		if p := session.ScopePrefixFromCtx(ctx); p != "" {
			return p
		}
		if agent != "" {
			return "agent:" + agent
		}
		return ""
	}
	fail := func(err error) (string, bool) {
		b, _ := json.Marshal(err.Error())
		return string(b), false
	}
	okJSON := func(v any) (string, bool) {
		b, err := json.Marshal(v)
		if err != nil {
			return fail(err)
		}
		return string(b), true
	}

	return map[string]session.OpHandler{
		// os.env reads one process env var. Inline (not blocking); cheap.
		"os.env": func(ctx context.Context, op session.Op) (string, bool) {
			if cfg.DisableOSEnv {
				return fail(errors.New("os.env: disabled in hosted/cell mode"))
			}
			name := strings.TrimSpace(op.EnvName)
			if name == "" {
				return fail(fmt.Errorf("os.env: name is required"))
			}
			return okJSON(os.Getenv(name))
		},

		"http.request": func(ctx context.Context, op session.Op) (string, bool) {
			var authService string
			if op.Auth != nil {
				authService = strings.TrimSpace(op.Auth.Service)
				if authService == "" {
					return fail(errors.New("http.request: auth.service is required"))
				}
			}
			var timeout time.Duration
			if op.Timeout > 0 {
				timeout = time.Duration(op.Timeout * float64(time.Second))
			}
			var jsonBody any
			if op.Json != nil {
				jsonBody = op.Json
			}
			resp, err := client.Do(ctx, hosthttp.Request{
				Method:                     op.Method,
				URL:                        op.URL,
				Headers:                    op.Headers,
				QueryParams:                op.QueryParams,
				Body:                       op.Body,
				JSON:                       jsonBody,
				AuthService:                authService,
				AuthBucket:                 cfg.AuthBucket,
				Timeout:                    timeout,
				IdempotencyKey:             op.IdempotencyKey,
				AllowedCredentials:         cfg.AllowedCredentials,
				RequireCredentialAllowlist: cfg.RequireCredentialAllowlist,
			})
			if err != nil {
				return fail(fmt.Errorf("http.request: %w", err))
			}

			result := map[string]any{
				"ok":      resp.OK,
				"status":  resp.Status,
				"headers": resp.Headers,
				"body":    resp.Body,
			}
			if resp.Truncated {
				result["truncated"] = true
				logger.Warn("http.response truncated", "url", strings.TrimSpace(op.URL), "cap", hosthttp.MaxBodyBytes)
			}
			if op.SaveTo != "" {
				// save_to: the body lands in the calling session's scratch
				// space (bytes never cross script). A failed save never discards
				// the response — it is reported alongside it.
				if fm == nil {
					result["save_error"] = "files store unavailable (disabled at boot)"
				} else if e, err := fm.ScratchPut(ctx, op.Owner, op.SaveTo, bytes.NewReader(resp.BodyBytes), resp.ContentType); err != nil {
					result["save_error"] = err.Error()
				} else {
					if sc := scope(ctx); sc != "" {
						_ = mediaSvc.Grant(ctx, sc, e.Handle, "http")
					}
					saved := map[string]any{"name": e.Path, "handle": e.Handle, "size": e.Size}
					if resp.Truncated {
						saved["truncated"] = true
					}
					result["saved"] = saved
				}
			}
			return okJSON(result)
		},
	}
}
