package ext

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/sandclave/sandclave/internal/script"
)

type scriptRunner struct {
	manifest Manifest
	deps     HostDeps
	prog     *script.Program
}

const extHostShimJS = `
var module = { exports: {} };
var exports = module.exports;
var __af_ext_host = Object.freeze({
  log: Object.freeze({
    debug: function(m) { __af_host_call(0, String(m)); },
    info:  function(m) { __af_host_call(1, String(m)); },
    warn:  function(m) { __af_host_call(2, String(m)); },
    error: function(m) { __af_host_call(3, String(m)); },
  }),
  http: Object.freeze({
    request: function(req) {
      if (!req || typeof req !== "object") {
        throw new Error("host.http.request requires a request object");
      }
      const raw = __af_host_call(4, JSON.stringify(req));
      return JSON.parse(raw);
    },
  }),
});
`

var (
	extShimOnce sync.Once
	extShimProg *script.Program
	extShimErr  error
)

func getExtShimProg() (*script.Program, error) {
	extShimOnce.Do(func() {
		extShimProg, extShimErr = script.Compile("@ext_shim", extHostShimJS, false)
	})
	return extShimProg, extShimErr
}

func newScriptRunner(m Manifest, baseDir string, deps HostDeps) (*scriptRunner, error) {
	entryPath, err := ResolveEntryPath(baseDir, m.Entry, baseDir != "")
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(entryPath)
	if err != nil {
		return nil, fmt.Errorf("api %q: read entry %s: %w", m.Name, entryPath, err)
	}
	isTS := strings.HasSuffix(strings.ToLower(entryPath), ".ts") || strings.HasSuffix(strings.ToLower(entryPath), ".mts")
	prog, err := script.Compile(entryPath, string(raw), isTS)
	if err != nil {
		return nil, fmt.Errorf("api %q: %w", m.Name, err)
	}
	return &scriptRunner{
		manifest: m,
		deps:     deps,
		prog:     prog,
	}, nil
}

func (r *scriptRunner) Close(context.Context) error { return nil }

func (r *scriptRunner) Invoke(ctx context.Context, action string, args map[string]any) (any, error) {
	if _, ok := r.manifest.Actions[action]; !ok {
		return nil, fmt.Errorf("api %q has no action %q", r.manifest.Name, action)
	}
	shimProg, err := getExtShimProg()
	if err != nil {
		return nil, fmt.Errorf("api %q init shim: %w", r.manifest.Name, err)
	}

	argMap := args
	if argMap == nil {
		argMap = map[string]any{}
	}
	argsBytes, err := json.Marshal([]any{argMap})
	if err != nil {
		return nil, fmt.Errorf("api %q.%s: encode args: %w", r.manifest.Name, action, err)
	}

	timeout := r.manifest.TimeoutDuration()
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	memBytes := int64(r.manifest.EffectiveMemoryPages()) * 65536
	rt, err := script.NewRuntime(script.RuntimeOptions{
		MemoryLimitBytes: memBytes,
		HostCall: func(kind uint32, argJSON string) (string, error) {
			return r.handleHostCall(callCtx, action, kind, argJSON)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("api %q init runtime: %w", r.manifest.Name, err)
	}
	defer rt.Close()

	if _, err := script.RunWithTimeout(callCtx, rt, 0, func(runCtx context.Context) (string, error) {
		if _, err := rt.RunProgram(runCtx, shimProg); err != nil {
			return "", err
		}
		return rt.RunProgram(runCtx, r.prog)
	}); err != nil {
		return nil, fmt.Errorf("api %q init: %w", r.manifest.Name, err)
	}

	raw, err := script.RunWithTimeout(callCtx, rt, 0, func(runCtx context.Context) (string, error) {
		return rt.CallGlobal(runCtx, action, string(argsBytes), true)
	})
	if err != nil {
		if errors.Is(err, script.ErrNotFound) {
			return nil, fmt.Errorf("api %q action %q function not exported", r.manifest.Name, action)
		}
		return nil, fmt.Errorf("api %q.%s: %w", r.manifest.Name, action, err)
	}
	if raw == "" {
		return nil, nil
	}
	var out any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("api %q.%s: result is not JSON-serializable: %w", r.manifest.Name, action, err)
	}
	return out, nil
}

func (r *scriptRunner) handleHostCall(ctx context.Context, action string, kind uint32, arg string) (string, error) {
	switch kind {
	case 0:
		logFromExtension(r.deps, r.manifest.Name, action, "debug", arg)
		return "", nil
	case 1:
		logFromExtension(r.deps, r.manifest.Name, action, "info", arg)
		return "", nil
	case 2:
		logFromExtension(r.deps, r.manifest.Name, action, "warn", arg)
		return "", nil
	case 3:
		logFromExtension(r.deps, r.manifest.Name, action, "error", arg)
		return "", nil
	case 4:
		resp, err := executeHTTP(ctx, r.manifest, r.deps, []byte(arg))
		if err != nil {
			return "", err
		}
		b, err := json.Marshal(resp)
		if err != nil {
			return "", err
		}
		return string(b), nil
	default:
		return "", fmt.Errorf("unknown host call kind %d", kind)
	}
}
