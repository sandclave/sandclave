package shelljobs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/sandclave/sandclave/internal/drivers/nixpkg"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
)

type studioProbe struct {
	done     chan struct{}
	provider string
	offline  bool
	issue    string
	err      error
}

// ProbeStudio runs only for Desktop's built-in profile. Never block admin
// startup on image import or a VM boot. Real jobs wait for the result
// before claiming a slot or touching the caller's workspace.
func (s *Service) ProbeStudio(ctx context.Context, provider string) func() {
	ctx, cancel := context.WithCancel(ctx)
	p := &studioProbe{provider: provider, done: make(chan struct{})}
	s.studioProbe = p
	go func() {
		defer close(p.done)
		// Only repeat the disposable check. A command submitted by an agent
		// may already have had side effects when a launcher fails.
		issue, err := s.probeLocal(ctx, "public")
		if err == nil {
			return
		}
		// Image import is shared by both checks. A failed import cannot
		// be repaired by disabling networking.
		p.issue = issue
		if ctx.Err() == nil && !errors.Is(err, sandbox.ErrStudioImage) && s.Available() == nil {
			if offlineIssue, offlineErr := s.probeLocal(ctx, "none"); offlineErr == nil {
				p.offline = true
				s.log.Warn("Studio sandbox running offline", "provider", provider, "err", err)
				return
			} else {
				p.issue = offlineIssue
				s.log.Warn("Studio offline sandbox check failed", "stage", offlineIssue, "provider", provider, "err", offlineErr)
			}
		}
		p.err = fmt.Errorf("%w: %s startup check failed; check the sandbox installation and restart the runtime", sandbox.ErrUnavailable, provider)
		s.log.Warn("Studio shell unavailable", "stage", issue, "provider", provider, "err", err)
	}()
	return func() { cancel(); <-p.done }
}

func (s *Service) StudioShellStatus() (status, issue string) {
	p := s.studioProbe
	if p == nil {
		return "", ""
	}
	select {
	case <-p.done:
		if p.err != nil {
			return p.provider + ":unavailable", p.issue
		}
		if p.offline {
			return p.provider + ":offline", p.issue
		}
		return p.provider + ":ready", ""
	default:
		return p.provider + ":starting", ""
	}
}

func (s *Service) probeLocal(ctx context.Context, network string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := s.Available(); err != nil {
		return "runner", err
	}
	env, err := s.envs.Resolve(ctx, "studio")
	if err != nil {
		return "image", err
	}
	dir, err := os.MkdirTemp("", "sandclave-check-")
	if err != nil {
		return "workspace", err
	}
	defer os.RemoveAll(dir)
	spec := sandbox.Spec{ID: newID(), Workspace: dir, Image: env.Image, Rootfs: env.Rootfs, Env: map[string]string{},
		Network: network, Limits: s.cfg.Limits, Command: "printf sandclave-ready"}
	ln, err := s.prepareNetwork(&spec, 0, nil)
	if err != nil {
		return "network", err
	}
	if ln != nil {
		defer ln.Close()
	}
	if s.shimsImage != "" {
		nixpkg.ApplyShimsImageToSpec(&spec, s.shimsImage)
	} else if s.shimsDir != "" {
		nixpkg.ApplyShimsToSpec(&spec, s.shimsDir, s.provider)
	}
	result, err := s.runner.Run(ctx, spec)
	if errors.Is(err, sandbox.ErrStudioImage) {
		return "image", err
	}
	if errors.Is(err, context.DeadlineExceeded) || (result != nil && result.TimedOut) {
		return "timeout", fmt.Errorf("sandbox startup timed out")
	}
	if err != nil {
		return "launch", err
	}
	if result == nil {
		return "launch", fmt.Errorf("sandbox did not return a result")
	}
	if result.ExitCode != 0 {
		issue, hint := sandbox.LauncherDiagnostic(result.Stderr)
		return issue, fmt.Errorf("sandbox startup exited with code %d (%s)", result.ExitCode, hint)
	}
	if strings.TrimSpace(result.Stdout) != "sandclave-ready" {
		return "marker", fmt.Errorf("sandbox exited successfully without the expected startup marker")
	}
	return "", nil
}
