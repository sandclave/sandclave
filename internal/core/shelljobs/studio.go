package shelljobs

import (
	"context"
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
		err := s.probeLocal(ctx, "public")
		if err == nil {
			return
		}
		if ctx.Err() == nil && s.Available() == nil {
			if offlineErr := s.probeLocal(ctx, "none"); offlineErr == nil {
				p.offline = true
				s.log.Warn("Studio sandbox running offline", "provider", provider, "err", err)
				return
			} else {
				s.log.Warn("Studio offline sandbox check failed", "provider", provider, "err", offlineErr)
			}
		}
		p.err = fmt.Errorf("%w: %s startup check failed; check the sandbox installation and restart the runtime", sandbox.ErrUnavailable, provider)
		s.log.Warn("Studio shell unavailable", "provider", provider, "err", err)
	}()
	return func() { cancel(); <-p.done }
}

func (s *Service) StudioShellStatus() string {
	p := s.studioProbe
	if p == nil {
		return ""
	}
	select {
	case <-p.done:
		if p.err != nil {
			return p.provider + ":unavailable"
		}
		if p.offline {
			return p.provider + ":offline"
		}
		return p.provider + ":ready"
	default:
		return p.provider + ":starting"
	}
}

func (s *Service) probeLocal(ctx context.Context, network string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := s.Available(); err != nil {
		return err
	}
	env, err := s.envs.Resolve(ctx, "studio")
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "sandclave-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	spec := sandbox.Spec{ID: newID(), Workspace: dir, Image: env.Image, Rootfs: env.Rootfs, Env: map[string]string{},
		Network: network, Limits: s.cfg.Limits, Command: "printf sandclave-ready"}
	ln, err := s.prepareNetwork(&spec, 0, nil)
	if err != nil {
		return err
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
	if err != nil {
		return err
	}
	if result == nil || result.ExitCode != 0 || result.TimedOut || strings.TrimSpace(result.Stdout) != "sandclave-ready" {
		return fmt.Errorf("sandbox did not return the startup marker")
	}
	return nil
}
