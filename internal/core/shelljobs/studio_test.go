package shelljobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sandclave/sandclave/internal/core/netguard"
	"github.com/sandclave/sandclave/internal/drivers/sandbox"
)

func TestStudioProbe(t *testing.T) {
	for _, state := range []string{"ready", "offline", "unavailable"} {
		t.Run(state, func(t *testing.T) {
			f := newFixture(t, Config{})
			f.svc.envs = sandbox.NewEnvs(t.TempDir(), map[string]sandbox.EnvSpec{"studio": {Rootfs: t.TempDir()}}, nil)
			f.svc.SetNativeNetPolicy(func(_ int64, p netguard.Policy) (netguard.Policy, error) {
				p.DenyPorts = []uint16{25}
				return p, nil
			})
			start, release := make(chan struct{}), make(chan struct{})
			f.runner.run = func(ctx context.Context, spec sandbox.Spec) (*sandbox.Result, error) {
				if spec.Command == "user-command" {
					return &sandbox.Result{ExitCode: 1}, nil
				}
				if spec.Network == "public" {
					close(start)
					select {
					case <-release:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				if state == "unavailable" || (state == "offline" && spec.Network == "public") {
					return nil, errors.New("failed to launch")
				}
				return &sandbox.Result{Stdout: "sandclave-ready"}, nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			f.svc.ProbeStudio(ctx, "microsandbox")
			select {
			case <-start:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if got, issue := f.svc.StudioShellStatus(); issue != "" || got != "microsandbox:starting" {
				t.Fatal(got)
			}
			r := req("user-command")
			r.Profile.Environment = "studio"
			r.Profile.Network = "public"
			canceled, stop := context.WithCancel(ctx)
			stop()
			if _, err := f.svc.Run(canceled, r); !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled job: %v", err)
			}
			close(release)
			_, err := f.svc.Run(ctx, r)
			wantIssue := "launch"
			if state == "ready" {
				wantIssue = ""
			}
			if got, issue := f.svc.StudioShellStatus(); got != "microsandbox:"+state || issue != wantIssue {
				t.Fatal(got, issue)
			}
			if state == "unavailable" {
				if !errors.Is(err, sandbox.ErrUnavailable) || len(f.runner.specs) != 2 {
					t.Fatal("job launched without sandbox", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			last := f.runner.last(t)
			if state == "offline" && (last.Network != "none" || last.NetPolicy != nil || len(f.runner.specs) != 3) {
				t.Fatal("offline job retried or granted network access")
			}
			if state == "ready" && (last.Network != "public" || last.NetPolicy == nil || len(last.NetPolicy.Guard.DenyPorts) != 1 || len(f.runner.specs) != 2) {
				t.Fatal("lost network policy or retried user command")
			}
		})
	}
}

func TestStudioProbeFailureDetails(t *testing.T) {
	for _, tc := range []struct {
		issue  string
		result *sandbox.Result
		err    error
	}{
		{"image", nil, sandbox.ErrStudioImage},
		{"timeout", nil, context.DeadlineExceeded},
		{"marker", &sandbox.Result{Stdout: "unexpected"}, nil},
		{"firmware", &sandbox.Result{ExitCode: 1, Stderr: "missing libkrunfw.dll"}, nil},
		{"hypervisor", &sandbox.Result{ExitCode: 1, Stderr: "Windows Hypervisor Platform is not available"}, nil},
		{"mount", &sandbox.Result{ExitCode: 1, Stderr: "mount failed (os error 5)"}, nil},
		{"launch", &sandbox.Result{ExitCode: 5, Stderr: "unknown launcher error"}, nil},
	} {
		t.Run(tc.issue, func(t *testing.T) {
			f := newFixture(t, Config{})
			f.svc.envs = sandbox.NewEnvs(t.TempDir(), map[string]sandbox.EnvSpec{"studio": {Rootfs: t.TempDir()}}, nil)
			f.runner.run = func(context.Context, sandbox.Spec) (*sandbox.Result, error) {
				return tc.result, tc.err
			}
			issue, err := f.svc.probeLocal(t.Context(), "none")
			if issue != tc.issue || err == nil {
				t.Fatalf("unexpected issue %q, error %v", issue, err)
			}
		})
	}
}
