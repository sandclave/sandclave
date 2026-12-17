//go:build !linux

package worker

import (
	"fmt"
	"log/slog"

	"github.com/sandclave/sandclave/internal/worker/netstack"
)

// NewJobNetwork returns ErrNetNSUnavailable on non-Linux hosts because
// per-job isolated network namespaces require Linux namespaces and TAP.
func NewJobNetwork(_ netstack.Policy, _ *slog.Logger) (JobNetworkHandle, error) {
	return nil, fmt.Errorf("%w: isolated netns is only supported on Linux", ErrNetNSUnavailable)
}

func NewStudioJobNetwork(policy netstack.Policy, log *slog.Logger) (JobNetworkHandle, error) {
	return NewJobNetwork(policy, log)
}
func ExecStudioRunsc([]string) error { return ErrNetNSUnavailable }
