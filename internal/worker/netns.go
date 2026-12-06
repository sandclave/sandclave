package worker

import (
	"errors"

	"github.com/sandclave/sandclave/internal/worker/netstack"
)

// ErrNetNSUnavailable reports that the host kernel or privileges do not allow
// creating an isolated per-job Linux network namespace and TAP interface.
var ErrNetNSUnavailable = errors.New("worker: isolated network namespace unavailable")

// JobNetworkHandle represents a provisioned isolated network environment
// (Linux netns + resolv.conf + userspace netstack router) bound to a single
// remote sandbox job.
type JobNetworkHandle interface {
	NetNSPath() string
	ResolvConf() string
	Stats() netstack.Stats
	Close() error
}
