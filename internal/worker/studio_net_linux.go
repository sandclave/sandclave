package worker

import (
	"log/slog"
	"os"

	"github.com/sandclave/sandclave/internal/worker/netstack"
	"golang.org/x/sys/unix"
)

// A rootless Studio job exchanges raw IP packets with the policy router
// over a connected socket. Only runsc needs to create a Linux user namespace.
type studioNetwork struct {
	*linuxJobNetwork
	guest *os.File
}

func (n *studioNetwork) GuestLink() *os.File { return n.guest }
func (n *studioNetwork) NetNSPath() string   { return "" }
func (n *studioNetwork) Close() error {
	n.guest.Close()
	return n.linuxJobNetwork.Close()
}

func NewStudioJobNetwork(policy netstack.Policy, log *slog.Logger) (JobNetworkHandle, error) {
	if os.Geteuid() == 0 {
		return NewJobNetwork(policy, log)
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	n := &studioNetwork{linuxJobNetwork: &linuxJobNetwork{nsFD: -1, tapFD: pair[0]}, guest: os.NewFile(uintptr(pair[1]), "studio-link")}
	if err := n.prepareDNS(); err != nil {
		n.Close()
		return nil, err
	}
	if err := n.attachRouter(policy, log, false); err != nil {
		n.Close()
		return nil, err
	}
	return n, nil
}
