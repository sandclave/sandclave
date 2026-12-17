//go:build linux

package worker

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/sandclave/sandclave/internal/worker/netstack"
	"golang.org/x/sys/unix"
)

// A desktop job has no host CAP_NET_ADMIN. The launcher creates its TAP
// inside a private user + network namespace and hands just the TAP back to
// the normal policy router. The launcher must wait for the router to be ready.
type studioNetwork struct {
	*linuxJobNetwork
	parent, child *os.File
	ready         chan struct{}
	once          sync.Once
}

func (n *studioNetwork) RootlessControl() *os.File { return n.child }
func (n *studioNetwork) NetNSPath() string         { return "/proc/self/ns/net" }
func (n *studioNetwork) Stats() netstack.Stats {
	select {
	case <-n.ready:
		return n.linuxJobNetwork.Stats()
	default:
		return netstack.Stats{}
	}
}
func (n *studioNetwork) Close() error {
	n.once.Do(func() {
		n.child.Close()
		unix.Shutdown(int(n.parent.Fd()), unix.SHUT_RDWR)
		<-n.ready
		n.parent.Close()
	})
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
	n := &studioNetwork{linuxJobNetwork: &linuxJobNetwork{nsFD: -1, tapFD: -1}, parent: os.NewFile(uintptr(pair[0]), "router"), child: os.NewFile(uintptr(pair[1]), "launcher"), ready: make(chan struct{})}
	if err := n.prepareDNS(); err != nil {
		n.parent.Close()
		n.child.Close()
		return nil, err
	}
	go func() {
		defer close(n.ready)
		defer unix.Shutdown(pair[0], unix.SHUT_RDWR)
		control := make([]byte, unix.CmsgSpace(4))
		_, size, _, _, err := unix.Recvmsg(pair[0], make([]byte, 1), control, unix.MSG_CMSG_CLOEXEC)
		if err != nil {
			return
		}
		msgs, err := unix.ParseSocketControlMessage(control[:size])
		if err != nil || len(msgs) != 1 {
			return
		}
		fds, err := unix.ParseUnixRights(&msgs[0])
		if err != nil || len(fds) != 1 {
			return
		}
		n.tapFD = fds[0]
		if err := n.attachRouter(policy, log); err != nil {
			return
		}
		_, _ = unix.Write(pair[0], []byte{1})
	}()
	return n, nil
}

// ExecStudioRunsc is the private child entry point. Never configure a host
// interface. Only proceed in the single-ID mapping created for this job.
func ExecStudioRunsc(args []string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	raw, err := os.ReadFile("/proc/self/uid_map")
	fields := strings.Fields(string(raw))
	if err != nil || len(fields) != 3 || fields[0] != "0" || fields[1] == "0" || fields[2] != "1" || len(args) < 2 {
		return errors.New("expected a private user namespace")
	}
	if !filepath.IsAbs(args[0]) || filepath.Base(args[0]) != "runsc" || len(args) != 9 ||
		!strings.HasPrefix(args[1], "--root=") || args[2] != "--ignore-cgroups" || args[3] != "--network=sandbox" ||
		!strings.HasPrefix(args[4], "--log=") || args[5] != "--log-format=json" || args[6] != "run" || !strings.HasPrefix(args[7], "--bundle=") {
		return errors.New("invalid Studio runsc invocation")
	}
	const control = 3
	if typ, err := unix.GetsockoptInt(control, unix.SOL_SOCKET, unix.SO_TYPE); err != nil || typ != unix.SOCK_SEQPACKET {
		return errors.New("missing router control socket")
	}
	unix.CloseOnExec(control)
	ns, tap, err := setupIsolatedTAP(unix.Gettid())
	if err != nil {
		return err
	}
	defer unix.Close(ns)
	defer unix.Close(tap)
	if err := unix.Sendmsg(control, []byte{1}, unix.UnixRights(tap), nil, 0); err != nil {
		return err
	}
	if err := unix.SetsockoptTimeval(control, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 10}); err != nil {
		return err
	}
	var ack [1]byte
	if n, err := unix.Read(control, ack[:]); err != nil || n != 1 || ack[0] != 1 {
		return fmt.Errorf("sandbox router unavailable")
	}
	return unix.Exec(args[0], args, os.Environ())
}
