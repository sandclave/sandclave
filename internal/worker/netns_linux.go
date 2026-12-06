//go:build linux

package worker

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"

	"github.com/sandclave/sandclave/internal/worker/netstack"
)

type linuxJobNetwork struct {
	router     *netstack.Router
	nsFD       int
	tapFD      int
	tmpDir     string
	resolvConf string
	closeOnce  sync.Once
}

func (n *linuxJobNetwork) NetNSPath() string {
	return fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), n.nsFD)
}

func (n *linuxJobNetwork) ResolvConf() string {
	return n.resolvConf
}

func (n *linuxJobNetwork) Stats() netstack.Stats {
	if n.router == nil {
		return netstack.Stats{}
	}
	return n.router.Stats()
}

func (n *linuxJobNetwork) Close() error {
	var closeErr error
	n.closeOnce.Do(func() {
		// Stop gVisor stack and wait for inbound dispatchers before closing
		// tapFD (fdbased does not own the descriptor).
		if n.router != nil {
			if err := n.router.Close(); err != nil {
				closeErr = err
			}
		}
		if n.tapFD >= 0 {
			_ = unix.Close(n.tapFD)
			n.tapFD = -1
		}
		if n.nsFD >= 0 {
			_ = unix.Close(n.nsFD)
			n.nsFD = -1
		}
		if n.tmpDir != "" {
			_ = os.RemoveAll(n.tmpDir)
		}
	})
	return closeErr
}

// NewJobNetwork creates an isolated Linux network namespace with a TAP
// interface configured for 10.200.0.2/24 via 10.200.0.1, starts the userspace
// netstack router attached to the host side of the TAP fd, and prepares a
// resolv.conf pointing at the gateway DNS filter.
func NewJobNetwork(policy netstack.Policy, log *slog.Logger) (JobNetworkHandle, error) {
	type setupResult struct {
		nsFD  int
		tapFD int
		err   error
	}

	ch := make(chan setupResult, 1)
	go func() {
		runtime.LockOSThread()
		tid := unix.Gettid()
		origPath := fmt.Sprintf("/proc/self/task/%d/ns/net", tid)
		origNSFD, err := unix.Open(origPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			runtime.UnlockOSThread()
			ch <- setupResult{err: fmt.Errorf("%w: open original netns %s: %v", ErrNetNSUnavailable, origPath, err)}
			return
		}

		restored := false
		defer func() {
			_ = unix.Close(origNSFD)
			// Only return this OS thread to the Go scheduler if the original
			// host netns was successfully restored; leaving it locked causes the
			// runtime to retire the thread safely on goroutine exit.
			if restored {
				runtime.UnlockOSThread()
			}
		}()

		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			_ = unix.Setns(origNSFD, unix.CLONE_NEWNET)
			restored = true
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
				ch <- setupResult{err: fmt.Errorf("%w: unshare(CLONE_NEWNET): %v (run worker with CAP_NET_ADMIN for network=public)", ErrNetNSUnavailable, err)}
				return
			}
			ch <- setupResult{err: fmt.Errorf("%w: unshare(CLONE_NEWNET): %v", ErrNetNSUnavailable, err)}
			return
		}

		nsFD, tapFD, cfgErr := setupIsolatedTAP(tid)
		if setnsErr := unix.Setns(origNSFD, unix.CLONE_NEWNET); setnsErr != nil {
			if nsFD >= 0 {
				_ = unix.Close(nsFD)
			}
			if tapFD >= 0 {
				_ = unix.Close(tapFD)
			}
			ch <- setupResult{err: fmt.Errorf("worker: restore host netns after setup: %w", setnsErr)}
			return
		}
		restored = true

		if cfgErr != nil {
			if nsFD >= 0 {
				_ = unix.Close(nsFD)
			}
			if tapFD >= 0 {
				_ = unix.Close(tapFD)
			}
			ch <- setupResult{err: cfgErr}
			return
		}

		ch <- setupResult{nsFD: nsFD, tapFD: tapFD}
	}()

	res := <-ch
	if res.err != nil {
		return nil, res.err
	}

	cleanupFDs := func() {
		if res.tapFD >= 0 {
			_ = unix.Close(res.tapFD)
		}
		if res.nsFD >= 0 {
			_ = unix.Close(res.nsFD)
		}
	}

	tmpDir, err := os.MkdirTemp("", "afw-net-*")
	if err != nil {
		cleanupFDs()
		return nil, fmt.Errorf("worker: create net tmpdir: %w", err)
	}
	resolvPath := filepath.Join(tmpDir, "resolv.conf")
	resolvBody := fmt.Sprintf("nameserver %s\noptions ndots:0\n", netstack.GatewayIPv4)
	if err := os.WriteFile(resolvPath, []byte(resolvBody), 0o644); err != nil {
		_ = os.RemoveAll(tmpDir)
		cleanupFDs()
		return nil, fmt.Errorf("worker: write resolv.conf: %w", err)
	}

	linkEP, err := fdbased.New(&fdbased.Options{
		FDs:                []int{res.tapFD},
		MTU:                netstack.DefaultMTU,
		Address:            netstack.GatewayMAC,
		EthernetHeader:     true,
		PacketDispatchMode: fdbased.Readv,
	})
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		cleanupFDs()
		return nil, fmt.Errorf("worker: attach fdbased link endpoint: %w", err)
	}

	router, err := netstack.New(linkEP, policy, log)
	if err != nil {
		linkEP.Close()
		_ = os.RemoveAll(tmpDir)
		cleanupFDs()
		return nil, fmt.Errorf("worker: start netstack router: %w", err)
	}

	return &linuxJobNetwork{
		router:     router,
		nsFD:       res.nsFD,
		tapFD:      res.tapFD,
		tmpDir:     tmpDir,
		resolvConf: resolvPath,
	}, nil
}

func setupIsolatedTAP(tid int) (int, int, error) {
	nsPath := fmt.Sprintf("/proc/self/task/%d/ns/net", tid)
	nsFD, err := unix.Open(nsPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, -1, fmt.Errorf("%w: open new netns %s: %v", ErrNetNSUnavailable, nsPath, err)
	}

	tapFD, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(nsFD)
		return -1, -1, fmt.Errorf("%w: open /dev/net/tun: %v", ErrNetNSUnavailable, err)
	}

	tapReq, err := unix.NewIfreq("tap0")
	if err != nil {
		_ = unix.Close(tapFD)
		_ = unix.Close(nsFD)
		return -1, -1, err
	}
	tapReq.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(tapFD, unix.TUNSETIFF, tapReq); err != nil {
		_ = unix.Close(tapFD)
		_ = unix.Close(nsFD)
		return -1, -1, fmt.Errorf("%w: ioctl(TUNSETIFF tap0): %v", ErrNetNSUnavailable, err)
	}

	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		_ = unix.Close(tapFD)
		_ = unix.Close(nsFD)
		return -1, -1, fmt.Errorf("worker: af_inet ioctl socket: %w", err)
	}
	defer unix.Close(sock)

	// Bring lo UP.
	if err := setLinkUp(sock, "lo"); err != nil {
		return nsFD, tapFD, fmt.Errorf("worker: bring lo up: %w", err)
	}

	// Configure tap0 IPv4, netmask, MTU, flags.
	mtuReq, err := unix.NewIfreq("tap0")
	if err != nil {
		return nsFD, tapFD, err
	}
	mtuReq.SetUint32(netstack.DefaultMTU)
	if err := unix.IoctlIfreq(sock, unix.SIOCSIFMTU, mtuReq); err != nil {
		return nsFD, tapFD, fmt.Errorf("worker: set tap0 mtu: %w", err)
	}

	guestIP := netip.MustParseAddr(netstack.GuestIPv4).As4()
	addrReq, err := unix.NewIfreq("tap0")
	if err != nil {
		return nsFD, tapFD, err
	}
	if err := addrReq.SetInet4Addr(guestIP[:]); err != nil {
		return nsFD, tapFD, err
	}
	if err := unix.IoctlIfreq(sock, unix.SIOCSIFADDR, addrReq); err != nil {
		return nsFD, tapFD, fmt.Errorf("worker: set tap0 addr: %w", err)
	}

	mask := [4]byte{255, 255, 255, 0}
	maskReq, err := unix.NewIfreq("tap0")
	if err != nil {
		return nsFD, tapFD, err
	}
	if err := maskReq.SetInet4Addr(mask[:]); err != nil {
		return nsFD, tapFD, err
	}
	if err := unix.IoctlIfreq(sock, unix.SIOCSIFNETMASK, maskReq); err != nil {
		return nsFD, tapFD, fmt.Errorf("worker: set tap0 netmask: %w", err)
	}

	if err := setLinkUp(sock, "tap0"); err != nil {
		return nsFD, tapFD, fmt.Errorf("worker: bring tap0 up: %w", err)
	}

	idxReq, err := unix.NewIfreq("tap0")
	if err != nil {
		return nsFD, tapFD, err
	}
	if err := unix.IoctlIfreq(sock, unix.SIOCGIFINDEX, idxReq); err != nil {
		return nsFD, tapFD, fmt.Errorf("worker: query tap0 ifindex: %w", err)
	}
	ifIndex := int32(idxReq.Uint32())

	gwIP := netip.MustParseAddr(netstack.GatewayIPv4).As4()
	if err := addDefaultRouteV4(ifIndex, gwIP); err != nil {
		return nsFD, tapFD, fmt.Errorf("worker: add default route via %s: %w", netstack.GatewayIPv4, err)
	}

	return nsFD, tapFD, nil
}

func setLinkUp(sock int, name string) error {
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(sock, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP | unix.IFF_RUNNING)
	return unix.IoctlIfreq(sock, unix.SIOCSIFFLAGS, ifr)
}

func addDefaultRouteV4(ifIndex int32, gw [4]byte) error {
	nlSock, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("open netlink socket: %w", err)
	}
	defer unix.Close(nlSock)

	if err := unix.Bind(nlSock, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("bind netlink socket: %w", err)
	}

	const hdrSize = unix.SizeofNlMsghdr + unix.SizeofRtMsg
	gwAttrLen := rtaAlignOf(unix.SizeofRtAttr + 4)
	oifAttrLen := rtaAlignOf(unix.SizeofRtAttr + 4)
	totalLen := hdrSize + gwAttrLen + oifAttrLen

	buf := make([]byte, totalLen)
	hdr := (*unix.NlMsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Len = uint32(totalLen)
	hdr.Type = unix.RTM_NEWROUTE
	hdr.Flags = unix.NLM_F_REQUEST | unix.NLM_F_CREATE | unix.NLM_F_EXCL | unix.NLM_F_ACK
	hdr.Seq = 1

	rt := (*unix.RtMsg)(unsafe.Pointer(&buf[unix.SizeofNlMsghdr]))
	rt.Family = unix.AF_INET
	rt.Dst_len = 0
	rt.Table = unix.RT_TABLE_MAIN
	rt.Protocol = unix.RTPROT_BOOT
	rt.Scope = unix.RT_SCOPE_UNIVERSE
	rt.Type = unix.RTN_UNICAST

	off := hdrSize
	gwAttr := (*unix.RtAttr)(unsafe.Pointer(&buf[off]))
	gwAttr.Len = unix.SizeofRtAttr + 4
	gwAttr.Type = unix.RTA_GATEWAY
	copy(buf[off+unix.SizeofRtAttr:off+unix.SizeofRtAttr+4], gw[:])

	off += gwAttrLen
	oifAttr := (*unix.RtAttr)(unsafe.Pointer(&buf[off]))
	oifAttr.Len = unix.SizeofRtAttr + 4
	oifAttr.Type = unix.RTA_OIF
	binary.NativeEndian.PutUint32(buf[off+unix.SizeofRtAttr:off+unix.SizeofRtAttr+4], uint32(ifIndex))

	if err := unix.Sendto(nlSock, buf, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("send RTM_NEWROUTE: %w", err)
	}

	resp := make([]byte, 4096)
	n, _, err := unix.Recvfrom(nlSock, resp, 0)
	if err != nil {
		return fmt.Errorf("recv RTM_NEWROUTE ack: %w", err)
	}
	if n < unix.SizeofNlMsghdr+4 {
		return fmt.Errorf("short netlink ACK (%d bytes)", n)
	}
	ackHdr := (*unix.NlMsghdr)(unsafe.Pointer(&resp[0]))
	if ackHdr.Type != unix.NLMSG_ERROR {
		return fmt.Errorf("unexpected netlink response type %d", ackHdr.Type)
	}
	errno := int32(binary.NativeEndian.Uint32(resp[unix.SizeofNlMsghdr : unix.SizeofNlMsghdr+4]))
	if errno != 0 {
		return unix.Errno(-errno)
	}
	return nil
}

func rtaAlignOf(attrLen int) int {
	return (attrLen + unix.RTA_ALIGNTO - 1) &^ (unix.RTA_ALIGNTO - 1)
}
