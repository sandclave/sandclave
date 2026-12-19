//go:build darwin

package netguard

import (
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func validateInterfaceName(name string) error {
	if len(name) > 64 {
		return fmt.Errorf("netguard: interface name %q is too long", name)
	}
	return nil
}

func bindSocketToInterface(ifaceName, network string, rawConn syscall.RawConn) error {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return &EgressError{PublicMsg: "outbound egress interface binding failed", Err: fmt.Errorf("netguard: interface %q: %w", ifaceName, err)}
	}
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		switch network {
		case "tcp6", "udp6":
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, iface.Index)
		default:
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
		}
	}); err != nil {
		return &EgressError{PublicMsg: "outbound egress interface binding failed", Err: fmt.Errorf("netguard: IP_BOUND_IF(%q): %w", ifaceName, err)}
	}
	if sockErr != nil {
		return &EgressError{PublicMsg: "outbound egress interface binding failed", Err: fmt.Errorf("netguard: IP_BOUND_IF(%q): %w", ifaceName, sockErr)}
	}
	return nil
}

func resolveInterfaceBindAddr(_, _ string) (net.Addr, error) {
	return nil, nil
}
