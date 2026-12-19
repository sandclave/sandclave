//go:build linux

package netguard

import (
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func validateInterfaceName(name string) error {
	if len(name) > 15 {
		return fmt.Errorf("netguard: interface name %q exceeds Linux IFNAMSIZ limit (15 bytes)", name)
	}
	return nil
}

func bindSocketToInterface(ifaceName, _ string, rawConn syscall.RawConn) error {
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		sockErr = unix.BindToDevice(int(fd), ifaceName)
	}); err != nil {
		return &EgressError{PublicMsg: "outbound egress interface binding failed", Err: fmt.Errorf("netguard: SO_BINDTODEVICE(%q): %w", ifaceName, err)}
	}
	if sockErr != nil {
		return &EgressError{PublicMsg: "outbound egress interface binding failed", Err: fmt.Errorf("netguard: SO_BINDTODEVICE(%q): %w", ifaceName, sockErr)}
	}
	return nil
}

func resolveInterfaceBindAddr(_, _ string) (net.Addr, error) {
	return nil, nil
}
