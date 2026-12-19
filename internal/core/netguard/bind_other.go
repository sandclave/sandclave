//go:build !linux && !darwin

package netguard

import (
	"fmt"
	"net"
	"strings"
	"syscall"
)

func validateInterfaceName(name string) error {
	if len(name) > 64 {
		return fmt.Errorf("netguard: interface name %q is too long", name)
	}
	return nil
}

func bindSocketToInterface(_, _ string, _ syscall.RawConn) error {
	return nil
}

func resolveInterfaceBindAddr(ifaceName, network string) (net.Addr, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, &EgressError{PublicMsg: "outbound egress interface binding failed", Err: fmt.Errorf("netguard: interface %q: %w", ifaceName, err)}
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, &EgressError{PublicMsg: "outbound egress interface binding failed", Err: fmt.Errorf("netguard: interface %q addresses: %w", ifaceName, err)}
	}
	wantV6 := strings.HasSuffix(network, "6")
	wantV4 := strings.HasSuffix(network, "4")
	isUDP := strings.HasPrefix(network, "udp")
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() {
			continue
		}
		isV4 := ipNet.IP.To4() != nil
		if wantV4 && !isV4 {
			continue
		}
		if wantV6 && isV4 {
			continue
		}
		if isUDP {
			return &net.UDPAddr{IP: ipNet.IP}, nil
		}
		return &net.TCPAddr{IP: ipNet.IP}, nil
	}
	return nil, &EgressError{PublicMsg: "outbound egress interface binding failed", Err: fmt.Errorf("netguard: interface %q has no usable unicast address for %s", ifaceName, network)}
}
