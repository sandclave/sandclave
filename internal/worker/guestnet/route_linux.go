package guestnet

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"
)

// Both the Linux TAP and gVisor's virtual TUN use the same gateway.
func AddDefaultRoute(index int32) error {
	return request(unix.RTM_NEWROUTE, unix.RtMsg{
		Family: unix.AF_INET, Table: unix.RT_TABLE_MAIN, Protocol: unix.RTPROT_BOOT,
		Scope: unix.RT_SCOPE_UNIVERSE, Type: unix.RTN_UNICAST,
	}, unix.RtAttr{Len: 8, Type: unix.RTA_GATEWAY}, netip.MustParseAddr(GatewayIPv4).As4(),
		unix.RtAttr{Len: 8, Type: unix.RTA_OIF}, index)
}

// gVisor supports RTM_NEWADDR but not the Linux SIOCSIFADDR ioctl.
func AddAddress(index int32) error {
	return request(unix.RTM_NEWADDR, unix.IfAddrmsg{
		Family: unix.AF_INET, Prefixlen: IPv4PrefixLen, Index: uint32(index),
	}, unix.RtAttr{Len: 8, Type: unix.IFA_LOCAL}, netip.MustParseAddr(GuestIPv4).As4())
}

func request(kind uint16, fields ...any) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	addr := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Bind(fd, addr); err != nil {
		return err
	}
	msg := make([]byte, unix.SizeofNlMsghdr)
	for _, field := range fields {
		msg, err = binary.Append(msg, binary.NativeEndian, field)
		if err != nil {
			return err
		}
	}
	_, err = binary.Encode(msg, binary.NativeEndian, unix.NlMsghdr{
		Len: uint32(len(msg)), Type: kind, Seq: 1,
		Flags: unix.NLM_F_REQUEST | unix.NLM_F_CREATE | unix.NLM_F_EXCL | unix.NLM_F_ACK,
	})
	if err != nil {
		return err
	}
	if err := unix.Sendto(fd, msg, 0, addr); err != nil {
		return err
	}
	var resp [4096]byte
	n, _, err := unix.Recvfrom(fd, resp[:], 0)
	if err != nil {
		return err
	}
	var ack unix.NlMsghdr
	if _, err := binary.Decode(resp[:n], binary.NativeEndian, &ack); err != nil {
		return err
	}
	if n < unix.SizeofNlMsghdr+4 || ack.Type != unix.NLMSG_ERROR || ack.Seq != 1 {
		return fmt.Errorf("unexpected netlink ACK for %d", kind)
	}
	if errno := int32(binary.NativeEndian.Uint32(resp[unix.SizeofNlMsghdr:])); errno != 0 {
		return unix.Errno(-errno)
	}
	return nil
}
