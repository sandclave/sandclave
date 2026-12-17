// Command studio-net is a static PID 1 for rootless Studio jobs inside
// gVisor. It never runs on the host. The only external link is a connected
// packet socket to Sandclave's per-job policy router.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"

	"github.com/sandclave/sandclave/internal/worker/guestnet"
	"golang.org/x/sys/unix"
)

func main() {
	if err := run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			if status := exit.Sys().(syscall.WaitStatus); status.Signaled() {
				os.Exit(128 + int(status.Signal()))
			}
			os.Exit(exit.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "studio-net:", err)
		os.Exit(125)
	}
}

func run() error {
	// PID 1 exits with the job. The guest kernel then closes the descriptors of
	// the relay, including any reads still blocked on a synchronous device.
	if os.Getpid() != 1 || len(os.Args) < 2 {
		return errors.New("expected guest init")
	}
	link := os.NewFile(3, "policy-router")
	if link == nil {
		return errors.New("missing guest link")
	}
	if _, err := unix.FcntlInt(link.Fd(), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
		return err
	}
	tun, err := openTun()
	if err != nil {
		return fmt.Errorf("create guest interface: %w", err)
	}
	if err := dropCaps(); err != nil {
		return fmt.Errorf("drop guest capabilities: %w", err)
	}

	// No workload-controlled variables (including loader and Go settings)
	// are active until the guest has dropped all privileges.
	var env []string
	for _, entry := range os.Environ() {
		if value, ok := strings.CutPrefix(entry, "JOB_"); ok {
			env = append(env, value)
		}
	}
	os.Clearenv()
	for _, entry := range env {
		if value, ok := strings.CutPrefix(entry, "PATH="); ok {
			if err := os.Setenv("PATH", value); err != nil {
				return err
			}
		}
	}
	cmd := exec.Command(os.Args[1], os.Args[2:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.Env = os.Stdin, os.Stdout, os.Stderr, env
	done := make(chan error, 3)
	go func() { done <- relay(link, tun) }()
	go func() { done <- relay(tun, link) }()
	go func() { done <- cmd.Run() }()
	return <-done
}

func openTun() (*os.File, error) {
	tun, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	if err := configure(int(tun.Fd())); err != nil {
		tun.Close()
		return nil, err
	}
	return tun, nil
}

func configure(fd int) error {
	req, err := unix.NewIfreq("tun0")
	if err != nil {
		return err
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		return err
	}
	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(sock)
	if err := unix.IoctlIfreq(sock, unix.SIOCGIFFLAGS, req); err != nil {
		return err
	}
	req.SetUint16(req.Uint16() | unix.IFF_UP)
	if err := unix.IoctlIfreq(sock, unix.SIOCSIFFLAGS, req); err != nil {
		return fmt.Errorf("up: %w", err)
	}
	if err := unix.IoctlIfreq(sock, unix.SIOCGIFINDEX, req); err != nil {
		return fmt.Errorf("index: %w", err)
	}
	idx := int32(req.Uint32())
	if err := guestnet.AddAddress(idx); err != nil {
		return fmt.Errorf("address: %w", err)
	}
	if err := guestnet.AddDefaultRoute(idx); err != nil {
		return fmt.Errorf("route: %w", err)
	}
	return nil
}

// Remove the bounding set before clearing effective and permitted bits.
// The bundled binary is built without cgo so all threads are covered.
func dropCaps() error {
	for _, cap := range []uintptr{unix.CAP_NET_ADMIN, unix.CAP_SETPCAP} {
		if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_CAPBSET_DROP, cap, 0); errno != 0 {
			return errno
		}
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var empty [2]unix.CapUserData
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&empty)), 0); errno != 0 {
		return errno
	}
	return nil
}

// Preserve one IP packet per write in both directions.
func relay(dst, src *os.File) error {
	buf := make([]byte, 65536)
	for {
		n, err := src.Read(buf)
		if err != nil {
			return err
		}
		if _, err := dst.Write(buf[:n]); err != nil {
			return err
		}
	}
}
