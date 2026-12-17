//go:build linux

package sandbox

import (
	"os"
	"os/exec"
	"syscall"
)

// tieToParent makes the kernel kill the job when this process dies. A killed
// engine cannot clean up after itself, and a sandbox that outlives the engine
// that started it is the one thing a stateless design must not leave behind.
// The signal survives the exec chain down to the sandbox's own processes,
// which exit when their launcher does.
func tieToParent(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
}

func attachCgroupFD(cmd *exec.Cmd, fd int) {
	if fd < 0 {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.UseCgroupFD = true
	cmd.SysProcAttr.CgroupFD = fd
}

func runCommandManaged(cmd *exec.Cmd) error {
	return runLocked(cmd)
}

func isolateStudioNetwork(cmd *exec.Cmd) {
	attr := cmd.SysProcAttr
	attr.Cloneflags |= syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET
	attr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}}
	attr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}
	attr.GidMappingsEnableSetgroups = false
}
