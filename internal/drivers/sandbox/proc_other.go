//go:build !linux && !windows

package sandbox

import (
	"os/exec"
	"syscall"
)

func tieToParent(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
}

func attachCgroupFD(*exec.Cmd, int) {}

func runCommandManaged(cmd *exec.Cmd) error {
	err := runLocked(cmd)
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	return err
}

func isolateStudioNetwork(*exec.Cmd) {}
