//go:build !linux && !windows

package sandbox

import "os/exec"

// tieToParent has nothing to do where gVisor does not run.
func tieToParent(*exec.Cmd) {}

func attachCgroupFD(*exec.Cmd, int) {}

func runCommandManaged(cmd *exec.Cmd) error {
	return runLocked(cmd)
}
