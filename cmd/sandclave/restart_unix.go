//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"syscall"
)

// reexecSelf replaces the current process image with a fresh instance of the
// running binary using the same CLI arguments and updated environment.
func reexecSelf(env []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return syscall.Exec(exe, os.Args, env)
}
