//go:build !windows

package nixpkg

import (
	"os"
	"os/exec"
)

func markNixpkgsFileExecutable(target string) error {
	return os.Chmod(target, 0o755)
}

func hideEvaluatorWindow(*exec.Cmd) {}
