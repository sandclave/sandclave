//go:build windows

package nixpkg

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

const novaNixExecStreamSuffix = ":nova.exec"

// markNixpkgsFileExecutable records the POSIX owner-execute bit in the NTFS
// Alternate Data Stream expected by nova-nix (src/Nix/Store/ExecBit.hs).
func markNixpkgsFileExecutable(target string) error {
	if err := os.WriteFile(target+novaNixExecStreamSuffix, []byte("1"), 0o644); err != nil {
		return fmt.Errorf("write nova-nix executable ADS %s (NTFS required on Windows): %w", target+novaNixExecStreamSuffix, err)
	}
	return nil
}

func hideEvaluatorWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
}
