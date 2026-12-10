//go:build !windows

package nixpkg

import "os"

func markNixpkgsFileExecutable(target string) error {
	return os.Chmod(target, 0o755)
}
