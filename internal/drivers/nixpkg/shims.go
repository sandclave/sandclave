package nixpkg

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sandclave/sandclave/internal/drivers/sandbox"
)

// SandboxShimsMount is where the read-only apt/dpkg/sudo interception shims are
// mounted inside sandboxes, placed first in PATH.
const SandboxShimsMount = "/opt/sandclave/shims"

func shimsMap() map[string]string {
	return map[string]string{
		"apt-get":  buildAptShimScript(),
		"apt":      buildAptShimScript(),
		"aptitude": buildAptShimScript(),
		"dpkg":     buildDpkgShimScript(),
		"sudo":     buildSudoShimScript(),
	}
}

// EnsureShims materializes the POSIX /bin/sh interception scripts (apt-get,
// apt, aptitude, dpkg, sudo) in dir and returns dir. Files are written
// atomically so concurrent workers never observe partial scripts.
func EnsureShims(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", fmt.Errorf("nixpkg: shims directory is required")
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("nixpkg: create shims dir %s: %w", dir, err)
	}
	files := shimsMap()
	for name, content := range files {
		target := filepath.Join(dir, name)
		tmp := target + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o755); err != nil {
			_ = os.Remove(tmp)
			return "", fmt.Errorf("nixpkg: write shim %s: %w", name, err)
		}
		if err := os.Chmod(tmp, 0o755); err != nil {
			_ = os.Remove(tmp)
			return "", fmt.Errorf("nixpkg: chmod shim %s: %w", name, err)
		}
		if err := os.Rename(tmp, target); err != nil {
			_ = os.Remove(tmp)
			return "", fmt.Errorf("nixpkg: install shim %s: %w", name, err)
		}
	}
	return dir, nil
}

// BuildShimsEROFS writes a read-only EROFS image containing the POSIX
// interception shims with exact 0755 permissions, suitable for Windows hosts
// where NTFS cannot preserve POSIX execute bits across virtiofs.
func BuildShimsEROFS(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", fmt.Errorf("nixpkg: shims directory is required")
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("nixpkg: create shims dir %s: %w", dir, err)
	}
	root := newEROFSRoot()
	for name, content := range shimsMap() {
		root.addFileBytes(name, 0o755, []byte(content))
	}
	outPath := filepath.Join(dir, "shims.erofs")
	if err := WriteEROFS(root, outPath); err != nil {
		return "", fmt.Errorf("nixpkg: build shims erofs: %w", err)
	}
	return outPath, nil
}

// ApplyShimsImageToSpec mounts shimsImagePath read-only at /opt/sandclave/shims
// as an EROFS disk mount and places it first in PATH, unless a Nix EROFS image
// already provides /nix/shims on PATH.
func ApplyShimsImageToSpec(spec *sandbox.Spec, shimsImagePath string) {
	if spec == nil || strings.TrimSpace(shimsImagePath) == "" {
		return
	}
	for _, d := range spec.DiskMounts {
		if d.Dest == SandboxNixImageMount {
			if spec.Env != nil && strings.Contains(spec.Env["PATH"], SandboxNixImageShimsMount) {
				return
			}
		}
	}
	appendDiskMountUnique(spec, sandbox.DiskMount{
		Source:   shimsImagePath,
		Dest:     SandboxShimsMount,
		Format:   "raw",
		FSType:   "erofs",
		ReadOnly: true,
	})
	if spec.Env == nil {
		spec.Env = map[string]string{}
	}
	curPath := spec.Env["PATH"]
	if curPath == "" {
		curPath = DefaultFHSPath
	}
	parts := strings.Split(curPath, ":")
	rest := make([]string, 0, len(parts))
	seen := map[string]bool{SandboxShimsMount: true}
	for _, p := range parts {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		rest = append(rest, p)
	}
	spec.Env["PATH"] = strings.Join(append([]string{SandboxShimsMount}, rest...), ":")
}

// ApplyShimsToSpec mounts shimsDir read-only at /opt/sandclave/shims, places it
// first in PATH, and on gVisor bind-mounts the apt-get/apt/aptitude shims over
// /usr/bin/<name> if those files exist in spec.Rootfs.
func ApplyShimsToSpec(spec *sandbox.Spec, shimsDir, provider string) {
	if spec == nil || strings.TrimSpace(shimsDir) == "" {
		return
	}
	appendBindUnique(spec, sandbox.Bind{
		Source:   shimsDir,
		Dest:     SandboxShimsMount,
		ReadOnly: true,
	})
	if spec.Env == nil {
		spec.Env = map[string]string{}
	}
	curPath := spec.Env["PATH"]
	if curPath == "" {
		curPath = DefaultFHSPath
	}
	parts := strings.Split(curPath, ":")
	rest := make([]string, 0, len(parts))
	seen := map[string]bool{SandboxShimsMount: true}
	for _, p := range parts {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		rest = append(rest, p)
	}
	spec.Env["PATH"] = strings.Join(append([]string{SandboxShimsMount}, rest...), ":")

	prov := strings.ToLower(strings.TrimSpace(provider))
	if (prov == "" || prov == "gvisor") && spec.Rootfs != "" {
		for _, bin := range []string{"apt-get", "apt", "aptitude"} {
			rootfsBin := filepath.Join(spec.Rootfs, "usr", "bin", bin)
			if st, err := os.Lstat(rootfsBin); err == nil && st.Mode().IsRegular() {
				appendBindUnique(spec, sandbox.Bind{
					Source:   filepath.Join(shimsDir, bin),
					Dest:     "/usr/bin/" + bin,
					ReadOnly: true,
				})
			}
		}
	}
}

func buildAptShimScript() string {
	var b strings.Builder
	b.WriteString(`#!/bin/sh
set -u

cmd=""
pkgs=""
skip_next=0

for arg in "$@"; do
  if [ "$skip_next" -eq 1 ]; then
    skip_next=0
    continue
  fi
  case "$arg" in
    -o|-t|-c|--option|--target-release|--config-file)
      skip_next=1
      continue
      ;;
    -*|--*)
      continue
      ;;
  esac
  if [ -z "$cmd" ]; then
    cmd="$arg"
  elif [ "$cmd" = "install" ] || [ "$cmd" = "remove" ] || [ "$cmd" = "purge" ]; then
    p="${arg%%=*}"
    p="${p%%/*}"
    if [ -n "$p" ]; then
      if [ -z "$pkgs" ]; then
        pkgs="$p"
      else
        pkgs="$pkgs $p"
      fi
    fi
  fi
done

map_apt_pkg() {
  case "$1" in
`)
	for _, k := range sortedAptMapKeys() {
		mapped := strings.Join(aptToNixMap[k], " ")
		fmt.Fprintf(&b, "    %s) printf '%%s' %q ;;\n", k, mapped)
	}
	b.WriteString(`    *) printf '%s' "$1" ;;
  esac
}

json_array() {
  out="["
  first=1
  for item in $1; do
    if [ "$first" -eq 1 ]; then
      first=0
    else
      out="$out,"
    fi
    out="$out\"$item\""
  done
  out="$out]"
  printf '%s' "$out"
}

case "$cmd" in
  update)
    echo "[sandclave] apt update is a no-op: base rootfs is read-only; packages are managed declaratively via Nix." >&2
    exit 0
    ;;
  install)
    nix_pkgs=""
    seen=" "
    for p in $pkgs; do
      mapped="$(map_apt_pkg "$p")"
      for m in $mapped; do
        case "$seen" in
          *" $m "*) ;;
          *)
            seen="$seen$m "
            if [ -z "$nix_pkgs" ]; then
              nix_pkgs="$m"
            else
              nix_pkgs="$nix_pkgs $m"
            fi
            ;;
        esac
      done
    done
    echo "[sandclave] Error: the sandbox root filesystem is read-only; apt-get/apt cannot install packages inside a running container." >&2
    if [ -n "$pkgs" ]; then
      echo "[sandclave] Requested apt package(s): $pkgs" >&2
      echo "[sandclave] Suggested nixpkgs package(s): $nix_pkgs" >&2
      echo "[sandclave] Suggested nixpkgs JSON: $(json_array "$nix_pkgs")" >&2
      echo "[sandclave] Declare these packages via your agent's Nix package configuration (.sandclave/shell.yaml)." >&2
    else
      echo "[sandclave] Declare packages via your agent's Nix package configuration (.sandclave/shell.yaml)." >&2
    fi
    exit 100
    ;;
  remove|purge|autoremove)
    echo "[sandclave] Error: the sandbox root filesystem is read-only; apt-get/apt cannot remove packages at runtime." >&2
    if [ -n "$pkgs" ]; then
      echo "[sandclave] Requested removal package(s): $(json_array "$pkgs")" >&2
    fi
    echo "[sandclave] Update your agent's declarative Nix packages (.sandclave/shell.yaml) instead." >&2
    exit 100
    ;;
  *)
    echo "[sandclave] Error: the sandbox root filesystem is read-only; manage declarative Nix packages (.sandclave/shell.yaml) instead." >&2
    exit 100
    ;;
esac
`)
	return b.String()
}

func buildDpkgShimScript() string {
	return `#!/bin/sh
set -u

for arg in "$@"; do
  case "$arg" in
    -i|--install|--unpack|-r|--remove|-P|--purge|--configure|--set-selections|--force-*)
      echo "[sandclave] Error: the sandbox root filesystem is read-only; dpkg cannot modify packages. Manage declarative Nix packages (.sandclave/shell.yaml) instead." >&2
      exit 100
      ;;
  esac
done

if [ -x /usr/bin/dpkg ]; then
  exec /usr/bin/dpkg "$@"
fi
echo "[sandclave] Error: /usr/bin/dpkg is not installed in this slim rootfs." >&2
exit 1
`
}

func buildSudoShimScript() string {
	return `#!/bin/sh
set -u

while [ "$#" -gt 0 ]; do
  case "$1" in
    -E|-H|-n|-S|-i|-s)
      shift
      ;;
    --)
      shift
      break
      ;;
    -*)
      shift
      ;;
    *)
      break
      ;;
  esac
done

if [ "$#" -eq 0 ]; then
  echo "[sandclave] Error: sudo requires a command." >&2
  exit 1
fi

base="${1##*/}"
case "$base" in
  apt-get|apt|aptitude|dpkg)
    shift
    exec "/opt/sandclave/shims/$base" "$@"
    ;;
esac

if [ -x /usr/bin/sudo ]; then
  exec /usr/bin/sudo "$@"
fi

if [ "$(id -u)" = "0" ]; then
  exec "$@"
fi

echo "[sandclave] Error: sudo is not available in this sandbox." >&2
exit 126
`
}
