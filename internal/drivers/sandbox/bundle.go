package sandbox

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// ociSpec is the part of an OCI runtime spec a job needs. It is written out
// by hand rather than through the runtime-spec module: a dozen fields do not
// justify a dependency, and every field here is one the spike exercised.
type ociSpec struct {
	Version  string     `json:"ociVersion"`
	Process  ociProcess `json:"process"`
	Root     ociRoot    `json:"root"`
	Hostname string     `json:"hostname"`
	Mounts   []ociMount `json:"mounts"`
	Linux    ociLinux   `json:"linux"`
}

type ociCapabilities struct {
	Bounding  []string `json:"bounding"`
	Effective []string `json:"effective"`
	Permitted []string `json:"permitted"`
}

type ociProcess struct {
	Capabilities    *ociCapabilities `json:"capabilities,omitempty"`
	Terminal        bool             `json:"terminal"`
	User            ociUser          `json:"user"`
	Args            []string         `json:"args"`
	Env             []string         `json:"env"`
	Cwd             string           `json:"cwd"`
	NoNewPrivileges bool             `json:"noNewPrivileges"`
	Rlimits         []ociRlimit      `json:"rlimits,omitempty"`
}

type ociUser struct {
	UID int `json:"uid"`
	GID int `json:"gid"`
}

type ociRlimit struct {
	Type string `json:"type"`
	Hard uint64 `json:"hard"`
	Soft uint64 `json:"soft"`
}

type ociRoot struct {
	Path     string `json:"path"`
	Readonly bool   `json:"readonly"`
}

type ociMount struct {
	Destination string   `json:"destination"`
	Type        string   `json:"type"`
	Source      string   `json:"source"`
	Options     []string `json:"options,omitempty"`
}

type ociLinux struct {
	Namespaces []ociNamespace `json:"namespaces"`
	Resources  *ociResources  `json:"resources,omitempty"`
}

type ociResources struct {
	Memory *ociMemory `json:"memory,omitempty"`
	CPU    *ociCPU    `json:"cpu,omitempty"`
	Pids   *ociPids   `json:"pids,omitempty"`
}

type ociMemory struct {
	Limit            int64 `json:"limit,omitempty"`
	Swap             int64 `json:"swap,omitempty"`
	DisableOOMKiller *bool `json:"disableOOMKiller,omitempty"`
}

type ociCPU struct {
	Quota  int64  `json:"quota,omitempty"`
	Period uint64 `json:"period,omitempty"`
}

type ociPids struct {
	Limit int64 `json:"limit,omitempty"`
}

type ociNamespace struct {
	Type string `json:"type"`
	Path string `json:"path,omitempty"`
}

// validateCommon checks fields shared across every sandbox runner.
func (s Spec) validateCommon() error {
	if s.ID == "" || strings.ContainsAny(s.ID, "/\\ \t\n") {
		return fmt.Errorf("sandbox: job id %q is not usable as a name", s.ID)
	}
	if len(s.Argv) > 0 {
		if strings.TrimSpace(s.Argv[0]) == "" {
			return fmt.Errorf("sandbox: empty argv[0]")
		}
	} else if strings.TrimSpace(s.Command) == "" {
		return fmt.Errorf("sandbox: empty command")
	}
	switch s.Network {
	case "", "none", "public":
	default:
		return fmt.Errorf("sandbox: network %q is not supported yet: supported values are none and public", s.Network)
	}
	if s.NetNSPath != "" && !filepath.IsAbs(s.NetNSPath) {
		return fmt.Errorf("sandbox: netns path %q must be an absolute path", s.NetNSPath)
	}
	if s.ResolvConf != "" && !filepath.IsAbs(s.ResolvConf) {
		return fmt.Errorf("sandbox: resolv.conf path %q must be an absolute path", s.ResolvConf)
	}
	if !filepath.IsAbs(s.Workspace) {
		return fmt.Errorf("sandbox: workspace %q must be an absolute path", s.Workspace)
	}
	if st, err := os.Stat(s.Workspace); err != nil || !st.IsDir() {
		return fmt.Errorf("sandbox: workspace %q is not a directory", s.Workspace)
	}
	if mount := s.mount(); !path.IsAbs(mount) || path.Clean(mount) != mount || mount == "/" {
		return fmt.Errorf("sandbox: mount point %q must be a clean absolute path other than /", mount)
	}
	if s.WorkDir != "" {
		if path.IsAbs(s.WorkDir) || !localPath(s.WorkDir) {
			return fmt.Errorf("sandbox: workdir %q must be a path inside the workspace", s.WorkDir)
		}
		if st, err := os.Stat(filepath.Join(s.Workspace, filepath.FromSlash(s.WorkDir))); err != nil || !st.IsDir() {
			return fmt.Errorf("sandbox: workdir %q does not exist in the workspace", s.WorkDir)
		}
	}
	for _, b := range s.Binds {
		if !filepath.IsAbs(b.Source) || !path.IsAbs(b.Dest) || path.Clean(b.Dest) != b.Dest || b.Dest == "/" {
			return fmt.Errorf("sandbox: bind %q -> %q needs two clean absolute paths", b.Source, b.Dest)
		}
	}
	for _, d := range s.DiskMounts {
		if !filepath.IsAbs(d.Source) || !path.IsAbs(d.Dest) || path.Clean(d.Dest) != d.Dest || d.Dest == "/" {
			return fmt.Errorf("sandbox: disk mount %q -> %q needs two clean absolute paths", d.Source, d.Dest)
		}
		if strings.ContainsAny(d.Format, ",;:= \t") || strings.ContainsAny(d.FSType, ",;:= \t") {
			return fmt.Errorf("sandbox: disk mount %q has invalid format/fstype", d.Dest)
		}
	}
	return nil
}

// validate checks a spec before a gVisor bundle is created for it. Every
// failure here is the caller's mistake, said in the caller's terms.
func (s Spec) validate() error {
	if err := s.validateCommon(); err != nil {
		return err
	}
	if st, err := os.Stat(s.Rootfs); err != nil || !st.IsDir() {
		return fmt.Errorf("%w: root filesystem %q is not a directory", ErrUnavailable, s.Rootfs)
	}
	return nil
}

// validateMicrosandbox checks a spec for a microsandbox job, which accepts
// either a native OCI image reference or a host rootfs directory.
func (s Spec) validateMicrosandbox() error {
	if err := s.validateCommon(); err != nil {
		return err
	}
	if strings.TrimSpace(s.Image) != "" {
		return nil
	}
	rootfs := strings.TrimSpace(s.Rootfs)
	if rootfs == "" || strings.HasPrefix(rootfs, "-") || strings.ContainsAny(rootfs, "\x00\n\r") {
		return fmt.Errorf("%w: invalid rootfs %q", ErrUnavailable, s.Rootfs)
	}
	if st, err := os.Stat(rootfs); err != nil || !st.IsDir() {
		return fmt.Errorf("%w: neither image nor root filesystem %q is usable", ErrUnavailable, s.Rootfs)
	}
	return nil
}

// localPath reports whether a slash path stays inside the directory it is
// relative to.
func localPath(p string) bool {
	clean := path.Clean(p)
	return clean != ".." && !strings.HasPrefix(clean, "../") && !path.IsAbs(clean)
}

func (s Spec) mount() string {
	if s.Mount == "" {
		return DefaultMount
	}
	return s.Mount
}

// oci builds the runtime spec for a job.
func (s Spec) oci() ociSpec {
	mount := s.mount()
	cwd := mount
	if s.WorkDir != "" {
		cwd = path.Join(mount, s.WorkDir)
	}
	shell := s.Shell
	if len(shell) == 0 {
		shell = []string{"/bin/sh", "-c"}
	}
	tmp := fmt.Sprintf("size=%d", s.Limits.tmpBytes())

	// The root is read-only, so the command needs somewhere of its own to
	// write: /tmp, and a home directory for the many tools that keep a cache
	// or a history file there. Both are memory-backed and die with the job.
	home := "/root"
	if st, err := os.Stat(filepath.Join(s.Rootfs, "root")); err != nil || !st.IsDir() {
		home = "/tmp"
	}
	mounts := []ociMount{
		{Destination: "/proc", Type: "proc", Source: "proc"},
		{Destination: "/tmp", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "nodev", tmp}},
	}
	if home != "/tmp" {
		mounts = append(mounts, ociMount{Destination: home, Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "nodev", tmp}})
	}
	mounts = append(mounts, ociMount{Destination: mount, Type: "bind", Source: s.Workspace, Options: []string{"rbind", "rw", "nosuid", "nodev"}})
	if s.Network == "public" && s.ResolvConf != "" {
		mounts = append(mounts, ociMount{
			Destination: "/etc/resolv.conf",
			Type:        "bind",
			Source:      s.ResolvConf,
			Options:     []string{"rbind", "ro", "nosuid", "nodev"},
		})
	}
	for _, b := range s.Binds {
		access := "rw"
		if b.ReadOnly {
			access = "ro"
		}
		mounts = append(mounts, ociMount{Destination: b.Dest, Type: "bind", Source: b.Source, Options: []string{"rbind", access, "nosuid", "nodev"}})
	}

	env := map[string]string{"PATH": defaultPath, "HOME": home}
	for k, v := range s.Env {
		env[k] = v
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	envList := make([]string, 0, len(keys))
	for _, k := range keys {
		envList = append(envList, k+"="+env[k])
	}

	// A core dump of a sandboxed process is of no use to anyone and would land
	// in the workspace. The process limit is the one resource bound that holds
	// without host support.
	rlimits := []ociRlimit{{Type: "RLIMIT_CORE", Hard: 0, Soft: 0}}
	if s.Limits.PIDs > 0 {
		n := uint64(s.Limits.PIDs)
		rlimits = append(rlimits, ociRlimit{Type: "RLIMIT_NPROC", Hard: n, Soft: n})
	}

	netNS := ociNamespace{Type: "network"}
	if s.Network == "public" && s.NetNSPath != "" {
		netNS.Path = s.NetNSPath
	}

	var resources *ociResources
	if s.Limits.MemoryBytes > 0 || s.Limits.CPUs > 0 || s.Limits.PIDs > 0 {
		resources = &ociResources{}
		if s.Limits.MemoryBytes > 0 {
			oomKill := false
			resources.Memory = &ociMemory{
				Limit:            s.Limits.MemoryBytes,
				Swap:             s.Limits.MemoryBytes,
				DisableOOMKiller: &oomKill,
			}
		}
		if s.Limits.CPUs > 0 {
			const period uint64 = 100_000
			quota := int64(math.Round(s.Limits.CPUs * float64(period)))
			if quota < 1000 {
				quota = 1000
			}
			resources.CPU = &ociCPU{
				Quota:  quota,
				Period: period,
			}
		}
		if n := s.Limits.hostTasks(); n > 0 {
			// When runsc manages its own cgroup this is the host pids.max.
			resources.Pids = &ociPids{Limit: int64(n)}
		}
	}

	var procArgs []string
	if len(s.Argv) > 0 {
		procArgs = append([]string{}, s.Argv...)
	} else {
		procArgs = append(append([]string{}, shell...), s.Command)
	}

	var caps *ociCapabilities
	if s.guestHelper != "" {
		const initPath = "/.studio-net"
		mounts = append(mounts, ociMount{Destination: initPath, Type: "bind", Source: s.guestHelper, Options: []string{"bind", "ro", "nosuid", "nodev"}})
		procArgs = append([]string{initPath}, procArgs...)
		for i := range envList {
			envList[i] = "JOB_" + envList[i]
		}
		// Only the bundled init gets these guest capabilities. It permanently
		// drops them on all threads before launching the workload.
		setup := []string{"CAP_NET_ADMIN", "CAP_SETPCAP"}
		caps = &ociCapabilities{Bounding: setup, Effective: setup, Permitted: setup}
	}
	return ociSpec{
		Version: "1.0.2",
		Process: ociProcess{
			Capabilities:    caps,
			User:            ociUser{UID: 0, GID: 0},
			Args:            procArgs,
			Env:             envList,
			Cwd:             cwd,
			NoNewPrivileges: true,
			Rlimits:         rlimits,
		},
		Root:     ociRoot{Path: s.Rootfs, Readonly: true},
		Hostname: "sandbox",
		Mounts:   mounts,
		Linux: ociLinux{
			Namespaces: []ociNamespace{
				{Type: "pid"}, {Type: "ipc"}, {Type: "uts"}, {Type: "mount"}, netNS,
			},
			Resources: resources,
		},
	}
}

// writeBundle creates the bundle directory for a job.
func writeBundle(dir string, s Spec) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s.oci(), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600)
}
