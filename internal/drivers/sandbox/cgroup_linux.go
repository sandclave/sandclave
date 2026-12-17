//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type cgroupStats struct {
	CPUTime         time.Duration
	PeakMemoryBytes int64
	OOMKilled       bool
}

// probeCgroupV2 checks if we can create a delegated cgroup v2 leaf directory
// with memory and CPU controllers writable for per-job isolation and accounting.
func probeCgroupV2() (parent string, note string) {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", "cannot inspect /proc/self/cgroup"
	}
	var rel string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if after, ok := strings.CutPrefix(line, "0::"); ok {
			rel = strings.TrimSpace(after)
			break
		}
	}
	if rel == "" {
		return "", "cgroup v2 unified hierarchy not active"
	}
	selfDir := filepath.Join("/sys/fs/cgroup", filepath.FromSlash(strings.TrimPrefix(rel, "/")))
	candidates := []string{selfDir}
	if par := filepath.Dir(selfDir); par != "/" && strings.HasPrefix(par, "/sys/fs/cgroup") && par != "/sys/fs/cgroup" {
		candidates = append(candidates, par)
	}
	for _, cand := range candidates {
		probeDir := filepath.Join(cand, fmt.Sprintf("af-probe-%d", os.Getpid()))
		if err := os.Mkdir(probeDir, 0o755); err != nil {
			continue
		}
		// Verify memory.max exists and cpu.max exists in the created leaf.
		_, memErr := os.Stat(filepath.Join(probeDir, "memory.max"))
		_, cpuErr := os.Stat(filepath.Join(probeDir, "cpu.max"))
		_ = os.Remove(probeDir)
		if memErr == nil && cpuErr == nil {
			return cand, ""
		}
	}
	return "", "no writable delegated cgroup v2 leaf controller"
}

type jobCgroup struct {
	dir string
	fd  int
}

func openJobCgroup(parent, id string, lim Limits) (*jobCgroup, error) {
	if parent == "" {
		return nil, nil
	}
	dir := filepath.Join(parent, "af-"+id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if lim.MemoryBytes > 0 {
		if err := os.WriteFile(filepath.Join(dir, "memory.max"), []byte(strconv.FormatInt(lim.MemoryBytes, 10)), 0o644); err != nil {
			_ = os.Remove(dir)
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, "memory.swap.max"), []byte("0"), 0o644); err != nil && !errors.Is(err, os.ErrNotExist) {
			_ = os.Remove(dir)
			return nil, err
		}
	}
	if lim.CPUs > 0 {
		const period = 100_000
		quota := int64(math.Round(lim.CPUs * float64(period)))
		if quota < 1000 {
			quota = 1000
		}
		if err := os.WriteFile(filepath.Join(dir, "cpu.max"), []byte(fmt.Sprintf("%d %d", quota, period)), 0o644); err != nil {
			_ = os.Remove(dir)
			return nil, err
		}
	}
	if n := lim.hostTasks(); n > 0 {
		if err := os.WriteFile(filepath.Join(dir, "pids.max"), []byte(strconv.Itoa(n)), 0o644); err != nil && !errors.Is(err, os.ErrNotExist) {
			_ = os.Remove(dir)
			return nil, err
		}
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		_ = os.Remove(dir)
		return nil, err
	}
	return &jobCgroup{dir: dir, fd: fd}, nil
}

func (c *jobCgroup) closeFD() {
	if c == nil || c.fd < 0 {
		return
	}
	_ = syscall.Close(c.fd)
	c.fd = -1
}

func (c *jobCgroup) readStatsAndRemove() cgroupStats {
	if c == nil || c.dir == "" {
		return cgroupStats{}
	}
	var st cgroupStats
	if raw, err := os.ReadFile(filepath.Join(c.dir, "cpu.stat")); err == nil {
		st.CPUTime = parseCgroupCPUStat(string(raw))
	}
	if raw, err := os.ReadFile(filepath.Join(c.dir, "memory.peak")); err == nil {
		if v, perr := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); perr == nil && v >= 0 {
			st.PeakMemoryBytes = v
		}
	}
	if raw, err := os.ReadFile(filepath.Join(c.dir, "memory.events")); err == nil {
		st.OOMKilled = parseCgroupOOMEvents(string(raw))
	}
	c.closeFD()
	_ = os.Remove(c.dir)
	return st
}
