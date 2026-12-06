//go:build !linux

package sandbox

import "time"

type cgroupStats struct {
	CPUTime         time.Duration
	PeakMemoryBytes int64
	OOMKilled       bool
}

type jobCgroup struct {
	dir string
	fd  int
}

func probeCgroupV2() (string, string) {
	return "", "cgroup v2 requires Linux"
}

func openJobCgroup(string, string, Limits) (*jobCgroup, error) {
	return nil, nil
}

func (c *jobCgroup) closeFD() {}

func (c *jobCgroup) readStatsAndRemove() cgroupStats {
	return cgroupStats{}
}
