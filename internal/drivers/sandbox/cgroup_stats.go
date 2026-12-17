package sandbox

import (
	"bufio"
	"strconv"
	"strings"
	"time"
)

// parseCgroupCPUStat extracts total CPU time from Linux cgroup v2 cpu.stat content.
func parseCgroupCPUStat(raw string) time.Duration {
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && fields[0] == "usage_usec" {
			if usec, err := strconv.ParseInt(fields[1], 10, 64); err == nil && usec >= 0 {
				return time.Duration(usec) * time.Microsecond
			}
		}
	}
	return 0
}

// parseCgroupOOMEvents reports whether cgroup v2 memory.events shows an OOM kill.
func parseCgroupOOMEvents(raw string) bool {
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 {
			continue
		}
		// An "oom" event can be a failed allocation with no process killed.
		if fields[0] == "oom_kill" || fields[0] == "oom_group_kill" {
			if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil && v > 0 {
				return true
			}
		}
	}
	return false
}
