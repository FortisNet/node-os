package main

import (
	"os"
	"strconv"
	"strings"
)

type cpuTimes struct{ total, idle uint64 }

func readCPU() cpuTimes {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuTimes{}
	}
	line, _, _ := strings.Cut(string(raw), "\n")
	return parseCPU(line)
}

// Linux guest time is already included in user and nice. Treat steal as
// unavailable capacity and idle plus iowait as idle.
func parseCPU(line string) cpuTimes {
	fields := strings.Fields(line)
	if len(fields) < 9 || fields[0] != "cpu" {
		return cpuTimes{}
	}
	var t cpuTimes
	for i, s := range fields[1:9] {
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil || v > ^uint64(0)-t.total {
			return cpuTimes{}
		}
		t.total += v
		if i == 3 || i == 4 {
			t.idle += v
		}
	}
	return t
}
func cpuPercent(a, b cpuTimes) *int {
	if a.total == 0 || b.total <= a.total || b.idle < a.idle {
		return nil
	}
	total, idle := b.total-a.total, b.idle-a.idle
	if idle > total {
		return nil
	}
	v := int(100*float64(total-idle)/float64(total) + 0.5)
	return &v
}
