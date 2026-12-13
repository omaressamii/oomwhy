// Package cgroup reads the memory state of a cgroup, on cgroup v2 or v1.
package cgroup

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Memory is the memory state of one cgroup.
type Memory struct {
	Version int    `json:"version"`
	Path    string `json:"path"`

	Current     uint64 `json:"current_bytes"`
	Max         uint64 `json:"max_bytes"`
	High        uint64 `json:"high_bytes,omitempty"`
	Peak        uint64 `json:"peak_bytes,omitempty"`
	SwapCurrent uint64 `json:"swap_current_bytes,omitempty"`

	OOMEvents uint64 `json:"oom_events"`
	OOMKills  uint64 `json:"oom_kills"`
	HighHits  uint64 `json:"high_hits,omitempty"`

	// HasMax is false when the cgroup has no limit, so Current/Max is not
	// a meaningful percentage.
	HasMax bool `json:"has_max"`
}

// UsagePct returns how full the limit is, and false when there is no limit.
func (m Memory) UsagePct() (float64, bool) {
	if !m.HasMax || m.Max == 0 {
		return 0, false
	}
	return float64(m.Current) / float64(m.Max) * 100, true
}

// unlimitedV1 is the value cgroup v1 writes into memory.limit_in_bytes when a
// cgroup has no limit; it is PAGE_COUNTER_MAX, not a real byte count.
const unlimitedV1 = uint64(1) << 60

// FromDir reads the memory files in one cgroup directory. It detects the
// version by which files are present, so it works on v2 and v1 hosts and on
// fixtures in tests.
func FromDir(dir string) (Memory, error) {
	m := Memory{Path: dir}
	st, err := os.Stat(dir)
	if err != nil {
		return m, err
	}
	if !st.IsDir() {
		return m, fmt.Errorf("%s is not a directory", dir)
	}

	switch {
	case exists(filepath.Join(dir, "memory.current")):
		m.Version = 2
		if err := readV2(dir, &m); err != nil {
			return m, err
		}
	case exists(filepath.Join(dir, "memory.usage_in_bytes")):
		m.Version = 1
		if err := readV1(dir, &m); err != nil {
			return m, err
		}
	default:
		return m, fmt.Errorf("%s has no cgroup memory files (is the memory controller enabled?)", dir)
	}
	return m, nil
}

func readV2(dir string, m *Memory) error {
	var err error
	if m.Current, err = readUint(filepath.Join(dir, "memory.current")); err != nil {
		return err
	}
	// memory.max holds "max" when the cgroup has no limit.
	if raw, err := readTrimmed(filepath.Join(dir, "memory.max")); err == nil {
		if raw == "max" {
			m.HasMax = false
		} else if v, perr := strconv.ParseUint(raw, 10, 64); perr == nil {
			m.Max, m.HasMax = v, true
		}
	}
	m.High = readUintOrZero(filepath.Join(dir, "memory.high"))
	m.Peak = readUintOrZero(filepath.Join(dir, "memory.peak"))
	m.SwapCurrent = readUintOrZero(filepath.Join(dir, "memory.swap.current"))

	// memory.events is a list of "name value" lines.
	events, err := readFlatKeyed(filepath.Join(dir, "memory.events"))
	if err == nil {
		m.OOMEvents = events["oom"]
		m.OOMKills = events["oom_kill"]
		m.HighHits = events["high"]
	}
	return nil
}

func readV1(dir string, m *Memory) error {
	var err error
	if m.Current, err = readUint(filepath.Join(dir, "memory.usage_in_bytes")); err != nil {
		return err
	}
	if limit, err := readUint(filepath.Join(dir, "memory.limit_in_bytes")); err == nil && limit < unlimitedV1 {
		m.Max, m.HasMax = limit, true
	}
	m.Peak = readUintOrZero(filepath.Join(dir, "memory.max_usage_in_bytes"))
	if failcnt, err := readUint(filepath.Join(dir, "memory.failcnt")); err == nil {
		m.OOMEvents = failcnt
	}
	// memory.oom_control reports oom_kill_disable and under_oom.
	if kv, err := readFlatKeyed(filepath.Join(dir, "memory.oom_control")); err == nil {
		m.OOMKills = kv["under_oom"]
	}
	return nil
}

// ForPID returns the memory state of the cgroup a process runs in.
func ForPID(pid int) (Memory, error) {
	cgPath, err := processCgroupPath(pid)
	if err != nil {
		return Memory{}, err
	}
	dir, err := mountFor(pid)
	if err != nil {
		return Memory{}, err
	}
	return FromDir(filepath.Join(dir, strings.TrimPrefix(cgPath, "/")))
}

// processCgroupPath reads the memory entry out of /proc/<pid>/cgroup. On v2
// there is a single "0::/path" entry; on v1 the memory controller has its own
// line ending in ":memory:<path>".
func processCgroupPath(pid int) (string, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", err
	}
	defer f.Close()

	var v1 string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		if parts[0] == "0" && parts[1] == "" {
			return parts[2], nil
		}
		if strings.Contains(","+parts[1]+",", ",memory,") {
			v1 = parts[2]
		}
	}
	if v1 != "" {
		return v1, nil
	}
	return "", errors.New("no memory cgroup for this process")
}

// mountFor finds the cgroup filesystem mount visible from this process, so a
// containerised tool reads its own cgroup namespace rather than the host's.
func mountFor(pid int) (string, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/mountinfo", pid))
	if err != nil {
		return "", err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		sep := -1
		for i, f := range fields {
			if f == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+1 >= len(fields) || len(fields) < 5 {
			continue
		}
		fstype := fields[sep+1]
		mountpoint := fields[4]
		switch fstype {
		case "cgroup2":
			return mountpoint, nil
		case "cgroup":
			if sep+3 < len(fields) && strings.Contains(","+fields[sep+3]+",", ",memory,") {
				return mountpoint, nil
			}
		}
	}
	return "", errors.New("no cgroup mount found")
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func readTrimmed(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func readUint(path string) (uint64, error) {
	s, err := readTrimmed(path)
	if err != nil {
		return 0, err
	}
	if s == "max" {
		return 0, nil
	}
	return strconv.ParseUint(s, 10, 64)
}

func readUintOrZero(path string) uint64 {
	v, err := readUint(path)
	if err != nil {
		return 0
	}
	return v
}

// readFlatKeyed parses files that hold "name value" pairs, one per line,
// such as memory.events and memory.oom_control.
func readFlatKeyed(path string) (map[string]uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	out := map[string]uint64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 {
			continue
		}
		if v, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
			out[fields[0]] = v
		}
	}
	return out, sc.Err()
}
