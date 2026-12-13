// Package klog reads Linux kernel log output and extracts OOM kill records.
//
// The kernel reports one kill across several lines: an "invoked oom-killer"
// header, a memory dump, an "oom-kill:" summary carrying the constraint and
// cgroup, the "Killed process" line with the victim's RSS, and later an
// "oom_reaper" line. Parse groups those lines back into one event per victim.
package klog

import (
	"bufio"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Scope is the kind of limit a kill came from.
type Scope string

const (
	// ScopeUnknown means the log did not say which limit was hit.
	ScopeUnknown Scope = ""
	// ScopeGlobal is system-wide memory exhaustion: the kernel could not
	// satisfy an allocation anywhere on the node.
	ScopeGlobal Scope = "global"
	// ScopeMemcg is a kill triggered by a cgroup memory limit
	// (constraint=CONSTRAINT_MEMCG), which is what a container limit hit
	// looks like from inside a pod.
	ScopeMemcg Scope = "memcg"
	// ScopeCpuset is a kill inside a cpuset-constrained cgroup
	// (constraint=CONSTRAINT_CPUSET).
	ScopeCpuset Scope = "cpuset"
)

// Event is one process killed by the OOM killer, merged from every log line
// that mentioned it.
type Event struct {
	Line        int       `json:"line"`
	Time        time.Time `json:"-"`
	Timestamp   string    `json:"timestamp,omitempty"`
	Uptime      float64   `json:"uptime_seconds,omitempty"`
	Pid         int       `json:"pid"`
	Comm        string    `json:"comm,omitempty"`
	TotalVM     uint64    `json:"total_vm_bytes,omitempty"`
	AnonRSS     uint64    `json:"anon_rss_bytes,omitempty"`
	FileRSS     uint64    `json:"file_rss_bytes,omitempty"`
	ShmemRSS    uint64    `json:"shmem_rss_bytes,omitempty"`
	RSS         uint64    `json:"rss_bytes,omitempty"`
	UID         int       `json:"uid,omitempty"`
	OomScoreAdj int       `json:"oom_score_adj,omitempty"`
	Constraint  string    `json:"constraint,omitempty"`
	OomMemcg    string    `json:"oom_memcg,omitempty"`
	TaskMemcg   string    `json:"task_memcg,omitempty"`
	Trigger     string    `json:"trigger,omitempty"`
	Scope       Scope     `json:"scope"`
	Reaped      bool      `json:"reaped,omitempty"`

	hasTime     bool
	hasUID      bool
	hasScoreAdj bool
}

var (
	reUptimePrefix = regexp.MustCompile(`^\[\s*(\d+\.\d+)\]\s?(.*)$`)
	reInvoked      = regexp.MustCompile(`^(\S+) invoked oom-killer:`)
	reKilled       = regexp.MustCompile(`^([A-Za-z][A-Za-z ()]*): Kill(?:ed)? process (\d+) \(([^)]*)\)(.*)$`)
	reKilledBare   = regexp.MustCompile(`^Killed process (\d+) \(([^)]*)\)(.*)$`)
	reReaped       = regexp.MustCompile(`^oom_reaper: reaped process (\d+) \(([^)]*)\),`)
	reDetail       = regexp.MustCompile(`(?i)\b(total-vm|anon-rss|file-rss|shmem-rss|pgtables|uid|oom_score_adj):(-?\d+)`)
)

// timeLayouts are the wall-clock prefixes found in the logs this tool reads:
// journalctl's short-iso, syslog RFC3339, and the classic syslog stamp.
var timeLayouts = []string{
	time.RFC3339Nano,
	"2006-01-02T15:04:05-0700",
	"2006-01-02T15:04:05.999999-0700",
	"2006-01-02 15:04:05",
}

// Parse reads a kernel log and returns one event per killed process, in the
// order the kills appear.
func Parse(r io.Reader) ([]Event, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var (
		events  []*Event
		byPid   = map[int]*Event{}
		trigger string
		lineNo  int
	)

	// get returns the event for pid in the current OOM dump, creating it on
	// first mention so header and detail lines merge into one event.
	get := func(pid int) *Event {
		if e, ok := byPid[pid]; ok {
			return e
		}
		e := &Event{Pid: pid, Line: lineNo}
		byPid[pid] = e
		events = append(events, e)
		return e
	}

	for sc.Scan() {
		lineNo++
		body, ts, hasTS, uptime, hasUptime := splitPrefix(sc.Text())
		if body == "" {
			continue
		}

		switch {
		case reInvoked.MatchString(body):
			// A new dump starts: pids from an earlier one must not merge.
			m := reInvoked.FindStringSubmatch(body)
			trigger = m[1]
			byPid = map[int]*Event{}

		case strings.HasPrefix(body, "oom-kill:"):
			kv := parseOomKillLine(body)
			pid, err := strconv.Atoi(kv["pid"])
			if err != nil || pid <= 0 {
				continue
			}
			e := get(pid)
			e.stamp(ts, hasTS, uptime, hasUptime)
			e.Trigger = trigger
			if v, ok := kv["constraint"]; ok {
				e.Constraint = v
			}
			if v, ok := kv["oom_memcg"]; ok {
				e.OomMemcg = v
			}
			if v, ok := kv["task_memcg"]; ok {
				e.TaskMemcg = v
			}
			if v, ok := kv["task"]; ok && e.Comm == "" {
				e.Comm = v
			}
			if v, ok := kv["uid"]; ok {
				if uid, err := strconv.Atoi(v); err == nil {
					e.UID, e.hasUID = uid, true
				}
			}
			if _, ok := kv["global_oom"]; ok && e.Constraint == "" {
				e.Constraint = "CONSTRAINT_NONE"
			}

		case reKilledBare.MatchString(body):
			// Old kernels print "Out of memory: Kill process N (comm) score X"
			// and then a bare "Killed process N (comm)" line with the RSS.
			m := reKilledBare.FindStringSubmatch(body)
			pid, err := strconv.Atoi(m[1])
			if err != nil || pid <= 0 {
				continue
			}
			e := get(pid)
			e.stamp(ts, hasTS, uptime, hasUptime)
			if e.Comm == "" {
				e.Comm = m[2]
			}
			parseDetails(e, m[3])

		case reKilled.MatchString(body):
			m := reKilled.FindStringSubmatch(body)
			pid, err := strconv.Atoi(m[2])
			if err != nil || pid <= 0 {
				continue
			}
			prefix, comm, rest := m[1], m[3], m[4]
			e := get(pid)
			e.stamp(ts, hasTS, uptime, hasUptime)
			if e.Comm == "" {
				e.Comm = comm
			}
			if e.Trigger == "" {
				e.Trigger = trigger
			}
			parseDetails(e, rest)
			// The message prefix says which limit was hit; the oom-kill
			// constraint overrides it later when both are present.
			if e.Scope == ScopeUnknown {
				switch {
				case strings.Contains(prefix, "cgroup"):
					e.Scope = ScopeMemcg
				case strings.Contains(prefix, "constrained"):
					e.Scope = ScopeCpuset
				case strings.Contains(prefix, "Out of memory"):
					e.Scope = ScopeGlobal
				}
			}

		case reReaped.MatchString(body):
			m := reReaped.FindStringSubmatch(body)
			if pid, err := strconv.Atoi(m[1]); err == nil {
				if e, ok := byPid[pid]; ok {
					e.Reaped = true
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	out := make([]Event, 0, len(events))
	for _, e := range events {
		e.finish()
		out = append(out, *e)
	}
	return out, nil
}

// FilterSince drops events whose wall-clock timestamp is older than since.
// Events that carry no wall-clock time (dmesg's monotonic "[ 1234.5]" prefix
// has none) are kept: the log cannot place them, so hiding them would be a
// guess.
func FilterSince(events []Event, since time.Time) []Event {
	if since.IsZero() {
		return events
	}
	out := events[:0]
	for _, e := range events {
		if e.hasTime && e.Time.Before(since) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func (e *Event) stamp(ts time.Time, hasTS bool, uptime float64, hasUptime bool) {
	if hasTS && !e.hasTime {
		e.Time, e.hasTime = ts, true
	}
	if hasUptime && e.Uptime == 0 {
		e.Uptime = uptime
	}
}

// finish derives the fields that depend on every line having been read.
func (e *Event) finish() {
	if e.hasTime {
		e.Timestamp = e.Time.Format(time.RFC3339)
	}
	switch e.Constraint {
	case "CONSTRAINT_MEMCG":
		e.Scope = ScopeMemcg
	case "CONSTRAINT_CPUSET":
		e.Scope = ScopeCpuset
	case "CONSTRAINT_NONE":
		if e.Scope == ScopeUnknown {
			e.Scope = ScopeGlobal
		}
	}
	if e.AnonRSS+e.FileRSS+e.ShmemRSS > 0 {
		e.RSS = e.AnonRSS + e.FileRSS + e.ShmemRSS
	}
}

// CgroupPath returns the cgroup the victim ran in, preferring the memory
// cgroup the kernel charged for the kill.
func (e Event) CgroupPath() string {
	if e.OomMemcg != "" {
		return e.OomMemcg
	}
	return e.TaskMemcg
}

// parseOomKillLine splits the kernel's "oom-kill:" summary into its fields.
// Fields are comma separated key=value pairs, except global_oom which is a
// bare flag.
func parseOomKillLine(body string) map[string]string {
	kv := map[string]string{}
	rest := strings.TrimPrefix(body, "oom-kill:")
	for _, part := range strings.Split(rest, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.Index(part, "="); i >= 0 {
			kv[strings.TrimSpace(part[:i])] = strings.TrimSpace(part[i+1:])
		} else {
			kv[part] = ""
		}
	}
	return kv
}

// parseDetails reads the total-vm/anon-rss/... tail of a "Killed process"
// line. Sizes are printed in kB.
func parseDetails(e *Event, s string) {
	for _, m := range reDetail.FindAllStringSubmatch(s, -1) {
		v, err := strconv.ParseInt(m[2], 10, 64)
		if err != nil {
			continue
		}
		// Sizes are never negative; oom_score_adj runs from -1000 to 1000.
		if v < 0 && strings.ToLower(m[1]) != "oom_score_adj" {
			continue
		}
		switch strings.ToLower(m[1]) {
		case "total-vm":
			e.TotalVM = uint64(v) * 1024
		case "anon-rss":
			e.AnonRSS = uint64(v) * 1024
		case "file-rss":
			e.FileRSS = uint64(v) * 1024
		case "shmem-rss":
			e.ShmemRSS = uint64(v) * 1024
		case "uid":
			e.UID, e.hasUID = int(v), true
		case "oom_score_adj":
			e.OomScoreAdj, e.hasScoreAdj = int(v), true
		}
	}
}

// splitPrefix removes the prefixes a log source puts in front of the kernel
// message and returns whatever time information they carried. syslog adds a
// wall clock and "host kernel:", while dmesg adds a monotonic "[ 1234.5]"
// stamp, so a line can carry either, or a syslog stamp followed by dmesg's.
func splitPrefix(raw string) (body string, ts time.Time, hasTS bool, uptime float64, hasUptime bool) {
	s := strings.TrimSpace(raw)

	if m := reUptimePrefix.FindStringSubmatch(s); m != nil {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			uptime, hasUptime = v, true
		}
		s = m[2]
	} else if i := strings.IndexByte(s, ' '); i > 0 {
		first := s[:i]
		for _, layout := range timeLayouts {
			if t, err := time.Parse(layout, first); err == nil {
				ts, hasTS = t, true
				s = strings.TrimSpace(s[i+1:])
				break
			}
		}
		// Classic syslog stamp, "Jan _2 15:04:05", carries no year: assume
		// the current one. Only --since filtering depends on it.
		if !hasTS && len(s) >= 15 {
			if t, err := time.Parse("Jan _2 15:04:05", s[:15]); err == nil {
				now := time.Now()
				ts = time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.Local)
				hasTS = true
				s = strings.TrimSpace(s[15:])
			}
		}
	}

	s = trimKernelTag(s)

	// syslog and journalctl print the kernel's own "[ 1234.5]" after the tag.
	if m := reUptimePrefix.FindStringSubmatch(s); m != nil {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil && !hasUptime {
			uptime, hasUptime = v, true
		}
		s = m[2]
	}
	return s, ts, hasTS, uptime, hasUptime
}

// trimKernelTag strips the "<host> kernel: " prefix journalctl and syslog add.
func trimKernelTag(s string) string {
	const tag = "kernel: "
	if i := strings.Index(s, tag); i >= 0 && i <= 64 {
		return s[i+len(tag):]
	}
	return s
}
