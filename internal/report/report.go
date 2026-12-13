// Package report renders OOM events for a terminal or for scripts.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/omaressamii/oomwhy/internal/cgroup"
	"github.com/omaressamii/oomwhy/internal/klog"
	"github.com/omaressamii/oomwhy/internal/kube"
)

// Summary counts the events by the limit that caused them.
type Summary struct {
	Total  int `json:"total"`
	Memcg  int `json:"memcg"`
	Global int `json:"global"`
	Cpuset int `json:"cpuset"`
	Other  int `json:"other"`
}

// Summarise counts events by scope.
func Summarise(events []klog.Event) Summary {
	var s Summary
	s.Total = len(events)
	for _, e := range events {
		switch e.Scope {
		case klog.ScopeMemcg:
			s.Memcg++
		case klog.ScopeGlobal:
			s.Global++
		case klog.ScopeCpuset:
			s.Cpuset++
		default:
			s.Other++
		}
	}
	return s
}

// JSON writes the events and the summary as one JSON object.
func JSON(w io.Writer, events []klog.Event, sources []string, now map[string]cgroup.Memory) error {
	out := struct {
		Sources []string                 `json:"sources"`
		Summary Summary                  `json:"summary"`
		Events  []klog.Event             `json:"events"`
		Now     map[string]cgroup.Memory `json:"cgroup_now,omitempty"`
	}{
		Sources: sources,
		Summary: Summarise(events),
		Events:  events,
		Now:     now,
	}
	if out.Events == nil {
		out.Events = []klog.Event{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// Text writes one readable block per event.
func Text(w io.Writer, events []klog.Event, now map[string]cgroup.Memory) {
	for i, e := range events {
		if i > 0 {
			fmt.Fprintln(w)
		}
		writeEvent(w, e, now)
	}
}

func writeEvent(w io.Writer, e klog.Event, now map[string]cgroup.Memory) {
	when := e.Timestamp
	if when == "" {
		if e.Uptime > 0 {
			when = fmt.Sprintf("uptime %.1fs", e.Uptime)
		} else {
			when = "unknown time"
		}
	}

	var head strings.Builder
	fmt.Fprintf(&head, "%s  killed %d (%s)", when, e.Pid, orUnknown(e.Comm))
	if e.RSS > 0 {
		fmt.Fprintf(&head, "  rss %s", humanBytes(e.RSS))
	}
	fmt.Fprintln(w, head.String())

	fmt.Fprintf(w, "  scope   %s\n", scopeText(e.Scope))
	if path := e.CgroupPath(); path != "" {
		fmt.Fprintf(w, "  cgroup  %s\n", path)
		if pod, ok := kube.FromCgroup(path); ok {
			fmt.Fprintf(w, "  pod     %s (%s)\n", pod.UID, pod.QoS)
		}
	}
	if e.Trigger != "" {
		fmt.Fprintf(w, "  trigger %s invoked the OOM killer\n", e.Trigger)
	}
	if e.Constraint != "" || e.OomScoreAdj != 0 {
		fmt.Fprintf(w, "  kernel  constraint=%s oom_score_adj=%d\n", orUnknown(e.Constraint), e.OomScoreAdj)
	}
	if m, ok := now[e.CgroupPath()]; ok && e.CgroupPath() != "" {
		fmt.Fprintf(w, "  now     %s\n", cgroupNowText(m))
	}
	fmt.Fprintf(w, "  verdict %s\n", Verdict(e))
}

// Verdict explains, in one sentence, what the kill means.
func Verdict(e klog.Event) string {
	switch e.Scope {
	case klog.ScopeMemcg:
		if path := e.CgroupPath(); path != "" {
			if pod, ok := kube.FromCgroup(path); ok {
				return fmt.Sprintf("the %s pod hit its own memory limit; the node itself was not necessarily under pressure", pod.QoS)
			}
		}
		return "the process hit its cgroup memory limit; the node itself was not necessarily under pressure"
	case klog.ScopeCpuset:
		return "the kill was constrained to a cpuset; the process could only allocate on the allowed CPUs and their memory"
	case klog.ScopeGlobal:
		return "the node ran out of memory overall, so the kernel picked the worst-scoring process on the host"
	default:
		return "the log did not say which limit was hit; run it again with more of the surrounding lines"
	}
}

func scopeText(s klog.Scope) string {
	switch s {
	case klog.ScopeMemcg:
		return "cgroup memory limit (memcg OOM)"
	case klog.ScopeGlobal:
		return "system-wide memory exhaustion (node OOM)"
	case klog.ScopeCpuset:
		return "cpuset-constrained cgroup"
	default:
		return "unknown"
	}
}

// cgroupNowText describes the current state of a cgroup, for explain.
func cgroupNowText(m cgroup.Memory) string {
	if pct, ok := m.UsagePct(); ok {
		return fmt.Sprintf("%s of %s used (%.0f%%), oom_kills %d", humanBytes(m.Current), humanBytes(m.Max), pct, m.OOMKills)
	}
	return fmt.Sprintf("%s used, no limit set, oom_kills %d", humanBytes(m.Current), m.OOMKills)
}

func orUnknown(s string) string {
	if s == "" {
		return "?"
	}
	return s
}

// bytes formats a byte count the way a person reads memory numbers.
func humanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for v := n / unit; v >= unit && exp < 4; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}

// CgroupJSON writes one cgroup's memory state as JSON.
func CgroupJSON(w io.Writer, m cgroup.Memory) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(m)
}

// CgroupText writes one cgroup's memory state for a person to read.
func CgroupText(w io.Writer, m cgroup.Memory) {
	fmt.Fprintf(w, "%s (cgroup v%d)\n", m.Path, m.Version)
	if pct, ok := m.UsagePct(); ok {
		fmt.Fprintf(w, "  memory  %s of %s (%.0f%%)\n", humanBytes(m.Current), humanBytes(m.Max), pct)
	} else {
		fmt.Fprintf(w, "  memory  %s, no limit set\n", humanBytes(m.Current))
	}
	if m.Peak > 0 {
		fmt.Fprintf(w, "  peak    %s\n", humanBytes(m.Peak))
	}
	if m.SwapCurrent > 0 {
		fmt.Fprintf(w, "  swap    %s\n", humanBytes(m.SwapCurrent))
	}
	fmt.Fprintf(w, "  events  oom %d, oom_kill %d", m.OOMEvents, m.OOMKills)
	if m.HighHits > 0 {
		fmt.Fprintf(w, ", high %d", m.HighHits)
	}
	fmt.Fprintln(w)
	if m.OOMKills > 0 {
		fmt.Fprintln(w, "  verdict this cgroup has had processes killed by the OOM killer; the count above is cumulative")
	}
}
