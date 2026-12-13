package klog

import (
	"os"
	"strings"
	"testing"
	"time"
)

func parseFile(t *testing.T, name string) []Event {
	t.Helper()
	f, err := os.Open("testdata/" + name)
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	defer f.Close()
	events, err := Parse(f)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return events
}

func TestParseMemcgKill(t *testing.T) {
	events := parseFile(t, "memcg-oom.log")
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1: %+v", len(events), events)
	}
	e := events[0]
	if e.Scope != ScopeMemcg {
		t.Errorf("scope = %q, want %q", e.Scope, ScopeMemcg)
	}
	if e.Pid != 44211 {
		t.Errorf("pid = %d, want 44211", e.Pid)
	}
	if e.Comm != "node" {
		t.Errorf("comm = %q, want node", e.Comm)
	}
	if e.Constraint != "CONSTRAINT_MEMCG" {
		t.Errorf("constraint = %q", e.Constraint)
	}
	if want := uint64(1512332+24576) * 1024; e.RSS != want {
		t.Errorf("rss = %d, want %d", e.RSS, want)
	}
	if e.Trigger != "node" {
		t.Errorf("trigger = %q, want node", e.Trigger)
	}
	if !e.Reaped {
		t.Error("reaped = false, want true")
	}
	if !strings.Contains(e.CgroupPath(), "pod8f1e2a1c_4b3d_4a55_9c11_0e7d3f2a1b6c") {
		t.Errorf("cgroup = %q, want the pod's cgroup", e.CgroupPath())
	}
	if e.Timestamp == "" {
		t.Error("timestamp is empty, want the journalctl stamp")
	}
}

func TestParseGlobalKill(t *testing.T) {
	events := parseFile(t, "global-oom.log")
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	e := events[0]
	if e.Scope != ScopeGlobal {
		t.Errorf("scope = %q, want global", e.Scope)
	}
	if e.Pid != 8891 || e.Comm != "python3" {
		t.Errorf("victim = %d (%s), want 8891 (python3)", e.Pid, e.Comm)
	}
	if e.Uptime == 0 {
		t.Error("uptime = 0, want the dmesg monotonic stamp")
	}
	if e.Timestamp != "" {
		t.Errorf("timestamp = %q, want empty: dmesg carries no wall clock", e.Timestamp)
	}
	if want := uint64(5987240+188416) * 1024; e.RSS != want {
		t.Errorf("rss = %d, want %d", e.RSS, want)
	}
}

// A later OOM dump can kill a process with a pid that an earlier dump already
// used. Each kill must stay its own event.
func TestParseKeepsSeparateIncidentsApart(t *testing.T) {
	events := parseFile(t, "two-incidents.log")
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2: %+v", len(events), events)
	}
	if events[0].Comm != "node" || events[0].Scope != ScopeMemcg {
		t.Errorf("first event = %s/%s, want node/memcg", events[0].Comm, events[0].Scope)
	}
	if events[1].Comm != "java" || events[1].Scope != ScopeGlobal {
		t.Errorf("second event = %s/%s, want java/global", events[1].Comm, events[1].Scope)
	}
	if events[1].OomScoreAdj != -500 {
		t.Errorf("oom_score_adj = %d, want -500", events[1].OomScoreAdj)
	}
}

// Old kernels print "Kill process N (comm) score X or sacrifice child" and
// then a separate "Killed process" line for the same pid. That is one kill.
func TestParseLegacyFormatMergesIntoOneEvent(t *testing.T) {
	events := parseFile(t, "legacy-syslog.log")
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1: %+v", len(events), events)
	}
	e := events[0]
	if e.Comm != "postgres" {
		t.Errorf("comm = %q, want postgres", e.Comm)
	}
	if e.Scope != ScopeGlobal {
		t.Errorf("scope = %q, want global", e.Scope)
	}
	if e.RSS == 0 {
		t.Error("rss = 0, want the anon-rss from the Killed process line")
	}
	if e.Timestamp == "" {
		t.Error("timestamp is empty, want the classic syslog stamp")
	}
	if got := e.Time.Year(); got != time.Now().Year() {
		t.Errorf("year = %d, want the current year for a year-less syslog stamp", got)
	}
}

func TestParseLogWithoutKills(t *testing.T) {
	if events := parseFile(t, "no-oom.log"); len(events) != 0 {
		t.Fatalf("got %d events, want none: %+v", len(events), events)
	}
}

func TestFilterSince(t *testing.T) {
	events := []Event{
		{Comm: "old", hasTime: true, Time: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		{Comm: "new", hasTime: true, Time: time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)},
		{Comm: "undated"},
	}
	cutoff := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	got := FilterSince(events, cutoff)
	if len(got) != 2 {
		t.Fatalf("got %d events, want 2 (the dated-old one dropped)", len(got))
	}
	if got[0].Comm != "new" || got[1].Comm != "undated" {
		t.Errorf("kept %q and %q, want new and undated", got[0].Comm, got[1].Comm)
	}
}
