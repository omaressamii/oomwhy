package cgroup

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

func TestFromDirV2(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "memory.current", "536870912\n")
	write(t, dir, "memory.max", "1073741824\n")
	write(t, dir, "memory.peak", "805306368\n")
	write(t, dir, "memory.swap.current", "0\n")
	write(t, dir, "memory.events", "low 0\nhigh 3\nmax 12\noom 4\noom_kill 4\n")

	m, err := FromDir(dir)
	if err != nil {
		t.Fatalf("FromDir: %v", err)
	}
	if m.Version != 2 {
		t.Errorf("version = %d, want 2", m.Version)
	}
	if !m.HasMax || m.Max != 1073741824 {
		t.Errorf("max = %d (has %v), want 1073741824", m.Max, m.HasMax)
	}
	if m.OOMKills != 4 || m.OOMEvents != 4 {
		t.Errorf("events = oom %d, oom_kill %d, want 4 and 4", m.OOMEvents, m.OOMKills)
	}
	if m.HighHits != 3 {
		t.Errorf("high hits = %d, want 3", m.HighHits)
	}
	if pct, ok := m.UsagePct(); !ok || pct < 49.9 || pct > 50.1 {
		t.Errorf("usage = %.1f%% (ok %v), want 50%%", pct, ok)
	}
}

func TestFromDirV2Unlimited(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "memory.current", "1048576\n")
	write(t, dir, "memory.max", "max\n")

	m, err := FromDir(dir)
	if err != nil {
		t.Fatalf("FromDir: %v", err)
	}
	if m.HasMax {
		t.Errorf("HasMax = true for memory.max=max, want false")
	}
	if _, ok := m.UsagePct(); ok {
		t.Error("UsagePct reported a percentage for an unlimited cgroup")
	}
}

func TestFromDirV1(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "memory.usage_in_bytes", "104857600\n")
	write(t, dir, "memory.limit_in_bytes", "209715200\n")
	write(t, dir, "memory.max_usage_in_bytes", "157286400\n")
	write(t, dir, "memory.failcnt", "7\n")
	write(t, dir, "memory.oom_control", "oom_kill_disable 0\nunder_oom 1\n")

	m, err := FromDir(dir)
	if err != nil {
		t.Fatalf("FromDir: %v", err)
	}
	if m.Version != 1 {
		t.Errorf("version = %d, want 1", m.Version)
	}
	if !m.HasMax || m.Max != 209715200 {
		t.Errorf("max = %d (has %v), want 209715200", m.Max, m.HasMax)
	}
	if m.OOMEvents != 7 {
		t.Errorf("failcnt = %d, want 7", m.OOMEvents)
	}
	if pct, ok := m.UsagePct(); !ok || pct < 49.9 || pct > 50.1 {
		t.Errorf("usage = %.1f%%, want 50%%", pct)
	}
}

// cgroup v1 reports "no limit" as PAGE_COUNTER_MAX, not as a real byte count.
func TestFromDirV1Unlimited(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "memory.usage_in_bytes", "1048576\n")
	write(t, dir, "memory.limit_in_bytes", "9223372036854771712\n")

	m, err := FromDir(dir)
	if err != nil {
		t.Fatalf("FromDir: %v", err)
	}
	if m.HasMax {
		t.Errorf("HasMax = true for the v1 unlimited sentinel, want false")
	}
}

func TestFromDirWithoutMemoryController(t *testing.T) {
	if _, err := FromDir(t.TempDir()); err == nil {
		t.Fatal("expected an error for a directory with no memory files")
	}
}

// ForPID is exercised against the running machine when it has cgroup v2
// memory files; on hosts without them (containers that do not mount the
// memory controller) there is nothing to check.
func TestForPIDLive(t *testing.T) {
	m, err := ForPID(os.Getpid())
	if err != nil {
		t.Skipf("no readable memory cgroup here: %v", err)
	}
	if m.Current == 0 {
		t.Errorf("current = 0 for our own cgroup, want a real value")
	}
}

// The README shows this fixture's output, so keep it honest here too.
func TestFromDirFixture(t *testing.T) {
	m, err := FromDir("testdata/v2-limited")
	if err != nil {
		t.Fatalf("FromDir: %v", err)
	}
	if pct, ok := m.UsagePct(); !ok || pct != 50 {
		t.Errorf("usage = %.1f%% (ok %v), want 50%%", pct, ok)
	}
	if m.OOMKills != 2 {
		t.Errorf("oom_kills = %d, want 2", m.OOMKills)
	}
}
