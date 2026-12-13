package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

const fixtures = "../../internal/klog/testdata/"

func runCLI(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut, strings.NewReader(stdin))
	return code, out.String(), errOut.String()
}

func TestScanJSONFromFile(t *testing.T) {
	code, stdout, stderr := runCLI(t, "", "scan", "--log", filepath.Join(fixtures, "memcg-oom.log"), "--json")
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, stderr)
	}
	var got struct {
		Sources []string `json:"sources"`
		Summary struct {
			Total int `json:"total"`
			Memcg int `json:"memcg"`
		} `json:"summary"`
		Events []struct {
			Pid   int    `json:"pid"`
			Scope string `json:"scope"`
		} `json:"events"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if got.Summary.Total != 1 || got.Summary.Memcg != 1 {
		t.Errorf("summary = %+v, want one memcg kill", got.Summary)
	}
	if len(got.Events) != 1 || got.Events[0].Pid != 44211 || got.Events[0].Scope != "memcg" {
		t.Errorf("events = %+v, want pid 44211 in scope memcg", got.Events)
	}
}

func TestScanTextFromFile(t *testing.T) {
	code, stdout, _ := runCLI(t, "", "scan", "--log", filepath.Join(fixtures, "global-oom.log"))
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	for _, want := range []string{"killed 8891 (python3)", "system-wide memory exhaustion", "1 OOM kill in"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output missing %q:\n%s", want, stdout)
		}
	}
}

func TestScanWithNoKillsSaysSo(t *testing.T) {
	code, stdout, _ := runCLI(t, "", "scan", "--log", filepath.Join(fixtures, "no-oom.log"))
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(stdout, "no OOM kills found") {
		t.Errorf("output = %q, want it to say no kills were found", stdout)
	}
}

func TestScanReadsStdin(t *testing.T) {
	line := "2026-12-12T21:14:03+0200 host kernel: Out of memory: Killed process 77 (java) total-vm:1000kB, anon-rss:900kB, file-rss:0kB, shmem-rss:0kB, UID:0 pgtables:4kB oom_score_adj:0\n"
	code, stdout, _ := runCLI(t, line, "scan", "--log", "-")
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(stdout, "killed 77 (java)") {
		t.Errorf("output = %q, want the kill from stdin", stdout)
	}
}

func TestMissingLogFileIsAnError(t *testing.T) {
	code, _, stderr := runCLI(t, "", "scan", "--log", filepath.Join(fixtures, "does-not-exist.log"))
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stderr, "no such file") && !strings.Contains(stderr, "cannot find") {
		t.Errorf("stderr = %q, want it to name the missing file", stderr)
	}
}

func TestCgroupNeedsPidOrPath(t *testing.T) {
	code, _, stderr := runCLI(t, "", "cgroup")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr, "needs --pid or --path") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestCgroupFromPathJSON(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "memory.current", "268435456\n")
	writeFile(t, dir, "memory.max", "536870912\n")
	writeFile(t, dir, "memory.events", "oom 1\noom_kill 1\n")

	code, stdout, stderr := runCLI(t, "", "cgroup", "--path", dir, "--json")
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, stderr)
	}
	var got struct {
		Current  uint64 `json:"current_bytes"`
		Max      uint64 `json:"max_bytes"`
		OOMKills uint64 `json:"oom_kills"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if got.Current != 268435456 || got.Max != 536870912 || got.OOMKills != 1 {
		t.Errorf("got %+v", got)
	}
}

func TestUnknownCommand(t *testing.T) {
	code, _, stderr := runCLI(t, "", "wat")
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr, "unknown command") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestVersion(t *testing.T) {
	code, stdout, _ := runCLI(t, "", "version")
	if code != 0 || !strings.Contains(stdout, "oomwhy "+version) {
		t.Fatalf("exit = %d, stdout = %q", code, stdout)
	}
}
