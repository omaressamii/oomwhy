package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/omaressamii/oomwhy/internal/cgroup"
	"github.com/omaressamii/oomwhy/internal/klog"
)

func TestSummarise(t *testing.T) {
	events := []klog.Event{
		{Scope: klog.ScopeMemcg},
		{Scope: klog.ScopeMemcg},
		{Scope: klog.ScopeGlobal},
		{Scope: klog.ScopeCpuset},
		{Scope: klog.ScopeUnknown},
	}
	got := Summarise(events)
	want := Summary{Total: 5, Memcg: 2, Global: 1, Cpuset: 1, Other: 1}
	if got != want {
		t.Errorf("Summarise = %+v, want %+v", got, want)
	}
}

func TestVerdictNamesThePodForMemcgKills(t *testing.T) {
	e := klog.Event{
		Scope:    klog.ScopeMemcg,
		OomMemcg: "/kubepods/burstable/pod8f1e2a1c-4b3d-4a55-9c11-0e7d3f2a1b6c/abc",
	}
	got := Verdict(e)
	if !strings.Contains(got, "burstable") || !strings.Contains(got, "own memory limit") {
		t.Errorf("Verdict = %q, want it to name the QoS class and the cgroup limit", got)
	}
}

func TestVerdictForGlobalKill(t *testing.T) {
	if got := Verdict(klog.Event{Scope: klog.ScopeGlobal}); !strings.Contains(got, "node ran out of memory") {
		t.Errorf("Verdict = %q, want the node-wide wording", got)
	}
}

func TestVerdictAdmitsUnknown(t *testing.T) {
	if got := Verdict(klog.Event{}); !strings.Contains(got, "did not say") {
		t.Errorf("Verdict = %q, want it to admit the log did not say", got)
	}
}

func TestJSONShape(t *testing.T) {
	events := []klog.Event{{
		Pid:      44211,
		Comm:     "node",
		Scope:    klog.ScopeMemcg,
		RSS:      1573793792,
		OomMemcg: "/kubepods/burstable/pod8f1e2a1c-4b3d-4a55-9c11-0e7d3f2a1b6c/abc",
	}}
	var buf bytes.Buffer
	if err := JSON(&buf, events, []string{"testdata/x.log"}, nil); err != nil {
		t.Fatalf("JSON: %v", err)
	}
	var got struct {
		Sources []string     `json:"sources"`
		Summary Summary      `json:"summary"`
		Events  []klog.Event `json:"events"`
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, buf.String())
	}
	if got.Summary.Total != 1 || got.Summary.Memcg != 1 {
		t.Errorf("summary = %+v, want one memcg kill", got.Summary)
	}
	if len(got.Events) != 1 || got.Events[0].Pid != 44211 {
		t.Errorf("events = %+v, want the single kill", got.Events)
	}
}

func TestJSONWithNoEventsIsAnEmptyArray(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, nil, []string{"dmesg"}, nil); err != nil {
		t.Fatalf("JSON: %v", err)
	}
	if !strings.Contains(buf.String(), `"events": []`) {
		t.Errorf("output has no empty events array:\n%s", buf.String())
	}
}

func TestTextShowsTheVerdictAndCgroup(t *testing.T) {
	events := []klog.Event{{
		Timestamp: "2026-12-12T21:14:03+02:00",
		Pid:       44211,
		Comm:      "node",
		RSS:       1573793792,
		Scope:     klog.ScopeMemcg,
		OomMemcg:  "/kubepods/burstable/pod8f1e2a1c-4b3d-4a55-9c11-0e7d3f2a1b6c/abc",
		Trigger:   "node",
	}}
	var buf bytes.Buffer
	Text(&buf, events, map[string]cgroup.Memory{})
	out := buf.String()
	for _, want := range []string{"killed 44211 (node)", "1.5 GiB", "cgroup memory limit", "pod     8f1e2a1c", "burstable", "verdict"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestBytesFormatting(t *testing.T) {
	cases := map[uint64]string{
		512:        "512 B",
		1536:       "1.5 KiB",
		1073741824: "1.0 GiB",
		1610612736: "1.5 GiB",
	}
	for in, want := range cases {
		if got := humanBytes(in); got != want {
			t.Errorf("humanBytes(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestCgroupTextReportsLimitAndKills(t *testing.T) {
	m := cgroup.Memory{
		Version:   2,
		Path:      "/sys/fs/cgroup/system.slice/app.service",
		Current:   536870912,
		Max:       1073741824,
		HasMax:    true,
		OOMKills:  2,
		OOMEvents: 2,
	}
	var buf bytes.Buffer
	CgroupText(&buf, m)
	out := buf.String()
	for _, want := range []string{"cgroup v2", "50%", "oom_kill 2", "killed by the OOM killer"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}
