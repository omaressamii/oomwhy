package kube

import "testing"

func TestFromCgroup(t *testing.T) {
	cases := []struct {
		name string
		path string
		want Pod
		ok   bool
	}{
		{
			name: "containerd cgroupfs driver",
			path: "/kubepods/burstable/pod8f1e2a1c-4b3d-4a55-9c11-0e7d3f2a1b6c/crio-9d3f8a1c2b4e5f6a",
			want: Pod{UID: "8f1e2a1c-4b3d-4a55-9c11-0e7d3f2a1b6c", QoS: "burstable"},
			ok:   true,
		},
		{
			name: "systemd driver escapes dashes",
			path: "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod8f1e2a1c_4b3d_4a55_9c11_0e7d3f2a1b6c.slice/cri-containerd-abc.scope",
			want: Pod{UID: "8f1e2a1c-4b3d-4a55-9c11-0e7d3f2a1b6c", QoS: "burstable"},
			ok:   true,
		},
		{
			name: "besteffort",
			path: "/kubepods/besteffort/pod8f1e2a1c-4b3d-4a55-9c11-0e7d3f2a1b6c/abc",
			want: Pod{UID: "8f1e2a1c-4b3d-4a55-9c11-0e7d3f2a1b6c", QoS: "besteffort"},
			ok:   true,
		},
		{
			name: "guaranteed has no qos directory",
			path: "/kubepods/pod8f1e2a1c-4b3d-4a55-9c11-0e7d3f2a1b6c/abc",
			want: Pod{UID: "8f1e2a1c-4b3d-4a55-9c11-0e7d3f2a1b6c", QoS: "guaranteed"},
			ok:   true,
		},
		{name: "docker, not kubernetes", path: "/docker/abc123", ok: false},
		{name: "systemd slice", path: "/system.slice/tomcat.service", ok: false},
		{name: "empty", path: "", ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := FromCgroup(tc.path)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if ok && got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}
