// Package kube recognises Kubernetes pods from the cgroup path the kernel
// prints in an OOM record, so a kill can be attributed to a pod and its QoS
// class.
package kube

import "regexp"

// podUID matches the pod UID inside a cgroup path. systemd-driver paths
// escape the dashes in a UID as underscores, so both separators are accepted.
var podUID = regexp.MustCompile(`pod([0-9a-fA-F]{8}[-_][0-9a-fA-F]{4}[-_][0-9a-fA-F]{4}[-_][0-9a-fA-F]{4}[-_][0-9a-fA-F]{12})`)

// Pod is the Kubernetes context of a cgroup path.
type Pod struct {
	UID string `json:"uid"`
	QoS string `json:"qos"`
}

// FromCgroup returns the pod a cgroup path belongs to. ok is false for paths
// that are not Kubernetes pod cgroups, which is the normal case outside a
// cluster.
func FromCgroup(path string) (Pod, bool) {
	if path == "" || !contains(path, "/kubepods") && !contains(path, "kubepods-") {
		return Pod{}, false
	}
	m := podUID.FindStringSubmatch(path)
	if m == nil {
		return Pod{}, false
	}
	uid := m[1]
	// Normalise the systemd form back to a plain UID.
	norm := make([]byte, 0, len(uid))
	for i := 0; i < len(uid); i++ {
		if uid[i] == '_' {
			norm = append(norm, '-')
			continue
		}
		norm = append(norm, uid[i])
	}

	qos := "guaranteed"
	switch {
	case contains(path, "besteffort"):
		qos = "besteffort"
	case contains(path, "burstable"):
		qos = "burstable"
	}
	return Pod{UID: string(norm), QoS: qos}, true
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
