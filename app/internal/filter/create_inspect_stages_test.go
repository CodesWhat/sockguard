package filter

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func inspectLibpodStages(t *testing.T, opts LibpodContainerCreateOptions, body string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/libpod/containers/create", strings.NewReader(body))
	reason, err := newLibpodContainerCreatePolicy(opts).inspect(nil, req, "/libpod/containers/create")
	return inspectorDenyReason(t, reason, err)
}

// TestLibpodSystemdAndIDMappingDims pins the two gates that used to run inline
// in the libpod inspector and now run as dims, with the wording they had.
func TestLibpodSystemdAndIDMappingDims(t *testing.T) {
	const (
		systemdDeny = `libpod container create denied: systemd mode "always" is not allowed (set allow_systemd_mode: true, or use systemd=false)`
		idmapDeny   = "libpod container create denied: custom UID/GID mappings are not allowed (set allow_custom_id_mappings: true)"
	)
	cases := []struct {
		name string
		opts LibpodContainerCreateOptions
		body string
		want string
	}{
		{"systemd always denied", LibpodContainerCreateOptions{}, `{"systemd":"always"}`, systemdDeny},
		{"systemd true denied", LibpodContainerCreateOptions{}, `{"systemd":"true"}`, strings.Replace(systemdDeny, "always", "true", 1)},
		{"systemd false passes", LibpodContainerCreateOptions{}, `{"systemd":"false"}`, ""},
		{"systemd false folds case and space", LibpodContainerCreateOptions{}, `{"systemd":" FALSE "}`, ""},
		{"systemd opt-in", LibpodContainerCreateOptions{AllowSystemdMode: true}, `{"systemd":"always"}`, ""},
		{"uid map denied", LibpodContainerCreateOptions{}, `{"systemd":"false","idmappings":{"UIDMap":[{"container_id":0,"host_id":0,"size":1}]}}`, idmapDeny},
		{"gid map denied", LibpodContainerCreateOptions{}, `{"systemd":"false","idmappings":{"GIDMap":[{"container_id":0,"host_id":0,"size":1}]}}`, idmapDeny},
		{"auto userns denied", LibpodContainerCreateOptions{}, `{"systemd":"false","idmappings":{"AutoUserNs":true}}`, idmapDeny},
		{"default idmappings pass", LibpodContainerCreateOptions{}, `{"systemd":"false","idmappings":{"HostUIDMapping":true,"HostGIDMapping":true}}`, ""},
		{"idmappings opt-in", LibpodContainerCreateOptions{AllowCustomIDMappings: true}, `{"systemd":"false","idmappings":{"AutoUserNs":true}}`, ""},
		{"systemd is held before idmappings", LibpodContainerCreateOptions{}, `{"systemd":"always","idmappings":{"AutoUserNs":true}}`, systemdDeny},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := inspectLibpodStages(t, tc.opts, tc.body); got != tc.want {
				t.Fatalf("reason = %q, want %q", got, tc.want)
			}
		})
	}
}
