package ownership

import (
	"net/http"
	"testing"
)

// GET /libpod/containers/{name}/healthcheck runs a command inside the
// container, so it is owner-checked like exec: an owned container is
// forwarded, a foreign or unlabeled one is refused, and a missing one is 404.
func TestLibpodHealthcheckIsOwnerChecked(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123"}
	container := func(name string, res inspectResult) map[string]map[string]inspectResult {
		return map[string]map[string]inspectResult{"containers": {name: res}}
	}
	tests := []struct {
		name          string
		path          string
		resources     map[string]map[string]inspectResult
		wantCode      int
		wantForwarded bool
	}{
		{name: "owned", path: "/libpod/containers/mine/healthcheck", resources: container("mine", ownerLabel("job-123")), wantCode: http.StatusOK, wantForwarded: true},
		{name: "owned versioned", path: "/v5.8.1/libpod/containers/mine/healthcheck", resources: container("mine", ownerLabel("job-123")), wantCode: http.StatusOK, wantForwarded: true},
		{name: "foreign", path: "/libpod/containers/victim/healthcheck", resources: container("victim", ownerLabel("job-999")), wantCode: http.StatusForbidden},
		{name: "foreign versioned", path: "/v5.8.1/libpod/containers/victim/healthcheck", resources: container("victim", ownerLabel("job-999")), wantCode: http.StatusForbidden},
		{name: "unlabeled", path: "/libpod/containers/victim/healthcheck", resources: container("victim", inspectResult{labels: map[string]string{}, found: true}), wantCode: http.StatusForbidden},
		{name: "missing", path: "/libpod/containers/ghost/healthcheck", resources: map[string]map[string]inspectResult{}, wantCode: http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			code, forwarded, _ := embeddedTestRun(t, opts, tt.resources, http.MethodGet, tt.path, "")
			if code != tt.wantCode {
				t.Fatalf("status = %d, want %d", code, tt.wantCode)
			}
			if forwarded != tt.wantForwarded {
				t.Fatalf("forwarded = %v, want %v", forwarded, tt.wantForwarded)
			}
		})
	}
}
