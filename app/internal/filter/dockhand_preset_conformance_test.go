package filter_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestDockhandPresetConformance pins Dockhand v1.0.62 (Finsys/dockhand).
// collector/main.go requests ping, containers/json, stats, info, events and
// system/df. src/lib/server/docker.ts also requests version, container inspect
// and logs, image list/inspect/history, and volume and network list/inspect.
// Hawser v0.2.54 uses the same Docker routes through internal/server/http.go
// and internal/edge/client.go. Its daemon probes in internal/docker/client.go
// fit the same policy.
func TestDockhandPresetConformance(t *testing.T) {
	handler := buildDrydockPresetHandler(t, "dockhand.yaml")
	cases := []presetCase{
		{"ping", http.MethodGet, "/_ping", "", true},
		{"version", http.MethodGet, "/version", "", true},
		{"info", http.MethodGet, "/info", "", true},
		{"events-live", http.MethodGet, "/events?type=container", "", true},
		{"events-window", http.MethodGet, "/events?type=container&since=1700000000&until=1700000030", "", true},
		{"disk-usage", http.MethodGet, "/system/df", "", true},
		{"container-list", http.MethodGet, "/containers/json?all=true", "", true},
		{"container-inspect", http.MethodGet, "/containers/abc/json", "", true},
		{"container-stats", http.MethodGet, "/containers/abc/stats?stream=false&one-shot=true", "", true},
		{"container-logs", http.MethodGet, "/containers/abc/logs?stdout=true&stderr=true&follow=true&tail=100", "", true},
		{"image-list", http.MethodGet, "/images/json?manifests=1", "", true},
		{"image-inspect", http.MethodGet, "/images/ghcr.io%2Ffinsys%2Fdockhand%3Av1.0.62/json", "", true},
		{"image-history", http.MethodGet, "/images/nginx:latest/history", "", true},
		{"volume-list", http.MethodGet, "/volumes", "", true},
		{"volume-inspect", http.MethodGet, "/volumes/data", "", true},
		{"network-list", http.MethodGet, "/networks", "", true},
		{"network-inspect", http.MethodGet, "/networks/abc", "", true},

		{"container-create", http.MethodPost, "/containers/create", `{"Image":"alpine"}`, false},
		{"container-start", http.MethodPost, "/containers/abc/start", "", false},
		{"container-remove", http.MethodDelete, "/containers/abc", "", false},
		{"container-logs-post", http.MethodPost, "/containers/abc/logs", "", false},
		{"process-list", http.MethodGet, "/containers/abc/top", "", false},
		{"exec-create", http.MethodPost, "/containers/abc/exec", `{"Cmd":["ps"]}`, false},
		{"exec-start", http.MethodPost, "/exec/abc/start", `{}`, false},
		{"image-pull", http.MethodPost, "/images/create?fromImage=nginx", "", false},
		{"image-search", http.MethodGet, "/images/search?term=nginx", "", false},
		{"image-build", http.MethodPost, "/build", "", false},
		{"volume-create", http.MethodPost, "/volumes/create", `{"Name":"data"}`, false},
		{"network-connect", http.MethodPost, "/networks/abc/connect", `{"Container":"abc"}`, false},
		{"services-list", http.MethodGet, "/services", "", false},
		{"hawser-controller-info", http.MethodGet, "/_hawser/info", "", false},
	}
	for _, prefix := range []string{"", "/v1.45"} {
		for _, c := range cases {
			c.name = prefix + " " + c.name
			c.path = prefix + c.path
			checkDockhandPresetCase(t, handler, c)
		}
	}
	for _, c := range exfilDenialCases {
		if c.name == "logs-denied" || c.name == "v-prefixed-logs-denied" {
			continue
		}
		checkDockhandPresetCase(t, handler, c)
	}
}

func checkDockhandPresetCase(t *testing.T, handler http.Handler, c presetCase) {
	t.Helper()

	req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
	if c.body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	want := http.StatusForbidden
	if c.allowed {
		want = http.StatusOK
	}
	if rec.Code != want {
		t.Errorf("%s: %s %s returned %d (body %q), want %d", c.name, c.method, c.path, rec.Code, rec.Body.String(), want)
	}
}
