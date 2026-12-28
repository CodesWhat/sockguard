package filter_test

import (
	"net/http"
	"path/filepath"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestGlancePresetConformance pins Glance v0.8.8's Docker Engine API surface.
// The call site is fetchDockerContainersFromSource in
// internal/glance/widget-docker-containers.go, and the container list is the
// sole endpoint Glance calls.
func TestGlancePresetConformance(t *testing.T) {
	cfg, err := config.Load(filepath.Join("..", "..", "configs", "glance.yaml"))
	if err != nil {
		t.Fatalf("load preset glance.yaml: %v", err)
	}
	if cfg.InsecureAllowReadExfiltration {
		t.Fatal("glance.yaml must not acknowledge read exfiltration; Glance reads no logs/archive")
	}

	handler := buildDrydockPresetHandler(t, "glance.yaml")
	cases := []presetCase{
		// Glance's complete read surface.
		{"containers-list", http.MethodGet, "/containers/json", "", true},
		{"containers-list-all", http.MethodGet, "/containers/json?all=true", "", true},
		{"containers-list-running", http.MethodGet, "/containers/json?all=false", "", true},
		{"v-prefixed-containers-list", http.MethodGet, "/v1.45/containers/json", "", true},

		// Allowed for manual testing with the Docker CLI.
		{"ping-get", http.MethodGet, "/_ping", "", true},
		{"ping-head", http.MethodHead, "/_ping", "", true},

		// Everything else is outside Glance's call surface.
		{"container-inspect-denied", http.MethodGet, "/containers/abc/json", "", false},
		{"container-stats-denied", http.MethodGet, "/containers/abc/stats", "", false},
		{"container-logs-denied", http.MethodGet, "/containers/abc/logs", "", false},
		{"container-top-denied", http.MethodGet, "/containers/abc/top", "", false},
		{"container-changes-denied", http.MethodGet, "/containers/abc/changes", "", false},
		{"container-create-denied", http.MethodPost, "/containers/create", `{"Image":"nginx"}`, false},
		{"container-start-denied", http.MethodPost, "/containers/abc/start", "", false},
		{"container-stop-denied", http.MethodPost, "/containers/abc/stop", "", false},
		{"container-restart-denied", http.MethodPost, "/containers/abc/restart", "", false},
		{"container-remove-denied", http.MethodDelete, "/containers/abc", "", false},
		{"container-kill-denied", http.MethodPost, "/containers/abc/kill", "", false},
		{"exec-create-denied", http.MethodPost, "/containers/abc/exec", `{"Cmd":["true"]}`, false},
		{"images-list-denied", http.MethodGet, "/images/json", "", false},
		{"image-inspect-denied", http.MethodGet, "/images/nginx/json", "", false},
		{"image-pull-denied", http.MethodPost, "/images/create?fromImage=nginx", "", false},
		{"networks-list-denied", http.MethodGet, "/networks", "", false},
		{"volumes-list-denied", http.MethodGet, "/volumes", "", false},
		{"services-list-denied", http.MethodGet, "/services", "", false},
		{"tasks-list-denied", http.MethodGet, "/tasks", "", false},
		{"version-denied", http.MethodGet, "/version", "", false},
		{"info-denied", http.MethodGet, "/info", "", false},
		{"events-denied", http.MethodGet, "/events", "", false},
	}

	// Glance needs no read-exfiltration route, so the whole catalog is denied.
	cases = append(cases, exfilDenialCases...)

	for _, c := range cases {
		fireDrydockCase(t, handler, c)
	}
}
