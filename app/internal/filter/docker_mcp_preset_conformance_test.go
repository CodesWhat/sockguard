package filter_test

import (
	"net/http"
	"strings"
	"testing"
)

// TestDockerMCPPresetConformance pins ckreiling/mcp-server-docker v0.3.0 with
// docker-py 7.1.0. src/mcp_server_docker/server.py builds its client with
// docker.from_env(), which requests version. docker-py inspects each listed
// container and image, and inspects a container before reading its logs or
// stats. The denied cases are the calls its write tools make.
func TestDockerMCPPresetConformance(t *testing.T) {
	handler := buildDrydockPresetHandler(t, "docker-mcp.yaml")
	imageID := "sha256:" + strings.Repeat("a", 64)
	cases := []presetCase{
		{"ping", http.MethodGet, "/_ping", "", true},
		{"ping-head", http.MethodHead, "/_ping", "", true},
		{"version", http.MethodGet, "/version", "", true},
		{"container-list", http.MethodGet, "/containers/json?limit=-1&all=0&size=0&trunc_cmd=0", "", true},
		{"container-inspect", http.MethodGet, "/containers/abc/json", "", true},
		{"container-logs", http.MethodGet, "/containers/abc/logs?stderr=1&stdout=1&timestamps=0&follow=0&tail=100", "", true},
		{"container-stats", http.MethodGet, "/containers/abc/stats?stream=False", "", true},
		{"image-list", http.MethodGet, "/images/json?only_ids=0&all=0", "", true},
		{"image-inspect", http.MethodGet, "/images/" + imageID + "/json", "", true},
		{"image-inspect-qualified-name", http.MethodGet, "/images/ghcr.io/org/app:v1/json", "", true},
		{"network-list", http.MethodGet, "/networks", "", true},
		{"volume-list", http.MethodGet, "/volumes", "", true},

		{"container-create", http.MethodPost, "/containers/create", `{"Image":"alpine"}`, false},
		{"container-start", http.MethodPost, "/containers/abc/start", "", false},
		{"container-stop", http.MethodPost, "/containers/abc/stop", "", false},
		{"container-remove", http.MethodDelete, "/containers/abc?v=False&link=False&force=False", "", false},
		{"image-pull", http.MethodPost, "/images/create?tag=latest&fromImage=nginx", "", false},
		{"image-push", http.MethodPost, "/images/nginx/push?tag=latest", "", false},
		{"image-build", http.MethodPost, "/build?t=app", "", false},
		{"image-remove", http.MethodDelete, "/images/nginx?force=False&noprune=False", "", false},
		{"network-create", http.MethodPost, "/networks/create", `{"Name":"app"}`, false},
		{"network-inspect", http.MethodGet, "/networks/abc", "", false},
		{"network-remove", http.MethodDelete, "/networks/abc", "", false},
		{"volume-create", http.MethodPost, "/volumes/create", `{"Name":"data"}`, false},
		{"volume-inspect", http.MethodGet, "/volumes/data", "", false},
		{"volume-remove", http.MethodDelete, "/volumes/data?force=False", "", false},
		{"exec-create", http.MethodPost, "/containers/abc/exec", `{"Cmd":["ps"]}`, false},
		{"exec-start", http.MethodPost, "/exec/abc/start", `{}`, false},
		{"container-archive", http.MethodGet, "/containers/abc/archive?path=/etc", "", false},
		{"container-top", http.MethodGet, "/containers/abc/top", "", false},
		{"events", http.MethodGet, "/events", "", false},
		{"info", http.MethodGet, "/info", "", false},
		{"disk-usage", http.MethodGet, "/system/df", "", false},
		{"image-history", http.MethodGet, "/images/nginx/history", "", false},
		{"secrets-list", http.MethodGet, "/secrets", "", false},
	}
	for _, prefix := range []string{"", "/v1.45"} {
		for _, c := range cases {
			c.name = prefix + " " + c.name
			c.path = prefix + c.path
			checkPresetStatus(t, handler, c)
		}
	}
	for _, c := range exfilDenialCases {
		if c.name == "logs-denied" || c.name == "v-prefixed-logs-denied" {
			continue
		}
		checkPresetStatus(t, handler, c)
	}
}
