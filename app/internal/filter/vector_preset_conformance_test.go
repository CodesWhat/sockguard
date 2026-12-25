package filter_test

import (
	"net/http"
	"path/filepath"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestVectorPresetConformance pins Vector v0.64.0's Docker Engine API surface.
// The call site is the docker_logs source, src/sources/docker_logs/mod.rs,
// which makes four reads: events, container list, container inspect and
// container logs.
func TestVectorPresetConformance(t *testing.T) {
	cfg, err := config.Load(filepath.Join("..", "..", "configs", "vector.yaml"))
	if err != nil {
		t.Fatalf("load preset vector.yaml: %v", err)
	}
	if !cfg.InsecureAllowReadExfiltration {
		t.Fatal("vector.yaml must acknowledge read exfiltration because Vector reads container logs")
	}

	handler := buildDrydockPresetHandler(t, "vector.yaml")
	cases := []presetCase{
		// docker_logs' complete read surface.
		{"events", http.MethodGet, "/events", "", true},
		{"containers-list", http.MethodGet, "/containers/json", "", true},
		{"container-inspect", http.MethodGet, "/containers/abc/json", "", true},
		{"container-logs", http.MethodGet, "/containers/abc/logs", "", true},
		{"container-logs-follow", http.MethodGet, "/containers/abc/logs?follow=true&stdout=true&stderr=true&timestamps=true&tail=all", "", true},

		// Docker API version prefixes normalize before matching.
		{"v-prefixed-containers-list", http.MethodGet, "/v1.52/containers/json", "", true},

		// Ping is allowed for manual socket testing.
		{"ping-get", http.MethodGet, "/_ping", "", true},
		{"ping-head", http.MethodHead, "/_ping", "", true},

		// Other container reads and writes are outside Vector's call surface.
		{"container-stats-denied", http.MethodGet, "/containers/abc/stats", "", false},
		{"container-top-denied", http.MethodGet, "/containers/abc/top", "", false},
		{"container-changes-denied", http.MethodGet, "/containers/abc/changes", "", false},
		{"container-create-denied", http.MethodPost, "/containers/create", `{"Image":"nginx"}`, false},
		{"container-start-denied", http.MethodPost, "/containers/abc/start", "", false},
		{"container-stop-denied", http.MethodPost, "/containers/abc/stop", "", false},
		{"container-restart-denied", http.MethodPost, "/containers/abc/restart", "", false},
		{"container-remove-denied", http.MethodDelete, "/containers/abc", "", false},
		{"container-kill-denied", http.MethodPost, "/containers/abc/kill", "", false},
		{"exec-create-denied", http.MethodPost, "/containers/abc/exec", `{"Cmd":["true"]}`, false},

		// Other resource families and daemon metadata stay default-deny.
		{"images-list-denied", http.MethodGet, "/images/json", "", false},
		{"image-inspect-denied", http.MethodGet, "/images/nginx/json", "", false},
		{"image-pull-denied", http.MethodPost, "/images/create?fromImage=nginx", "", false},
		{"networks-list-denied", http.MethodGet, "/networks", "", false},
		{"volumes-list-denied", http.MethodGet, "/volumes", "", false},
		{"services-list-denied", http.MethodGet, "/services", "", false},
		{"tasks-list-denied", http.MethodGet, "/tasks", "", false},
		{"version-denied", http.MethodGet, "/version", "", false},
		{"info-denied", http.MethodGet, "/info", "", false},
	}

	// Logs are the sole read-exfiltration route Vector needs. Reuse the #379
	// catalog for every other Docker-compat exfiltration path.
	for _, c := range exfilDenialCases {
		if c.name == "logs-denied" || c.name == "v-prefixed-logs-denied" {
			continue
		}
		cases = append(cases, c)
	}

	for _, c := range cases {
		fireDrydockCase(t, handler, c)
	}
}
