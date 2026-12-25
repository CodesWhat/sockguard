package filter_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestCrowdSecPresetConformance pins CrowdSec v1.8.3's Docker Engine API
// surface (moby/client v0.6.3). The call sites are
// pkg/acquisition/modules/docker/{config,run,source}.go.
func TestCrowdSecPresetConformance(t *testing.T) {
	cfg, err := config.Load(filepath.Join("..", "..", "configs", "crowdsec.yaml"))
	if err != nil {
		t.Fatalf("load preset crowdsec.yaml: %v", err)
	}
	if !cfg.InsecureAllowReadExfiltration {
		t.Fatal("crowdsec.yaml must acknowledge read exfiltration because CrowdSec reads container logs")
	}

	handler := buildDrydockPresetHandler(t, "crowdsec.yaml")
	cases := []presetCase{
		// The docker datasource's read surface.
		{"ping-head", http.MethodHead, "/_ping", "", true},
		{"ping-get", http.MethodGet, "/_ping", "", true},
		{"info", http.MethodGet, "/info", "", true},
		{"events", http.MethodGet, "/events", "", true},
		{"events-filtered", http.MethodGet, "/events?filters=%7B%22type%22%3A%7B%22container%22%3Atrue%7D%7D", "", true},
		{"containers-list", http.MethodGet, "/containers/json", "", true},
		{"container-inspect", http.MethodGet, "/containers/abc/json", "", true},
		{"container-logs", http.MethodGet, "/containers/abc/logs", "", true},
		{"container-logs-follow", http.MethodGet, "/containers/abc/logs?follow=1&stdout=1&stderr=1&since=1700000000&tail=", "", true},

		// Docker API version prefixes normalize before matching.
		{"v-prefixed-ping", http.MethodHead, "/v1.57/_ping", "", true},
		{"v-prefixed-info", http.MethodGet, "/v1.57/info", "", true},
		{"v-prefixed-events", http.MethodGet, "/v1.57/events", "", true},
		{"v-prefixed-containers-list", http.MethodGet, "/v1.57/containers/json", "", true},
		{"v-prefixed-container-inspect", http.MethodGet, "/v1.57/containers/abc/json", "", true},
		{"v-prefixed-container-logs", http.MethodGet, "/v1.57/containers/abc/logs?follow=1&stdout=1&stderr=1", "", true},

		// Swarm service reads are opt-in.
		{"services-list-denied", http.MethodGet, "/services", "", false},
		{"service-inspect-denied", http.MethodGet, "/services/abc", "", false},
		{"service-logs-route-denied", http.MethodGet, "/v1.57/services/abc/logs", "", false},

		// Other container reads and every write are outside the call surface.
		{"container-stats-denied", http.MethodGet, "/containers/abc/stats", "", false},
		{"container-top-denied", http.MethodGet, "/containers/abc/top", "", false},
		{"container-changes-denied", http.MethodGet, "/containers/abc/changes", "", false},
		{"container-create-denied", http.MethodPost, "/containers/create", `{"Image":"nginx"}`, false},
		{"container-start-denied", http.MethodPost, "/containers/abc/start", "", false},
		{"container-stop-denied", http.MethodPost, "/containers/abc/stop", "", false},
		{"container-restart-denied", http.MethodPost, "/containers/abc/restart", "", false},
		{"container-kill-denied", http.MethodPost, "/containers/abc/kill", "", false},
		{"container-remove-denied", http.MethodDelete, "/containers/abc", "", false},
		{"exec-create-denied", http.MethodPost, "/containers/abc/exec", `{"Cmd":["true"]}`, false},
		{"exec-start-denied", http.MethodPost, "/exec/abc/start", `{}`, false},

		// Other resource families and daemon metadata stay default-deny.
		{"version-denied", http.MethodGet, "/version", "", false},
		{"tasks-list-denied", http.MethodGet, "/tasks", "", false},
		{"nodes-list-denied", http.MethodGet, "/nodes", "", false},
		{"images-list-denied", http.MethodGet, "/images/json", "", false},
		{"networks-list-denied", http.MethodGet, "/networks", "", false},
		{"volumes-list-denied", http.MethodGet, "/volumes", "", false},
	}

	// Container logs are the only read-exfiltration route the default preset
	// needs. Reuse the #379 catalog for every other one.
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

// TestCrowdSecPresetSwarmOptIn proves that uncommenting the documented Swarm
// block, and nothing else, admits the three service reads.
func TestCrowdSecPresetSwarmOptIn(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "crowdsec.yaml"))
	if err != nil {
		t.Fatalf("read preset crowdsec.yaml: %v", err)
	}
	optedIn := strings.NewReplacer(
		"\n  # - match:", "\n  - match:",
		"\n  #   action:", "\n    action:",
	).Replace(string(raw))

	path := filepath.Join(t.TempDir(), "crowdsec-swarm.yaml")
	if err := os.WriteFile(path, []byte(optedIn), 0o600); err != nil {
		t.Fatalf("write opted-in preset: %v", err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load opted-in preset: %v", err)
	}

	handler := drydockPresetHandlerFromConfig(t, cfg)
	for _, c := range []presetCase{
		{"services-list", http.MethodGet, "/v1.57/services", "", true},
		{"service-inspect", http.MethodGet, "/v1.57/services/abc", "", true},
		{"service-logs", http.MethodGet, "/v1.57/services/abc/logs?follow=1&stdout=1", "", true},
		{"service-create-denied", http.MethodPost, "/services/create", `{}`, false},
		{"service-remove-denied", http.MethodDelete, "/services/abc", "", false},
		{"tasks-list-denied", http.MethodGet, "/tasks", "", false},
		{"task-logs-denied", http.MethodGet, "/tasks/abc/logs", "", false},
	} {
		fireDrydockCase(t, handler, c)
	}
}
