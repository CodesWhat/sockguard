package filter_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/cmd"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestTelegrafPresetConformance pins Telegraf v1.41.0's default inputs.docker
// Docker Engine API surface (moby/client v0.6.3). The call sites are
// plugins/inputs/docker/{docker,gatherers}.go.
func TestTelegrafPresetConformance(t *testing.T) {
	assertPresetDoesNotAckReadExfiltration(t, "telegraf.yaml")
	handler := buildDrydockPresetHandler(t, "telegraf.yaml")
	cases := []presetCase{
		// The default metrics surface.
		{"ping-head", http.MethodHead, "/_ping", "", true},
		{"ping-get", http.MethodGet, "/_ping", "", true},
		{"info", http.MethodGet, "/info", "", true},
		{"containers-list", http.MethodGet, "/containers/json?all=1", "", true},
		{"container-inspect", http.MethodGet, "/containers/abc/json", "", true},
		{"container-stats", http.MethodGet, "/containers/abc/stats?stream=false", "", true},

		// Docker API version prefixes normalize before matching.
		{"v-prefixed-ping", http.MethodHead, "/v1.57/_ping", "", true},
		{"v-prefixed-info", http.MethodGet, "/v1.57/info", "", true},
		{"v-prefixed-containers-list", http.MethodGet, "/v1.57/containers/json?all=1", "", true},
		{"v-prefixed-container-inspect", http.MethodGet, "/v1.57/containers/abc/json", "", true},
		{"v-prefixed-container-stats", http.MethodGet, "/v1.57/containers/abc/stats?stream=false", "", true},

		// Opt-in reads are off by default.
		{"services-list-denied", http.MethodGet, "/services", "", false},
		{"tasks-list-denied", http.MethodGet, "/tasks", "", false},
		{"system-df-denied", http.MethodGet, "/system/df?type=container&type=image&type=volume&verbose=1", "", false},
		{"container-logs-follow-denied", http.MethodGet, "/v1.57/containers/abc/logs?follow=1&since=1700000000&stderr=1&stdout=1&timestamps=1", "", false},

		// Other reads stay default-deny.
		{"events-denied", http.MethodGet, "/events", "", false},
		{"version-denied", http.MethodGet, "/version", "", false},
		{"nodes-list-denied", http.MethodGet, "/nodes", "", false},
		{"images-list-denied", http.MethodGet, "/images/json", "", false},
		{"networks-list-denied", http.MethodGet, "/networks", "", false},
		{"volumes-list-denied", http.MethodGet, "/volumes", "", false},
		{"container-top-denied", http.MethodGet, "/containers/abc/top", "", false},
		{"container-changes-denied", http.MethodGet, "/containers/abc/changes", "", false},

		// Every write and exec is outside the call surface.
		{"container-create-denied", http.MethodPost, "/containers/create", `{"Image":"nginx"}`, false},
		{"container-start-denied", http.MethodPost, "/containers/abc/start", "", false},
		{"container-stop-denied", http.MethodPost, "/containers/abc/stop", "", false},
		{"container-restart-denied", http.MethodPost, "/containers/abc/restart", "", false},
		{"container-kill-denied", http.MethodPost, "/containers/abc/kill", "", false},
		{"container-pause-denied", http.MethodPost, "/containers/abc/pause", "", false},
		{"container-unpause-denied", http.MethodPost, "/containers/abc/unpause", "", false},
		{"container-rename-denied", http.MethodPost, "/containers/abc/rename?name=x", "", false},
		{"container-update-denied", http.MethodPost, "/containers/abc/update", `{}`, false},
		{"container-wait-denied", http.MethodPost, "/containers/abc/wait", "", false},
		{"container-resize-denied", http.MethodPost, "/containers/abc/resize?h=1&w=1", "", false},
		{"container-archive-put-denied", http.MethodPut, "/containers/abc/archive?path=/tmp", "", false},
		{"container-prune-denied", http.MethodPost, "/containers/prune", "", false},
		{"container-remove-denied", http.MethodDelete, "/containers/abc", "", false},
		{"exec-create-denied", http.MethodPost, "/containers/abc/exec", `{"Cmd":["true"]}`, false},
		{"exec-start-denied", http.MethodPost, "/exec/abc/start", `{}`, false},
	}
	cases = append(cases, exfilDenialCases...)

	for _, c := range cases {
		fireDrydockCase(t, handler, c)
	}
}

// TestTelegrafPresetOptIns proves that uncommenting one documented block, and
// nothing else, opens only that block's routes.
func TestTelegrafPresetOptIns(t *testing.T) {
	routes := map[string][]presetCase{
		"swarm": {
			{"services-list", http.MethodGet, "/v1.57/services", "", true},
			{"tasks-list", http.MethodGet, "/v1.57/tasks", "", true},
		},
		"disk-usage": {
			{"system-df", http.MethodGet, "/v1.57/system/df?type=container&type=image&type=volume&verbose=1", "", true},
		},
		"logs": {
			{"container-logs", http.MethodGet, "/v1.57/containers/abc/logs?follow=1&since=1700000000&stderr=1&stdout=1&timestamps=1", "", true},
		},
	}

	for _, block := range []string{"swarm", "disk-usage", "logs"} {
		t.Run(block, func(t *testing.T) {
			cfg, err := config.Load(writeTelegrafOptIn(t, block, block == "logs"))
			if err != nil {
				t.Fatalf("load opted-in preset: %v", err)
			}
			handler := drydockPresetHandlerFromConfig(t, cfg)

			var cases []presetCase
			for name, blockCases := range routes {
				for _, c := range blockCases {
					c.allowed = name == block
					cases = append(cases, c)
				}
			}
			cases = append(cases,
				presetCase{"service-create-denied", http.MethodPost, "/services/create", `{}`, false},
				presetCase{"service-logs-denied", http.MethodGet, "/services/abc/logs", "", false},
				presetCase{"task-logs-denied", http.MethodGet, "/tasks/abc/logs", "", false},
				presetCase{"system-prune-denied", http.MethodPost, "/system/prune", "", false},
				presetCase{"container-create-denied", http.MethodPost, "/containers/create", `{"Image":"nginx"}`, false},
			)
			for _, c := range cases {
				fireDrydockCase(t, handler, c)
			}
		})
	}
}

// TestTelegrafPresetLogsNeedsReadExfiltrationAck runs the startup validation
// behind `sockguard validate`: the logs rule is refused on its own and accepted
// with insecure_allow_read_exfiltration.
func TestTelegrafPresetLogsNeedsReadExfiltrationAck(t *testing.T) {
	err := validatePresetConfig(writeTelegrafOptIn(t, "logs", false))
	if err == nil || !strings.Contains(err.Error(), "insecure_allow_read_exfiltration") {
		t.Fatalf("logs rule without the flag: error = %v, want a read-exfiltration refusal", err)
	}
	if err := validatePresetConfig(writeTelegrafOptIn(t, "logs", true)); err != nil {
		t.Fatalf("logs rule with the flag: %v", err)
	}
}

// validatePresetConfig runs the startup validation behind `sockguard validate`.
func validatePresetConfig(path string) error {
	args := os.Args
	defer func() { os.Args = args }()
	os.Args = []string{"sockguard", "validate", "--config", path}
	return cmd.Execute()
}

// writeTelegrafOptIn writes a copy of telegraf.yaml with one commented rule
// block uncommented, plus the read-exfiltration flag when ack is true.
func writeTelegrafOptIn(t *testing.T, block string, ack bool) string {
	t.Helper()

	marker := map[string]string{
		"swarm":      `# - match: { method: GET, path: "/services" }`,
		"disk-usage": `# - match: { method: GET, path: "/system/df" }`,
		"logs":       `# - match: { method: GET, path: "/containers/*/logs" }`,
	}[block]

	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "telegraf.yaml"))
	if err != nil {
		t.Fatalf("read preset telegraf.yaml: %v", err)
	}

	// Blocks are separated by blank lines, so only the marked one changes.
	sections := strings.Split(string(raw), "\n\n")
	found := 0
	for i, section := range sections {
		if !strings.Contains(section, marker) {
			continue
		}
		found++
		sections[i] = strings.NewReplacer(
			"\n  # - match:", "\n  - match:",
			"\n  #   action:", "\n    action:",
		).Replace(section)
	}
	if found != 1 {
		t.Fatalf("%s block found %d times, want 1", block, found)
	}
	optedIn := strings.Join(sections, "\n\n")

	if ack {
		const flag = "\n# insecure_allow_read_exfiltration: true\n"
		if strings.Count(optedIn, flag) != 1 {
			t.Fatal("telegraf.yaml must carry one commented read-exfiltration flag")
		}
		optedIn = strings.Replace(optedIn, flag, "\ninsecure_allow_read_exfiltration: true\n", 1)
	}

	path := filepath.Join(t.TempDir(), "telegraf-"+block+".yaml")
	if err := os.WriteFile(path, []byte(optedIn), 0o600); err != nil {
		t.Fatalf("write opted-in preset: %v", err)
	}
	return path
}
