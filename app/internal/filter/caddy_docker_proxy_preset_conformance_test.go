package filter_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestCaddyDockerProxyPresetConformance pins caddy-docker-proxy v2.13.1's
// Docker Engine API surface (moby/client v0.5.0). The call sites are
// loader.go, docker/client.go and generator/{generator,containers,services}.go.
func TestCaddyDockerProxyPresetConformance(t *testing.T) {
	assertPresetDoesNotAckReadExfiltration(t, "caddy-docker-proxy.yaml")

	cfg, err := config.Load(filepath.Join("..", "..", "configs", "caddy-docker-proxy.yaml"))
	if err != nil {
		t.Fatalf("load preset: %v", err)
	}
	if cfg.Response.RedactNetworkTopology {
		t.Error("redact_network_topology = true, want false: upstream addresses would be blanked")
	}
	if !cfg.Response.RedactContainerEnv || !cfg.Response.RedactMountPaths || !cfg.Response.RedactSensitiveData {
		t.Errorf("env, mount and sensitive-data redaction must stay on, got %+v", cfg.Response)
	}

	handler := drydockPresetHandlerFromConfig(t, cfg)
	cases := []presetCase{
		{"ping-head", http.MethodHead, "/_ping", "", true},
		{"ping-get", http.MethodGet, "/_ping", "", true},
		{"info", http.MethodGet, "/info", "", true},
		{"events", http.MethodGet, "/events?filters=%7B%22scope%22%3A%5B%22swarm%22%5D%7D", "", true},
		{"containers-list", http.MethodGet, "/containers/json", "", true},
		{"containers-list-all", http.MethodGet, "/containers/json?all=1", "", true},
		{"container-inspect", http.MethodGet, "/containers/abc/json", "", true},
		{"networks-list", http.MethodGet, "/networks", "", true},
		{"network-inspect", http.MethodGet, "/networks/net-1", "", true},
		{"services-list", http.MethodGet, "/services", "", true},
		{"tasks-list", http.MethodGet, "/tasks?filters=%7B%22desired-state%22%3A%5B%22running%22%5D%7D", "", true},

		// Docker API version prefixes normalize before matching.
		{"v-prefixed-ping", http.MethodHead, "/v1.55/_ping", "", true},
		{"v-prefixed-info", http.MethodGet, "/v1.55/info", "", true},
		{"v-prefixed-events", http.MethodGet, "/v1.55/events?filters=%7B%7D", "", true},
		{"v-prefixed-containers-list", http.MethodGet, "/v1.55/containers/json?all=1", "", true},
		{"v-prefixed-container-inspect", http.MethodGet, "/v1.55/containers/abc/json", "", true},
		{"v-prefixed-networks-list", http.MethodGet, "/v1.55/networks", "", true},
		{"v-prefixed-network-inspect", http.MethodGet, "/v1.55/networks/net-1", "", true},
		{"v-prefixed-services-list", http.MethodGet, "/v1.55/services", "", true},
		{"v-prefixed-tasks-list", http.MethodGet, "/v1.55/tasks?filters=%7B%7D", "", true},

		// Swarm config reads are off by default.
		{"configs-list-denied", http.MethodGet, "/configs", "", false},
		{"config-inspect-denied", http.MethodGet, "/configs/abc", "", false},

		// Other reads stay default-deny.
		{"secrets-list-denied", http.MethodGet, "/secrets", "", false},
		{"secret-inspect-denied", http.MethodGet, "/secrets/abc", "", false},
		{"nodes-list-denied", http.MethodGet, "/nodes", "", false},
		{"node-inspect-denied", http.MethodGet, "/nodes/abc", "", false},
		{"version-denied", http.MethodGet, "/version", "", false},
		{"images-list-denied", http.MethodGet, "/images/json", "", false},
		{"volumes-list-denied", http.MethodGet, "/volumes", "", false},
		{"system-df-denied", http.MethodGet, "/system/df", "", false},
		{"container-stats-denied", http.MethodGet, "/containers/abc/stats?stream=false", "", false},
		{"container-top-denied", http.MethodGet, "/containers/abc/top", "", false},
		{"container-changes-denied", http.MethodGet, "/containers/abc/changes", "", false},
		{"service-inspect-denied", http.MethodGet, "/services/abc", "", false},
		{"task-inspect-denied", http.MethodGet, "/tasks/abc", "", false},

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
		{"network-create-denied", http.MethodPost, "/networks/create", `{"Name":"x"}`, false},
		{"network-connect-denied", http.MethodPost, "/networks/net-1/connect", `{}`, false},
		{"network-disconnect-denied", http.MethodPost, "/networks/net-1/disconnect", `{}`, false},
		{"network-prune-denied", http.MethodPost, "/networks/prune", "", false},
		{"network-remove-denied", http.MethodDelete, "/networks/net-1", "", false},
		{"service-create-denied", http.MethodPost, "/services/create", `{}`, false},
		{"service-update-denied", http.MethodPost, "/services/abc/update?version=1", `{}`, false},
		{"service-remove-denied", http.MethodDelete, "/services/abc", "", false},
		{"exec-create-denied", http.MethodPost, "/containers/abc/exec", `{"Cmd":["true"]}`, false},
		{"exec-start-denied", http.MethodPost, "/exec/abc/start", `{}`, false},
	}
	cases = append(cases, exfilDenialCases...)

	for _, c := range cases {
		fireDrydockCase(t, handler, c)
	}
}

// TestCaddyDockerProxyPresetConfigsOptIn proves that uncommenting the configs
// rules and the redaction line opens only the two config reads.
func TestCaddyDockerProxyPresetConfigsOptIn(t *testing.T) {
	path := writeCaddyDockerProxyConfigsOptIn(t)

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load opted-in preset: %v", err)
	}
	if cfg.Response.RedactSensitiveData {
		t.Error("redact_sensitive_data = true, want false after opting in")
	}

	handler := drydockPresetHandlerFromConfig(t, cfg)
	cases := []presetCase{
		{"configs-list", http.MethodGet, "/v1.55/configs", "", true},
		{"config-inspect", http.MethodGet, "/v1.55/configs/abc", "", true},
		{"config-create-denied", http.MethodPost, "/configs/create", `{}`, false},
		{"config-update-denied", http.MethodPost, "/configs/abc/update?version=1", `{}`, false},
		{"config-remove-denied", http.MethodDelete, "/configs/abc", "", false},
		{"secrets-list-denied", http.MethodGet, "/secrets", "", false},
		{"secret-inspect-denied", http.MethodGet, "/secrets/abc", "", false},
	}
	for _, c := range cases {
		fireDrydockCase(t, handler, c)
	}

	if err := validatePresetConfig(path); err != nil {
		t.Fatalf("validate opted-in preset: %v", err)
	}
}

// writeCaddyDockerProxyConfigsOptIn writes a copy of caddy-docker-proxy.yaml
// with the configs rules and the redaction line uncommented.
func writeCaddyDockerProxyConfigsOptIn(t *testing.T) string {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "caddy-docker-proxy.yaml"))
	if err != nil {
		t.Fatalf("read preset caddy-docker-proxy.yaml: %v", err)
	}

	optedIn := string(raw)
	for _, line := range []string{
		"\n  # redact_sensitive_data: false\n",
		"\n  # - match: { method: GET, path: \"/configs\" }\n  #   action: allow\n",
		"\n  # - match: { method: GET, path: \"/configs/*\" }\n  #   action: allow\n",
	} {
		if n := strings.Count(optedIn, line); n != 1 {
			t.Fatalf("%q found %d times, want 1", line, n)
		}
		uncommented := strings.NewReplacer(
			"\n  # ", "\n  ",
			"\n  #   ", "\n    ",
		).Replace(line)
		optedIn = strings.Replace(optedIn, line, uncommented, 1)
	}

	path := filepath.Join(t.TempDir(), "caddy-docker-proxy-configs.yaml")
	if err := os.WriteFile(path, []byte(optedIn), 0o600); err != nil {
		t.Fatalf("write opted-in preset: %v", err)
	}
	return path
}
