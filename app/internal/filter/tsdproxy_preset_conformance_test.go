package filter_test

import (
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestTSDProxyPresetConformance pins the Docker Engine API surface TSDProxy
// v2.3.4 (moby/client v0.4.1) uses. The call sites are
// internal/targetproviders/docker/{docker,container,autodetect}.go.
func TestTSDProxyPresetConformance(t *testing.T) {
	assertPresetDoesNotAckReadExfiltration(t, "tsdproxy.yaml")

	cfg, err := config.Load(filepath.Join("..", "..", "configs", "tsdproxy.yaml"))
	if err != nil {
		t.Fatalf("load preset: %v", err)
	}
	if !cfg.Response.RedactContainerEnv || !cfg.Response.RedactMountPaths ||
		!cfg.Response.RedactNetworkTopology || !cfg.Response.RedactSensitiveData {
		t.Errorf("all four response redactions must stay on, got %+v", cfg.Response)
	}

	const events = "/events?filters=%7B%22event%22%3A%7B%22die%22%3Atrue%2C%22start%22%3Atrue%7D%2C%22label%22%3A%7B%22tsdproxy.enable%3Dtrue%22%3Atrue%7D%2C%22type%22%3A%7B%22container%22%3Atrue%7D%7D"
	const list = "/containers/json?filters=%7B%22label%22%3A%7B%22tsdproxy.enable%3Dtrue%22%3Atrue%7D%7D"

	handler := drydockPresetHandlerFromConfig(t, cfg)
	cases := []presetCase{
		{"ping-head", http.MethodHead, "/_ping", "", true},
		{"ping-get", http.MethodGet, "/_ping", "", true},
		{"networks-list", http.MethodGet, "/networks", "", true},
		{"events", http.MethodGet, events, "", true},
		{"containers-list", http.MethodGet, list, "", true},
		{"container-inspect", http.MethodGet, "/containers/abc/json", "", true},

		// Docker API version prefixes normalize before matching.
		{"v-prefixed-ping-head", http.MethodHead, "/v1.54/_ping", "", true},
		{"v-prefixed-ping-get", http.MethodGet, "/v1.54/_ping", "", true},
		{"v-prefixed-networks-list", http.MethodGet, "/v1.54/networks", "", true},
		{"v-prefixed-events", http.MethodGet, "/v1.54" + events, "", true},
		{"v-prefixed-containers-list", http.MethodGet, "/v1.54" + list, "", true},
		{"v-prefixed-container-inspect", http.MethodGet, "/v1.54/containers/abc/json", "", true},

		// Swarm service inspect is off by default.
		{"service-inspect-denied", http.MethodGet, "/services/abc?insertDefaults=false", "", false},

		// Other reads stay default-deny.
		{"services-list-denied", http.MethodGet, "/services", "", false},
		{"tasks-list-denied", http.MethodGet, "/tasks", "", false},
		{"nodes-list-denied", http.MethodGet, "/nodes", "", false},
		{"info-denied", http.MethodGet, "/info", "", false},
		{"version-denied", http.MethodGet, "/version", "", false},
		{"network-inspect-denied", http.MethodGet, "/networks/net-1", "", false},
		{"images-list-denied", http.MethodGet, "/images/json", "", false},
		{"image-inspect-denied", http.MethodGet, "/images/nginx/json", "", false},
		{"volumes-list-denied", http.MethodGet, "/volumes", "", false},
		{"container-stats-denied", http.MethodGet, "/containers/abc/stats?stream=false", "", false},
		{"container-top-denied", http.MethodGet, "/containers/abc/top", "", false},

		// Every container and network write stays denied.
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
		{"exec-create-denied", http.MethodPost, "/containers/abc/exec", `{"Cmd":["true"]}`, false},
		{"exec-start-denied", http.MethodPost, "/exec/abc/start", `{}`, false},
	}
	cases = append(cases, exfilDenialCases...)

	for _, c := range cases {
		fireDrydockCase(t, handler, c)
	}

	if err := validatePresetConfig(filepath.Join("..", "..", "configs", "tsdproxy.yaml")); err != nil {
		t.Fatalf("validate preset: %v", err)
	}
}

// TestTSDProxyPresetAutodetectOptIn proves that uncommenting the response
// block turns off only network-topology redaction and opens no routes.
func TestTSDProxyPresetAutodetectOptIn(t *testing.T) {
	base, err := config.Load(filepath.Join("..", "..", "configs", "tsdproxy.yaml"))
	if err != nil {
		t.Fatalf("load preset: %v", err)
	}
	path := writeTSDProxyOptIn(t,
		"\n# response:\n#   redact_network_topology: false\n",
		"\nresponse:\n  redact_network_topology: false\n")
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load opted-in preset: %v", err)
	}

	want := base.Response
	want.RedactNetworkTopology = false
	if !reflect.DeepEqual(cfg.Response, want) {
		t.Errorf("response = %+v, want %+v", cfg.Response, want)
	}
	if !reflect.DeepEqual(cfg.Rules, base.Rules) {
		t.Errorf("rules changed: %+v, want %+v", cfg.Rules, base.Rules)
	}
	if err := validatePresetConfig(path); err != nil {
		t.Fatalf("validate opted-in preset: %v", err)
	}
}

// TestTSDProxyPresetSwarmOptIn proves that uncommenting the Swarm rule opens
// only service inspect.
func TestTSDProxyPresetSwarmOptIn(t *testing.T) {
	path := writeTSDProxyOptIn(t,
		"\n  # - match: { method: GET, path: \"/services/*\" }\n  #   action: allow\n",
		"\n  - match: { method: GET, path: \"/services/*\" }\n    action: allow\n")
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load opted-in preset: %v", err)
	}

	handler := drydockPresetHandlerFromConfig(t, cfg)
	cases := []presetCase{
		{"service-inspect", http.MethodGet, "/services/abc?insertDefaults=false", "", true},
		{"v-prefixed-service-inspect", http.MethodGet, "/v1.54/services/abc?insertDefaults=false", "", true},
		{"services-list-denied", http.MethodGet, "/services", "", false},
		{"service-logs-denied", http.MethodGet, "/services/abc/logs", "", false},
		{"service-create-denied", http.MethodPost, "/services/create", `{}`, false},
		{"service-update-denied", http.MethodPost, "/services/abc/update?version=1", `{}`, false},
		{"service-remove-denied", http.MethodDelete, "/services/abc", "", false},
		{"tasks-list-denied", http.MethodGet, "/tasks", "", false},
		{"nodes-list-denied", http.MethodGet, "/nodes", "", false},
	}
	for _, c := range cases {
		fireDrydockCase(t, handler, c)
	}

	if err := validatePresetConfig(path); err != nil {
		t.Fatalf("validate opted-in preset: %v", err)
	}
}

// writeTSDProxyOptIn writes a copy of tsdproxy.yaml with one commented block
// replaced by its uncommented form.
func writeTSDProxyOptIn(t *testing.T, commented, uncommented string) string {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "tsdproxy.yaml"))
	if err != nil {
		t.Fatalf("read preset tsdproxy.yaml: %v", err)
	}
	if n := strings.Count(string(raw), commented); n != 1 {
		t.Fatalf("block %q found %d times, want 1", commented, n)
	}

	path := filepath.Join(t.TempDir(), "tsdproxy-opt-in.yaml")
	optedIn := strings.Replace(string(raw), commented, uncommented, 1)
	if err := os.WriteFile(path, []byte(optedIn), 0o600); err != nil {
		t.Fatalf("write opted-in preset: %v", err)
	}
	return path
}
