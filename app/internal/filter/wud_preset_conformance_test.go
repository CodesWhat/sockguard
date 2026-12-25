package filter_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestWUDPresetConformance pins the Docker Engine API surface WUD 9.11.0
// (dockerode 5.0.1) uses to watch containers. The call sites are
// app/watchers/providers/docker/{Docker,labelSanitizer}.ts. WUD sends paths
// with no version prefix.
func TestWUDPresetConformance(t *testing.T) {
	assertPresetDoesNotAckReadExfiltration(t, "wud.yaml")

	cfg, err := config.Load(filepath.Join("..", "..", "configs", "wud.yaml"))
	if err != nil {
		t.Fatalf("load preset: %v", err)
	}
	if !cfg.Response.RedactContainerEnv || !cfg.Response.RedactMountPaths ||
		!cfg.Response.RedactNetworkTopology || !cfg.Response.RedactSensitiveData {
		t.Errorf("all four response redactions must stay on, got %+v", cfg.Response)
	}

	const imageID = "sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1"
	const events = "/events?filters=%7B%22type%22%3A%5B%22container%22%5D%7D"

	handler := drydockPresetHandlerFromConfig(t, cfg)
	cases := []presetCase{
		{"ping-head", http.MethodHead, "/_ping", "", true},
		{"ping-get", http.MethodGet, "/_ping", "", true},
		{"events", http.MethodGet, events, "", true},
		{"containers-list-all", http.MethodGet, "/containers/json?all=true", "", true},
		{"containers-list-running", http.MethodGet, "/containers/json?all=false", "", true},
		{"container-inspect", http.MethodGet, "/containers/abc/json", "", true},
		{"image-inspect", http.MethodGet, "/images/" + imageID + "/json", "", true},

		// Docker API version prefixes normalize before matching.
		{"v-prefixed-ping", http.MethodHead, "/v1.55/_ping", "", true},
		{"v-prefixed-events", http.MethodGet, "/v1.55" + events, "", true},
		{"v-prefixed-containers-list", http.MethodGet, "/v1.55/containers/json?all=true", "", true},
		{"v-prefixed-container-inspect", http.MethodGet, "/v1.55/containers/abc/json", "", true},
		{"v-prefixed-image-inspect", http.MethodGet, "/v1.55/images/" + imageID + "/json", "", true},

		// Swarm reads are off by default.
		{"services-list-denied", http.MethodGet, "/services", "", false},
		{"nodes-list-denied", http.MethodGet, "/nodes", "", false},
		{"info-denied", http.MethodGet, "/info", "", false},

		// Other reads stay default-deny.
		{"version-denied", http.MethodGet, "/version", "", false},
		{"images-list-denied", http.MethodGet, "/images/json", "", false},
		{"networks-list-denied", http.MethodGet, "/networks", "", false},
		{"volumes-list-denied", http.MethodGet, "/volumes", "", false},
		{"system-df-denied", http.MethodGet, "/system/df", "", false},
		{"container-stats-denied", http.MethodGet, "/containers/abc/stats?stream=false", "", false},
		{"container-top-denied", http.MethodGet, "/containers/abc/top", "", false},
		{"container-changes-denied", http.MethodGet, "/containers/abc/changes", "", false},

		// The whole update-trigger path is unsupported.
		{"image-pull-denied", http.MethodPost, "/images/create?fromImage=nginx&tag=latest", "", false},
		{"container-create-denied", http.MethodPost, "/containers/create", `{"Image":"nginx"}`, false},
		{"container-start-denied", http.MethodPost, "/containers/abc/start", "", false},
		{"container-stop-denied", http.MethodPost, "/containers/abc/stop", "", false},
		{"container-rename-denied", http.MethodPost, "/containers/abc/rename?name=x", "", false},
		{"container-wait-denied", http.MethodPost, "/containers/abc/wait", "", false},
		{"container-remove-denied", http.MethodDelete, "/containers/abc", "", false},
		{"network-connect-denied", http.MethodPost, "/networks/net-1/connect", `{}`, false},
		{"image-remove-denied", http.MethodDelete, "/images/" + imageID, "", false},
		{"image-prune-denied", http.MethodPost, "/images/prune", "", false},
		{"exec-create-denied", http.MethodPost, "/containers/abc/exec", `{"Cmd":["true"]}`, false},
		{"exec-start-denied", http.MethodPost, "/exec/abc/start", `{}`, false},
	}
	cases = append(cases, exfilDenialCases...)

	for _, c := range cases {
		fireDrydockCase(t, handler, c)
	}
}

// TestWUDPresetSwarmOptIn proves that uncommenting the Swarm rules opens only
// the service, node and info reads.
func TestWUDPresetSwarmOptIn(t *testing.T) {
	path := writeWUDSwarmOptIn(t)

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load opted-in preset: %v", err)
	}

	handler := drydockPresetHandlerFromConfig(t, cfg)
	cases := []presetCase{
		{"services-list", http.MethodGet, "/services", "", true},
		{"nodes-list", http.MethodGet, "/nodes", "", true},
		{"info", http.MethodGet, "/info", "", true},
		{"service-create-denied", http.MethodPost, "/services/create", `{}`, false},
		{"service-update-denied", http.MethodPost, "/services/abc/update?version=1", `{}`, false},
		{"node-update-denied", http.MethodPost, "/nodes/abc/update?version=1", `{}`, false},
		{"tasks-list-denied", http.MethodGet, "/tasks", "", false},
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

// writeWUDSwarmOptIn writes a copy of wud.yaml with the Swarm rules
// uncommented.
func writeWUDSwarmOptIn(t *testing.T) string {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "wud.yaml"))
	if err != nil {
		t.Fatalf("read preset wud.yaml: %v", err)
	}

	optedIn := string(raw)
	for _, route := range []string{"/services", "/nodes", "/info"} {
		commented := "\n  # - match: { method: GET, path: \"" + route + "\" }\n  #   action: allow\n"
		if n := strings.Count(optedIn, commented); n != 1 {
			t.Fatalf("%s rule found %d times, want 1", route, n)
		}
		uncommented := "\n  - match: { method: GET, path: \"" + route + "\" }\n    action: allow\n"
		optedIn = strings.Replace(optedIn, commented, uncommented, 1)
	}

	path := filepath.Join(t.TempDir(), "wud-swarm.yaml")
	if err := os.WriteFile(path, []byte(optedIn), 0o600); err != nil {
		t.Fatalf("write opted-in preset: %v", err)
	}
	return path
}
