package filter_test

import (
	"net/http"
	"path/filepath"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestNetdataPresetConformance pins the Docker Engine API surface netdata
// v2.13.1 uses: the go.d docker collector (moby/client) and the cgroup-name
// helper, which inspects containers with no version prefix.
func TestNetdataPresetConformance(t *testing.T) {
	assertPresetDoesNotAckReadExfiltration(t, "netdata.yaml")

	cfg, err := config.Load(filepath.Join("..", "..", "configs", "netdata.yaml"))
	if err != nil {
		t.Fatalf("load preset: %v", err)
	}
	if !cfg.Response.RedactContainerEnv || !cfg.Response.RedactMountPaths ||
		!cfg.Response.RedactNetworkTopology || !cfg.Response.RedactSensitiveData {
		t.Errorf("all four response redactions must stay on, got %+v", cfg.Response)
	}

	const list = "/containers/json?all=true&filters=%7B%22health%22%3A%7B%22healthy%22%3Atrue%7D%7D"

	handler := drydockPresetHandlerFromConfig(t, cfg)
	cases := []presetCase{
		{"ping-head", http.MethodHead, "/_ping", "", true},
		{"ping-get", http.MethodGet, "/_ping", "", true},
		{"info", http.MethodGet, "/info", "", true},
		{"images-list", http.MethodGet, "/images/json", "", true},
		{"containers-list", http.MethodGet, list, "", true},
		{"container-inspect", http.MethodGet, "/containers/abc/json", "", true},

		// Docker API version prefixes normalize before matching.
		{"v-prefixed-ping", http.MethodHead, "/v1.55/_ping", "", true},
		{"v-prefixed-info", http.MethodGet, "/v1.55/info", "", true},
		{"v-prefixed-images-list", http.MethodGet, "/v1.55/images/json", "", true},
		{"v-prefixed-containers-list", http.MethodGet, "/v1.55" + list, "", true},
		{"v-prefixed-container-inspect", http.MethodGet, "/v1.55/containers/abc/json", "", true},

		// Other reads stay default-deny.
		{"version-denied", http.MethodGet, "/version", "", false},
		{"events-denied", http.MethodGet, "/events", "", false},
		{"image-inspect-denied", http.MethodGet, "/images/nginx/json", "", false},
		{"networks-list-denied", http.MethodGet, "/networks", "", false},
		{"volumes-list-denied", http.MethodGet, "/volumes", "", false},
		{"system-df-denied", http.MethodGet, "/system/df", "", false},
		{"services-list-denied", http.MethodGet, "/services", "", false},
		{"container-stats-denied", http.MethodGet, "/containers/abc/stats?stream=false", "", false},
		{"container-top-denied", http.MethodGet, "/containers/abc/top", "", false},

		// No writes.
		{"image-pull-denied", http.MethodPost, "/images/create?fromImage=nginx&tag=latest", "", false},
		{"container-create-denied", http.MethodPost, "/containers/create", `{"Image":"nginx"}`, false},
		{"container-start-denied", http.MethodPost, "/containers/abc/start", "", false},
		{"container-stop-denied", http.MethodPost, "/containers/abc/stop", "", false},
		{"container-kill-denied", http.MethodPost, "/containers/abc/kill", "", false},
		{"container-remove-denied", http.MethodDelete, "/containers/abc", "", false},
		{"exec-create-denied", http.MethodPost, "/containers/abc/exec", `{"Cmd":["true"]}`, false},
	}
	cases = append(cases, exfilDenialCases...)

	for _, c := range cases {
		fireDrydockCase(t, handler, c)
	}
}
