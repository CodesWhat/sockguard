package filter_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/ownership"
)

const (
	authentikContainer  = "/containers/ak-outpost-proxy"
	authentikCreate     = "/containers/create?name=ak-outpost-proxy"
	authentikPull       = "/images/create?tag=2026.11.1&fromImage=ghcr.io%2Fgoauthentik%2Fproxy"
	authentikCreateBody = `{"Image":"ghcr.io/goauthentik/proxy:2026.11.1","Env":["AUTHENTIK_HOST=https://auth.example.com"],"HostConfig":{"NetworkMode":"authentik","PortBindings":{"9000/tcp":[{"HostPort":"9000"}]},"RestartPolicy":{"Name":"unless-stopped"}}}`
)

func loadAuthentikConfig(t *testing.T) *config.Config {
	t.Helper()

	cfg, err := config.Load(filepath.Join("..", "..", "configs", "authentik.yaml"))
	if err != nil {
		t.Fatalf("load preset authentik.yaml: %v", err)
	}
	return cfg
}

// TestAuthentikPresetConformance pins the Docker Engine API surface authentik
// 2026.11.1 (docker-py) uses for managed outposts. The call site is
// authentik/outposts/controllers/docker.py.
func TestAuthentikPresetConformance(t *testing.T) {
	assertPresetDoesNotAckReadExfiltration(t, "authentik.yaml")

	cfg := loadAuthentikConfig(t)
	if cfg.Ownership.Owner != "authentik" {
		t.Errorf("ownership.owner = %q, want authentik", cfg.Ownership.Owner)
	}
	if cfg.Response.RedactContainerEnv {
		t.Error("redact_container_env must be off, or authentik recreates the outpost on every reconcile")
	}
	if !cfg.Response.RedactMountPaths || !cfg.Response.RedactNetworkTopology || !cfg.Response.RedactSensitiveData {
		t.Errorf("the other response redactions must stay on, got %+v", cfg.Response)
	}

	handler := drydockPresetHandlerFromConfig(t, cfg)

	allowed := []presetCase{
		{"ping-head", http.MethodHead, "/_ping", "", true},
		{"ping-get", http.MethodGet, "/_ping", "", true},
		{"version", http.MethodGet, "/version", "", true},
		{"info", http.MethodGet, "/info", "", true},
		{"containers-list", http.MethodGet, "/containers/json?all=1", "", true},
		{"container-inspect", http.MethodGet, authentikContainer + "/json", "", true},
		{"image-pull", http.MethodPost, authentikPull, "", true},
		{"image-inspect", http.MethodGet, "/images/ghcr.io/goauthentik/proxy:2026.11.1/json", "", true},
		{"container-create", http.MethodPost, authentikCreate, authentikCreateBody, true},
		{"container-start", http.MethodPost, authentikContainer + "/start", "", true},
		{"container-restart", http.MethodPost, authentikContainer + "/restart", "", true},
		{"container-kill", http.MethodPost, authentikContainer + "/kill", "", true},
		{"container-remove", http.MethodDelete, authentikContainer + "?force=True", "", true},
	}
	create := func(name, body string) presetCase {
		return presetCase{name, http.MethodPost, authentikCreate, body, false}
	}
	denied := []presetCase{
		{"images-list-denied", http.MethodGet, "/images/json", "", false},
		{"logs-denied", http.MethodGet, authentikContainer + "/logs?stdout=1", "", false},
		{"exec-create-denied", http.MethodPost, authentikContainer + "/exec", `{"Cmd":["true"]}`, false},
		{"exec-start-denied", http.MethodPost, "/exec/abc/start", `{}`, false},
		{"archive-get-denied", http.MethodGet, authentikContainer + "/archive?path=/", "", false},
		{"archive-put-denied", http.MethodPut, authentikContainer + "/archive?path=/", "", false},
		{"stop-denied", http.MethodPost, authentikContainer + "/stop", "", false},
		{"rename-denied", http.MethodPost, authentikContainer + "/rename?name=x", "", false},
		{"update-denied", http.MethodPost, authentikContainer + "/update", `{}`, false},
		{"volumes-list-denied", http.MethodGet, "/volumes", "", false},
		{"volume-create-denied", http.MethodPost, "/volumes/create", `{"Name":"x"}`, false},
		{"networks-list-denied", http.MethodGet, "/networks", "", false},
		{"network-create-denied", http.MethodPost, "/networks/create", `{"Name":"x"}`, false},
		{"network-connect-denied", http.MethodPost, "/networks/authentik/connect", `{}`, false},
		{"build-denied", http.MethodPost, "/build", "", false},
		{"events-denied", http.MethodGet, "/events", "", false},
		{"restart-signal-denied", http.MethodPost, authentikContainer + "/restart?signal=SIGHUP", "", false},
		{"restart-empty-signal-denied", http.MethodPost, authentikContainer + "/restart?signal=", "", false},
		{"restart-cased-signal-denied", http.MethodPost, authentikContainer + "/restart?Signal=SIGHUP", "", false},
		{"kill-signal-denied", http.MethodPost, authentikContainer + "/kill?signal=SIGHUP", "", false},
		{"kill-empty-signal-denied", http.MethodPost, authentikContainer + "/kill?signal=", "", false},
		{"kill-cased-signal-denied", http.MethodPost, authentikContainer + "/kill?Signal=SIGHUP", "", false},
		{"pull-official-denied", http.MethodPost, "/images/create?fromImage=alpine&tag=latest", "", false},
		{"pull-docker-io-denied", http.MethodPost, "/images/create?fromImage=docker.io%2Fgoauthentik%2Fproxy&tag=latest", "", false},
		create("create-bind-mount-denied", `{"Image":"ghcr.io/goauthentik/proxy","HostConfig":{"Binds":["/etc:/host"]}}`),
		create("create-mount-bind-denied", `{"Image":"ghcr.io/goauthentik/proxy","HostConfig":{"Mounts":[{"Type":"bind","Source":"/etc","Target":"/host"}]}}`),
		create("create-privileged-denied", `{"Image":"ghcr.io/goauthentik/proxy","HostConfig":{"Privileged":true}}`),
		create("create-explicit-runtime-denied", `{"Image":"ghcr.io/goauthentik/proxy","HostConfig":{"Runtime":"runc"}}`),
		create("create-host-network-denied", `{"Image":"ghcr.io/goauthentik/proxy","HostConfig":{"NetworkMode":"host"}}`),
		create("create-container-namespace-denied", `{"Image":"ghcr.io/goauthentik/proxy","HostConfig":{"NetworkMode":"container:abc"}}`),
	}

	for _, prefix := range []string{"", "/v1.55"} {
		for _, group := range [][]presetCase{allowed, denied} {
			for _, c := range group {
				c.name = prefix + " " + c.name
				c.path = prefix + c.path
				fireDrydockCase(t, handler, c)
			}
		}
	}
	for _, c := range exfilDenialCases {
		fireDrydockCase(t, handler, c)
	}
}

// TestAuthentikPresetOwnership runs the preset's rules in front of owner
// isolation.
func TestAuthentikPresetOwnership(t *testing.T) {
	cfg := loadAuthentikConfig(t)
	owned := map[string]string{"com.sockguard.owner": "authentik"}
	daemon := harpDaemon{labels: map[string]map[string]string{
		"/images/ghcr.io/goauthentik/proxy:2026.11.1/json": nil,
		"/networks/authentik":                              owned,
		"/networks/unlabeled":                              nil,
		"/containers/ak-outpost-proxy/json":                owned,
		"/containers/other/json":                           {"com.sockguard.owner": "someone-else"},
		"/containers/legacy/json":                          nil,
	}}

	var forwarded string
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			body, _ := io.ReadAll(r.Body)
			forwarded = string(body)
		}
		w.WriteHeader(http.StatusOK)
	})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	owners := ownership.MiddlewareWithRoundTripper(daemon, logger, ownership.Options{
		Owner:              cfg.Ownership.Owner,
		LabelKey:           cfg.Ownership.LabelKey,
		AllowUnownedImages: cfg.Ownership.AllowUnownedImages,
		ImplicitVolumes:    cfg.Ownership.ImplicitVolumes,
	})
	policy := cfg.RequestBody.ToFilterOptions()
	policy.DenyResponseVerbosity = filter.DenyResponseVerbosityVerbose
	handler := filter.MiddlewareWithOptions(compileDrydockRules(t, cfg.Rules), logger, filter.Options{
		PolicyConfig: policy,
	})(owners(upstream))

	type ownershipCase struct {
		name, method, path, body string
		want                     int
	}
	cases := []ownershipCase{
		{"create", http.MethodPost, authentikCreate, authentikCreateBody, http.StatusOK},
		{"create-unlabeled-network", http.MethodPost, authentikCreate, strings.Replace(authentikCreateBody, `"NetworkMode":"authentik"`, `"NetworkMode":"unlabeled"`, 1), http.StatusForbidden},
		{"own-inspect", http.MethodGet, authentikContainer + "/json", "", http.StatusOK},
		{"own-kill", http.MethodPost, authentikContainer + "/kill", "", http.StatusOK},
		{"own-remove", http.MethodDelete, authentikContainer + "?force=True", "", http.StatusOK},
	}
	for _, id := range []string{"other", "legacy"} {
		cases = append(cases,
			ownershipCase{id + "-inspect", http.MethodGet, "/containers/" + id + "/json", "", http.StatusForbidden},
			ownershipCase{id + "-kill", http.MethodPost, "/containers/" + id + "/kill", "", http.StatusForbidden},
			ownershipCase{id + "-remove", http.MethodDelete, "/containers/" + id + "?force=True", "", http.StatusForbidden},
		)
	}
	for _, c := range cases {
		forwarded = ""
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s: status = %d, want %d (body %q)", c.name, rec.Code, c.want, rec.Body.String())
		}
		if c.name == "create" && !strings.Contains(forwarded, `"com.sockguard.owner":"authentik"`) {
			t.Errorf("create: forwarded body %q lacks the owner label", forwarded)
		}
	}
}

// TestSocketGroupListenBlocks proves the commented listen block in the netdata
// and authentik presets loads once uncommented.
func TestSocketGroupListenBlocks(t *testing.T) {
	for name, gid := range map[string]string{"netdata.yaml": "201", "authentik.yaml": "1000"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "configs", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		commented := "\n# listen:\n#   socket: /var/run/sockguard/sockguard.sock\n#   socket_mode: \"0660\"\n#   socket_gid: " + gid + "\n"
		if n := strings.Count(string(raw), commented); n != 1 {
			t.Fatalf("%s: listen block found %d times, want 1", name, n)
		}
		optedIn := strings.Replace(string(raw), commented, "\nlisten:\n  socket: /var/run/sockguard/sockguard.sock\n  socket_mode: \"0660\"\n  socket_gid: "+gid+"\n", 1)
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(optedIn), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		if err := validatePresetConfig(path); err != nil {
			t.Fatalf("validate opted-in %s: %v", name, err)
		}
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("load opted-in %s: %v", name, err)
		}
		if cfg.Listen.SocketMode != "0660" || cfg.Listen.SocketGID == nil || cfg.Listen.Socket != "/var/run/sockguard/sockguard.sock" {
			t.Errorf("%s: listen = %+v, want mode 0660 with a gid on the unix socket", name, cfg.Listen)
		}
	}
}
