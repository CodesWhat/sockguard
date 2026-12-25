package filter_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// TestDockerVolumeBackupPresetConformance pins the Docker Engine API surface
// offen/docker-volume-backup v2.52.0 (moby/client v0.6.3) uses to stop and
// start containers during a backup. The call sites are
// cmd/backup/{script,exec,stop_restart}.go.
func TestDockerVolumeBackupPresetConformance(t *testing.T) {
	assertPresetDoesNotAckReadExfiltration(t, "docker-volume-backup.yaml")

	path := filepath.Join("..", "..", "configs", "docker-volume-backup.yaml")
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load preset: %v", err)
	}
	if cfg.InsecureAllowBodyBlindWrites {
		t.Fatal("docker-volume-backup.yaml must not acknowledge body-blind writes")
	}
	if !cfg.Response.RedactContainerEnv || !cfg.Response.RedactMountPaths ||
		!cfg.Response.RedactNetworkTopology || !cfg.Response.RedactSensitiveData {
		t.Errorf("all four response redactions must stay on, got %+v", cfg.Response)
	}

	const stopList = "/containers/json?filters=%7B%22label%22%3A%5B%22docker-volume-backup.stop-during-backup%3Dtrue%22%5D%7D"

	handler := drydockPresetHandlerFromConfig(t, cfg)
	cases := []presetCase{
		{"ping-head", http.MethodHead, "/_ping", "", true},
		{"ping-get", http.MethodGet, "/_ping", "", true},
		{"info", http.MethodGet, "/info", "", true},
		{"containers-list", http.MethodGet, "/containers/json", "", true},
		{"containers-list-by-label", http.MethodGet, stopList, "", true},
		{"services-list", http.MethodGet, "/services?status=true", "", true},
		{"container-stop", http.MethodPost, "/containers/abc/stop", "", true},
		{"container-start", http.MethodPost, "/containers/abc/start", "", true},

		// Docker API version prefixes normalize before matching.
		{"v-prefixed-ping", http.MethodHead, "/v1.57/_ping", "", true},
		{"v-prefixed-info", http.MethodGet, "/v1.57/info", "", true},
		{"v-prefixed-containers-list", http.MethodGet, "/v1.57" + stopList, "", true},
		{"v-prefixed-services-list", http.MethodGet, "/v1.57/services?status=true", "", true},
		{"v-prefixed-container-stop", http.MethodPost, "/v1.57/containers/abc/stop", "", true},
		{"v-prefixed-container-start", http.MethodPost, "/v1.57/containers/abc/start", "", true},

		// Swarm service scaling is unsupported.
		{"service-inspect-denied", http.MethodGet, "/services/abc", "", false},
		{"service-update-denied", http.MethodPost, "/services/abc/update?version=1", `{}`, false},
		{"tasks-list-denied", http.MethodGet, "/tasks", "", false},
		{"nodes-list-denied", http.MethodGet, "/nodes", "", false},

		{"container-inspect-denied", http.MethodGet, "/containers/abc/json", "", false},
		{"container-create-denied", http.MethodPost, "/containers/create", `{"Image":"alpine"}`, false},
		{"container-remove-denied", http.MethodDelete, "/containers/abc", "", false},
		{"container-restart-denied", http.MethodPost, "/containers/abc/restart", "", false},
		{"container-kill-denied", http.MethodPost, "/containers/abc/kill", "", false},
		{"container-archive-get-denied", http.MethodGet, "/containers/abc/archive?path=/etc", "", false},
		{"container-archive-put-denied", http.MethodPut, "/containers/abc/archive?path=/etc", "", false},

		// Exec is a commented opt-in.
		{"exec-create-denied", http.MethodPost, "/containers/abc/exec", `{"Cmd":["true"]}`, false},
		{"exec-start-denied", http.MethodPost, "/exec/abc/start", `{}`, false},
		{"exec-inspect-denied", http.MethodGet, "/exec/abc/json", "", false},

		{"images-list-denied", http.MethodGet, "/images/json", "", false},
		{"image-pull-denied", http.MethodPost, "/images/create?fromImage=nginx", "", false},
		{"networks-list-denied", http.MethodGet, "/networks", "", false},
		{"volumes-list-denied", http.MethodGet, "/volumes", "", false},
		{"volume-create-denied", http.MethodPost, "/volumes/create", `{}`, false},
	}
	cases = append(cases, exfilDenialCases...)

	for _, c := range cases {
		fireDrydockCase(t, handler, c)
	}

	if err := validatePresetConfig(path); err != nil {
		t.Fatalf("validate preset: %v", err)
	}
}

// TestDockerVolumeBackupPresetExecOptIn proves that uncommenting the exec parts
// admits the listed command label and nothing else.
func TestDockerVolumeBackupPresetExecOptIn(t *testing.T) {
	path := writeDockerVolumeBackupExecOptIn(t)

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load opted-in preset: %v", err)
	}

	// The exec create body docker-volume-backup sends for a command label.
	body := func(cmd, extra string) string {
		return `{"Cmd":["` + cmd + `"],"User":"","AttachStdin":true,"AttachStderr":true,` +
			`"Env":["COMMAND_RUNTIME_ARCHIVE_FILEPATH=/tmp/backup.tar.gz"]` + extra + `}`
	}
	const listed = "/usr/local/bin/pre-backup.sh"
	const startBody = `{"Detach":false,"Tty":false}`

	handler := drydockPresetHandlerFromConfig(t, cfg)
	cases := []presetCase{
		{"exec-create-listed", http.MethodPost, "/containers/abc/exec", body(listed, ""), true},
		{"v-prefixed-exec-create-listed", http.MethodPost, "/v1.57/containers/abc/exec", body(listed, ""), true},
		{"exec-inspect", http.MethodGet, "/exec/abc/json", "", true},
		{"v-prefixed-exec-inspect", http.MethodGet, "/v1.57/exec/abc/json", "", true},
		{"exec-create-other-command-denied", http.MethodPost, "/containers/abc/exec", body("/bin/sh", ""), false},
		// BASH_ENV and LD_PRELOAD would run other code ahead of a listed command.
		{"exec-create-bash-env-denied", http.MethodPost, "/containers/abc/exec", `{"Cmd":["` + listed + `"],"Env":["BASH_ENV=$(id)"]}`, false},
		{"exec-create-ld-preload-denied", http.MethodPost, "/containers/abc/exec", `{"Cmd":["` + listed + `"],"Env":["LD_PRELOAD=/tmp/x.so"]}`, false},
		{"exec-create-privileged-denied", http.MethodPost, "/containers/abc/exec", body(listed, `,"Privileged":true`), false},
		{"service-inspect-denied", http.MethodGet, "/services/abc", "", false},
		{"service-update-denied", http.MethodPost, "/services/abc/update?version=1", `{}`, false},
	}
	for _, c := range cases {
		fireDrydockCase(t, handler, c)
	}

	// Exec start is re-checked against the stored exec.
	startHandler := drydockPresetHandlerFromConfig(t, cfg, func(p *filter.PolicyConfig) {
		p.Exec.InspectStart = func(_ context.Context, id string) (filter.ExecInspectResult, bool, error) {
			command := []string{listed}
			if id == "other" {
				command = []string{"/bin/sh"}
			}
			return filter.ExecInspectResult{ContainerID: "abc", Command: command}, true, nil
		}
	})
	for id, want := range map[string]int{"listed": http.StatusOK, "other": http.StatusForbidden} {
		req := httptest.NewRequest(http.MethodPost, "/exec/"+id+"/start", strings.NewReader(startBody))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		startHandler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("exec start %s status = %d, want %d (body %q)", id, rec.Code, want, strings.TrimSpace(rec.Body.String()))
		}
	}

	if err := validatePresetConfig(path); err != nil {
		t.Fatalf("validate opted-in preset: %v", err)
	}
}

// writeDockerVolumeBackupExecOptIn writes a copy of docker-volume-backup.yaml
// with the request_body block and the exec rules uncommented.
func writeDockerVolumeBackupExecOptIn(t *testing.T) string {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "docker-volume-backup.yaml"))
	if err != nil {
		t.Fatalf("read preset docker-volume-backup.yaml: %v", err)
	}

	optedIn := string(raw)
	replace := func(commented, uncommented string) {
		t.Helper()
		if n := strings.Count(optedIn, commented); n != 1 {
			t.Fatalf("%q found %d times, want 1", commented, n)
		}
		optedIn = strings.Replace(optedIn, commented, uncommented, 1)
	}

	replace("\n# request_body:\n#   exec:\n#     allow_privileged: false\n#     allow_root_user: true\n"+
		"#     allowed_commands:\n#       - [\"/usr/local/bin/pre-backup.sh\"]\n"+
		"#     # The one variable docker-volume-backup sends. Without this list a client\n"+
		"#     # could set BASH_ENV or LD_PRELOAD and run other code.\n"+
		"#     allowed_env_vars:\n#       - COMMAND_RUNTIME_ARCHIVE_FILEPATH\n",
		"\nrequest_body:\n  exec:\n    allow_privileged: false\n    allow_root_user: true\n"+
			"    allowed_commands:\n      - [\"/usr/local/bin/pre-backup.sh\"]\n"+
			"    allowed_env_vars:\n      - COMMAND_RUNTIME_ARCHIVE_FILEPATH\n")
	for _, rule := range []struct{ method, route string }{
		{"POST", "/containers/*/exec"},
		{"POST", "/exec/*/start"},
		{"GET", "/exec/*/json"},
	} {
		match := "- match: { method: " + rule.method + ", path: \"" + rule.route + "\" }\n"
		replace("\n  # "+match+"  #   action: allow\n", "\n  "+match+"    action: allow\n")
	}

	path := filepath.Join(t.TempDir(), "docker-volume-backup-exec.yaml")
	if err := os.WriteFile(path, []byte(optedIn), 0o600); err != nil {
		t.Fatalf("write opted-in preset: %v", err)
	}
	return path
}
