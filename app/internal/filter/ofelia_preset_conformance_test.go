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

const (
	ofeliaPlaceholder = "      - [\"/replace-with-your-job-command\"]\n"
	ofeliaList        = "/containers/json?filters=%7B%22label%22%3A%5B%22ofelia.enabled%3Dtrue%22%5D%7D"
	// The exec start body go-dockerclient 1.12.4 sends, stray stream fields
	// included.
	ofeliaStartBody = `{"Tty":false,"InputStream":null,"OutputStream":{},"ErrorStream":{}}`
)

// ofeliaExecBody is the exec create body of a job-exec run.
func ofeliaExecBody(cmd, extra string) string {
	return `{"Container":"web","Cmd":["` + cmd + `"],"User":"root","Env":null,"Tty":false,` +
		`"AttachStdout":true,"AttachStderr":true` + extra + `}`
}

// ofeliaExecEnvBody is ofeliaExecBody with one environment entry.
func ofeliaExecEnvBody(cmd, env string) string {
	return strings.Replace(ofeliaExecBody(cmd, ""), `"Env":null`, `"Env":["`+env+`"]`, 1)
}

// TestOfeliaPresetConformance pins the Docker Engine API surface Ofelia v0.3.23
// (fsouza/go-dockerclient 1.12.4) uses for job-exec. The call sites are
// cli/docker-labels.go and core/execjob.go. Paths carry no version prefix.
func TestOfeliaPresetConformance(t *testing.T) {
	assertPresetDoesNotAckReadExfiltration(t, "ofelia.yaml")

	path := filepath.Join("..", "..", "configs", "ofelia.yaml")
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load preset: %v", err)
	}
	if cfg.InsecureAllowBodyBlindWrites {
		t.Fatal("ofelia.yaml must pin exec with allowed_commands, not acknowledge body-blind writes")
	}
	if !cfg.Response.RedactContainerEnv || !cfg.Response.RedactMountPaths ||
		!cfg.Response.RedactNetworkTopology || !cfg.Response.RedactSensitiveData {
		t.Errorf("all four response redactions must stay on, got %+v", cfg.Response)
	}

	handler := drydockPresetHandlerFromConfig(t, cfg)
	cases := []presetCase{
		{"ping-get", http.MethodGet, "/_ping", "", true},
		{"ping-head", http.MethodHead, "/_ping", "", true},
		{"containers-list", http.MethodGet, ofeliaList, "", true},
		{"version", http.MethodGet, "/version", "", true},
		{"exec-inspect", http.MethodGet, "/exec/abc/json", "", true},

		// The shipped list holds only the placeholder.
		{"exec-create-shipped-list-denied", http.MethodPost, "/containers/web/exec", ofeliaExecBody("/usr/local/bin/cleanup.sh", ""), false},

		// Beta reads are a commented opt-in.
		{"info-denied", http.MethodGet, "/info", "", false},
		{"events-denied", http.MethodGet, "/events", "", false},
		{"container-inspect-denied", http.MethodGet, "/containers/abc/json", "", false},

		// job-run and job-service-run are unsupported.
		{"container-create-denied", http.MethodPost, "/containers/create", `{"Image":"alpine"}`, false},
		{"container-start-denied", http.MethodPost, "/containers/abc/start", "", false},
		{"container-stop-denied", http.MethodPost, "/containers/abc/stop", "", false},
		{"container-remove-denied", http.MethodDelete, "/containers/abc", "", false},
		{"image-pull-denied", http.MethodPost, "/images/create?fromImage=alpine", "", false},
		{"service-create-denied", http.MethodPost, "/services/create", `{}`, false},
		{"network-connect-denied", http.MethodPost, "/networks/net-1/connect", `{}`, false},
	}
	cases = append(cases, exfilDenialCases...)

	for _, c := range cases {
		fireDrydockCase(t, handler, c)
	}

	if err := validatePresetConfig(path); err != nil {
		t.Fatalf("validate preset: %v", err)
	}
}

// TestOfeliaPresetWithCommand adds one job command to a copy of the preset and
// drives Ofelia's exec create and start bodies through it.
func TestOfeliaPresetWithCommand(t *testing.T) {
	const listed = "/usr/local/bin/cleanup.sh"
	path := writeOfeliaPreset(t, map[string]string{ofeliaPlaceholder: "      - [\"" + listed + "\"]\n"})

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load edited preset: %v", err)
	}

	handler := drydockPresetHandlerFromConfig(t, cfg, func(p *filter.PolicyConfig) {
		p.Exec.InspectStart = func(_ context.Context, id string) (filter.ExecInspectResult, bool, error) {
			command := []string{listed}
			if id == "other" {
				command = []string{"/bin/sh"}
			}
			return filter.ExecInspectResult{ContainerID: "web", Command: command, User: "root"}, true, nil
		}
	})
	cases := []presetCase{
		{"exec-create-listed", http.MethodPost, "/containers/web/exec", ofeliaExecBody(listed, ""), true},
		{"exec-create-other-command-denied", http.MethodPost, "/containers/web/exec", ofeliaExecBody("/bin/sh", ""), false},
		// BASH_ENV and LD_PRELOAD would run other code ahead of a listed command.
		{"exec-create-bash-env-denied", http.MethodPost, "/containers/web/exec", ofeliaExecEnvBody(listed, "BASH_ENV=$(id)"), false},
		{"exec-create-ld-preload-denied", http.MethodPost, "/containers/web/exec", ofeliaExecEnvBody(listed, "LD_PRELOAD=/tmp/x.so"), false},
		{"exec-create-privileged-denied", http.MethodPost, "/containers/web/exec", ofeliaExecBody(listed, `,"Privileged":true`), false},
	}
	for _, c := range cases {
		fireDrydockCase(t, handler, c)
	}

	for id, want := range map[string]int{"listed": http.StatusOK, "other": http.StatusForbidden} {
		req := httptest.NewRequest(http.MethodPost, "/exec/"+id+"/start", strings.NewReader(ofeliaStartBody))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("exec start %s status = %d, want %d (body %q)", id, rec.Code, want, strings.TrimSpace(rec.Body.String()))
		}
	}

	if err := validatePresetConfig(path); err != nil {
		t.Fatalf("validate edited preset: %v", err)
	}
}

// TestOfeliaPresetWithEnv proves that the documented edit allows a job's own
// variable and still refuses the rest.
func TestOfeliaPresetWithEnv(t *testing.T) {
	const listed = "/usr/local/bin/cleanup.sh"
	path := writeOfeliaPreset(t, map[string]string{
		ofeliaPlaceholder: "      - [\"" + listed + "\"]\n",
		"    allowed_env_vars:\n      - SOCKGUARD_NO_EXEC_ENV\n    denied_env_vars:\n      - SOCKGUARD_NO_EXEC_ENV\n": "    allowed_env_vars:\n      - RETENTION_DAYS\n",
	})
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load edited preset: %v", err)
	}
	handler := drydockPresetHandlerFromConfig(t, cfg)
	for _, c := range []presetCase{
		{"listed-env", http.MethodPost, "/containers/web/exec", ofeliaExecEnvBody(listed, "RETENTION_DAYS=7"), true},
		{"other-env-denied", http.MethodPost, "/containers/web/exec", ofeliaExecEnvBody(listed, "BASH_ENV=$(id)"), false},
	} {
		fireDrydockCase(t, handler, c)
	}
	if err := validatePresetConfig(path); err != nil {
		t.Fatalf("validate edited preset: %v", err)
	}
}

// TestOfeliaPresetBetaOptIn proves that uncommenting the 0.4.0 beta rules opens
// only the reads the betas add.
func TestOfeliaPresetBetaOptIn(t *testing.T) {
	rules := []struct{ method, route string }{
		{"GET", "/info"},
		{"GET", "/events"},
		{"GET", "/containers/*/json"},
	}
	edits := make(map[string]string, len(rules))
	for _, rule := range rules {
		match := "- match: { method: " + rule.method + ", path: \"" + rule.route + "\" }\n"
		edits["\n  # "+match+"  #   action: allow\n"] = "\n  " + match + "    action: allow\n"
	}
	path := writeOfeliaPreset(t, edits)

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load opted-in preset: %v", err)
	}

	handler := drydockPresetHandlerFromConfig(t, cfg)
	cases := []presetCase{
		{"ping-head", http.MethodHead, "/_ping", "", true},
		{"ping-get", http.MethodGet, "/_ping", "", true},
		{"info", http.MethodGet, "/info", "", true},
		{"events", http.MethodGet, "/events", "", true},
		{"self-inspect", http.MethodGet, "/containers/self/json", "", true},
		{"container-create-denied", http.MethodPost, "/containers/create", `{"Image":"alpine"}`, false},
		{"services-list-denied", http.MethodGet, "/services", "", false},
	}
	cases = append(cases, exfilDenialCases...)
	for _, c := range cases {
		fireDrydockCase(t, handler, c)
	}

	if err := validatePresetConfig(path); err != nil {
		t.Fatalf("validate opted-in preset: %v", err)
	}
}

// writeOfeliaPreset writes a copy of ofelia.yaml with each key of edits, found
// exactly once, replaced by its value.
func writeOfeliaPreset(t *testing.T, edits map[string]string) string {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "ofelia.yaml"))
	if err != nil {
		t.Fatalf("read preset ofelia.yaml: %v", err)
	}

	edited := string(raw)
	for old, replacement := range edits {
		if n := strings.Count(edited, old); n != 1 {
			t.Fatalf("%q found %d times, want 1", old, n)
		}
		edited = strings.Replace(edited, old, replacement, 1)
	}

	path := filepath.Join(t.TempDir(), "ofelia.yaml")
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatalf("write edited preset: %v", err)
	}
	return path
}
