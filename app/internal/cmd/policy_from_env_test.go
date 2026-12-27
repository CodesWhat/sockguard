package cmd

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

var fromEnvAliasNames = []string{"SOCKET_PATH", "LOG_LEVEL"}

// setFromEnv clears every compat and SOCKGUARD_* variable, then sets env.
func setFromEnv(t *testing.T, env map[string]string) {
	t.Helper()
	names := append(config.CompatVariableNames(), fromEnvAliasNames...)
	names = append(names, "TIMEOUT_CLIENT", "TIMEOUT_SERVER", "DISABLE_IPV6")
	names = append(names, sockguardEnvNames(os.Environ())...)
	for _, name := range names {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	for name, value := range env {
		t.Setenv(name, value)
	}
}

func runFromEnv(t *testing.T) (stdout, stderr string, err error) {
	t.Helper()
	cmd := &cobra.Command{}
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	err = runPolicyFromEnv(cmd, nil)
	return out.String(), errOut.String(), err
}

// loadLikeStartup loads path the way serve does and returns the config and the
// startup validation result.
func loadLikeStartup(t *testing.T, path string) (*config.Config, error) {
	t.Helper()
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	config.ApplyCompat(cfg, discardLogger)
	_, err = validateAndCompileRules(cfg)
	return cfg, err
}

func fromEnvDecisions(t *testing.T, cfg *config.Config) []string {
	t.Helper()
	compiled, err := compileConfiguredRules(cfg.Rules)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	paths := []string{
		"/", "/_ping", "/version", "/events", "/info", "/auth", "/build", "/build/prune", "/commit",
		"/configs/x", "/configs/create", "/containers/json", "/containers/create", "/containers/prune",
		"/containers/x", "/containers/x/json", "/containers/x/start", "/containers/x/stop",
		"/containers/x/restart", "/containers/x/kill", "/containers/x/pause", "/containers/x/unpause",
		"/containers/x/exec", "/containers/x/logs", "/containers/x/top", "/containers/x/export",
		"/containers/x/archive", "/containers/x/changes", "/containers/a/b/logs", "/containers/x/update",
		"/distribution/x/json", "/exec/x/start", "/grpc", "/grpc/x", "/images/json", "/images/x/get",
		"/images/create", "/networks/x", "/nodes/x", "/plugins/x", "/secrets/x", "/services/x/logs",
		"/session", "/session/x", "/swarm/join", "/system/df", "/tasks/x", "/volumes/x", "/unknown",
		"/libpod/_ping", "/libpod/version", "/libpod/events", "/libpod/info", "/libpod/containers/json",
		"/libpod/containers/x/start", "/libpod/containers/x/stop", "/libpod/containers/x/restart",
		"/libpod/containers/x/kill", "/libpod/containers/x/pause", "/libpod/containers/x/unpause",
		"/libpod/containers/x/exec", "/libpod/containers/x/logs", "/libpod/containers/x/healthcheck",
		"/libpod/pods/x/start", "/libpod/pods/x/stop", "/libpod/pods/x/restart", "/libpod/pods/x/pause",
		"/libpod/pods/x/unpause", "/libpod/pods/x/top", "/libpod/exec/x/start", "/libpod/generate/x",
		"/libpod/images/x", "/libpod/manifests/x", "/libpod/networks/x", "/libpod/play/kube",
		"/libpod/secrets/x", "/libpod/system/df", "/libpod/volumes/x",
	}
	var decisions []string
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete} {
		for _, path := range paths {
			action, _, reason := filter.Evaluate(compiled, &http.Request{Method: method, URL: &url.URL{Path: path}})
			decisions = append(decisions, method+" "+path+" "+string(action)+" "+reason)
		}
	}
	return decisions
}

// assertFromEnvEquivalent converts env and requires the file, loaded in a clean
// environment, to match what env loads to.
func assertFromEnvEquivalent(t *testing.T, env map[string]string) {
	t.Helper()
	setFromEnv(t, env)
	stdout, stderr, err := runFromEnv(t)
	if err != nil {
		// Only a set with nothing to convert, or one startup refuses for a
		// reason no acknowledgment fixes, may fail.
		envCfg, envErr := loadLikeStartup(t, "")
		if stdout != "" {
			t.Fatalf("%v: failed with output:\n%s", env, stdout)
		}
		if envErr == nil && envCfg.HasCompatGeneratedRules() {
			t.Fatalf("%v: from-env failed but startup accepts it: %v", env, err)
		}
		return
	}
	if second, _, _ := runFromEnv(t); second != stdout {
		t.Fatalf("%v: output is not deterministic", env)
	}

	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(path, []byte(stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	setFromEnv(t, nil)
	fileCfg, fileErr := loadLikeStartup(t, path)
	if fileErr != nil {
		t.Fatalf("%v: generated file does not validate: %v\n%s", env, fileErr, stdout)
	}
	if keys, err := config.UnknownKeysBytes([]byte(stdout)); err != nil || len(keys) > 0 {
		t.Fatalf("%v: unknown keys %v, %v", env, keys, err)
	}

	// The variables alone, then with the acknowledgments the file added, which
	// an operator running on the variables has to set the same way.
	setFromEnv(t, env)
	_, bareErr := loadLikeStartup(t, "")
	added := 0
	for key, name := range map[string]string{
		"insecure_allow_body_blind_writes": "SOCKGUARD_INSECURE_ALLOW_BODY_BLIND_WRITES",
		"insecure_allow_read_exfiltration": "SOCKGUARD_INSECURE_ALLOW_READ_EXFILTRATION",
	} {
		if strings.Contains(stdout, key+": true") {
			added++
			t.Setenv(name, "true")
			if !strings.Contains(stderr, "Added "+key) {
				t.Fatalf("%v: stderr does not report %s:\n%s", env, key, stderr)
			}
		}
	}
	if (bareErr == nil) != (added == 0) {
		t.Fatalf("%v: variables alone validate = %v, but the file adds %d acknowledgments", env, bareErr, added)
	}
	envCfg, envErr := loadLikeStartup(t, "")
	if envErr != nil {
		t.Fatalf("%v: variables do not validate: %v", env, envErr)
	}

	a, b := reflect.ValueOf(*envCfg), reflect.ValueOf(*fileCfg)
	for i := 0; i < a.NumField(); i++ {
		field := a.Type().Field(i)
		if field.IsExported() && !reflect.DeepEqual(a.Field(i).Interface(), b.Field(i).Interface()) {
			t.Fatalf("%v: %s differs\nvariables: %+v\nfile:      %+v\n%s", env, field.Name, a.Field(i), b.Field(i), stdout)
		}
	}
	if got, want := fromEnvDecisions(t, fileCfg), fromEnvDecisions(t, envCfg); !reflect.DeepEqual(got, want) {
		t.Fatalf("%v: request decisions differ", env)
	}
}

func TestPolicyFromEnvEquivalence(t *testing.T) {
	for _, name := range append(config.CompatVariableNames(), fromEnvAliasNames...) {
		for _, value := range []string{"1", "0", "maybe"} {
			switch name {
			case "SOCKET_PATH":
				value = "/run/" + value + ".sock"
			case "LOG_LEVEL":
				value = map[string]string{"1": "warning", "0": "debug", "maybe": "info"}[value]
			}
			t.Run(name+"="+value, func(t *testing.T) {
				assertFromEnvEquivalent(t, map[string]string{name: value})
				assertFromEnvEquivalent(t, map[string]string{name: value, "POST": "1"})
			})
		}
	}

	everything := map[string]string{}
	linuxEverything := map[string]string{}
	for _, name := range config.CompatVariableNames() {
		linuxEverything[name] = "1"
		if !strings.HasPrefix(name, "LIBPOD_") && name != "ALLOW_ARCHIVE" && name != "ALLOW_CHANGES" &&
			name != "ALLOW_EXPORT" && name != "ALLOW_LOGS" && name != "ALLOW_TOP" {
			everything[name] = "1"
		}
	}
	combos := map[string]map[string]string{
		"readme": {"CONTAINERS": "1", "IMAGES": "0", "SERVICES": "1", "EVENTS": "1", "POST": "0",
			"ALLOW_START": "1", "ALLOW_STOP": "1", "ALLOW_RESTARTS": "1",
			"SOCKET_PATH": "/var/run/docker.sock", "LOG_LEVEL": "warning"},
		"migration":              {"CONTAINERS": "1", "POST": "0"},
		"tecnativa everything":   everything,
		"linuxserver everything": linuxEverything,
		"grpc and session":       {"CONTAINERS": "1", "POST": "1", "GRPC": "1", "SESSION": "1"},
		"allow delete":           {"ALLOW_DELETE": "1", "CONTAINERS": "1"},
		"linuxserver guards":     {"CONTAINERS": "1", "ALLOW_LOGS": "0", "ALLOW_START": "1"},
		"linuxserver lifted":     {"CONTAINERS": "1", "ALLOW_LOGS": "1", "ALLOW_PAUSE": "1", "EXEC": "1", "POST": "1"},
		"linuxserver libpod":     {"LIBPOD_CONTAINERS": "1", "LIBPOD_ALLOW_POD_START": "1", "POST": "1"},
		"defaults switched off":  {"PING": "0", "VERSION": "0", "EVENTS": "0"},
		"unmapped beside mapped": {"CONTAINERS": "1", "TIMEOUT_CLIENT": "10", "DISABLE_IPV6": "1"},
	}
	for name, env := range combos {
		t.Run(name, func(t *testing.T) { assertFromEnvEquivalent(t, env) })
	}
}

func FuzzPolicyFromEnv(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 0, 1, 1, 0, 1})
	f.Add(bytes.Repeat([]byte{1}, len(config.CompatVariableNames())))
	f.Add(bytes.Repeat([]byte{2, 1, 3, 0}, len(config.CompatVariableNames())/4))
	f.Fuzz(func(t *testing.T, choices []byte) {
		env := map[string]string{}
		for i, name := range config.CompatVariableNames() {
			if i < len(choices) {
				if v := choices[i] % 4; v != 0 {
					env[name] = []string{"1", "0", "maybe"}[v-1]
				}
			}
		}
		assertFromEnvEquivalent(t, env)
	})
}

func TestPolicyFromEnvNothingToConvert(t *testing.T) {
	for _, env := range []map[string]string{
		nil,
		{"TIMEOUT_CLIENT": "10"},
		{"LOG_LEVEL": "info"},
		{"SOCKGUARD_LOG_LEVEL": "debug", "LOG_LEVEL": "warning"},
	} {
		setFromEnv(t, env)
		stdout, _, err := runFromEnv(t)
		if err == nil || stdout != "" || !strings.Contains(err.Error(), "--env-file old.env") {
			t.Fatalf("%v: stdout %q, err %v", env, stdout, err)
		}
	}
}

func TestPolicyFromEnvDoesNotPrintValues(t *testing.T) {
	setFromEnv(t, map[string]string{
		"CONTAINERS":                "hunter2-bool",
		"TIMEOUT_CLIENT":            "hunter2-timeout",
		"SOCKGUARD_UPSTREAM_SOCKET": "hunter2-sockguard",
		"REGISTRY_PASSWORD":         "hunter2-other",
	})
	stdout, stderr, err := runFromEnv(t)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout+stderr, "hunter2") {
		t.Fatalf("output carries a value:\n%s\n%s", stdout, stderr)
	}
	for _, want := range []string{"var=CONTAINERS", "var=TIMEOUT_CLIENT", "use_instead=", "SOCKGUARD_UPSTREAM_SOCKET"} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("stderr missing %q:\n%s", want, stderr)
		}
	}
}

func TestPolicyFromEnvInvalidLogLevelPrintsNothing(t *testing.T) {
	setFromEnv(t, map[string]string{"CONTAINERS": "0", "LOG_LEVEL": "loud"})
	stdout, _, err := runFromEnv(t)
	if err == nil || stdout != "" {
		t.Fatalf("stdout %q, err %v", stdout, err)
	}
}

func TestPolicyFromEnvOutput(t *testing.T) {
	setFromEnv(t, map[string]string{"CONTAINERS": "1", "POST": "1", "ALLOW_DELETE": "1", "GRPC": "1"})
	stdout, _, err := runFromEnv(t)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# Flavor: Tecnativa\n",
		"# Read from: CONTAINERS, GRPC, POST, ALLOW_DELETE\n",
		"request_body:\n  container_remove:\n    allow_force: true # ",
		"insecure_accept_opaque_buildkit_tunnels: true # ",
		"insecure_allow_read_exfiltration: true # ",
		"  - match: { method: \"DELETE\", path: \"/containers/**\" }\n    action: allow\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q:\n%s", want, stdout)
		}
	}
}
