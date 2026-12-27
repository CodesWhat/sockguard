package cmd

import (
	"bytes"
	"fmt"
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

// loadLikeStartup loads path the way serve does, without the validation that
// follows, which is what costs time.
func loadLikeStartup(t *testing.T, path string) *config.Config {
	t.Helper()
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	config.ApplyCompat(cfg, discardLogger)
	return cfg
}

func startupError(cfg *config.Config) string {
	_, err := validateAndCompileRules(cfg)
	return fmt.Sprint(err)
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
// environment, to match what env loads to. The command validates what it prints,
// and equal configs validate alike, so only deep repeats the startup validation
// on both sides and checks that the output is deterministic.
func assertFromEnvEquivalent(t *testing.T, env map[string]string, deep bool) {
	t.Helper()
	setFromEnv(t, env)
	stdout, stderr, err := runFromEnv(t)
	if err != nil {
		// Only a set with nothing to convert, or one startup refuses for a
		// reason no acknowledgment fixes, may fail.
		if stdout != "" {
			t.Fatalf("%v: failed with output:\n%s", env, stdout)
		}
		t.Setenv("SOCKGUARD_INSECURE_ALLOW_BODY_BLIND_WRITES", "true")
		t.Setenv("SOCKGUARD_INSECURE_ALLOW_READ_EXFILTRATION", "true")
		cfg := loadLikeStartup(t, "")
		defaults, loadErr := config.LoadBytes(nil)
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		// The two variables above always differ from the defaults.
		defaults.InsecureAllowBodyBlindWrites = true
		defaults.InsecureAllowReadExfiltration = true
		convertible := cfg.HasCompatGeneratedRules() || len(differingFields(defaults, cfg)) > 0
		if convertible && startupError(cfg) == "<nil>" {
			t.Fatalf("%v: from-env failed, but startup accepts this with the acknowledgments on: %v", env, err)
		}
		return
	}
	if deep {
		if second, _, _ := runFromEnv(t); second != stdout {
			t.Fatalf("%v: output is not deterministic", env)
		}
	}

	// The printed file against the variables alone.
	bare := loadLikeStartup(t, "")
	file := loadFromEnvFile(t, stdout)
	assertSameFromEnvConfig(t, env, stdout, bare, file)

	// The commented lines, turned on, against the variables with the matching
	// acknowledgments, which an operator running on them has to set.
	uncommented := stdout
	var variables []string
	for _, key := range []string{"insecure_allow_body_blind_writes", "insecure_allow_read_exfiltration"} {
		if strings.Contains(stdout, key+": true") {
			if !strings.Contains(stdout, "\n#"+key+": true\n") {
				t.Fatalf("%v: %s is active:\n%s", env, key, stdout)
			}
			if !strings.Contains(stderr, key+" is off in this file. Sockguard won't start") {
				t.Fatalf("%v: stderr does not report %s:\n%s", env, key, stderr)
			}
			uncommented = uncommentSettings(uncommented, []string{key})
			variables = append(variables, "SOCKGUARD_"+strings.ToUpper(key))
		}
	}
	// Startup refusal: the same text from both, and a refusal exactly when the
	// file leaves something off.
	if deep {
		bareErr, fileErr := startupError(bare), startupError(file)
		if bareErr != fileErr {
			t.Fatalf("%v: file validates as %v, variables as %v\n%s", env, fileErr, bareErr, stdout)
		}
		if (bareErr == "<nil>") != (len(variables) == 0) {
			t.Fatalf("%v: variables alone validate = %v, but the file leaves off %v", env, bareErr, variables)
		}
	}
	if len(variables) == 0 {
		return
	}

	setFromEnv(t, env)
	for _, name := range variables {
		t.Setenv(name, "true")
	}
	acknowledged := loadLikeStartup(t, "")
	on := loadFromEnvFile(t, uncommented)
	assertSameFromEnvConfig(t, env, uncommented, acknowledged, on)
	if deep {
		if envErr, onErr := startupError(acknowledged), startupError(on); envErr != "<nil>" || onErr != "<nil>" {
			t.Fatalf("%v: with the acknowledgments on, variables validate as %v and file as %v", env, envErr, onErr)
		}
	}
}

// loadFromEnvFile loads a generated file in a clean environment.
func loadFromEnvFile(t *testing.T, content string) *config.Config {
	t.Helper()
	if keys, err := config.UnknownKeysBytes([]byte(content)); err != nil || len(keys) > 0 {
		t.Fatalf("unknown keys %v, %v", keys, err)
	}
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	setFromEnv(t, nil)
	return loadLikeStartup(t, path)
}

func assertSameFromEnvConfig(t *testing.T, env map[string]string, content string, envCfg, fileCfg *config.Config) {
	t.Helper()
	if fields := differingFields(envCfg, fileCfg); len(fields) > 0 {
		t.Fatalf("%v: %v differ between the variables and the file\n%s", env, fields, content)
	}
	if got, want := fromEnvDecisions(t, fileCfg), fromEnvDecisions(t, envCfg); !reflect.DeepEqual(got, want) {
		t.Fatalf("%v: request decisions differ", env)
	}
}

// TestPolicyFromEnvEachVariable turns each variable on by itself, and with
// POST=1 for the section variables, the only ones POST changes.
func TestPolicyFromEnvEachVariable(t *testing.T) {
	for _, name := range config.CompatVariableNames() {
		t.Run(name, func(t *testing.T) {
			assertFromEnvEquivalent(t, map[string]string{name: "1"}, false)
			if name != "POST" && !strings.Contains(name, "ALLOW_") {
				assertFromEnvEquivalent(t, map[string]string{name: "1", "POST": "1"}, false)
			}
		})
	}
	assertFromEnvEquivalent(t, map[string]string{"SOCKET_PATH": "/run/old.sock"}, false)
	assertFromEnvEquivalent(t, map[string]string{"LOG_LEVEL": "warning"}, false)
}

func TestPolicyFromEnvSpellings(t *testing.T) {
	for _, name := range []string{"CONTAINERS", "POST", "PING"} {
		for _, value := range []string{"0", "yes", "TRUE", "2", ""} {
			t.Run(name+"="+value, func(t *testing.T) {
				assertFromEnvEquivalent(t, map[string]string{name: value}, false)
			})
		}
	}
}

func TestPolicyFromEnvCombinations(t *testing.T) {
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
		t.Run(name, func(t *testing.T) { assertFromEnvEquivalent(t, env, true) })
	}
}

func FuzzPolicyFromEnv(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 1, 2, 0, 3})
	f.Fuzz(func(t *testing.T, choices []byte) {
		env := map[string]string{}
		for i, name := range config.CompatVariableNames() {
			if i < len(choices) {
				if v := choices[i] % 4; v != 0 {
					env[name] = []string{"1", "0", "maybe"}[v-1]
				}
			}
		}
		assertFromEnvEquivalent(t, env, false)
	})
}

func TestPolicyFromEnvAcknowledgmentAlreadyInEnvironment(t *testing.T) {
	setFromEnv(t, map[string]string{"CONTAINERS": "1", "SOCKGUARD_INSECURE_ALLOW_READ_EXFILTRATION": "true"})
	stdout, stderr, err := runFromEnv(t)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "\n#insecure_allow_read_exfiltration: true\n") {
		t.Fatalf("acknowledgment is not commented out:\n%s", stdout)
	}
	want := "insecure_allow_read_exfiltration is off in this file. SOCKGUARD_INSECURE_ALLOW_READ_EXFILTRATION covers it while it's set."
	if !strings.Contains(stderr, want) {
		t.Fatalf("stderr missing %q:\n%s", want, stderr)
	}
}

func TestPolicyFromEnvNothingToConvert(t *testing.T) {
	for want, env := range map[string]map[string]string{
		"--env-file old.env":                     nil,
		"nothing to convert: LOG_LEVEL set":      {"LOG_LEVEL": "info"},
		"nothing to convert: TIMEOUT_CLIENT set": {"TIMEOUT_CLIENT": "10"},
	} {
		setFromEnv(t, env)
		stdout, _, err := runFromEnv(t)
		if err == nil || stdout != "" || !strings.Contains(err.Error(), want) {
			t.Fatalf("%v: stdout %q, err %v", env, stdout, err)
		}
	}
}

func TestPolicyFromEnvConvertsOverriddenAliases(t *testing.T) {
	setFromEnv(t, map[string]string{
		"LOG_LEVEL": "warning", "SOCKGUARD_LOG_LEVEL": "debug",
		"SOCKET_PATH": "/run/old.sock", "SOCKGUARD_UPSTREAM_SOCKET": "/run/new.sock",
	})
	stdout, stderr, err := runFromEnv(t)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`level: "warn"`, `socket: "/run/old.sock"`} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout missing %q:\n%s", want, stdout)
		}
	}
	for _, want := range []string{
		"SOCKGUARD_LOG_LEVEL still wins over the file while set.",
		"SOCKGUARD_UPSTREAM_SOCKET still wins over the file while set.",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("stderr missing %q:\n%s", want, stderr)
		}
	}
}

func TestPolicyFromEnvRefusesAValueYAMLCannotCarry(t *testing.T) {
	setFromEnv(t, map[string]string{"SOCKET_PATH": "/run/\xff.sock"})
	stdout, _, err := runFromEnv(t)
	if err == nil || stdout != "" || !strings.Contains(err.Error(), "read back") {
		t.Fatalf("stdout %q, err %v", stdout, err)
	}
}

func TestPolicyFromEnvRefusesBuildkitMediationBesideTheTunnelSetting(t *testing.T) {
	const variable = "SOCKGUARD_REQUEST_BODY_BUILDKIT_CONTROL_SOLVE_ALLOWED_EXEC_DIGESTS"
	for _, compat := range []string{"GRPC", "SESSION"} {
		env := map[string]string{compat: "1", variable: "sha256:hunter2"}
		setFromEnv(t, env)
		stdout, stderr, err := runFromEnv(t)
		if err == nil || stdout != "" {
			t.Fatalf("%s: stdout %q, err %v", compat, stdout, err)
		}
		for _, want := range []string{variable + " ", "Unset", "by hand"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("%s: error missing %q: %v", compat, want, err)
			}
		}
		if strings.Contains(stderr+err.Error(), "hunter2") {
			t.Fatalf("%s: output carries a value:\n%s\n%v", compat, stderr, err)
		}
	}
}

func TestPolicyFromEnvKeepsTheTunnelSettingWithoutBuildkitMediation(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"no buildkit variable":  {"GRPC": "1"},
		"buildkit variable off": {"GRPC": "1", "SOCKGUARD_REQUEST_BODY_BUILDKIT_CONTROL_ALLOW_INFO": "false"},
		"mediation, no tunnel":  {"CONTAINERS": "0", "SOCKGUARD_REQUEST_BODY_BUILDKIT_CONTROL_ALLOW_INFO": "true"},
	} {
		setFromEnv(t, env)
		stdout, _, err := runFromEnv(t)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		active := strings.Contains(stdout, "\ninsecure_accept_opaque_buildkit_tunnels: true # ")
		if active != (env["GRPC"] == "1") {
			t.Fatalf("%s: tunnel setting active = %v:\n%s", name, active, stdout)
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
	setFromEnv(t, map[string]string{"CONTAINERS": "0", "LOG_LEVEL": "Hunter2"})
	stdout, stderr, err := runFromEnv(t)
	if err == nil || stdout != "" || strings.Contains(strings.ToLower(stderr+err.Error()), "hunter2") {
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
		"\n#insecure_allow_read_exfiltration: true\n",
		"  - match: { method: \"DELETE\", path: \"/containers/**\" }\n    action: allow\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q:\n%s", want, stdout)
		}
	}
}
