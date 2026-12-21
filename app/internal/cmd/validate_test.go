package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// clearSockguardEnv removes every SOCKGUARD_* variable from the process
// environment for the duration of the test. runValidate warns about the ones
// that bind to no config key, so a test asserting clean stderr needs a clean
// environment to assert it in: the podman integration job runs this package
// with SOCKGUARD_TEST_PODMAN_SOCKET exported, which is exactly such a
// variable. config.Load reads the same overlay, so this also stops a stray
// SOCKGUARD_LISTEN_ADDRESS on a developer's machine from rewriting the
// report these tests read.
func clearSockguardEnv(t *testing.T) {
	t.Helper()
	for _, entry := range os.Environ() {
		name, value, ok := strings.Cut(entry, "=")
		if !ok || !strings.HasPrefix(name, "SOCKGUARD_") {
			continue
		}
		if err := os.Unsetenv(name); err != nil {
			t.Fatalf("Unsetenv(%q): %v", name, err)
		}
		t.Cleanup(func() {
			if err := os.Setenv(name, value); err != nil {
				t.Errorf("restore %s: %v", name, err)
			}
		})
	}
}

func TestExecuteValidateRejectsPositionalConfigPath(t *testing.T) {
	const path = "candidate.yaml"
	stdout, _, err := executeRootCommand(t, "validate", path)
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("Execute() error = %v, want an error identifying the positional path %q", err, path)
	}
	if strings.Contains(stdout, "validation passed") {
		t.Errorf("unexpected validation success for a positional path:\n%s", stdout)
	}
}

func TestRunValidateOutputSuccess(t *testing.T) {
	clearSockguardEnv(t)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sockguard.yaml")
	yaml := `
listen:
  socket: /tmp/sockguard.sock
upstream:
  socket: /var/run/docker.sock
log:
  level: info
  format: json
  output: stderr
rules:
  - match: { method: GET, path: "/_ping" }
    action: allow
  - match: { method: "*", path: "/**" }
    action: deny
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	oldCfgFile := cfgFile
	cfgFile = cfgPath
	t.Cleanup(func() { cfgFile = oldCfgFile })

	var out bytes.Buffer
	var errOut bytes.Buffer
	command := &cobra.Command{Use: "validate"}
	command.SetOut(&out)
	command.SetErr(&errOut)

	if err := runValidate(command, nil); err != nil {
		t.Fatalf("runValidate() error = %v", err)
	}

	stdout := out.String()
	if !strings.Contains(stdout, "Config  ") || !strings.Contains(stdout, cfgPath) {
		t.Fatalf("expected config path in output, got:\n%s", stdout)
	}
	if !strings.Contains(stdout, "Rules (2)") {
		t.Fatalf("expected rules section in output, got:\n%s", stdout)
	}
	if !strings.Contains(stdout, "validation passed") {
		t.Fatalf("expected validation success in output, got:\n%s", stdout)
	}
	if errOut.Len() != 0 {
		t.Fatalf("expected no stderr output, got:\n%s", errOut.String())
	}
}

func TestRunValidateOutputFailure(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sockguard.yaml")
	// globToRegex escapes all special chars, so no glob pattern produces an invalid
	// regex. Use an invalid action value instead to trigger a validation failure.
	yaml := `
upstream:
  socket: /var/run/docker.sock
log:
  level: info
  format: json
  output: stderr
rules:
  - match: { method: GET, path: "/_ping" }
    action: nope
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	oldCfgFile := cfgFile
	cfgFile = cfgPath
	t.Cleanup(func() { cfgFile = oldCfgFile })

	var out bytes.Buffer
	var errOut bytes.Buffer
	command := &cobra.Command{Use: "validate"}
	command.SetOut(&out)
	command.SetErr(&errOut)

	err := runValidate(command, nil)
	if err == nil {
		t.Fatal("expected runValidate() to fail for invalid rule action")
	}

	stderr := errOut.String()
	if !strings.Contains(stderr, "validation failed") {
		t.Fatalf("expected validation failure banner, got:\n%s", stderr)
	}
	if !strings.Contains(stderr, "rule 1:") {
		t.Fatalf("expected rule failure details, got:\n%s", stderr)
	}
	if out.Len() != 0 {
		t.Fatalf("expected no stdout output on failure, got:\n%s", out.String())
	}
}

func TestRunValidateLoadError(t *testing.T) {
	oldCfgFile := cfgFile
	cfgFile = t.TempDir()
	t.Cleanup(func() { cfgFile = oldCfgFile })

	command := &cobra.Command{Use: "validate"}
	err := runValidate(command, nil)
	if err == nil {
		t.Fatal("expected runValidate() to fail when config cannot be read")
	}
	if !strings.Contains(err.Error(), "config load:") {
		t.Fatalf("expected config load error, got: %v", err)
	}
}

func TestRunValidateRejectsMissingExplicitConfig(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.yaml")

	oldCfgFile := cfgFile
	cfgFile = missing
	t.Cleanup(func() { cfgFile = oldCfgFile })

	var out bytes.Buffer
	var errOut bytes.Buffer
	command := &cobra.Command{Use: "validate"}
	command.Flags().String("config", "", "")
	if err := command.Flags().Set("config", missing); err != nil {
		t.Fatalf("set config flag: %v", err)
	}
	command.SetOut(&out)
	command.SetErr(&errOut)

	err := runValidate(command, nil)
	if err == nil {
		t.Fatal("expected runValidate() to fail when explicit config file is missing")
	}
	if !strings.Contains(err.Error(), "config preflight:") {
		t.Fatalf("expected config preflight error, got: %v", err)
	}
	if strings.Contains(err.Error(), "config load:") {
		t.Fatalf("expected preflight error not to be reported as config load, got: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("expected no stdout output on load failure, got:\n%s", out.String())
	}
	stderr := errOut.String()
	if !strings.Contains(stderr, "validation failed") {
		t.Fatalf("expected validation failure output, got:\n%s", errOut.String())
	}
	if !strings.Contains(stderr, "config preflight:") {
		t.Fatalf("expected preflight error in validation output, got:\n%s", stderr)
	}
	if strings.Contains(stderr, "config load:") {
		t.Fatalf("expected validation output not to report preflight as config load, got:\n%s", stderr)
	}
}

func TestRunValidateRejectsEmptyExplicitConfig(t *testing.T) {
	oldCfgFile := cfgFile
	cfgFile = ""
	t.Cleanup(func() { cfgFile = oldCfgFile })

	var out bytes.Buffer
	var errOut bytes.Buffer
	command := &cobra.Command{Use: "validate"}
	command.Flags().String("config", "", "")
	if err := command.Flags().Set("config", ""); err != nil {
		t.Fatalf("set config flag: %v", err)
	}
	command.SetOut(&out)
	command.SetErr(&errOut)

	err := runValidate(command, nil)
	if err == nil {
		t.Fatal("expected runValidate() to fail when explicit config file is empty")
	}
	if !strings.Contains(err.Error(), "config preflight:") {
		t.Fatalf("expected config preflight error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty config guidance, got: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("expected no stdout output on preflight failure, got:\n%s", out.String())
	}
	stderr := errOut.String()
	if !strings.Contains(stderr, "validation failed") {
		t.Fatalf("expected validation failure output, got:\n%s", errOut.String())
	}
	if !strings.Contains(stderr, "config preflight:") {
		t.Fatalf("expected preflight error in validation output, got:\n%s", stderr)
	}
	if !strings.Contains(stderr, "empty") {
		t.Fatalf("expected empty config guidance in validation output, got:\n%s", stderr)
	}
}

func TestRunValidateLoadsExistingExplicitConfig(t *testing.T) {
	clearSockguardEnv(t)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sockguard.yaml")
	yaml := `
upstream:
  socket: /var/run/docker.sock
log:
  level: info
  format: json
  output: stderr
rules:
  - match: { method: GET, path: "/_ping" }
    action: allow
  - match: { method: "*", path: "/**" }
    action: deny
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	oldCfgFile := cfgFile
	cfgFile = cfgPath
	t.Cleanup(func() { cfgFile = oldCfgFile })

	var out bytes.Buffer
	var errOut bytes.Buffer
	command := &cobra.Command{Use: "validate"}
	command.Flags().String("config", "", "")
	if err := command.Flags().Set("config", cfgPath); err != nil {
		t.Fatalf("set config flag: %v", err)
	}
	command.SetOut(&out)
	command.SetErr(&errOut)

	if err := runValidate(command, nil); err != nil {
		t.Fatalf("runValidate() error = %v", err)
	}
	if !strings.Contains(out.String(), "validation passed") || !strings.Contains(out.String(), cfgPath) {
		t.Fatalf("expected validation success for explicit config, got:\n%s", out.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("expected no stderr output, got:\n%s", errOut.String())
	}
}

func TestRunValidateCompatModeOutput(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sockguard.yaml")
	yaml := `
upstream:
  socket: /var/run/docker.sock
log:
  level: info
  format: json
  output: stderr
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	t.Setenv("CONTAINERS", "1")
	t.Setenv("SOCKGUARD_INSECURE_ALLOW_READ_EXFILTRATION", "true")

	oldCfgFile := cfgFile
	cfgFile = cfgPath
	t.Cleanup(func() { cfgFile = oldCfgFile })

	var out bytes.Buffer
	command := &cobra.Command{Use: "validate"}
	command.SetOut(&out)

	if err := runValidate(command, nil); err != nil {
		t.Fatalf("runValidate() error = %v", err)
	}

	if !strings.Contains(out.String(), "tecnativa compatibility") || !strings.Contains(out.String(), "Mode    ") {
		t.Fatalf("expected compat mode line, got:\n%s", out.String())
	}
}

func TestRunValidatePrintsClientProfiles(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sockguard.yaml")
	yaml := `
listen:
  socket: /tmp/sockguard.sock
upstream:
  socket: /var/run/docker.sock
log:
  level: info
  format: json
  output: stderr
clients:
  default_profile: readonly
  profiles:
    - name: readonly
      rules:
        - match: { method: GET, path: "/_ping" }
          action: allow
        - match: { method: "*", path: "/**" }
          action: deny
rules:
  - match: { method: "*", path: "/**" }
    action: deny
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	oldCfgFile := cfgFile
	cfgFile = cfgPath
	t.Cleanup(func() { cfgFile = oldCfgFile })

	var out bytes.Buffer
	command := &cobra.Command{Use: "validate"}
	command.SetOut(&out)

	if err := runValidate(command, nil); err != nil {
		t.Fatalf("runValidate() error = %v", err)
	}

	stdout := out.String()
	if !strings.Contains(stdout, "Client Profiles (1)") {
		t.Fatalf("expected client profiles section, got:\n%s", stdout)
	}
	if !strings.Contains(stdout, "readonly (default)") {
		t.Fatalf("expected default profile label, got:\n%s", stdout)
	}
}

// validate reads the SOCKGUARD_* overlay the same way serve does, so it owes
// the operator the same warning — on stderr, leaving the report on stdout
// untouched for anything parsing it.
func TestRunValidateWarnsOnUnknownEnvVar(t *testing.T) {
	clearSockguardEnv(t)
	t.Setenv("SOCKGUARD_LISTEN_SOCKT", "/run/typo.sock")

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sockguard.yaml")
	yaml := `
listen:
  socket: /tmp/sockguard.sock
upstream:
  socket: /var/run/docker.sock
rules:
  - match: { method: GET, path: "/_ping" }
    action: allow
  - match: { method: "*", path: "/**" }
    action: deny
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	oldCfgFile := cfgFile
	cfgFile = cfgPath
	t.Cleanup(func() { cfgFile = oldCfgFile })

	var out bytes.Buffer
	var errOut bytes.Buffer
	command := &cobra.Command{Use: "validate"}
	command.SetOut(&out)
	command.SetErr(&errOut)

	if err := runValidate(command, nil); err != nil {
		t.Fatalf("runValidate() error = %v", err)
	}

	stderr := errOut.String()
	if !strings.Contains(stderr, "var=SOCKGUARD_LISTEN_SOCKT") {
		t.Fatalf("validate did not name the unknown variable; stderr: %q", stderr)
	}
	if !strings.Contains(stderr, "did_you_mean=SOCKGUARD_LISTEN_SOCKET") {
		t.Fatalf("validate warning carried no suggestion; stderr: %q", stderr)
	}
	if !strings.Contains(out.String(), "validation passed") {
		t.Fatalf("expected the report on stdout, got:\n%s", out.String())
	}
	if strings.Contains(out.String(), "SOCKGUARD_LISTEN_SOCKT") {
		t.Fatalf("warning leaked into the stdout report:\n%s", out.String())
	}
}
