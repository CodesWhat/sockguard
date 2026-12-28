package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// resetFlags puts every flag an earlier run set back to its default, since the
// commands and their flags are package state.
func resetFlags(t *testing.T) {
	t.Helper()
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		for _, set := range []*pflag.FlagSet{cmd.Flags(), cmd.PersistentFlags()} {
			set.VisitAll(func(f *pflag.Flag) {
				if !f.Changed || strings.HasSuffix(f.Value.Type(), "Slice") || strings.HasSuffix(f.Value.Type(), "Array") {
					return
				}
				if err := f.Value.Set(f.DefValue); err != nil {
					t.Fatalf("reset --%s: %v", f.Name, err)
				}
				f.Changed = false
			})
		}
		for _, child := range cmd.Commands() {
			walk(child)
		}
	}
	walk(rootCmd)
}

// runCLI runs a command line with defaultPath standing in for the default
// config file.
func runCLI(t *testing.T, defaultPath string, args ...string) (string, string, error) {
	t.Helper()
	resetFlags(t)
	oldCfgFile := cfgFile
	cfgFile = defaultPath
	var stdout, stderr bytes.Buffer
	rootCmd.SetOut(&stdout)
	rootCmd.SetErr(&stderr)
	rootCmd.SetArgs(args)
	defer func() {
		resetFlags(t)
		cfgFile = oldCfgFile
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	}()
	err := Execute()
	return stdout.String(), stderr.String(), err
}

// noDaemonEnv keeps verify away from any real socket or listener.
func noDaemonEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("SOCKGUARD_UPSTREAM_SOCKET", filepath.Join(dir, "docker.sock"))
	t.Setenv("SOCKGUARD_LISTEN_SOCKET", filepath.Join(dir, "proxy.sock"))
}

func TestMissingDefaultConfigIsNamed(t *testing.T) {
	noDaemonEnv(t)
	missing := filepath.Join(t.TempDir(), "sockguard.yaml")
	want := missing + " not found, using built-in defaults"
	match := []string{"match", "-X", "GET", "--path", "/_ping"}

	tests := []struct {
		name string
		args []string
		// json is set when stdout is a document with config_not_found.
		json    bool
		where   string
		wantErr bool
	}{
		{name: "validate", args: []string{"validate"}, where: "stdout"},
		{name: "verify", args: []string{"verify"}, where: "stdout", wantErr: true},
		{name: "verify json", args: []string{"verify", "--json"}, json: true, where: "stdout", wantErr: true},
		{name: "match", args: match, where: "stdout"},
		{name: "match json", args: append(match, "-o", "json"), json: true},
		{name: "report", args: []string{"report"}, where: "stderr"},
		{name: "report markdown", args: []string{"report", "-o", "markdown"}, where: "stderr"},
		{name: "report json", args: []string{"report", "-o", "json"}, json: true, where: "stderr"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, err := runCLI(t, missing, tt.args...)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, want error %v\n%s", err, tt.wantErr, stderr)
			}
			if got := map[string]string{"stdout": stdout, "stderr": stderr}[tt.where]; tt.where != "" && !strings.Contains(got, want) {
				t.Errorf("%s = %q, want %q", tt.where, got, want)
			}
			if strings.Contains(stdout, missing+" loaded") {
				t.Errorf("stdout says the file loaded:\n%s", stdout)
			}
			if tt.json {
				var doc struct {
					ConfigNotFound bool `json:"config_not_found"`
				}
				if err := json.Unmarshal([]byte(stdout), &doc); err != nil || !doc.ConfigNotFound {
					t.Errorf("config_not_found = %v (%v)\n%s", doc.ConfigNotFound, err, stdout)
				}
			}
		})
	}
}

func TestConfigThatExistsIsNotReportedMissing(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := runCLI(t, empty, "match", "-X", "GET", "--path", "/_ping", "-o", "json")
	if err != nil || !strings.Contains(stdout, `"config_not_found":false`) {
		t.Fatalf("error = %v, stdout = %q, stderr = %q", err, stdout, stderr)
	}
}

func TestMissingExplicitOrUnreadableConfigFails(t *testing.T) {
	noDaemonEnv(t)
	missing := filepath.Join(t.TempDir(), "sockguard.yaml")
	// A directory exists and can't be read as a file, even by root.
	unreadable := t.TempDir()
	commands := [][]string{
		{"validate"},
		{"verify"},
		{"report"},
		{"match", "-X", "GET", "--path", "/_ping"},
		{"serve"},
	}
	for _, command := range commands {
		for name, run := range map[string]struct {
			defaultPath string
			args        []string
		}{
			"explicit missing":   {defaultPath: missing, args: append([]string{"-c", missing}, command...)},
			"unreadable default": {defaultPath: unreadable, args: command},
		} {
			t.Run(command[0]+" "+name, func(t *testing.T) {
				stdout, stderr, err := runCLI(t, run.defaultPath, run.args...)
				if err == nil {
					t.Fatalf("error = nil\n%s%s", stdout, stderr)
				}
				if strings.Contains(stdout+stderr, "using built-in defaults") {
					t.Errorf("fell back to defaults:\n%s%s", stdout, stderr)
				}
			})
		}
	}
}

func TestStrayArgumentsAreRefused(t *testing.T) {
	const hint = "pass -c "
	tests := []struct {
		name    string
		args    []string
		arg     string
		command string
		suggest bool
	}{
		{name: "serve path", args: []string{"serve", "/etc/x.conf"}, arg: "/etc/x.conf", command: "sockguard serve", suggest: true},
		{name: "serve yaml", args: []string{"serve", "policy.yaml"}, arg: "policy.yaml", command: "sockguard serve", suggest: true},
		{name: "serve word", args: []string{"serve", "bogus"}, arg: "bogus", command: "sockguard serve"},
		{name: "verify yaml", args: []string{"verify", "policy.yml"}, arg: "policy.yml", command: "sockguard verify", suggest: true},
		{name: "verify word", args: []string{"verify", "extra"}, arg: "extra", command: "sockguard verify"},
		{name: "root after --", args: []string{"--", "policy.yaml"}, arg: "policy.yaml", command: "sockguard", suggest: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// An unreadable default config stops a command that ignored the
			// argument before it could start anything.
			stdout, stderr, err := runCLI(t, t.TempDir(), tt.args...)
			want := `unexpected argument "` + tt.arg + `": ` + tt.command + " takes no arguments"
			if err == nil || !strings.HasPrefix(err.Error(), want) {
				t.Fatalf("error = %v, want %q", err, want)
			}
			if got := strings.Contains(err.Error(), hint+tt.arg); got != tt.suggest {
				t.Errorf("error = %q, want -c suggestion %v", err, tt.suggest)
			}
			wantStderr := "Error: " + err.Error() + "\nRun '" + tt.command + " --help' for usage.\n"
			if stdout != "" || stderr != wantStderr {
				t.Errorf("stdout = %q, stderr = %q, want %q", stdout, stderr, wantStderr)
			}
		})
	}
}

func TestUsageTextAndHelpHint(t *testing.T) {
	noDaemonEnv(t)
	missing := filepath.Join(t.TempDir(), "sockguard.yaml")
	tests := []struct {
		name string
		args []string
		// command is what the hint names, or "" for a runtime error.
		command string
	}{
		{name: "unknown flag", args: []string{"validate", "--nope"}, command: "sockguard validate"},
		{name: "unknown root flag", args: []string{"--nope"}, command: "sockguard"},
		{name: "bad flag value", args: []string{"validate", "--strict=maybe"}, command: "sockguard validate"},
		{name: "missing required flag", args: []string{"match"}, command: "sockguard match"},
		{name: "missing argument", args: []string{"approvals", "show"}, command: "sockguard approvals show"},
		{name: "extra argument", args: []string{"version", "extra"}, command: "sockguard version"},
		{name: "unknown subcommand", args: []string{"policy", "bogus"}, command: "sockguard policy"},
		{name: "bad output format", args: []string{"report", "-o", "xml"}, command: "sockguard report"},
		{name: "bad match path", args: []string{"match", "-X", "GET", "--path", "x"}, command: "sockguard match"},
		{name: "bad credential flag", args: []string{"credential", "new", "--nope"}, command: "sockguard credential new"},
		{name: "credential without expiry", args: []string{"credential", "new", "--profile", "a"}, command: "sockguard credential new"},
		{name: "missing config", args: []string{"-c", missing, "validate"}},
		{name: "runtime match", args: []string{"-c", missing, "match", "-X", "GET", "--path", "/_ping"}},
		{name: "runtime report", args: []string{"-c", missing, "report"}},
		{name: "runtime serve", args: []string{"serve"}},
		{name: "runtime bare", args: nil},
		{name: "runtime tls", args: []string{"tls", "bootstrap", "--dir", "/dev/null/x", "--server-name", "a"}},
		{name: "runtime suggest", args: []string{"policy", "suggest", "--from", missing}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, stderr, err := runCLI(t, missing, tt.args...)
			if err == nil {
				t.Fatalf("error = nil, stderr = %q", stderr)
			}
			if strings.Contains(stderr, "Usage:") || strings.Contains(stderr, "Flags:") {
				t.Errorf("stderr has the usage text:\n%s", stderr)
			}
			if got := strings.Count(stderr, "Error: "+err.Error()+"\n"); got != 1 {
				t.Errorf("error printed %d times:\n%s", got, stderr)
			}
			hint := "Run '" + tt.command + " --help' for usage.\n"
			switch {
			case tt.command == "" && strings.Contains(stderr, "for usage"):
				t.Errorf("runtime error carries the help hint:\n%s", stderr)
			case tt.command != "" && stderr != "Error: "+err.Error()+"\n"+hint:
				t.Errorf("stderr = %q, want the error and %q", stderr, hint)
			}
		})
	}
}

func TestWrappedPrefixesAreNotDoubled(t *testing.T) {
	validation := &config.ValidationError{Errors: []string{"bad"}}
	sentinel := errors.New("upstream flavor: ambiguous engine")
	tests := []struct {
		prefix string
		err    error
		want   string
	}{
		{"config validation", validation, validation.Error()},
		{"config validation", errors.New("boom"), "config validation: boom"},
		{"upstream flavor", sentinel, sentinel.Error()},
		{"upstream flavor", fs.ErrNotExist, "upstream flavor: " + fs.ErrNotExist.Error()},
	}
	for _, tt := range tests {
		got := wrapOnce(tt.prefix, tt.err)
		if got.Error() != tt.want || !errors.Is(got, tt.err) {
			t.Errorf("wrapOnce(%q, %v) = %q, want %q wrapping it", tt.prefix, tt.err, got, tt.want)
		}
	}

	bad := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(bad, []byte("log:\n  level: loud\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"serve"},
		{"verify"},
		{"report"},
		{"match", "-X", "GET", "--path", "/_ping"},
	} {
		stdout, stderr, err := runCLI(t, bad, args...)
		if err == nil {
			t.Fatalf("%v: error = nil", args)
		}
		all := stdout + stderr
		if !strings.Contains(all, "config validation failed") || strings.Contains(all, "config validation: config validation") {
			t.Errorf("%v:\n%s", args, all)
		}
	}
}

func TestMissingUpstreamSocketSaysWhatToDo(t *testing.T) {
	// Short, because a unix socket path over the limit fails another way.
	dir, mkErr := os.MkdirTemp("/tmp", "sg")
	if mkErr != nil {
		t.Fatal(mkErr)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "docker.sock")
	err := newServeDeps().verifyUpstreamReachable(socket, newDiscardLogger())
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("error = %v, want it to wrap os.ErrNotExist", err)
	}
	want := "upstream socket not found (" + socket + "). Mount the Docker socket there, or set --upstream-socket (or upstream.socket)"
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err, want)
	}

	t.Setenv("SOCKGUARD_UPSTREAM_SOCKET", socket)
	t.Setenv("SOCKGUARD_LISTEN_SOCKET", socket+".proxy")
	stdout, _, _ := runCLI(t, filepath.Join(t.TempDir(), "absent.yaml"), "verify", "--json")
	var report verifyReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("%q: %v", stdout, err)
	}
	for _, check := range report.Checks {
		if check.Name == verifyCheckNameUpstream && check.Detail != want {
			t.Errorf("verify upstream detail = %q, want %q", check.Detail, want)
		}
	}
}

func TestPolicySuggestWarnsOnAForeignFile(t *testing.T) {
	const warning = "doesn't look like a sockguard JSON log"
	tests := []struct {
		name    string
		input   string
		skipped string
		warns   bool
	}{
		{name: "not json and foreign json", input: "not json\n{\"a\":1}\n", skipped: "2 skipped", warns: true},
		{name: "text log", input: "time=x level=WARN msg=request_would_deny\n", skipped: "1 skipped", warns: true},
		{name: "empty", input: "", skipped: "0 skipped", warns: true},
		{name: "foreign JSON message", input: "{\"msg\":\"database started\"}\n", skipped: "1 skipped", warns: true},
		{name: "foreign and access records", input: "{\"msg\":\"database started\"}\n{\"msg\":\"request\",\"method\":\"GET\",\"path\":\"/_ping\"}\n", skipped: "1 skipped"},
		{name: "audit record", input: "{\"method\":\"DELETE\",\"normalized_path\":\"/containers/abc\",\"decision\":\"deny\"}\n", skipped: "0 skipped"},
		{name: "lifecycle record", input: "{\"msg\":\"sockguard started\"}\n", skipped: "0 skipped"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "access.log")
			if err := os.WriteFile(path, []byte(tt.input), 0o600); err != nil {
				t.Fatal(err)
			}
			stdout, stderr, err := runCLI(t, "", "policy", "suggest", "--from", path)
			if err != nil {
				t.Fatalf("error = %v", err)
			}
			if !strings.Contains(stdout, "rules: []") || strings.Contains(stdout, warning) {
				t.Errorf("stdout = %q", stdout)
			}
			if !strings.Contains(stderr, tt.skipped) || strings.Contains(stderr, warning) != tt.warns {
				t.Errorf("stderr = %q, want %q and warning %v", stderr, tt.skipped, tt.warns)
			}
		})
	}
}

func TestHealthcheckNotCheckedPrefix(t *testing.T) {
	t.Setenv("SOCKGUARD_LOG_LEVEL", "info")
	broken := writeHealthcheckFile(t, "broken.yaml", "rules: [\n")
	root := writeProcRoot(t, "/sockguard", "serve", "-c", broken)
	stdout, stderr, err := runHealthcheckCLI(t, root)
	if err != nil || stderr != "" || !strings.HasPrefix(stdout, "not checked: ") {
		t.Fatalf("error = %v, stdout = %q, stderr = %q", err, stdout, stderr)
	}
}

// serveAndStop starts serve on stubbed listeners, stops it at once and returns
// what it wrote to stderr. The configured logger writes there too.
func serveAndStop(t *testing.T, defaultPath string, terminal bool) string {
	t.Helper()
	unsetEnvForTest(t, "DOCKER_HOST")
	oldCfgFile := cfgFile
	cfgFile = defaultPath
	t.Cleanup(func() { cfgFile = oldCfgFile })

	var stderr syncLogBuffer
	deps := newServeTestDeps()
	deps.isTerminal = func(io.Writer) bool { return terminal }
	deps.loadConfigData = config.LoadWithData
	deps.newLogger = func(string, string, string) (*slog.Logger, io.Closer, error) {
		return slog.New(slog.NewJSONHandler(&stderr, nil)), nil, nil
	}
	deps.validateRules = func(*config.Config) ([]*filter.CompiledRule, error) { return stubCompiledRules(), nil }
	deps.dialUpstream = func(string, string, time.Duration) (net.Conn, error) { return &serveTestConn{}, nil }
	deps.createServeListener = func(*config.Config) (net.Listener, error) { return &serveTestListener{}, nil }
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	deps.startServing = func(*http.Server, net.Listener, chan<- error) { <-block }
	deps.notifySignals = func(c chan<- os.Signal, _ ...os.Signal) { go func() { c <- syscall.SIGTERM }() }
	deps.shutdownServer = func(*http.Server, context.Context) error { return nil }
	deps.removePath = func(string) error { return nil }

	cmd := newServeCommand()
	cmd.SetErr(&stderr)
	if err := runServeWithDeps(cmd, nil, deps); err != nil {
		t.Fatalf("runServeWithDeps() error = %v\n%s", err, stderr.String())
	}
	return stderr.String()
}

func TestServeStderrIsAllJSONWhenNotATerminal(t *testing.T) {
	t.Setenv("SOCKGUARD_LISTEN_SOCKT", "/run/typo.sock")
	missing := filepath.Join(t.TempDir(), "sockguard.yaml")
	stderr := serveAndStop(t, missing, false)

	records := map[string]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(stderr), "\n") {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("stderr line is not JSON: %q\n%s", line, stderr)
		}
		records[record["msg"].(string)] = record
	}
	if got := records["config file not found, using built-in defaults"]; got == nil || got["config"] != missing {
		t.Errorf("no record naming the missing config:\n%s", stderr)
	}
	started := records["sockguard started"]
	for _, field := range []string{"version", "commit", "listeners", "upstream", "rules", "log_level", "log_format", "access_log"} {
		if _, ok := started[field]; !ok {
			t.Errorf("sockguard started lacks %q: %v", field, started)
		}
	}
}

func TestServeBannerOnlyOnATerminal(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "sockguard.yaml")
	for _, terminal := range []bool{true, false} {
		if got := strings.Contains(serveAndStop(t, missing, terminal), "▓"); got != terminal {
			t.Errorf("terminal %v: banner printed = %v", terminal, got)
		}
	}
}

func TestServeTextFormatKeepsTextStartupWarnings(t *testing.T) {
	t.Setenv("SOCKGUARD_LOG_FORMAT", "text")
	t.Setenv("SOCKGUARD_LISTEN_SOCKT", "/run/typo.sock")
	stderr := serveAndStop(t, filepath.Join(t.TempDir(), "sockguard.yaml"), false)
	if !strings.Contains(stderr, "var=SOCKGUARD_LISTEN_SOCKT") {
		t.Errorf("want a text warning:\n%s", stderr)
	}
}

func TestSignedServeStaysOnTextUntilVerified(t *testing.T) {
	t.Setenv("SOCKGUARD_LISTEN_SOCKT", "/run/typo.sock")
	stderr, _ := signedServeFixture(t, errors.New("bad signature"), "")
	if !strings.Contains(stderr, "var=SOCKGUARD_LISTEN_SOCKT") {
		t.Errorf("want a text warning before verification:\n%s", stderr)
	}
}
