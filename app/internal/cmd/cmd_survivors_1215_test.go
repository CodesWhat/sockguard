package cmd

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp/syntax"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/testcert"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

// approvals.go termSafe, the printable-ASCII, 7-bit and BMP edges: '~' is the
// last printable byte, U+0080 the first non-ASCII rune, and U+FFFF the last
// rune written as \u.
func TestKillTermSafeRangeEdges(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"tilde is the last printable byte", "a~b", "a~b"},
		{"U+0080 is escaped as a rune", "a\u0080b", `a\u0080b`},
		{"U+FFFF is the last four-digit escape", "a\uffffb", "a\\uffffb"},
		{"U+10000 is the first eight-digit escape", "a\U00010000b", `a\U00010000b`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := termSafe(tt.in, false); got != tt.want {
				t.Fatalf("termSafe(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// The timeouts below are operator-visible contracts. A zero or inverted value
// makes the probe or request fail before it can answer.
func TestKillPinnedTimeouts(t *testing.T) {
	for name, tt := range map[string]struct{ got, want time.Duration }{
		"approvalsRequestTimeout":      {approvalsRequestTimeout, 20 * time.Second},
		"cgroupV1RetryMax":             {cgroupV1RetryMax, 30 * time.Second},
		"upstreamReachableTimeout":     {upstreamReachableTimeout, 10 * time.Second},
		"verifyListenerProbeTimeout":   {verifyListenerProbeTimeout, 3 * time.Second},
		"headerCredentialExpiryWindow": {headerCredentialExpiryWarnWindow, 7 * 24 * time.Hour},
	} {
		if tt.got != tt.want {
			t.Errorf("%s = %v, want %v", name, tt.got, tt.want)
		}
	}
}

// approvals.go clientTLS: the server name defaults to the host of the admin
// address, an explicit name wins, an address with no port is refused, and a CA
// file is read into the root pool.
func TestKillApprovalsClientTLSServerNameAndCA(t *testing.T) {
	bundle, err := testcert.WriteMutualTLSBundle(t.TempDir(), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	base := approvalsCLI{tlsCert: bundle.ClientCertFile, tlsKey: bundle.ClientKeyFile}

	t.Run("server name defaults to the address host", func(t *testing.T) {
		cfg, err := base.clientTLS("127.0.0.1:2377")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.ServerName != "127.0.0.1" {
			t.Fatalf("ServerName = %q, want 127.0.0.1", cfg.ServerName)
		}
		if cfg.RootCAs != nil {
			t.Fatal("RootCAs set without --tls-ca")
		}
	})

	t.Run("explicit server name is kept and the address is not parsed", func(t *testing.T) {
		cli := base
		cli.serverName = "admin.example"
		cfg, err := cli.clientTLS("no-port")
		if err != nil {
			t.Fatalf("clientTLS: %v", err)
		}
		if cfg.ServerName != "admin.example" {
			t.Fatalf("ServerName = %q, want admin.example", cfg.ServerName)
		}
	})

	t.Run("address without a port is refused", func(t *testing.T) {
		_, err := base.clientTLS("no-port")
		if err == nil || !strings.Contains(err.Error(), `admin address "no-port"`) {
			t.Fatalf("error = %v, want an admin address error", err)
		}
	})

	t.Run("CA file fills the root pool", func(t *testing.T) {
		cli := base
		cli.tlsCA = bundle.CAFile
		cfg, err := cli.clientTLS("127.0.0.1:2377")
		if err != nil {
			t.Fatalf("clientTLS: %v", err)
		}
		if cfg.RootCAs == nil {
			t.Fatal("RootCAs not set from --tls-ca")
		}
	})

	t.Run("unreadable CA file is refused", func(t *testing.T) {
		cli := base
		cli.tlsCA = filepath.Join(t.TempDir(), "missing-ca.pem")
		_, err := cli.clientTLS("127.0.0.1:2377")
		if err == nil || !strings.Contains(err.Error(), "read --tls-ca") {
			t.Fatalf("error = %v, want a read --tls-ca error", err)
		}
	})
}

// credential.go credentialFile.discard removes a real file and tolerates nil.
func TestKillCredentialFileDiscard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cred")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	(&credentialFile{path: path, f: f}).discard()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("discard left the file behind: stat err = %v", err)
	}
	var none *credentialFile
	none.discard()
}

// credential_warning.go: a credential that expires exactly at the end of the
// warning window is still warned about.
func TestKillHeaderCredentialWarnsAtExactWindowEdge(t *testing.T) {
	now := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	cred := func(expires time.Time) config.ClientHeaderCredentialConfig {
		return config.ClientHeaderCredentialConfig{ID: "edge", SHA256: strings.Repeat("a", 64), Expires: expires.Format(time.RFC3339)}
	}
	for name, tt := range map[string]struct {
		expires time.Time
		warn    bool
	}{
		"exactly at the window":  {now.Add(headerCredentialExpiryWarnWindow), true},
		"one second past window": {now.Add(headerCredentialExpiryWarnWindow + time.Second), false},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{
				{Profile: "ci", Credentials: []config.ClientHeaderCredentialConfig{cred(tt.expires)}},
			}
			var buf bytes.Buffer
			warnIfHeaderCredentialsExpiring(&cfg, slog.New(slog.NewTextHandler(&buf, nil)), now)
			if got := strings.Contains(buf.String(), "expires soon"); got != tt.warn {
				t.Fatalf("expires-soon warning = %v, want %v\n%s", got, tt.warn, buf.String())
			}
		})
	}
}

// policy_suggest.go collectSuggestions orders rules by profile, then path,
// then method.
func TestKillCollectSuggestionsOrdering(t *testing.T) {
	line := func(profile, method, path string) string {
		return `{"msg":"request_would_deny","method":"` + method + `","normalized_path":"` + path +
			`","reason_code":"no_matching_allow_rule","profile":"` + profile + `"}` + "\n"
	}
	in := line("p", "POST", "/a") +
		line("p", "GET", "/b") +
		line("p", "POST", "/c") +
		line("p", "GET", "/c") +
		line("a", "POST", "/z")
	rules, _, err := collectSuggestions(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rules {
		got = append(got, r.profile+" "+r.method+" "+r.path)
	}
	want := []string{"a POST /z", "p POST /a", "p GET /b", "p GET /c", "p POST /c"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("order = %v, want %v", got, want)
	}
}

// policy_suggest.go suggestPathByte accepts both ends of each alphanumeric
// range and nothing just outside them.
func TestKillSuggestPathByteRangeEnds(t *testing.T) {
	for _, c := range []byte("azAZ09") {
		if !suggestPathByte(c) {
			t.Errorf("suggestPathByte(%q) = false, want true", c)
		}
	}
	for _, c := range []byte("`{@[/;") {
		if suggestPathByte(c) {
			t.Errorf("suggestPathByte(%q) = true, want false", c)
		}
	}
	if got, ok := generalizeSuggestPath("/azAZ09"); !ok || got != "/azAZ09" {
		t.Errorf("generalizeSuggestPath = %q, %v, want the path kept", got, ok)
	}
}

// query_deny_warning.go names the 1-based rule position of a deny rule that
// carries match.query or match.body.
func TestKillQueryDenyWarningRulePosition(t *testing.T) {
	cfg := config.Defaults()
	cfg.Rules = []config.RuleConfig{
		{Match: config.MatchConfig{Method: "GET", Path: "/a"}, Action: "allow"},
		{Match: config.MatchConfig{Method: "POST", Path: "/containers/*/kill", Query: map[string][]string{"signal": {"KILL"}}}, Action: "deny"},
	}
	cfg.Rules = append(cfg.Rules, config.RuleConfig{
		Match:  config.MatchConfig{Method: "POST", Path: "/containers/create", Body: map[string][]string{"HostConfig.Privileged": {"true"}}},
		Action: "deny",
	})
	var buf bytes.Buffer
	warnIfQueryDenyRules(&cfg, slog.New(slog.NewTextHandler(&buf, nil)))
	for _, want := range []string{"match.query only", "rule=rules[2]", "match.body only", "rule=rules[3]"} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("warnings do not contain %q:\n%s", want, buf.String())
		}
	}
}

// rule_reachability.go reachabilityInstructionMatches: any-char-but-newline
// accepts everything except a newline.
func TestKillReachabilityAnyNotNL(t *testing.T) {
	inst := &syntax.Inst{Op: syntax.InstRuneAnyNotNL}
	if !reachabilityInstructionMatches(inst, 'x') {
		t.Error("InstRuneAnyNotNL rejected 'x'")
	}
	if reachabilityInstructionMatches(inst, '\n') {
		t.Error("InstRuneAnyNotNL accepted a newline")
	}
	any := &syntax.Inst{Op: syntax.InstRuneAny}
	if !reachabilityInstructionMatches(any, '\n') {
		t.Error("InstRuneAny rejected a newline")
	}
}

type failingCloser struct{ err error }

func (c failingCloser) Close() error { return c.err }

// serve.go runServeWithDeps reports a log output that fails to close on
// stderr, and stays quiet when it closes cleanly.
func TestKillRunServeReportsLogCloseFailure(t *testing.T) {
	for name, tt := range map[string]struct {
		closeErr error
		want     bool
	}{
		"close fails":    {io.ErrClosedPipe, true},
		"close succeeds": {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			deps := newWatchdogExitDeps(shortSocketPath(t, "logclose"))
			baseLoad := deps.loadConfig
			deps.loadConfig = func(path string) (*config.Config, error) {
				cfg, err := baseLoad(path)
				if cfg != nil {
					cfg.Health.Watchdog.Enabled = false
				}
				return cfg, err
			}
			deps.newLogger = func(level, format, output string) (*slog.Logger, io.Closer, error) {
				return newDiscardLogger(), failingCloser{tt.closeErr}, nil
			}
			sigReady := make(chan chan<- os.Signal, 1)
			deps.notifySignals = func(c chan<- os.Signal, _ ...os.Signal) { sigReady <- c }

			var stderr syncLogBuffer
			cmd := newServeCommand()
			cmd.SetErr(&stderr)
			done := make(chan error, 1)
			go func() { done <- runServeWithDeps(cmd, nil, deps) }()

			select {
			case sigCh := <-sigReady:
				sigCh <- syscall.SIGTERM
			case <-time.After(10 * time.Second):
				t.Fatal("serve did not install its signal handler")
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("runServe() = %v, want a clean shutdown", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("serve did not shut down on SIGTERM")
			}
			if got := strings.Contains(stderr.String(), "failed to close log output"); got != tt.want {
				t.Fatalf("close failure reported = %v, want %v\n%s", got, tt.want, stderr.String())
			}
		})
	}
}

// serve.go withUpstreamRequestTimeout hands the mixed-engine flag to the
// deadline layer: a Podman-forced set that may hold a Docker daemon keeps the
// deadline on a compat top stream, which only Podman reads as streaming.
func TestKillUpstreamTimeoutMixedEngines(t *testing.T) {
	cfg := config.Defaults()
	cfg.Upstream.RequestTimeout = "50ms"
	for name, tt := range map[string]struct {
		mixed        bool
		wantDeadline bool
	}{
		"podman only":   {false, false},
		"mixed engines": {true, true},
	} {
		t.Run(name, func(t *testing.T) {
			var gotDeadline bool
			next := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				_, gotDeadline = r.Context().Deadline()
			})
			rt := &serveRuntime{upstreamFlavor: upstreamflavor.Podman, upstreamMixedEngines: tt.mixed}
			withUpstreamRequestTimeout(&cfg, rt, next).ServeHTTP(httptest.NewRecorder(),
				httptest.NewRequest(http.MethodGet, "/containers/abc/top?stream=true", nil))
			if gotDeadline != tt.wantDeadline {
				t.Fatalf("deadline = %v, want %v", gotDeadline, tt.wantDeadline)
			}
		})
	}
}

// serve_reload.go: when the loader returns no bytes and the config file is
// gone, the reload is rejected rather than applying the defaults.
func TestKillReloadRejectsVanishedFileOnPlainLoader(t *testing.T) {
	initial := config.Defaults()
	initial.Clients.AllowedCIDRs = []string{"10.0.0.0/8"}
	f := newReloadCoordinatorFixture(t, &initial)
	if err := os.Remove(f.cfgPath); err != nil {
		t.Fatal(err)
	}
	f.coordinator.reload()
	if got, ok := f.reloadCount("reject_load"); !ok || got != 1 {
		t.Fatalf("reject_load count = %d (found=%v), want 1", got, ok)
	}
	if got := f.coordinator.activeCfg.Clients.AllowedCIDRs; len(got) != 1 || got[0] != "10.0.0.0/8" {
		t.Fatalf("active allowed_cidrs changed: %v", got)
	}
}

// verify.go verifyProbeListener: a listener with neither socket nor address is
// skipped with that reason, not probed.
func TestKillVerifyProbeListenerWithoutEndpoint(t *testing.T) {
	status, detail := verifyProbeListener(context.Background(), newServeDeps(), config.ListenerConfig{Name: "bare"}, "/health")
	if status != verifyStatusSkip || !strings.Contains(detail, "neither socket nor address") {
		t.Fatalf("status=%q detail=%q, want a skip naming the missing endpoint", status, detail)
	}
}
