package config

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/testcert"
)

func TestValidateDefaults(t *testing.T) {
	cfg := Defaults()
	if err := Validate(&cfg); err != nil {
		t.Errorf("Validate(Defaults()) = %v, want nil", err)
	}
}

func TestValidateAcceptsEnabledReadiness(t *testing.T) {
	cfg := Defaults()
	cfg.Health.Readiness.Enabled = true
	if err := Validate(&cfg); err != nil {
		t.Errorf("Validate(readiness enabled) = %v, want nil", err)
	}
}

func TestValidateRejectsBadReadinessConfig(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{
			name:   "path without leading slash",
			mutate: func(c *Config) { c.Health.Readiness.Path = "ready" },
			want:   "health.readiness.path must start with /",
		},
		{
			name:   "non-positive interval",
			mutate: func(c *Config) { c.Health.Readiness.Interval = "0s" },
			want:   "health.readiness.interval must be a positive duration",
		},
		{
			name:   "unparseable timeout",
			mutate: func(c *Config) { c.Health.Readiness.Timeout = "soon" },
			want:   "health.readiness.timeout must be a positive duration",
		},
		{
			name:   "path collides with health.path",
			mutate: func(c *Config) { c.Health.Readiness.Path = c.Health.Path },
			want:   "health.readiness.path must not equal health.path",
		},
		{
			name: "non-positive timeout",
			mutate: func(c *Config) {
				// A valid duration string, but exactly zero — the boundary of
				// "timeout <= 0", distinct from the unparseable-string case above.
				c.Health.Readiness.Timeout = "0s"
			},
			want: "health.readiness.timeout must be a positive duration",
		},
		{
			name: "path collides with metrics.path",
			mutate: func(c *Config) {
				c.Metrics.Enabled = true
				c.Health.Readiness.Path = c.Metrics.Path
			},
			want: "health.readiness.path must not equal metrics.path",
		},
		{
			name: "path collides with admin.path",
			mutate: func(c *Config) {
				c.Admin.Enabled = true
				c.Health.Readiness.Path = c.Admin.Path
			},
			want: "health.readiness.path must not equal admin.path",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.Health.Readiness.Enabled = true
			tc.mutate(&cfg)
			err := Validate(&cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestValidateIgnoresReadinessConfigWhenDisabled(t *testing.T) {
	cfg := Defaults()
	cfg.Health.Readiness.Enabled = false
	cfg.Health.Readiness.Path = "no-slash"
	cfg.Health.Readiness.Interval = "nonsense"
	if err := Validate(&cfg); err != nil {
		t.Errorf("Validate(readiness disabled) = %v, want nil (disabled readiness must not validate)", err)
	}
}

func TestValidateRejectsNonLoopbackPlainTCPWithoutOptIn(t *testing.T) {
	cfg := Defaults()
	cfg.Listen.Address = ":2375"
	cfg.Listen.Socket = ""

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for non-loopback plaintext TCP")
	}
	if !strings.Contains(err.Error(), "listen.tls") {
		t.Fatalf("expected mTLS requirement in error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "insecure_allow_unauthenticated_clients") {
		t.Fatalf("expected second-acknowledgment hint in error, got: %v", err)
	}
}

func TestValidateRejectsNonLoopbackPlainTCPWithOnlyOneOptIn(t *testing.T) {
	// A single insecure flag must not be enough to reach plaintext mode — both
	// acknowledgments are required so one fat-fingered flag cannot expose it.
	cases := []struct {
		name      string
		plainTCP  bool
		unauthztd bool
	}{
		{"only_plain_tcp", true, false},
		{"only_unauthenticated_clients", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.Listen.Address = ":2375"
			cfg.Listen.Socket = ""
			cfg.Listen.InsecureAllowPlainTCP = tc.plainTCP
			cfg.Listen.InsecureAllowUnauthenticatedClients = tc.unauthztd

			err := Validate(&cfg)
			if err == nil || !strings.Contains(err.Error(), "non-loopback TCP listener") {
				t.Fatalf("Validate() = %v, want rejection of a single insecure opt-in", err)
			}
		})
	}
}

func TestValidateAllowsNonLoopbackPlainTCPWithBothOptIns(t *testing.T) {
	cfg := Defaults()
	cfg.Listen.Address = ":2375"
	cfg.Listen.Socket = ""
	cfg.Listen.InsecureAllowPlainTCP = true
	cfg.Listen.InsecureAllowUnauthenticatedClients = true

	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate() error = %v, want nil with both insecure opt-ins", err)
	}
}

func TestValidateRejectsLiteralPercentInRulePath(t *testing.T) {
	// sockguard matches the path as the daemon routes it (decoded once at the
	// HTTP layer), so a literal '%' in a pattern only ever matches a doubly-
	// encoded request — a silently dead rule that must fail config validation.
	cfg := Defaults()
	cfg.Rules = append(cfg.Rules, RuleConfig{
		Match:  MatchConfig{Method: "GET", Path: "/containers/%2F/json"},
		Action: "allow",
	})

	err := Validate(&cfg)
	if err == nil || !strings.Contains(err.Error(), "literal '%'") {
		t.Fatalf("Validate() = %v, want literal-percent rejection", err)
	}
}

// TestValidateLiteralPercentRuleErrorUsesOneBasedRuleNumber pins the rule
// number reported alongside a literal '%' rejection to the 1-based position
// of the offending rule (i+1), not i or i-1: a rule at slice index 1 (the
// second rule) must be reported as "rule 2", matching the 1-based numbering
// every other rule-index error in this function uses.
func TestValidateLiteralPercentRuleErrorUsesOneBasedRuleNumber(t *testing.T) {
	cfg := Defaults()
	cfg.Rules = []RuleConfig{
		{Match: MatchConfig{Method: "GET", Path: "/_ping"}, Action: "allow"},
		{Match: MatchConfig{Method: "GET", Path: "/containers/%2F/json"}, Action: "allow"},
	}

	err := Validate(&cfg)
	if err == nil || !strings.Contains(err.Error(), "rule 2: match.path") {
		t.Fatalf("Validate() = %v, want error reporting the second rule as \"rule 2\"", err)
	}
}

func TestValidateRejectsLiteralPercentInProfileRulePath(t *testing.T) {
	cfg := Defaults()
	cfg.Clients.Profiles = []ClientProfileConfig{
		{Name: "ro", Rules: []RuleConfig{
			{Match: MatchConfig{Method: "GET", Path: "/images/%2A/json"}, Action: "allow"},
		}},
	}

	err := Validate(&cfg)
	if err == nil || !strings.Contains(err.Error(), "literal '%'") {
		t.Fatalf("Validate() = %v, want literal-percent rejection for profile rule", err)
	}
}

func TestValidateAllowsEscapedLibpodImageScpPostRule(t *testing.T) {
	paths := []string{
		"/libpod/images/scp/alpine%20",
		"/libpod/images/scp/foreign%2Fpush",
		"/libpod/images/scp/foreign%20/push/",
	}
	for _, path := range paths {
		for _, profile := range []bool{false, true} {
			name := "default policy"
			if profile {
				name = "named profile"
			}
			t.Run(path+"/"+name, func(t *testing.T) {
				cfg := Defaults()
				rule := RuleConfig{
					Match:  MatchConfig{Method: "POST", Path: path},
					Action: "allow",
				}
				if profile {
					cfg.Clients.Profiles = []ClientProfileConfig{{Name: "transfer", Rules: []RuleConfig{rule}}}
				} else {
					cfg.Rules = append(cfg.Rules, rule)
				}

				if err := Validate(&cfg); err != nil {
					t.Fatalf("Validate() error = %v, want escaped libpod image-SCP route rule accepted", err)
				}
			})
		}
	}
}

func TestValidateRejectsInvalidEscapedLibpodImageScpRules(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   string
	}{
		{name: "wrong method", method: "GET", path: "/libpod/images/scp/alpine%20"},
		{name: "wildcard method", method: "*", path: "/libpod/images/scp/alpine%20"},
		{name: "mixed methods", method: "POST,GET", path: "/libpod/images/scp/alpine%20"},
		{name: "mixed methods with whitespace", method: "GET, POST", path: "/libpod/images/scp/alpine%20"},
		{name: "wrong route", method: "POST", path: "/libpod/images/alpine%20/push"},
		{name: "malformed escape", method: "POST", path: "/libpod/images/scp/alpine%2"},
		{name: "single star glob", method: "POST", path: "/libpod/images/scp/alpine%20*"},
		{name: "double star glob", method: "POST", path: "/libpod/images/scp/alpine%20/**"},
		{name: "push action suffix", method: "POST", path: "/libpod/images/scp/alpine%20/push"},
		{name: "tag action suffix", method: "POST", path: "/libpod/images/scp/alpine%20/tag"},
		{name: "untag action suffix", method: "POST", path: "/libpod/images/scp/alpine%20/untag"},
	}

	for _, tt := range tests {
		for _, profile := range []bool{false, true} {
			name := "default policy"
			if profile {
				name = "named profile"
			}
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				cfg := Defaults()
				rule := RuleConfig{
					Match:  MatchConfig{Method: tt.method, Path: tt.path},
					Action: "allow",
				}
				if profile {
					cfg.Clients.Profiles = []ClientProfileConfig{{Name: "transfer", Rules: []RuleConfig{rule}}}
				} else {
					cfg.Rules = append(cfg.Rules, rule)
				}

				err := Validate(&cfg)
				if err == nil || !strings.Contains(err.Error(), "literal '%'") {
					t.Fatalf("Validate() = %v, want literal-percent rejection", err)
				}
			})
		}
	}
}

// TestValidateRejectsVersionPrefixInRulePath pins GHSA-worthy behavior:
// NormalizePath strips a leading API version prefix from the request path
// before rule matching ever runs, so a match.path pattern that itself starts
// with one can never match real traffic — widening stripVersionPrefix to
// Podman's prerelease/build-suffix class (e.g. "-dev", "-rc1") made this
// silent-dead-rule trap reachable through more spellings than Docker's bare
// /vN/vN.N, so it must fail config validation rather than only warn.
func TestValidateRejectsVersionPrefixInRulePath(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{"docker vN.N prefix", "/v1.45/containers/json"},
		{"podman prerelease semver prefix", "/v5.8.1-dev/libpod/x"},
		{"bare vN prefix", "/v1/x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.Rules = append(cfg.Rules, RuleConfig{
				Match:  MatchConfig{Method: "GET", Path: tt.path},
				Action: "allow",
			})

			err := Validate(&cfg)
			if err == nil || !strings.Contains(err.Error(), "begins with an API version prefix") {
				t.Fatalf("Validate() = %v, want version-prefix rejection", err)
			}
			if !strings.Contains(err.Error(), tt.path) {
				t.Fatalf("Validate() = %v, want the offending pattern %q in the error", err, tt.path)
			}
		})
	}
}

// TestValidateAcceptsPathsThatOnlyLookVersioned pins the other side of
// stripVersionPrefix's character class: a path that merely starts with "v"
// or "/v" without a digit immediately after is not a version prefix at all,
// so these must NOT be rejected.
func TestValidateAcceptsPathsThatOnlyLookVersioned(t *testing.T) {
	tests := []string{"/version", "/volumes", "/v/containers"}
	for _, path := range tests {
		t.Run(path, func(t *testing.T) {
			cfg := Defaults()
			cfg.Rules = append(cfg.Rules, RuleConfig{
				Match:  MatchConfig{Method: "GET", Path: path},
				Action: "allow",
			})

			if err := Validate(&cfg); err != nil {
				t.Fatalf("Validate() = %v, want nil for non-versioned path %q", err, path)
			}
		})
	}
}

func TestValidateRejectsVersionPrefixInProfileRulePath(t *testing.T) {
	cfg := Defaults()
	cfg.Clients.Profiles = []ClientProfileConfig{
		{Name: "ro", Rules: []RuleConfig{
			{Match: MatchConfig{Method: "GET", Path: "/v1.45/images/json"}, Action: "allow"},
		}},
	}

	err := Validate(&cfg)
	if err == nil || !strings.Contains(err.Error(), "begins with an API version prefix") {
		t.Fatalf("Validate() = %v, want version-prefix rejection for profile rule", err)
	}
}

// TestValidateRejectsRootlessRulePath pins the shape rejection that backs the
// segment-glob fix. Every path rule matching sees is rooted — NormalizePath and
// NormalizePodmanRoutePath both keep the leading slash of an HTTP
// request-target — and the anchored regex a pattern compiles to cannot match
// across that slash, so a match.path without one describes nothing the proxy
// will ever be asked about.
//
// It used to match anyway: the segment-glob fast path stripped one leading
// slash from the pattern and one from the request path, so "containers/*" read
// as "/containers/*". Correcting the matcher alone would have turned a rootless
// deny an operator relied on into a silent no-op, which is why the shape is
// refused here rather than quietly redefined — the same fail-closed reasoning
// as the version-prefix and literal-percent rejections above.
func TestValidateRejectsRootlessRulePath(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{"bare single-segment glob", "*"},
		{"bare catch-all", "**"},
		{"relative segment glob", "containers/*"},
		{"leading star", "*/json"},
		{"relative deep glob", "containers/**"},
		{"relative literal", "containers/json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.Rules = append(cfg.Rules, RuleConfig{
				Match:  MatchConfig{Method: "GET", Path: tt.path},
				Action: "allow",
			})

			err := Validate(&cfg)
			if err == nil || !strings.Contains(err.Error(), "must start with '/'") {
				t.Fatalf("Validate() = %v, want rootless match.path rejection", err)
			}
			for _, want := range []string{fmt.Sprintf("%q", tt.path), fmt.Sprintf("%q", "/"+tt.path)} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("Validate() = %v, want the error to mention %q", err, want)
				}
			}

			// The rooted spelling is the fix, so it has to be accepted. Without
			// this the check could pass by rejecting everything.
			rooted := Defaults()
			rooted.Rules = append(rooted.Rules, RuleConfig{
				Match:  MatchConfig{Method: "GET", Path: "/" + tt.path},
				Action: "allow",
			})
			if err := Validate(&rooted); err != nil {
				t.Fatalf("Validate() = %v, want nil for the rooted spelling %q", err, "/"+tt.path)
			}
		})
	}
}

func TestValidateRejectsRootlessProfileRulePath(t *testing.T) {
	cfg := Defaults()
	cfg.Clients.Profiles = []ClientProfileConfig{
		{Name: "ro", Rules: []RuleConfig{
			{Match: MatchConfig{Method: "GET", Path: "images/*/json"}, Action: "allow"},
		}},
	}

	err := Validate(&cfg)
	if err == nil || !strings.Contains(err.Error(), "must start with '/'") {
		t.Fatalf("Validate() = %v, want rootless match.path rejection for profile rule", err)
	}
	if !strings.Contains(err.Error(), "clients.profiles") {
		t.Fatalf("Validate() = %v, want the error to name the profile rule list", err)
	}
}

func TestValidateRejectsIncompleteMutualTLSConfig(t *testing.T) {
	cfg := Defaults()
	cfg.Listen.Address = ":2376"
	cfg.Listen.Socket = ""
	cfg.Listen.TLS.CertFile = "/tmp/server-cert.pem"

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for incomplete listen.tls config")
	}
	if !strings.Contains(err.Error(), "listen.tls") {
		t.Fatalf("expected listen.tls error, got: %v", err)
	}
}

func TestValidateRejectsMutualTLSClientIdentitySelectorsWithoutCertificates(t *testing.T) {
	cfg := Defaults()
	cfg.Listen.Address = ":2376"
	cfg.Listen.Socket = ""
	cfg.Listen.TLS.CommonNames = []string{"portainer"}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for incomplete listen.tls config with identity selectors")
	}
	if !strings.Contains(err.Error(), "listen.tls") {
		t.Fatalf("expected listen.tls error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "cert_file, key_file, and client_ca_file together") {
		t.Fatalf("expected listen.tls completeness hint, got: %v", err)
	}
}

func TestValidateRejectsUnixSocketModeOtherThan0600(t *testing.T) {
	cfg := Defaults()
	cfg.Listen.Socket = "/tmp/sockguard.sock"
	cfg.Listen.Address = ""
	cfg.Listen.SocketMode = "0660"

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for unsupported listen.socket_mode")
	}
	if !strings.Contains(err.Error(), "listen.socket_mode") {
		t.Fatalf("expected listen.socket_mode in error, got: %v", err)
	}
	if !strings.Contains(err.Error(), `"0600"`) {
		t.Fatalf("expected hardened mode hint in error, got: %v", err)
	}
}

func TestValidateAcceptsNonLoopbackTCPWithMutualTLS(t *testing.T) {
	dir := t.TempDir()
	bundle, err := testcert.WriteMutualTLSBundle(dir, "127.0.0.1")
	if err != nil {
		t.Fatalf("WriteMutualTLSBundle: %v", err)
	}

	cfg := Defaults()
	cfg.Listen.Address = ":2376"
	cfg.Listen.Socket = ""
	cfg.Listen.TLS.CertFile = bundle.ServerCertFile
	cfg.Listen.TLS.KeyFile = bundle.ServerKeyFile
	cfg.Listen.TLS.ClientCAFile = bundle.CAFile

	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate() error = %v, want nil", err)
	}
}

func TestValidateRejectsCompleteButInvalidMutualTLSConfig(t *testing.T) {
	dir := t.TempDir()
	bundle, err := testcert.WriteMutualTLSBundle(dir, "127.0.0.1")
	if err != nil {
		t.Fatalf("WriteMutualTLSBundle: %v", err)
	}

	invalidCA := dir + "/invalid-ca.pem"
	if err := os.WriteFile(invalidCA, []byte("not pem"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cfg := Defaults()
	cfg.Listen.Address = ":2376"
	cfg.Listen.Socket = ""
	cfg.Listen.TLS.CertFile = bundle.ServerCertFile
	cfg.Listen.TLS.KeyFile = bundle.ServerKeyFile
	cfg.Listen.TLS.ClientCAFile = invalidCA

	err = Validate(&cfg)
	if err == nil || !strings.Contains(err.Error(), "no PEM certificates found") {
		t.Fatalf("expected TLS parse error, got: %v", err)
	}
}

func TestValidateMissingUpstream(t *testing.T) {
	cfg := Defaults()
	cfg.Upstream.Socket = ""
	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for missing upstream")
	}
	if !strings.Contains(err.Error(), "upstream.socket") {
		t.Errorf("error should mention upstream.socket, got: %v", err)
	}
}

func TestValidateMissingListeners(t *testing.T) {
	cfg := Defaults()
	cfg.Listen.Socket = ""
	cfg.Listen.Address = ""
	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for missing listeners")
	}
	if !strings.Contains(err.Error(), "listener") {
		t.Errorf("error should mention listener, got: %v", err)
	}
}

func TestValidateInvalidLogLevel(t *testing.T) {
	cfg := Defaults()
	cfg.Log.Level = "verbose"
	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid log level")
	}
	if !strings.Contains(err.Error(), `log.level must be debug, info, warn, or error, got "verbose"`) {
		t.Errorf("error should use normalized log.level phrasing, got: %v", err)
	}
}

func TestValidateInvalidLogFormat(t *testing.T) {
	cfg := Defaults()
	cfg.Log.Format = "xml"
	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid log format")
	}
	if !strings.Contains(err.Error(), `log.format must be json or text, got "xml"`) {
		t.Errorf("error should use normalized log.format phrasing, got: %v", err)
	}
}

func TestValidateInvalidLogOutput(t *testing.T) {
	cfg := Defaults()
	cfg.Log.Output = "   "
	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid log output")
	}
	if !strings.Contains(err.Error(), "log output") {
		t.Errorf("error should mention log output, got: %v", err)
	}
}

func TestValidateRejectsNonLocalLogOutputPath(t *testing.T) {
	cfg := Defaults()
	cfg.Log.Output = "../sockguard.log"

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for non-local log output path")
	}
	if !strings.Contains(err.Error(), "local file path") {
		t.Errorf("error should mention local file path validation, got: %v", err)
	}
}

func TestValidateRejectsInvalidAuditLogFormat(t *testing.T) {
	cfg := Defaults()
	cfg.Log.Audit.Enabled = true
	cfg.Log.Audit.Format = "text"

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid audit log format")
	}
	if !strings.Contains(err.Error(), `log.audit.format must be json, got "text"`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateRejectsInvalidAuditLogOutput(t *testing.T) {
	cfg := Defaults()
	cfg.Log.Audit.Enabled = true
	cfg.Log.Audit.Output = "../audit.log"

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid audit log output")
	}
	if !strings.Contains(err.Error(), "log.audit.output") {
		t.Fatalf("error should mention log.audit.output, got: %v", err)
	}
	if !strings.Contains(err.Error(), "local file path") {
		t.Fatalf("error should mention local path validation, got: %v", err)
	}
}

func TestValidateEmptyRules(t *testing.T) {
	cfg := Defaults()
	cfg.Rules = nil
	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for empty rules")
	}
	if !strings.Contains(err.Error(), "rule") {
		t.Errorf("error should mention rule, got: %v", err)
	}
}

func TestValidateInvalidAction(t *testing.T) {
	cfg := Defaults()
	cfg.Rules = []RuleConfig{{Match: MatchConfig{Method: "GET", Path: "/_ping"}, Action: "permit"}}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid action")
	}
	if !strings.Contains(err.Error(), `rule 1: action must be allow, deny, or hold, got "permit"`) {
		t.Errorf("error should use normalized action phrasing, got: %v", err)
	}
}

func TestValidateMissingRuleFields(t *testing.T) {
	cfg := Defaults()
	cfg.Rules = []RuleConfig{{Match: MatchConfig{Method: "", Path: ""}, Action: "allow"}}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for missing rule fields")
	}
	if !strings.Contains(err.Error(), "match.method is required") {
		t.Fatalf("error should mention missing match.method, got: %v", err)
	}
	if !strings.Contains(err.Error(), "match.path is required") {
		t.Fatalf("error should mention missing match.path, got: %v", err)
	}
}

func TestValidateInvalidHealthPath(t *testing.T) {
	cfg := Defaults()
	cfg.Health.Path = "health"
	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid health path")
	}
	if !strings.Contains(err.Error(), `health.path must start with /, got "health"`) {
		t.Errorf("error should use normalized health.path phrasing, got: %v", err)
	}
}

func TestValidateInvalidMetricsPath(t *testing.T) {
	cfg := Defaults()
	cfg.Metrics.Enabled = true
	cfg.Metrics.Path = "metrics"

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid metrics path")
	}
	if !strings.Contains(err.Error(), `metrics.path must start with /, got "metrics"`) {
		t.Errorf("error should mention metrics.path, got: %v", err)
	}
}

func TestValidateMetricsHealthPathConflict(t *testing.T) {
	cfg := Defaults()
	cfg.Metrics.Enabled = true
	cfg.Metrics.Path = cfg.Health.Path

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for metrics and health path conflict")
	}
	if !strings.Contains(err.Error(), `metrics.path must not equal health.path when both endpoints are enabled, got "/health"`) {
		t.Errorf("error should mention metrics/health path conflict, got: %v", err)
	}
}

func TestValidateInvalidHealthWatchdogInterval(t *testing.T) {
	cfg := Defaults()
	cfg.Health.Watchdog.Enabled = true
	cfg.Health.Watchdog.Interval = "soon"

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid health watchdog interval")
	}
	if !strings.Contains(err.Error(), `health.watchdog.interval must be a positive duration, got "soon"`) {
		t.Errorf("error should mention health.watchdog.interval, got: %v", err)
	}
}

func TestValidateNonPositiveHealthWatchdogInterval(t *testing.T) {
	cfg := Defaults()
	cfg.Health.Watchdog.Enabled = true
	cfg.Health.Watchdog.Interval = "0s"

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for non-positive health watchdog interval")
	}
	if !strings.Contains(err.Error(), `health.watchdog.interval must be a positive duration, got "0s"`) {
		t.Errorf("error should mention positive health.watchdog.interval, got: %v", err)
	}
}

func TestValidateInvalidDenyResponseVerbosity(t *testing.T) {
	cfg := Defaults()
	cfg.Response.DenyVerbosity = "chatty"

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid deny response verbosity")
	}
	if !strings.Contains(err.Error(), `response.deny_verbosity must be minimal, code, or verbose, got "chatty"`) {
		t.Errorf("error should use normalized response.deny_verbosity phrasing, got: %v", err)
	}
}

func TestValidateMultipleErrors(t *testing.T) {
	cfg := Defaults()
	cfg.Upstream.Socket = ""
	cfg.Log.Level = "verbose"

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *ValidationError, got %T", err)
	}
	if len(ve.Errors) < 2 {
		t.Errorf("expected at least 2 errors, got %d", len(ve.Errors))
	}
}

func TestValidateCommaSeparatedMethods(t *testing.T) {
	cfg := Defaults()
	cfg.Rules = []RuleConfig{
		{Match: MatchConfig{Method: "GET,HEAD", Path: "/containers/**"}, Action: "allow"},
		{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
	}

	if err := Validate(&cfg); err != nil {
		t.Errorf("Validate() = %v, want nil for comma-separated methods", err)
	}
}

func TestValidateAllowsAbsoluteContainerCreateBindMountAllowlist(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.ContainerCreate.AllowedBindMounts = []string{"/srv/data", "/var/lib/sockguard"}
	cfg.RequestBody.ContainerCreate.AllowedDevices = []string{"/dev/kvm", "/dev/dri"}

	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate() error = %v, want nil", err)
	}
}

func TestValidateRejectsRelativeContainerCreateBindMountAllowlist(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.ContainerCreate.AllowedBindMounts = []string{"srv/data"}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for relative bind mount allowlist entry")
	}
	if !strings.Contains(err.Error(), "request_body.container_create.allowed_bind_mounts") {
		t.Fatalf("expected request_body.container_create.allowed_bind_mounts in error, got: %v", err)
	}
}

func TestValidateRejectsRelativeContainerCreateDeviceAllowlist(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.ContainerCreate.AllowedDevices = []string{"dev/kvm"}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for relative device allowlist entry")
	}
	if !strings.Contains(err.Error(), "request_body.container_create.allowed_devices") {
		t.Fatalf("expected request_body.container_create.allowed_devices in error, got: %v", err)
	}
}

func TestValidateRejectsBlankContainerCreateNamespaceSharingAllowlistEntries(t *testing.T) {
	tests := []struct {
		name  string
		entry string
	}{
		{name: "empty", entry: ""},
		{name: "whitespace only", entry: "   "},
		{name: "leading whitespace", entry: " sidecar"},
		{name: "trailing whitespace", entry: "sidecar "},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.RequestBody.ContainerCreate.AllowedNamespaceSharingContainers = []string{tt.entry}

			err := Validate(&cfg)
			if err == nil {
				t.Fatal("expected error for blank namespace-sharing allowlist entry")
			}
			if !strings.Contains(err.Error(), "request_body.container_create.allowed_namespace_sharing_containers") {
				t.Fatalf("expected request_body.container_create.allowed_namespace_sharing_containers in error, got: %v", err)
			}
		})
	}
}

func TestValidateAllowsExecCommandAndImageRegistryAllowlists(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.Exec.AllowedCommands = [][]string{{"/usr/local/bin/pre-update", "--check"}}
	cfg.RequestBody.Exec.AllowedEnvVars = []string{"PATH", "HOME"}
	cfg.RequestBody.Exec.DeniedEnvVars = []string{"LD_PRELOAD", "LD_LIBRARY_PATH"}
	cfg.RequestBody.Exec.AllowedEnvValues = []string{"CALLBACK_URL=http://127.0.0.1:3000/callback"}
	cfg.RequestBody.ImagePull.AllowedRegistries = []string{"ghcr.io", "registry.example.com:5000"}
	cfg.RequestBody.Service.AllowedBindMounts = []string{"/srv/services"}
	cfg.RequestBody.Service.AllowedRegistries = []string{"ghcr.io", "registry.example.com:5000"}
	cfg.RequestBody.Swarm.AllowedJoinRemoteAddrs = []string{"manager.internal:2377"}
	cfg.RequestBody.Plugin.AllowedBindMounts = []string{"/var/lib/plugins"}
	cfg.RequestBody.Plugin.AllowedDevices = []string{"/dev/fuse"}
	cfg.RequestBody.Plugin.AllowedRegistries = []string{"plugins.example.com"}
	cfg.RequestBody.Plugin.AllowedCapabilities = []string{"CAP_SYS_ADMIN"}
	cfg.RequestBody.Plugin.AllowedSetEnvPrefixes = []string{"DEBUG=", "LOG_LEVEL="}

	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate() error = %v, want nil", err)
	}
}

func TestValidateRejectsInvalidExecAllowedEnvValue(t *testing.T) {
	for _, entry := range []string{"CALLBACK_URL", " CALLBACK_URL=http://127.0.0.1", "CALLBACK URL=value", "=value"} {
		t.Run(entry, func(t *testing.T) {
			cfg := Defaults()
			cfg.RequestBody.Exec.AllowedEnvValues = []string{entry}

			err := Validate(&cfg)
			if err == nil {
				t.Fatalf("expected error for invalid allowed_env_values entry %q", entry)
			}
			if !strings.Contains(err.Error(), "request_body.exec.allowed_env_values") {
				t.Fatalf("expected allowed_env_values in error, got: %v", err)
			}
			if strings.Contains(err.Error(), entry) {
				t.Fatalf("validation error reflected the rejected environment value: %v", err)
			}
		})
	}
}

func TestValidateRejectsEmptyExecCommandAllowlistEntry(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.Exec.AllowedCommands = [][]string{{""}}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for empty exec allowlist entry")
	}
	if !strings.Contains(err.Error(), "request_body.exec.allowed_commands") {
		t.Fatalf("expected request_body.exec.allowed_commands in error, got: %v", err)
	}
}

func TestValidateRejectsExecEnvVarEntryWithEquals(t *testing.T) {
	tests := []struct {
		name  string
		apply func(cfg *Config)
		field string
	}{
		{
			name:  "allowed_env_vars",
			apply: func(cfg *Config) { cfg.RequestBody.Exec.AllowedEnvVars = []string{"FOO=bar"} },
			field: "request_body.exec.allowed_env_vars",
		},
		{
			name:  "denied_env_vars",
			apply: func(cfg *Config) { cfg.RequestBody.Exec.DeniedEnvVars = []string{"FOO=bar"} },
			field: "request_body.exec.denied_env_vars",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			tt.apply(&cfg)

			err := Validate(&cfg)
			if err == nil {
				t.Fatalf("expected error for %s entry containing '='", tt.field)
			}
			if !strings.Contains(err.Error(), tt.field) {
				t.Fatalf("expected %s in error, got: %v", tt.field, err)
			}
		})
	}
}

func TestValidateRejectsExecEnvVarEntryWithWhitespace(t *testing.T) {
	tests := []struct {
		name  string
		apply func(cfg *Config)
		field string
	}{
		{
			name:  "allowed_env_vars",
			apply: func(cfg *Config) { cfg.RequestBody.Exec.AllowedEnvVars = []string{"FOO BAR"} },
			field: "request_body.exec.allowed_env_vars",
		},
		{
			name:  "denied_env_vars",
			apply: func(cfg *Config) { cfg.RequestBody.Exec.DeniedEnvVars = []string{"FOO BAR"} },
			field: "request_body.exec.denied_env_vars",
		},
		{
			name:  "allowed_env_vars leading whitespace",
			apply: func(cfg *Config) { cfg.RequestBody.Exec.AllowedEnvVars = []string{" PATH"} },
			field: "request_body.exec.allowed_env_vars",
		},
		{
			name:  "denied_env_vars trailing whitespace",
			apply: func(cfg *Config) { cfg.RequestBody.Exec.DeniedEnvVars = []string{"LD_PRELOAD "} },
			field: "request_body.exec.denied_env_vars",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			tt.apply(&cfg)

			err := Validate(&cfg)
			if err == nil {
				t.Fatalf("expected error for %s entry containing whitespace", tt.field)
			}
			if !strings.Contains(err.Error(), tt.field) {
				t.Fatalf("expected %s in error, got: %v", tt.field, err)
			}
		})
	}
}

func TestValidateRejectsEmptyExecEnvVarEntry(t *testing.T) {
	tests := []struct {
		name  string
		apply func(cfg *Config)
		field string
	}{
		{
			name:  "allowed_env_vars",
			apply: func(cfg *Config) { cfg.RequestBody.Exec.AllowedEnvVars = []string{"   "} },
			field: "request_body.exec.allowed_env_vars",
		},
		{
			name:  "denied_env_vars",
			apply: func(cfg *Config) { cfg.RequestBody.Exec.DeniedEnvVars = []string{""} },
			field: "request_body.exec.denied_env_vars",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			tt.apply(&cfg)

			err := Validate(&cfg)
			if err == nil {
				t.Fatalf("expected error for empty/whitespace-only %s entry", tt.field)
			}
			if !strings.Contains(err.Error(), tt.field) {
				t.Fatalf("expected %s in error, got: %v", tt.field, err)
			}
		})
	}
}

// TestValidateAllowsExecEnvVarNameInBothListsAtValidationTime confirms there
// is no cross-field validation error when the same name appears in both
// allowed_env_vars and denied_env_vars — that is a legal, deliberate
// defense-in-depth configuration; deny wins at runtime (see
// TestMiddlewareDeniesExecCreateEnvVarDenylistWinsOverAllowlist in the filter
// package), not at validation time.
func TestValidateAllowsExecEnvVarNameInBothListsAtValidationTime(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.Exec.AllowedCommands = [][]string{{"/bin/sh"}}
	cfg.RequestBody.Exec.AllowedEnvVars = []string{"LD_PRELOAD"}
	cfg.RequestBody.Exec.DeniedEnvVars = []string{"LD_PRELOAD"}

	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate() error = %v, want nil (overlap between allowed/denied env vars is legal)", err)
	}
}

func TestValidateRejectsInvalidImageRegistryAllowlistEntry(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.ImagePull.AllowedRegistries = []string{"https://ghcr.io/acme"}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid image registry allowlist entry")
	}
	if !strings.Contains(err.Error(), "request_body.image_pull.allowed_registries") {
		t.Fatalf("expected request_body.image_pull.allowed_registries in error, got: %v", err)
	}
}

func TestValidateRejectsRelativeServiceBindMountAllowlist(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.Service.AllowedBindMounts = []string{"srv/services"}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for relative service bind mount allowlist entry")
	}
	if !strings.Contains(err.Error(), "request_body.service.allowed_bind_mounts") {
		t.Fatalf("expected request_body.service.allowed_bind_mounts in error, got: %v", err)
	}
}

func TestValidateRejectsInvalidServiceRegistryAllowlistEntry(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.Service.AllowedRegistries = []string{"https://ghcr.io/acme"}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid service registry allowlist entry")
	}
	if !strings.Contains(err.Error(), "request_body.service.allowed_registries") {
		t.Fatalf("expected request_body.service.allowed_registries in error, got: %v", err)
	}
}

func TestValidateRejectsInvalidPluginDeviceAllowlistEntry(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.Plugin.AllowedDevices = []string{"dev/fuse"}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid plugin device allowlist entry")
	}
	if !strings.Contains(err.Error(), "request_body.plugin.allowed_devices") {
		t.Fatalf("expected request_body.plugin.allowed_devices in error, got: %v", err)
	}
}

func TestValidateRejectsInvalidPluginRegistryAllowlistEntry(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.Plugin.AllowedRegistries = []string{"https://plugins.example.com/acme"}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid plugin registry allowlist entry")
	}
	if !strings.Contains(err.Error(), "request_body.plugin.allowed_registries") {
		t.Fatalf("expected request_body.plugin.allowed_registries in error, got: %v", err)
	}
}

func TestValidateSwarmAddressAllowlists(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.Swarm.AllowedListenAddrs = []string{"0.0.0.0:2377", "[::]:2377"}
	cfg.RequestBody.Swarm.AllowedAdvertiseAddrs = []string{"eth0"}
	cfg.RequestBody.Swarm.AllowedDataPathAddrs = []string{"fd00::1"}
	cfg.RequestBody.Swarm.AllowedDataPathPorts = []int{1024, 49151}
	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}

	cfg.RequestBody.Swarm.AllowedListenAddrs = []string{"0.0.0.0:http"}
	cfg.RequestBody.Swarm.AllowedAdvertiseAddrs = []string{""}
	cfg.RequestBody.Swarm.AllowedDataPathAddrs = []string{"10.0.0.10:2377"}
	cfg.RequestBody.Swarm.AllowedDataPathPorts = []int{0, 1023, 49152}
	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected errors for unusable swarm address entries")
	}
	for _, want := range []string{
		`request_body.swarm.allowed_listen_addrs entries must be an IP address or interface name with an optional port, got "0.0.0.0:http"`,
		`request_body.swarm.allowed_advertise_addrs entries must be`,
		`request_body.swarm.allowed_data_path_addrs entries must be an IP address (not 0.0.0.0 or ::) or interface name without a port, got "10.0.0.10:2377"`,
		"request_body.swarm.allowed_data_path_ports entries must be between 1024 and 49151, got 0",
		"got 1023",
		"got 49152",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %v, want it to contain %q", err, want)
		}
	}

	for _, entry := range []string{"0.0.0.0", "::", "eth*", "10.0.0.256", "010.0.0.1"} {
		cfg := Defaults()
		cfg.RequestBody.Swarm.AllowedAdvertiseAddrs = []string{entry}
		cfg.RequestBody.Swarm.AllowedDataPathAddrs = []string{entry}
		err := Validate(&cfg)
		if err == nil || !strings.Contains(err.Error(), "allowed_advertise_addrs") || !strings.Contains(err.Error(), "allowed_data_path_addrs") {
			t.Errorf("Validate(%q) error = %v, want both lists refused", entry, err)
		}
	}
}

func TestValidateRejectsEmptySwarmJoinRemoteAddrAllowlistEntry(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.Swarm.AllowedJoinRemoteAddrs = []string{""}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for empty swarm join remote address entry")
	}
	if !strings.Contains(err.Error(), "request_body.swarm.allowed_join_remote_addrs") {
		t.Fatalf("expected request_body.swarm.allowed_join_remote_addrs in error, got: %v", err)
	}
}

func TestValidateRejectsEmptyPluginSetEnvPrefixEntry(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.Plugin.AllowedSetEnvPrefixes = []string{""}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for empty plugin set env prefix entry")
	}
	if !strings.Contains(err.Error(), "request_body.plugin.allowed_set_env_prefixes") {
		t.Fatalf("expected request_body.plugin.allowed_set_env_prefixes in error, got: %v", err)
	}
}

func TestValidateRejectsOwnershipWithoutOwner(t *testing.T) {
	cfg := Defaults()
	cfg.Ownership.Owner = "ci-job-123"
	cfg.Ownership.LabelKey = ""

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for empty ownership label key")
	}
	if !strings.Contains(err.Error(), "ownership.label_key") {
		t.Fatalf("expected ownership.label_key in error, got: %v", err)
	}
}

func TestValidateAllowsClientCIDRACLs(t *testing.T) {
	cfg := Defaults()
	cfg.Clients.AllowedCIDRs = []string{"10.0.0.0/8", "192.0.2.0/24"}

	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate() error = %v, want nil", err)
	}
}

func TestValidateRejectsInvalidClientCIDRACLs(t *testing.T) {
	cfg := Defaults()
	cfg.Clients.AllowedCIDRs = []string{"definitely-not-a-cidr"}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid client CIDR")
	}
	if !strings.Contains(err.Error(), "clients.allowed_cidrs") {
		t.Fatalf("expected clients.allowed_cidrs in error, got: %v", err)
	}
}

func TestValidateRejectsEnabledClientContainerLabelsWithoutPrefix(t *testing.T) {
	cfg := Defaults()
	cfg.Clients.ContainerLabels.Enabled = true
	cfg.Clients.ContainerLabels.LabelPrefix = ""

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for empty client container label prefix")
	}
	if !strings.Contains(err.Error(), "clients.container_labels.label_prefix") {
		t.Fatalf("expected clients.container_labels.label_prefix in error, got: %v", err)
	}
}

func TestValidateRejectsClientACLsOnUnixSocketListener(t *testing.T) {
	cfg := Defaults()
	cfg.Listen.Socket = "/tmp/sockguard.sock"
	cfg.Listen.Address = ""
	cfg.Clients.AllowedCIDRs = []string{"10.0.0.0/8"}
	cfg.Clients.ContainerLabels.Enabled = true

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for client ACLs on unix socket listener")
	}
	if !strings.Contains(err.Error(), "clients.allowed_cidrs") && !strings.Contains(err.Error(), "clients.container_labels") {
		t.Fatalf("expected client ACL error, got: %v", err)
	}
}

func TestValidateAllowsNamedClientProfiles(t *testing.T) {
	dir := t.TempDir()
	bundle, err := testcert.WriteMutualTLSBundle(dir, "127.0.0.1")
	if err != nil {
		t.Fatalf("WriteMutualTLSBundle: %v", err)
	}

	cfg := Defaults()
	cfg.Listen.TLS.CertFile = bundle.ServerCertFile
	cfg.Listen.TLS.KeyFile = bundle.ServerKeyFile
	cfg.Listen.TLS.ClientCAFile = bundle.CAFile
	cfg.Clients.DefaultProfile = "readonly"
	cfg.Clients.SourceIPProfiles = []ClientSourceIPProfileAssignmentConfig{
		{Profile: "watchtower", CIDRs: []string{"172.18.0.0/16"}},
	}
	cfg.Clients.ClientCertificateProfiles = []ClientCertificateProfileAssignmentConfig{
		{Profile: "portainer", CommonNames: []string{"portainer-admin"}, PublicKeySHA256Pins: []string{strings.Repeat("a", 64)}},
	}
	cfg.Clients.Profiles = []ClientProfileConfig{
		{
			Name: "readonly",
			Rules: []RuleConfig{
				{Match: MatchConfig{Method: http.MethodGet, Path: "/_ping"}, Action: "allow"},
				{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
			},
		},
		{
			Name: "watchtower",
			RequestBody: RequestBodyConfig{
				Exec: ExecRequestBodyConfig{
					AllowedCommands: [][]string{{"/usr/local/bin/pre-update"}},
				},
			},
			Rules: []RuleConfig{
				{Match: MatchConfig{Method: http.MethodPost, Path: "/containers/*/exec"}, Action: "allow"},
				{Match: MatchConfig{Method: http.MethodPost, Path: "/exec/*/start"}, Action: "allow"},
				{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
			},
		},
		{
			Name: "portainer",
			Rules: []RuleConfig{
				{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "allow"},
			},
		},
	}

	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate() error = %v, want nil", err)
	}
}

func TestValidateRejectsUnknownClientProfileReference(t *testing.T) {
	cfg := Defaults()
	cfg.Clients.DefaultProfile = "missing"
	cfg.Clients.Profiles = []ClientProfileConfig{
		{Name: "readonly", Rules: []RuleConfig{{Match: MatchConfig{Method: http.MethodGet, Path: "/_ping"}, Action: "allow"}}},
	}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for unknown profile reference")
	}
	if !strings.Contains(err.Error(), `clients.default_profile must match a configured client profile, got "missing"`) {
		t.Fatalf("expected normalized clients.default_profile error, got: %v", err)
	}
}

func TestValidateNormalizesClientProfileCollectionErrors(t *testing.T) {
	cfg := Defaults()
	cfg.Clients.Profiles = []ClientProfileConfig{
		{
			Name:  "readonly",
			Rules: []RuleConfig{{Match: MatchConfig{Method: http.MethodGet, Path: "/_ping"}, Action: "allow"}},
		},
		{
			Name:  "readonly",
			Rules: nil,
		},
	}
	cfg.Clients.SourceIPProfiles = []ClientSourceIPProfileAssignmentConfig{
		{Profile: "missing"},
	}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid client profile collection config")
	}
	if !strings.Contains(err.Error(), `clients.profiles[1].name must be unique, got duplicate "readonly"`) {
		t.Fatalf("expected normalized duplicate-profile error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "clients.profiles[1].rules must contain at least one rule") {
		t.Fatalf("expected normalized empty-rules error, got: %v", err)
	}
	if !strings.Contains(err.Error(), `clients.source_ip_profiles[0].profile must match a configured client profile, got "missing"`) {
		t.Fatalf("expected normalized profile reference error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "clients.source_ip_profiles[0].cidrs must contain at least one CIDR") {
		t.Fatalf("expected normalized empty-cidrs error, got: %v", err)
	}
}

func TestValidateRejectsClientCertificateProfilesWithoutMutualTLS(t *testing.T) {
	cfg := Defaults()
	cfg.Clients.Profiles = []ClientProfileConfig{
		{Name: "readonly", Rules: []RuleConfig{{Match: MatchConfig{Method: http.MethodGet, Path: "/_ping"}, Action: "allow"}}},
	}
	cfg.Clients.ClientCertificateProfiles = []ClientCertificateProfileAssignmentConfig{
		{Profile: "readonly", CommonNames: []string{"portainer-admin"}},
	}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for client certificate profile assignment without mTLS")
	}
	if !strings.Contains(err.Error(), "clients.client_certificate_profiles") {
		t.Fatalf("expected clients.client_certificate_profiles in error, got: %v", err)
	}
}

func TestValidateRejectsInvalidExtendedClientIdentitySelectors(t *testing.T) {
	cfg := Defaults()
	cfg.Listen.Address = "127.0.0.1:2376"
	cfg.Listen.TLS.CertFile = "/certs/server.pem"
	cfg.Listen.TLS.KeyFile = "/certs/server-key.pem"
	cfg.Listen.TLS.ClientCAFile = "/certs/ca.pem"
	cfg.Clients.Profiles = []ClientProfileConfig{
		{Name: "readonly", Rules: []RuleConfig{{Match: MatchConfig{Method: http.MethodGet, Path: "/_ping"}, Action: "allow"}}},
	}
	cfg.Clients.ClientCertificateProfiles = []ClientCertificateProfileAssignmentConfig{
		{
			Profile:             "readonly",
			DNSNames:            []string{" "},
			IPAddresses:         []string{"not-an-ip"},
			URISANs:             []string{":"},
			SPIFFEIDs:           []string{"https://not-spiffe.example/test"},
			PublicKeySHA256Pins: []string{"not-a-pin"},
		},
	}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid extended client identity selectors")
	}
	if !strings.Contains(err.Error(), "clients.client_certificate_profiles[0].dns_names") {
		t.Fatalf("expected dns_names validation error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "clients.client_certificate_profiles[0].ip_addresses") {
		t.Fatalf("expected ip_addresses validation error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "clients.client_certificate_profiles[0].uri_sans") {
		t.Fatalf("expected uri_sans validation error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "clients.client_certificate_profiles[0].spiffe_ids") {
		t.Fatalf("expected spiffe_ids validation error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "clients.client_certificate_profiles[0].public_key_sha256_pins") {
		t.Fatalf("expected public_key_sha256_pins validation error, got: %v", err)
	}
}

func TestValidateRejectsInvalidUnixPeerProfileSelectors(t *testing.T) {
	cfg := Defaults()
	cfg.Listen.Socket = ""
	cfg.Listen.Address = "127.0.0.1:2376"
	cfg.Clients.Profiles = []ClientProfileConfig{
		{Name: "readonly", Rules: []RuleConfig{{Match: MatchConfig{Method: http.MethodGet, Path: "/_ping"}, Action: "allow"}}},
	}
	cfg.Clients.UnixPeerProfiles = []ClientUnixPeerProfileAssignmentConfig{
		{Profile: "readonly"},
	}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid unix peer profile selectors")
	}
	if !strings.Contains(err.Error(), "clients.unix_peer_profiles") {
		t.Fatalf("expected clients.unix_peer_profiles in error, got: %v", err)
	}
}

func TestValidateRejectsInvalidVisibleResourceLabels(t *testing.T) {
	cfg := Defaults()
	cfg.Response.VisibleResourceLabels = []string{" "}
	cfg.Clients.Profiles = []ClientProfileConfig{
		{
			Name: "readonly",
			Response: ClientProfileResponseConfig{
				VisibleResourceLabels: []string{"bad,label"},
			},
			Rules: []RuleConfig{
				{Match: MatchConfig{Method: http.MethodGet, Path: "/_ping"}, Action: "allow"},
				{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
			},
		},
	}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for invalid visible resource labels")
	}
	if !strings.Contains(err.Error(), "response.visible_resource_labels") {
		t.Fatalf("expected response.visible_resource_labels in error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "clients.profiles[0].response.visible_resource_labels") {
		t.Fatalf("expected clients.profiles[0].response.visible_resource_labels in error, got: %v", err)
	}
}

// TestValidateRejectsVisibleResourceLabelOnOwnerKey pins the invariant that
// keeps the ownership and visibility layers' label keys disjoint. Both write
// the same `label` filter upstream and the daemon ANDs the values, so a
// visibility selector on the owner key either restates ownership or asks one
// label to hold two values — and Docker's Swarm control-plane lists resolve
// that by collapsing the key nondeterministically, which silently drops the
// visibility scope.
func TestValidateRejectsVisibleResourceLabelOnOwnerKey(t *testing.T) {
	cfg := Defaults()
	cfg.Ownership.Owner = "team-a"
	// The key is trimmed before the comparison, matching parseSelector in
	// internal/visibility, so padding around the "=" is not a way past the
	// guard: that selector still compiles to the owner key at runtime.
	cfg.Response.VisibleResourceLabels = []string{cfg.Ownership.LabelKey + " =team-b"}
	cfg.Clients.Profiles = []ClientProfileConfig{
		{
			Name: "readonly",
			Response: ClientProfileResponseConfig{
				VisibleResourceLabels: []string{cfg.Ownership.LabelKey},
			},
			Rules: []RuleConfig{
				{Match: MatchConfig{Method: http.MethodGet, Path: "/_ping"}, Action: "allow"},
				{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
			},
		},
	}

	err := Validate(&cfg)
	if err == nil {
		t.Fatal("expected error for a visibility selector on the owner label key")
	}
	// Counted rather than matched by substring: the per-profile message
	// contains the root message's text verbatim, so a Contains check for the
	// root one passes off the profile one and hides a missed root selector.
	const reserved = "entries must not select on the reserved owner label key"
	if got := strings.Count(err.Error(), reserved); got != 2 {
		t.Fatalf("reserved owner label key errors = %d, want 2 (root and profile); got: %v", got, err)
	}
	if !strings.Contains(err.Error(), "clients.profiles[0].response.visible_resource_labels "+reserved) {
		t.Fatalf("expected per-profile reserved owner label key error, got: %v", err)
	}
}

// The same selector is fine when owner scoping is off: nothing else writes
// that key, so there is no collision to guard against.
func TestValidateAllowsVisibleResourceLabelOnOwnerKeyWithoutOwnership(t *testing.T) {
	cfg := Defaults()
	cfg.Ownership.Owner = ""
	cfg.Response.VisibleResourceLabels = []string{cfg.Ownership.LabelKey + "=team-b"}

	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate() error = %v, want nil without ownership.owner", err)
	}
}

// TestMutantKills contains targeted tests that kill surviving mutation testing
// survivors. Each subtest name references the mutant it targets.
func TestMutantKills(t *testing.T) {
	// ── ARITHMETIC_BASE validate.go:121:74 and 124:72 ──────────────────────────
	// i+1 in rule error messages — if mutated to i-1, the first rule (i=0)
	// would report "rule -1" instead of "rule 1".
	t.Run("rule_index_arithmetic_first_rule_is_1", func(t *testing.T) {
		cfg := Defaults()
		cfg.Rules = []RuleConfig{
			{Match: MatchConfig{Method: "", Path: ""}, Action: "allow"},
		}
		err := Validate(&cfg)
		if err == nil {
			t.Fatal("expected error for rule with empty method and path")
		}
		if !strings.Contains(err.Error(), "rule 1:") {
			t.Fatalf("expected 'rule 1:' in error, got: %v", err)
		}
	})

	// Verify third rule also uses correct 1-based index.
	t.Run("rule_index_arithmetic_third_rule_is_3", func(t *testing.T) {
		cfg := Defaults()
		cfg.Rules = []RuleConfig{
			{Match: MatchConfig{Method: "GET", Path: "/_ping"}, Action: "allow"},
			{Match: MatchConfig{Method: "GET", Path: "/version"}, Action: "allow"},
			{Match: MatchConfig{Method: "", Path: ""}, Action: "allow"},
		}
		err := Validate(&cfg)
		if err == nil {
			t.Fatal("expected error for third rule with empty fields")
		}
		if !strings.Contains(err.Error(), "rule 3:") {
			t.Fatalf("expected 'rule 3:' in error (1-based), got: %v", err)
		}
		if strings.Contains(err.Error(), "rule 2:") || strings.Contains(err.Error(), "rule 1:") {
			t.Fatalf("expected only 'rule 3:' error, got: %v", err)
		}
	})

	// ── ARITHMETIC_BASE validate.go:382:122 ────────────────────────────────────
	// i+1 in exec allowed_commands error message — first entry should say
	// "entry 1" not "entry -1" or "entry 0".
	t.Run("exec_allowed_commands_index_arithmetic", func(t *testing.T) {
		dir := t.TempDir()
		bundle, err := testcert.WriteMutualTLSBundle(dir, "127.0.0.1")
		if err != nil {
			t.Fatalf("WriteMutualTLSBundle: %v", err)
		}
		cfg := Defaults()
		cfg.Listen.TLS.CertFile = bundle.ServerCertFile
		cfg.Listen.TLS.KeyFile = bundle.ServerKeyFile
		cfg.Listen.TLS.ClientCAFile = bundle.CAFile
		cfg.Clients.DefaultProfile = "prof"
		cfg.Clients.Profiles = []ClientProfileConfig{
			{
				Name: "prof",
				RequestBody: RequestBodyConfig{
					Exec: ExecRequestBodyConfig{
						AllowedCommands: [][]string{{""}}, // invalid first entry
					},
				},
				Rules: []RuleConfig{
					{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
				},
			},
		}
		err = Validate(&cfg)
		if err == nil {
			t.Fatal("expected error for empty exec command entry")
		}
		if !strings.Contains(err.Error(), "entry 1") {
			t.Fatalf("expected 'entry 1' in error (1-based), got: %v", err)
		}
	})

	// ── CONDITIONALS_NEGATION validate.go:100:10 ───────────────────────────────
	// interval <= 0 guards against zero/negative watchdog interval.
	// A negative duration must also be rejected.
	t.Run("watchdog_negative_duration_rejected", func(t *testing.T) {
		cfg := Defaults()
		cfg.Health.Watchdog.Enabled = true
		cfg.Health.Watchdog.Interval = "-1s"
		err := Validate(&cfg)
		if err == nil {
			t.Fatal("expected error for negative watchdog interval")
		}
		if !strings.Contains(err.Error(), "health.watchdog.interval must be a positive duration") {
			t.Fatalf("expected positive-duration error, got: %v", err)
		}
	})

	// ── CONDITIONALS_NEGATION validate.go:193:23 ───────────────────────────────
	// cfg.Listen.Socket != "" — container labels on unix socket should error.
	// Complements the existing test: also verify no TCP-listener error on TCP.
	t.Run("container_labels_allowed_on_tcp_listener", func(t *testing.T) {
		cfg := Defaults()
		cfg.Listen.Socket = ""
		cfg.Listen.Address = "127.0.0.1:2376"
		cfg.Clients.ContainerLabels.Enabled = true
		cfg.Clients.ContainerLabels.LabelPrefix = "com.example"
		err := Validate(&cfg)
		if err != nil && strings.Contains(err.Error(), "clients.container_labels requires a TCP listener") {
			t.Fatalf("unexpected container_labels TCP error on TCP listener: %v", err)
		}
	})

	// ── CONDITIONALS_NEGATION validate.go:302:27 and 302:56 ───────────────────
	// len(UIDs)==0 && len(GIDs)==0 — if one of these is negated, providing only
	// UIDs or only GIDs would still incorrectly trigger the error.
	t.Run("unix_peer_uids_only_is_sufficient", func(t *testing.T) {
		cfg := Defaults()
		cfg.Listen.Socket = "/tmp/sockguard.sock"
		cfg.Listen.Address = ""
		cfg.Clients.Profiles = []ClientProfileConfig{
			{Name: "prof", Rules: []RuleConfig{{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"}}},
		}
		cfg.Clients.UnixPeerProfiles = []ClientUnixPeerProfileAssignmentConfig{
			{Profile: "prof", UIDs: []uint32{1000}},
		}
		err := Validate(&cfg)
		if err != nil && strings.Contains(err.Error(), "unix peer credential selector") {
			t.Fatalf("expected UIDs alone to satisfy unix peer selector requirement, got: %v", err)
		}
	})

	t.Run("unix_peer_gids_only_is_sufficient", func(t *testing.T) {
		cfg := Defaults()
		cfg.Listen.Socket = "/tmp/sockguard.sock"
		cfg.Listen.Address = ""
		cfg.Clients.Profiles = []ClientProfileConfig{
			{Name: "prof", Rules: []RuleConfig{{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"}}},
		}
		cfg.Clients.UnixPeerProfiles = []ClientUnixPeerProfileAssignmentConfig{
			{Profile: "prof", GIDs: []uint32{1000}},
		}
		err := Validate(&cfg)
		if err != nil && strings.Contains(err.Error(), "unix peer credential selector") {
			t.Fatalf("expected GIDs alone to satisfy unix peer selector requirement, got: %v", err)
		}
	})

	// ── INCREMENT_DECREMENT validate.go:255/262/270/278 ────────────────────────
	// selectorCount++ at each valid identity selector. If mutated to --, then
	// N valid selectors would decrement from 0 to -N, and the selectorCount==0
	// guard would fire incorrectly (or not at all). Test: one valid entry per
	// field must NOT produce the "must contain at least one selector" error.
	t.Run("cert_profile_single_dns_name_valid", func(t *testing.T) {
		dir := t.TempDir()
		bundle, err := testcert.WriteMutualTLSBundle(dir, "127.0.0.1")
		if err != nil {
			t.Fatalf("WriteMutualTLSBundle: %v", err)
		}
		cfg := Defaults()
		cfg.Listen.TLS.CertFile = bundle.ServerCertFile
		cfg.Listen.TLS.KeyFile = bundle.ServerKeyFile
		cfg.Listen.TLS.ClientCAFile = bundle.CAFile
		cfg.Clients.Profiles = []ClientProfileConfig{
			{Name: "prof", Rules: []RuleConfig{{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"}}},
		}
		cfg.Clients.ClientCertificateProfiles = []ClientCertificateProfileAssignmentConfig{
			{Profile: "prof", DNSNames: []string{"client.example.com"}},
		}
		err = Validate(&cfg)
		if err != nil && strings.Contains(err.Error(), "must contain at least one client certificate identity selector") {
			t.Fatalf("single valid dns_name should count as a selector (selectorCount++), got: %v", err)
		}
	})

	t.Run("cert_profile_single_ip_address_valid", func(t *testing.T) {
		dir := t.TempDir()
		bundle, err := testcert.WriteMutualTLSBundle(dir, "127.0.0.1")
		if err != nil {
			t.Fatalf("WriteMutualTLSBundle: %v", err)
		}
		cfg := Defaults()
		cfg.Listen.TLS.CertFile = bundle.ServerCertFile
		cfg.Listen.TLS.KeyFile = bundle.ServerKeyFile
		cfg.Listen.TLS.ClientCAFile = bundle.CAFile
		cfg.Clients.Profiles = []ClientProfileConfig{
			{Name: "prof", Rules: []RuleConfig{{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"}}},
		}
		cfg.Clients.ClientCertificateProfiles = []ClientCertificateProfileAssignmentConfig{
			{Profile: "prof", IPAddresses: []string{"10.0.0.1"}},
		}
		err = Validate(&cfg)
		if err != nil && strings.Contains(err.Error(), "must contain at least one client certificate identity selector") {
			t.Fatalf("single valid ip_address should count as a selector (selectorCount++), got: %v", err)
		}
	})

	t.Run("cert_profile_single_uri_san_valid", func(t *testing.T) {
		dir := t.TempDir()
		bundle, err := testcert.WriteMutualTLSBundle(dir, "127.0.0.1")
		if err != nil {
			t.Fatalf("WriteMutualTLSBundle: %v", err)
		}
		cfg := Defaults()
		cfg.Listen.TLS.CertFile = bundle.ServerCertFile
		cfg.Listen.TLS.KeyFile = bundle.ServerKeyFile
		cfg.Listen.TLS.ClientCAFile = bundle.CAFile
		cfg.Clients.Profiles = []ClientProfileConfig{
			{Name: "prof", Rules: []RuleConfig{{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"}}},
		}
		cfg.Clients.ClientCertificateProfiles = []ClientCertificateProfileAssignmentConfig{
			{Profile: "prof", URISANs: []string{"https://example.com/client"}},
		}
		err = Validate(&cfg)
		if err != nil && strings.Contains(err.Error(), "must contain at least one client certificate identity selector") {
			t.Fatalf("single valid uri_san should count as a selector (selectorCount++), got: %v", err)
		}
	})

	t.Run("cert_profile_single_spiffe_id_valid", func(t *testing.T) {
		dir := t.TempDir()
		bundle, err := testcert.WriteMutualTLSBundle(dir, "127.0.0.1")
		if err != nil {
			t.Fatalf("WriteMutualTLSBundle: %v", err)
		}
		cfg := Defaults()
		cfg.Listen.TLS.CertFile = bundle.ServerCertFile
		cfg.Listen.TLS.KeyFile = bundle.ServerKeyFile
		cfg.Listen.TLS.ClientCAFile = bundle.CAFile
		cfg.Clients.Profiles = []ClientProfileConfig{
			{Name: "prof", Rules: []RuleConfig{{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"}}},
		}
		cfg.Clients.ClientCertificateProfiles = []ClientCertificateProfileAssignmentConfig{
			{Profile: "prof", SPIFFEIDs: []string{"spiffe://example.org/service"}},
		}
		err = Validate(&cfg)
		if err != nil && strings.Contains(err.Error(), "must contain at least one client certificate identity selector") {
			t.Fatalf("single valid spiffe_id should count as a selector (selectorCount++), got: %v", err)
		}
	})

	// ── CONDITIONALS_NEGATION validate.go:102 ─────────────────────────────────
	// `err != nil || interval <= 0` — if either side is negated, a watchdog
	// configured with a valid positive interval would spuriously error. The
	// existing "soon" and "0s" tests both leave one side true; this exercises
	// the happy path where both sides are false.
	t.Run("watchdog_valid_positive_interval_accepted", func(t *testing.T) {
		cfg := Defaults()
		cfg.Health.Watchdog.Enabled = true
		cfg.Health.Watchdog.Interval = "30s"
		err := Validate(&cfg)
		if err != nil && strings.Contains(err.Error(), "health.watchdog.interval") {
			t.Fatalf("valid positive watchdog interval should not error, got: %v", err)
		}
	})

	// ── CONDITIONALS_NEGATION validate.go:141 ─────────────────────────────────
	// `cfg.Reload.Enabled && cfg.Reload.Debounce != ""` — if the operator
	// flips, an enabled reload with an empty Debounce (the default skip case)
	// would still try to parse "" as a duration and spuriously error.
	t.Run("reload_enabled_empty_debounce_skipped", func(t *testing.T) {
		cfg := Defaults()
		cfg.Reload.Enabled = true
		cfg.Reload.Debounce = ""
		err := Validate(&cfg)
		if err != nil && strings.Contains(err.Error(), "reload.debounce") {
			t.Fatalf("empty reload.debounce should be skipped without parse error, got: %v", err)
		}
	})

	// ── CONDITIONALS_NEGATION validate.go:149 ─────────────────────────────────
	// `cfg.Reload.Enabled && cfg.Reload.PollInterval != ""` — same shape as
	// reload.debounce. An empty PollInterval is the documented "polling
	// disabled" sentinel; mutating == to != would force a parse error.
	t.Run("reload_enabled_empty_poll_interval_skipped", func(t *testing.T) {
		cfg := Defaults()
		cfg.Reload.Enabled = true
		cfg.Reload.PollInterval = ""
		err := Validate(&cfg)
		if err != nil && strings.Contains(err.Error(), "reload.poll_interval") {
			t.Fatalf("empty reload.poll_interval should be skipped without parse error, got: %v", err)
		}
	})

	// ── CONDITIONALS_NEGATION validate.go:143 and :151 ────────────────────────
	// `if err != nil` on the time.ParseDuration return — flipping to ==
	// would silently accept an invalid Debounce/PollInterval string. Test
	// both: with an unparseable value, Validate() must add the parse error.
	t.Run("reload_debounce_invalid_duration_rejected", func(t *testing.T) {
		cfg := Defaults()
		cfg.Reload.Enabled = true
		cfg.Reload.Debounce = "bogus"
		err := Validate(&cfg)
		if err == nil || !strings.Contains(err.Error(), `reload.debounce must be a valid Go duration string, got "bogus"`) {
			t.Fatalf("invalid reload.debounce should produce parse error, got: %v", err)
		}
	})

	t.Run("reload_poll_interval_invalid_duration_rejected", func(t *testing.T) {
		cfg := Defaults()
		cfg.Reload.Enabled = true
		cfg.Reload.PollInterval = "bogus"
		err := Validate(&cfg)
		if err == nil || !strings.Contains(err.Error(), `reload.poll_interval must be a valid Go duration string, got "bogus"`) {
			t.Fatalf("invalid reload.poll_interval should produce parse error, got: %v", err)
		}
	})

	// ── CONDITIONALS_BOUNDARY + CONDITIONALS_NEGATION validate.go:145 and :153
	// `else if d < 0` boundary. `d=0` must NOT add an error (boundary case)
	// AND `d=-1s` MUST add the negative-duration error (exercises the branch).
	t.Run("reload_debounce_zero_is_valid", func(t *testing.T) {
		cfg := Defaults()
		cfg.Reload.Enabled = true
		cfg.Reload.Debounce = "0s"
		err := Validate(&cfg)
		if err != nil && strings.Contains(err.Error(), "reload.debounce") {
			t.Fatalf("zero reload.debounce should be valid, got: %v", err)
		}
	})

	t.Run("reload_debounce_negative_rejected", func(t *testing.T) {
		cfg := Defaults()
		cfg.Reload.Enabled = true
		cfg.Reload.Debounce = "-1s"
		err := Validate(&cfg)
		if err == nil || !strings.Contains(err.Error(), `reload.debounce must be >= 0, got "-1s"`) {
			t.Fatalf("negative reload.debounce should be rejected, got: %v", err)
		}
	})

	t.Run("reload_poll_interval_zero_is_valid", func(t *testing.T) {
		cfg := Defaults()
		cfg.Reload.Enabled = true
		cfg.Reload.PollInterval = "0s"
		err := Validate(&cfg)
		if err != nil && strings.Contains(err.Error(), "reload.poll_interval") {
			t.Fatalf("zero reload.poll_interval should be valid, got: %v", err)
		}
	})

	t.Run("reload_poll_interval_negative_rejected", func(t *testing.T) {
		cfg := Defaults()
		cfg.Reload.Enabled = true
		cfg.Reload.PollInterval = "-1s"
		err := Validate(&cfg)
		if err == nil || !strings.Contains(err.Error(), `reload.poll_interval must be >= 0, got "-1s"`) {
			t.Fatalf("negative reload.poll_interval should be rejected, got: %v", err)
		}
	})

	// ── CONDITIONALS_NEGATION validate.go:301 ─────────────────────────────────
	// `strings.TrimSpace(kl.SubjectPattern) == ""` — if mutated to !=, a valid
	// non-empty subject_pattern would spuriously error as "required". Existing
	// tests only exercise the empty/whitespace-only path.
	t.Run("keyless_valid_subject_pattern_accepted", func(t *testing.T) {
		cfg := Defaults()
		cfg.PolicyBundle.Enabled = true
		cfg.PolicyBundle.SignaturePath = "/tmp/sig.json"
		cfg.PolicyBundle.AllowedKeyless = []PolicyBundleKeyless{
			{Issuer: "https://accounts.google.com", SubjectPattern: ".*@example\\.com"},
		}
		err := Validate(&cfg)
		if err != nil && strings.Contains(err.Error(), "subject_pattern is required") {
			t.Fatalf("valid non-empty subject_pattern should not trigger 'required' error, got: %v", err)
		}
	})

	// Empty cert profile (no selectors at all) must still error.
	t.Run("cert_profile_no_selectors_errors", func(t *testing.T) {
		dir := t.TempDir()
		bundle, err := testcert.WriteMutualTLSBundle(dir, "127.0.0.1")
		if err != nil {
			t.Fatalf("WriteMutualTLSBundle: %v", err)
		}
		cfg := Defaults()
		cfg.Listen.TLS.CertFile = bundle.ServerCertFile
		cfg.Listen.TLS.KeyFile = bundle.ServerKeyFile
		cfg.Listen.TLS.ClientCAFile = bundle.CAFile
		cfg.Clients.Profiles = []ClientProfileConfig{
			{Name: "prof", Rules: []RuleConfig{{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"}}},
		}
		cfg.Clients.ClientCertificateProfiles = []ClientCertificateProfileAssignmentConfig{
			{Profile: "prof"},
		}
		err = Validate(&cfg)
		if err == nil {
			t.Fatal("expected error for cert profile with no selectors")
		}
		if !strings.Contains(err.Error(), "must contain at least one client certificate identity selector") {
			t.Fatalf("expected selector-required error, got: %v", err)
		}
	})

	// ── CONDITIONALS_BOUNDARY validate.go:1254:8 ───────────────────────────────
	// `r < 0x20` — the C0 control-character upper bound. Space (0x20) is the
	// first non-control byte, so it must NOT be flagged; 0x1f must be.
	t.Run("containsControlOrNUL_boundary_at_0x20", func(t *testing.T) {
		if containsControlOrNUL(" ") {
			t.Fatal("containsControlOrNUL(space, 0x20) = true, want false: space is not a control character")
		}
		if !containsControlOrNUL("\x1f") {
			t.Fatal("containsControlOrNUL(0x1f) = false, want true: 0x1f is the last C0 control character")
		}
	})

	// ── ARITHMETIC_BASE validate.go:1781:141 ───────────────────────────────────
	// i+1 in the allowed_env_values entry-number error message — a rejected
	// second entry must be reported as "entry 2", not "entry 0" (i-1).
	t.Run("exec_allowed_env_values_index_arithmetic", func(t *testing.T) {
		cfg := Defaults()
		cfg.RequestBody.Exec.AllowedEnvValues = []string{
			"CALLBACK_URL=http://127.0.0.1:3000/callback",
			"NOT_A_VALID_ENTRY",
		}
		err := Validate(&cfg)
		if err == nil || !strings.Contains(err.Error(), "allowed_env_values entry 2") {
			t.Fatalf("Validate() = %v, want error reporting the second entry as \"entry 2\"", err)
		}
	})
}

func TestNormalizeAllowedBindMount(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
		ok    bool
	}{
		{name: "empty", input: "", want: "", ok: false},
		{name: "relative", input: "srv/data", want: "", ok: false},
		{name: "root", input: "/", want: "/", ok: true},
		{name: "absolute clean", input: "/srv/data", want: "/srv/data", ok: true},
		{name: "absolute cleaned", input: "/srv/../srv/data", want: "/srv/data", ok: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := normalizeAllowedBindMount(tt.input)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("normalizeAllowedBindMount(%q) = (%q, %v), want (%q, %v)", tt.input, got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestValidateGlobalConcurrency(t *testing.T) {
	tests := []struct {
		name       string
		gc         *GlobalConcurrencyConfig
		wantSubstr string // empty = expect no error
	}{
		{name: "nil ok", gc: nil},
		{name: "positive ok", gc: &GlobalConcurrencyConfig{MaxInflight: 100}},
		{
			name:       "zero rejected",
			gc:         &GlobalConcurrencyConfig{MaxInflight: 0},
			wantSubstr: "clients.global_concurrency.max_inflight must be > 0",
		},
		{
			name:       "negative rejected",
			gc:         &GlobalConcurrencyConfig{MaxInflight: -1},
			wantSubstr: "clients.global_concurrency.max_inflight must be > 0",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.Clients.GlobalConcurrency = tt.gc
			err := Validate(&cfg)
			if tt.wantSubstr == "" {
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantSubstr)
			}
			if !strings.Contains(err.Error(), tt.wantSubstr) {
				t.Fatalf("expected error containing %q, got: %v", tt.wantSubstr, err)
			}
		})
	}
}

func TestValidateLimitsConfig_Priority(t *testing.T) {
	tests := []struct {
		name       string
		cfg        LimitsConfig
		wantSubstr string // empty = expect no error
	}{
		{name: "empty priority defaults", cfg: LimitsConfig{}},
		{name: "low ok", cfg: LimitsConfig{Priority: "low"}},
		{name: "normal ok", cfg: LimitsConfig{Priority: "normal"}},
		{name: "high ok", cfg: LimitsConfig{Priority: "high"}},
		{name: "case insensitive", cfg: LimitsConfig{Priority: "HIGH"}},
		{name: "whitespace trimmed", cfg: LimitsConfig{Priority: "  low  "}},
		{
			name:       "invalid value",
			cfg:        LimitsConfig{Priority: "emergency"},
			wantSubstr: "priority must be one of low|normal|high",
		},
		{
			name:       "invalid value: medium",
			cfg:        LimitsConfig{Priority: "medium"},
			wantSubstr: `got "medium"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := validateLimitsConfig("clients.profiles[0].limits", tt.cfg)
			if tt.wantSubstr == "" {
				if len(errs) != 0 {
					t.Fatalf("expected no errors, got: %v", errs)
				}
				return
			}
			if len(errs) == 0 {
				t.Fatalf("expected error containing %q, got none", tt.wantSubstr)
			}
			found := false
			for _, e := range errs {
				if strings.Contains(e, tt.wantSubstr) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected error containing %q, got: %v", tt.wantSubstr, errs)
			}
		})
	}
}

func TestValidateLimitsConfig_Rate(t *testing.T) {
	tests := []struct {
		name       string
		cfg        LimitsConfig
		wantSubstr string // empty = expect no error
	}{
		{
			name: "valid: rate and burst both positive",
			cfg:  LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 10, Burst: 20}},
		},
		{
			name: "valid: burst 0 defaults to tokens_per_second",
			cfg:  LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 10, Burst: 0}},
		},
		{
			name:       "tokens_per_second zero rejected",
			cfg:        LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 0, Burst: 10}},
			wantSubstr: "tokens_per_second must be > 0",
		},
		{
			name:       "tokens_per_second negative rejected",
			cfg:        LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: -5, Burst: 10}},
			wantSubstr: "tokens_per_second must be > 0",
		},
		{
			name:       "burst below tokens_per_second rejected",
			cfg:        LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 10, Burst: 5}},
			wantSubstr: "burst must be >= tokens_per_second",
		},
		{
			name:       "burst negative rejected",
			cfg:        LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 10, Burst: -1}},
			wantSubstr: "burst must not be negative",
		},
		{
			name: "valid: fractional rate with burst omitted",
			cfg:  LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 0.5}},
		},
		{
			name: "valid: fractional rate with adequate burst",
			cfg:  LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 0.5, Burst: 1}},
		},
		{
			name: "valid: fractional rate with burst of several tokens",
			cfg:  LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 0.25, Burst: 4}},
		},
		{
			name:       "fractional rate with burst equal to the rate rejected",
			cfg:        LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 0.5, Burst: 0.5}},
			wantSubstr: "burst must be >= 1",
		},
		{
			name:       "fractional burst above the rate but below one rejected",
			cfg:        LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 0.25, Burst: 0.75}},
			wantSubstr: "burst must be >= 1",
		},
		{
			name: "valid: fractional rate omitted burst allows a one-token endpoint cost",
			cfg: LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 0.5, EndpointCosts: []EndpointCostConfig{
				{Path: "/containers/json", Cost: 1},
			}}},
		},
		{
			name: "fractional rate omitted burst rejects a cost above the one-token floor",
			cfg: LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 0.5, EndpointCosts: []EndpointCostConfig{
				{Path: "/build", Cost: 2},
			}}},
			wantSubstr: "must not exceed effective burst",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := validateLimitsConfig("clients.profiles[0].limits", tt.cfg)
			if tt.wantSubstr == "" {
				if len(errs) != 0 {
					t.Fatalf("expected no errors, got: %v", errs)
				}
				return
			}
			if len(errs) == 0 {
				t.Fatalf("expected error containing %q, got none", tt.wantSubstr)
			}
			found := false
			for _, e := range errs {
				if strings.Contains(e, tt.wantSubstr) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected error containing %q, got: %v", tt.wantSubstr, errs)
			}
		})
	}
}

// TestValidateLimitsConfig_RateBoundaryEqualities pins down the strict-vs-
// inclusive comparison operators in validateLimitsConfig (validate.go:629,
// 634, 639). The existing tests catch obvious negative / clearly-wrong
// inputs but pass under several boundary-flipping mutations:
//
//   - `<= 0` → `< 0` on TokensPerSecond would accept zero (silently
//     disables rate limiting on the profile).
//   - `< 0` → `<= 0` on Burst would reject the documented 0-defaults form.
//   - `< TokensPerSecond` → `<= TokensPerSecond` on the burst/rate ratio
//     would reject burst == tokens_per_second, the natural minimum.
//
// Each case below tests the inputs that differ by exactly one between the
// original and the mutated operator.
func TestValidateLimitsConfig_RateBoundaryEqualities(t *testing.T) {
	tests := []struct {
		name        string
		cfg         LimitsConfig
		expectError bool
	}{
		{
			name:        "tokens_per_second exactly 1 accepted (boundary above <=0)",
			cfg:         LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 1, Burst: 1}},
			expectError: false,
		},
		{
			name:        "burst exactly equal to tokens_per_second accepted",
			cfg:         LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 10, Burst: 10}},
			expectError: false,
		},
		{
			name:        "burst exactly zero defaults to tokens_per_second",
			cfg:         LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 10, Burst: 0}},
			expectError: false,
		},
		{
			name:        "burst one below tokens_per_second rejected",
			cfg:         LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 10, Burst: 9}},
			expectError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := validateLimitsConfig("clients.profiles[0].limits", tt.cfg)
			if tt.expectError && len(errs) == 0 {
				t.Fatalf("expected error, got none")
			}
			if !tt.expectError && len(errs) != 0 {
				t.Fatalf("expected no error, got: %v", errs)
			}
		})
	}
}

// TestValidateEndpointCosts_BoundaryEqualities pins down the strict-vs-
// inclusive operators in validateEndpointCosts (validate.go:672, 675).
//
//   - `< 1` → `<= 1` would reject Cost==1, the documented minimum.
//   - `> effectiveBurst` → `>= effectiveBurst` would reject Cost ==
//     effectiveBurst, which is the maximum cost a request could ever
//     actually pay without permanently 429-ing.
//   - `> 0` → `>= 0` on the burst guard would change which costs the
//     burst check applies to when effectiveBurst is exactly 0 (i.e., the
//     no-burst-configured case).
func TestValidateEndpointCosts_BoundaryEqualities(t *testing.T) {
	tests := []struct {
		name           string
		costs          []EndpointCostConfig
		effectiveBurst float64
		expectError    bool
	}{
		{
			name:           "cost exactly 1 accepted",
			costs:          []EndpointCostConfig{{Path: "/build", Cost: 1}},
			effectiveBurst: 10,
			expectError:    false,
		},
		{
			name:           "cost exactly equal to effective burst accepted",
			costs:          []EndpointCostConfig{{Path: "/build", Cost: 10}},
			effectiveBurst: 10,
			expectError:    false,
		},
		{
			name:           "cost one above effective burst rejected",
			costs:          []EndpointCostConfig{{Path: "/build", Cost: 11}},
			effectiveBurst: 10,
			expectError:    true,
		},
		{
			name:           "effectiveBurst zero skips burst check (cost positive accepted)",
			costs:          []EndpointCostConfig{{Path: "/build", Cost: 100}},
			effectiveBurst: 0,
			expectError:    false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := validateEndpointCosts("clients.profiles[0].limits.rate.endpoint_costs", tt.costs, tt.effectiveBurst)
			if tt.expectError && len(errs) == 0 {
				t.Fatalf("expected error, got none")
			}
			if !tt.expectError && len(errs) != 0 {
				t.Fatalf("expected no error, got: %v", errs)
			}
		})
	}
}

// TestValidateConcurrency_BoundaryEqualities pins down the strict-vs-
// inclusive operator in validateLimitsConfig's concurrency check
// (validate.go:648) and the parallel global_concurrency check
// (validate.go:452). Both use `<= 0` to reject; a mutation to `< 0` would
// accept max_inflight=0 (silently disables every request — closes the
// admission gate).
func TestValidateConcurrency_BoundaryEqualities(t *testing.T) {
	t.Run("profile-level max_inflight=1 accepted", func(t *testing.T) {
		errs := validateLimitsConfig("clients.profiles[0].limits", LimitsConfig{
			Concurrency: &ConcurrencyConfig{MaxInflight: 1},
		})
		if len(errs) != 0 {
			t.Fatalf("expected no error, got: %v", errs)
		}
	})
	t.Run("profile-level max_inflight=0 rejected", func(t *testing.T) {
		errs := validateLimitsConfig("clients.profiles[0].limits", LimitsConfig{
			Concurrency: &ConcurrencyConfig{MaxInflight: 0},
		})
		if len(errs) == 0 {
			t.Fatalf("expected error for max_inflight=0, got none")
		}
	})
}

func TestValidateConcurrency_MaxStreams(t *testing.T) {
	neg, zero, ok := int64(-1), int64(0), int64(32)
	tests := []struct {
		name    string
		streams *int64
		wantErr bool
	}{
		{"unset", nil, false},
		{"zero means unlimited", &zero, false},
		{"positive", &ok, false},
		{"negative rejected", &neg, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			errs := validateLimitsConfig("clients.profiles[0].limits", LimitsConfig{
				Concurrency: &ConcurrencyConfig{MaxInflight: 4, MaxStreams: tc.streams},
			})
			if tc.wantErr != (len(errs) > 0) {
				t.Fatalf("errs = %v, wantErr %v", errs, tc.wantErr)
			}
			if tc.wantErr && !strings.Contains(errs[0], "max_streams") {
				t.Fatalf("error should name max_streams: %v", errs)
			}
		})
	}
}

// Negative burst must surface its own error rather than collide with the
// burst<tokens_per_second message; the burst<0 case is mutually exclusive
// with the burst<tokens_per_second case in validateLimitsConfig.
func TestValidateLimitsConfig_NegativeBurstDoesNotProduceDoubleError(t *testing.T) {
	errs := validateLimitsConfig("clients.profiles[0].limits", LimitsConfig{
		Rate: &RateLimitConfig{TokensPerSecond: 10, Burst: -1},
	})
	negCount := 0
	rangeCount := 0
	for _, e := range errs {
		if strings.Contains(e, "burst must not be negative") {
			negCount++
		}
		if strings.Contains(e, "burst must be >= tokens_per_second") {
			rangeCount++
		}
	}
	if negCount != 1 {
		t.Fatalf("expected exactly one 'burst must not be negative' error, got %d: %v", negCount, errs)
	}
	if rangeCount != 0 {
		t.Fatalf("expected no 'burst must be >= tokens_per_second' when burst is negative, got %d: %v", rangeCount, errs)
	}
}

func TestValidateLimitsConfig_Concurrency(t *testing.T) {
	tests := []struct {
		name       string
		cfg        LimitsConfig
		wantSubstr string
	}{
		{name: "positive ok", cfg: LimitsConfig{Concurrency: &ConcurrencyConfig{MaxInflight: 5}}},
		{
			name:       "zero rejected",
			cfg:        LimitsConfig{Concurrency: &ConcurrencyConfig{MaxInflight: 0}},
			wantSubstr: "concurrency.max_inflight must be > 0",
		},
		{
			name:       "negative rejected",
			cfg:        LimitsConfig{Concurrency: &ConcurrencyConfig{MaxInflight: -1}},
			wantSubstr: "concurrency.max_inflight must be > 0",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := validateLimitsConfig("clients.profiles[0].limits", tt.cfg)
			if tt.wantSubstr == "" {
				if len(errs) != 0 {
					t.Fatalf("expected no errors, got: %v", errs)
				}
				return
			}
			if len(errs) == 0 {
				t.Fatalf("expected error containing %q, got none", tt.wantSubstr)
			}
			found := false
			for _, e := range errs {
				if strings.Contains(e, tt.wantSubstr) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected error containing %q, got: %v", tt.wantSubstr, errs)
			}
		})
	}
}

func TestValidateClientProfile_Mode(t *testing.T) {
	rules := []RuleConfig{
		{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
	}
	tests := []struct {
		name       string
		mode       string
		wantSubstr string // empty = expect no mode error
	}{
		{name: "empty defaults to enforce", mode: ""},
		{name: "enforce explicit", mode: "enforce"},
		{name: "warn", mode: "warn"},
		{name: "audit", mode: "audit"},
		{name: "uppercase accepted", mode: "Audit"},
		{name: "unknown rejected", mode: "observe", wantSubstr: "mode must be one of enforce|warn|audit"},
		{name: "bool-like rejected", mode: "true", wantSubstr: "mode must be one of enforce|warn|audit"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profile := ClientProfileConfig{Name: "p", Mode: tt.mode, Rules: rules}
			errs := validateClientProfile(0, profile, map[string]struct{}{}, "")
			matched := false
			for _, e := range errs {
				if tt.wantSubstr != "" && strings.Contains(e, tt.wantSubstr) {
					matched = true
				}
			}
			switch {
			case tt.wantSubstr == "":
				for _, e := range errs {
					if strings.Contains(e, "mode must be") {
						t.Fatalf("unexpected mode error: %v", e)
					}
				}
			case !matched:
				t.Fatalf("expected mode error containing %q, got: %v", tt.wantSubstr, errs)
			}
		})
	}
}

func TestValidateEndpointCosts(t *testing.T) {
	tests := []struct {
		name           string
		costs          []EndpointCostConfig
		effectiveBurst float64
		wantSubstr     string // substring expected in the first error; empty = no error
	}{
		{
			name:           "valid: single rule under burst",
			costs:          []EndpointCostConfig{{Path: "/build", Cost: 5}},
			effectiveBurst: 10,
		},
		{
			name:           "valid: method-scoped rule",
			costs:          []EndpointCostConfig{{Path: "/containers/create", Methods: []string{"POST"}, Cost: 3}},
			effectiveBurst: 10,
		},
		{
			name:           "invalid: empty path",
			costs:          []EndpointCostConfig{{Path: "", Cost: 2}},
			effectiveBurst: 10,
			wantSubstr:     "path is required",
		},
		{
			name:           "invalid: cost below 1",
			costs:          []EndpointCostConfig{{Path: "/build", Cost: 0}},
			effectiveBurst: 10,
			wantSubstr:     "cost must be >= 1",
		},
		{
			name:           "invalid: cost exceeds burst",
			costs:          []EndpointCostConfig{{Path: "/build", Cost: 50}},
			effectiveBurst: 10,
			wantSubstr:     "must not exceed effective burst",
		},
		{
			name:           "invalid: empty method string",
			costs:          []EndpointCostConfig{{Path: "/build", Methods: []string{""}, Cost: 2}},
			effectiveBurst: 10,
			wantSubstr:     "methods[0] must not be empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := validateEndpointCosts("clients.profiles[0].limits.rate.endpoint_costs", tt.costs, tt.effectiveBurst)
			if tt.wantSubstr == "" {
				if len(errs) != 0 {
					t.Fatalf("expected no errors, got: %v", errs)
				}
				return
			}
			if len(errs) == 0 {
				t.Fatalf("expected error containing %q, got none", tt.wantSubstr)
			}
			found := false
			for _, e := range errs {
				if strings.Contains(e, tt.wantSubstr) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected error containing %q, got: %v", tt.wantSubstr, errs)
			}
		})
	}
}

// TestValidateLimitsConfig_PackedBurstLimit verifies the upper bound on burst
// introduced by the packed 16.16 token field. The integer part of the field is
// 16 bits, so burst (and therefore tokens_per_second, since burst >= tps) must
// not exceed 65535.
func TestValidateLimitsConfig_PackedBurstLimit(t *testing.T) {
	tests := []struct {
		name       string
		cfg        LimitsConfig
		wantSubstr string // empty = want no error
	}{
		{
			name: "burst at packed field limit is valid",
			cfg:  LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 65535, Burst: 65535}},
		},
		{
			name:       "burst one above packed field limit is rejected",
			cfg:        LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 65535, Burst: 65536}},
			wantSubstr: "must not exceed 65535",
		},
		{
			name: "burst zero (defaults to tps) at limit is valid",
			cfg:  LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 65535, Burst: 0}},
		},
		{
			name:       "burst zero (defaults to tps) above limit is rejected",
			cfg:        LimitsConfig{Rate: &RateLimitConfig{TokensPerSecond: 65536, Burst: 0}},
			wantSubstr: "must not exceed 65535",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := validateLimitsConfig("clients.profiles[0].limits", tt.cfg)
			if tt.wantSubstr == "" {
				if len(errs) != 0 {
					t.Fatalf("expected no errors, got: %v", errs)
				}
				return
			}
			found := false
			for _, e := range errs {
				if strings.Contains(e, tt.wantSubstr) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected error containing %q, got: %v", tt.wantSubstr, errs)
			}
		})
	}
}

func TestValidateWatchdogExitAfter(t *testing.T) {
	cases := []struct {
		name      string
		enabled   bool
		exitAfter string
		wantErr   string
	}{
		{"default off", false, "0s", ""},
		{"empty ok", true, "", ""},
		{"valid", true, "30s", ""},
		{"invalid", true, "soon", `health.watchdog.exit_after must be a non-negative duration, got "soon"`},
		{"negative", true, "-1s", `health.watchdog.exit_after must be a non-negative duration, got "-1s"`},
		{"needs watchdog", false, "30s", "health.watchdog.exit_after requires health.watchdog.enabled"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.Health.Watchdog.Enabled = tc.enabled
			cfg.Health.Watchdog.ExitAfter = tc.exitAfter
			err := Validate(&cfg)
			if tc.wantErr == "" {
				if err != nil && strings.Contains(err.Error(), "exit_after") {
					t.Fatalf("unexpected exit_after error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestValidateExecAllowedUsers(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.Exec.AllowedUsers = []string{"", "app", "1000:1000"}
	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate() error = %v, want nil (the empty string is a valid entry)", err)
	}

	for name, entries := range map[string][]string{
		"padded":    {" app"},
		"trailing":  {"app "},
		"duplicate": {"app", "app"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := Defaults()
			cfg.RequestBody.Exec.AllowedUsers = entries
			err := Validate(&cfg)
			if err == nil || !strings.Contains(err.Error(), "request_body.exec.allowed_users") {
				t.Fatalf("Validate() = %v, want an allowed_users error", err)
			}
		})
	}
}

func TestValidateGroupAddAndExtraHostAllowlists(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{"valid container_create", func(c *Config) {
			c.RequestBody.ContainerCreate.AllowedGroupAdd = []string{"0", "44", "4294967295"}
			c.RequestBody.ContainerCreate.AllowedExtraHosts = []string{"host.docker.internal:host-gateway", "*.internal:10.0.0.1", "db:2001:db8::1"}
		}, ""},
		{"valid libpod", func(c *Config) {
			c.RequestBody.LibpodContainerCreate.AllowedGroupAdd = []string{"995"}
			c.RequestBody.LibpodContainerCreate.AllowedExtraHosts = []string{"*:host-gateway"}
		}, ""},
		{"gid name", func(c *Config) { c.RequestBody.ContainerCreate.AllowedGroupAdd = []string{"docker"} }, `request_body.container_create.allowed_group_add entries must be canonical numeric gids`},
		{"gid leading zero", func(c *Config) { c.RequestBody.ContainerCreate.AllowedGroupAdd = []string{"044"} }, `"044"`},
		{"gid plus", func(c *Config) { c.RequestBody.ContainerCreate.AllowedGroupAdd = []string{"+44"} }, `"+44"`},
		{"gid space", func(c *Config) { c.RequestBody.ContainerCreate.AllowedGroupAdd = []string{" 44"} }, `" 44"`},
		{"gid negative", func(c *Config) { c.RequestBody.ContainerCreate.AllowedGroupAdd = []string{"-1"} }, `"-1"`},
		{"gid overflow", func(c *Config) { c.RequestBody.ContainerCreate.AllowedGroupAdd = []string{"4294967296"} }, `"4294967296"`},
		{"libpod gid", func(c *Config) { c.RequestBody.LibpodContainerCreate.AllowedGroupAdd = []string{"wheel"} }, `request_body.libpod_container_create.allowed_group_add`},
		{"host no colon", func(c *Config) { c.RequestBody.ContainerCreate.AllowedExtraHosts = []string{"db"} }, `request_body.container_create.allowed_extra_hosts entries must be host:address`},
		{"host empty address", func(c *Config) { c.RequestBody.ContainerCreate.AllowedExtraHosts = []string{"db:"} }, `"db:"`},
		{"host bad address", func(c *Config) { c.RequestBody.ContainerCreate.AllowedExtraHosts = []string{"db:example.com"} }, `"db:example.com"`},
		{"host glob address", func(c *Config) { c.RequestBody.ContainerCreate.AllowedExtraHosts = []string{"db:10.0.0.*"} }, `"db:10.0.0.*"`},
		{"host semicolon", func(c *Config) {
			c.RequestBody.ContainerCreate.AllowedExtraHosts = []string{"*.internal;google.com:10.0.0.1"}
		}, `"*.internal;google.com:10.0.0.1"`},
		{"libpod host semicolon", func(c *Config) { c.RequestBody.LibpodContainerCreate.AllowedExtraHosts = []string{"a;b:10.0.0.1"} }, `request_body.libpod_container_create.allowed_extra_hosts`},
		{"libpod host", func(c *Config) { c.RequestBody.LibpodContainerCreate.AllowedExtraHosts = []string{":1.2.3.4"} }, `request_body.libpod_container_create.allowed_extra_hosts`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			tt.mutate(&cfg)
			err := Validate(&cfg)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestValidateGroupAddAllowlistRejectedInClientProfile(t *testing.T) {
	cfg := Defaults()
	cfg.Clients.Profiles = []ClientProfileConfig{{Name: "p"}}
	cfg.Clients.Profiles[0].RequestBody.ContainerCreate.AllowedGroupAdd = []string{"docker"}
	err := Validate(&cfg)
	if err == nil || !strings.Contains(err.Error(), "allowed_group_add") || !strings.Contains(err.Error(), `"docker"`) {
		t.Fatalf("Validate() = %v, want allowed_group_add error naming docker", err)
	}
}

func TestBindGrantConfigurationRequiresCanonicalPaths(t *testing.T) {
	config := ContainerCreateRequestBodyConfig{AllowedBindMounts: []string{"/srv/project/."}}
	if problems := validateContainerCreateConfig("request_body", config); len(problems) != 1 {
		t.Fatalf("configuration returned %v, want a noncanonical path error", problems)
	}
}

func TestValidateLibpodAllowedSecrets(t *testing.T) {
	tests := []struct {
		name    string
		entries []string
		wantErr string
	}{
		{"unset", nil, ""},
		{"names and globs", []string{"db-password", "api-*", "A_b.9", "*"}, ""},
		{"empty entry", []string{""}, `request_body.libpod_container_create.allowed_secrets entries must be secret names`},
		{"padded entry", []string{" db"}, `" db"`},
		{"path", []string{"a/b"}, `"a/b"`},
		{"question mark", []string{"db-?"}, `"db-?"`},
		{"comma", []string{"a,b"}, `"a,b"`},
		{"too long", []string{strings.Repeat("a", 254)}, `allowed_secrets entries`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.RequestBody.LibpodContainerCreate.AllowedSecrets = tt.entries
			err := Validate(&cfg)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}

	cfg := Defaults()
	cfg.Clients.Profiles = []ClientProfileConfig{{Name: "p"}}
	cfg.Clients.Profiles[0].RequestBody.LibpodContainerCreate.AllowedSecrets = []string{"a b"}
	if err := Validate(&cfg); err == nil || !strings.Contains(err.Error(), "allowed_secrets") {
		t.Fatalf("a client profile entry must be validated too, got %v", err)
	}
}

func TestLibpodAllowedSecretsReachesFilterOptions(t *testing.T) {
	cfg := RequestBodyConfig{}
	cfg.LibpodContainerCreate.AllowedSecrets = []string{"db-*"}
	opts := cfg.LibpodContainerCreate.ToFilterOptions()
	if len(opts.AllowedSecrets) != 1 || opts.AllowedSecrets[0] != "db-*" {
		t.Fatalf("AllowedSecrets = %v", opts.AllowedSecrets)
	}
}
