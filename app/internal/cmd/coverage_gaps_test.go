package cmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/ui"
)

// ---- invalidClientProfileHandler (was 0%) ----------------------------------

func TestInvalidClientProfileHandler(t *testing.T) {
	handler := invalidClientProfileHandler()

	req := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
	meta := &logging.RequestMeta{}
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if !strings.Contains(rec.Body.String(), "client profile config invalid") {
		t.Fatalf("body = %q, want message containing 'client profile config invalid'", rec.Body.String())
	}
	if meta.Decision != "deny" || meta.Reason != "client profile config invalid" {
		t.Fatalf("meta = %+v, want deny/client profile config invalid", meta)
	}
}

// ---- buildServeHandler: invalid profile config → invalidClientProfileHandler

func TestBuildServeHandler_InvalidClientProfileConfig(t *testing.T) {
	cfg := config.Defaults()
	cfg.Upstream.Socket = shortSocketPath(t, "missing-profile")
	cfg.Health.Enabled = false
	cfg.Log.AccessLog = false
	// A profile that allows exec endpoints without AllowedCommands set
	// triggers validateBodyBlindWriteRulesForPolicy to return an error.
	cfg.Clients.Profiles = []config.ClientProfileConfig{
		{
			Name: "bad-profile",
			Rules: []config.RuleConfig{
				{Match: config.MatchConfig{Method: http.MethodPost, Path: "/containers/**"}, Action: "allow"},
				{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
			},
			// No RequestBody.Exec.AllowedCommands → blind-write validation fails.
		},
	}

	handler := buildServeHandler(t, &cfg, newDiscardLogger(), nil, nil, newServeTestDeps())

	req := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusInternalServerError, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "client profile config invalid") {
		t.Fatalf("body = %q, want client profile config invalid", rec.Body.String())
	}
}

// ---- compileClientProfiles: validation error ----

func TestCompileClientProfiles_ValidationError(t *testing.T) {
	cfg := config.Defaults()
	// Profile allows POST /containers/** (covers exec/start) without
	// AllowedCommands, so validateBodyBlindWriteRulesForPolicy returns an
	// error naming the profile.
	cfg.Clients.Profiles = []config.ClientProfileConfig{
		{
			Name: "bad-profile",
			Rules: []config.RuleConfig{
				{Match: config.MatchConfig{Method: http.MethodPost, Path: "/containers/**"}, Action: "allow"},
				{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
			},
		},
	}

	_, err := compileClientProfiles(&cfg)
	if err == nil {
		t.Fatal("expected compileClientProfiles() to fail for blind-write validation")
	}
	if !strings.Contains(err.Error(), "bad-profile") {
		t.Fatalf("expected profile name in error, got: %v", err)
	}
}

// ---- buildServeClientProfiles: propagates error ----

func TestBuildServeClientProfiles_Error(t *testing.T) {
	cfg := config.Defaults()
	// Same trigger: exec allowed without AllowedCommands.
	cfg.Clients.Profiles = []config.ClientProfileConfig{
		{
			Name: "bad",
			Rules: []config.RuleConfig{
				{Match: config.MatchConfig{Method: http.MethodPost, Path: "/containers/**"}, Action: "allow"},
				{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
			},
		},
	}

	_, err := buildServeClientProfiles(&cfg, nil)
	if err == nil {
		t.Fatal("expected buildServeClientProfiles() to fail")
	}
}

// TestBuildServeClientProfiles_PropagatesInsecureAllowBodyBlindWrites covers
// gap G-exec for the per-profile path: insecure_allow_body_blind_writes is a
// global setting (not per-profile, per rules.go), so every compiled profile's
// PolicyConfig.Exec.AllowBlindWrites must reflect the top-level flag, not just
// the default policy built by servePolicyConfig.
func TestBuildServeClientProfiles_PropagatesInsecureAllowBodyBlindWrites(t *testing.T) {
	cfg := config.Defaults()
	cfg.InsecureAllowBodyBlindWrites = true
	cfg.Clients.Profiles = []config.ClientProfileConfig{
		{
			Name: "blind-exec",
			Rules: []config.RuleConfig{
				{Match: config.MatchConfig{Method: http.MethodPost, Path: "/containers/*/exec"}, Action: "allow"},
				{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
			},
		},
	}

	profiles, err := buildServeClientProfiles(&cfg, nil)
	if err != nil {
		t.Fatalf("buildServeClientProfiles() error = %v", err)
	}
	profile, ok := profiles["blind-exec"]
	if !ok {
		t.Fatal("expected \"blind-exec\" profile to compile")
	}
	if !profile.Exec.AllowBlindWrites {
		t.Fatal("profile PolicyConfig.Exec.AllowBlindWrites = false, want true (global flag must propagate to profiles)")
	}

	cfg.InsecureAllowBodyBlindWrites = false
	cfg.Clients.Profiles[0].Rules[0].Match = config.MatchConfig{Method: http.MethodGet, Path: "/containers/json"}
	profiles, err = buildServeClientProfiles(&cfg, nil)
	if err != nil {
		t.Fatalf("buildServeClientProfiles() with flag disabled error = %v", err)
	}
	if profiles["blind-exec"].Exec.AllowBlindWrites {
		t.Fatal("profile PolicyConfig.Exec.AllowBlindWrites = true, want false when the global flag is disabled")
	}
}

// ---- clientCertificateProfiles: non-empty input ----

func TestClientCertificateProfiles_NonEmpty(t *testing.T) {
	input := []config.ClientCertificateProfileAssignmentConfig{
		{
			Profile:             "cert-profile",
			CommonNames:         []string{"client-1"},
			DNSNames:            []string{"client.internal"},
			IPAddresses:         []string{"10.0.0.1"},
			URISANs:             []string{"urn:example:client"},
			SPIFFEIDs:           []string{"spiffe://example.com/client"},
			PublicKeySHA256Pins: []string{strings.Repeat("a", 64)},
		},
	}

	result := clientCertificateProfiles(input)
	if len(result) != 1 {
		t.Fatalf("got %d assignments, want 1", len(result))
	}
	a := result[0]
	if a.Profile != "cert-profile" {
		t.Fatalf("Profile = %q, want cert-profile", a.Profile)
	}
	if len(a.CommonNames) != 1 || a.CommonNames[0] != "client-1" {
		t.Fatalf("CommonNames = %v, want [client-1]", a.CommonNames)
	}
	if len(a.IPAddresses) != 1 || a.IPAddresses[0] != "10.0.0.1" {
		t.Fatalf("IPAddresses = %v, want [10.0.0.1]", a.IPAddresses)
	}
	if len(a.PublicKeySHA256Pins) != 1 || a.PublicKeySHA256Pins[0] != strings.Repeat("a", 64) {
		t.Fatalf("PublicKeySHA256Pins = %v, want configured pin", a.PublicKeySHA256Pins)
	}
}

// ---- clientUnixPeerProfiles: non-empty input ----

func TestClientUnixPeerProfiles_NonEmpty(t *testing.T) {
	input := []config.ClientUnixPeerProfileAssignmentConfig{
		{
			Profile: "peer-profile",
			UIDs:    []uint32{1001, 1002},
			GIDs:    []uint32{2001},
			PIDs:    []int32{3001},
		},
	}

	result := clientUnixPeerProfiles(input)
	if len(result) != 1 {
		t.Fatalf("got %d assignments, want 1", len(result))
	}
	a := result[0]
	if a.Profile != "peer-profile" {
		t.Fatalf("Profile = %q, want peer-profile", a.Profile)
	}
	if len(a.UIDs) != 2 || a.UIDs[0] != 1001 || a.UIDs[1] != 1002 {
		t.Fatalf("UIDs = %v, want [1001 1002]", a.UIDs)
	}
}

// TestClientProfileModesEmptyAndPopulated pins the CONDITIONALS_NEGATION
// mutant at serve.go:847 (`len(profiles) == 0` → `!= 0`). The fast-path
// returns nil for an empty list; the mutant would invert the guard and
// short-circuit to nil precisely when there ARE profiles to flatten.
func TestClientProfileModesEmptyAndPopulated(t *testing.T) {
	t.Run("empty profiles returns nil", func(t *testing.T) {
		if got := clientProfileModes(nil); got != nil {
			t.Fatalf("clientProfileModes(nil) = %v, want nil", got)
		}
		if got := clientProfileModes([]config.ClientProfileConfig{}); got != nil {
			t.Fatalf("clientProfileModes([]) = %v, want nil", got)
		}
	})

	t.Run("populated profiles returns flattened map", func(t *testing.T) {
		profiles := []config.ClientProfileConfig{
			{Name: "alpha", Mode: "warn"},
			{Name: "beta", Mode: "enforce"},
		}
		got := clientProfileModes(profiles)
		if got == nil {
			t.Fatal("clientProfileModes(populated) = nil — mutant `len(profiles) != 0` would return nil on populated input")
		}
		if got["alpha"] != "warn" {
			t.Fatalf("got[alpha] = %q, want warn", got["alpha"])
		}
		if got["beta"] != "enforce" {
			t.Fatalf("got[beta] = %q, want enforce", got["beta"])
		}
	})
}

// ---- printRules: deny action and empty method (wildcard) ----

func TestPrintRules_DenyAndWildcardMethod(t *testing.T) {
	// Pin two distinct CONDITIONALS_NEGATION mutants on printRules at
	// validate.go:78 (`method == ""` → `!= ""`):
	//
	//   - Empty-method case: must render as "*". Path is "/_ping" (no '*')
	//     so the substring assertion isolates the wildcard substitution.
	//   - Non-empty-method case: must render the literal method ("GET"),
	//     NOT "*". The mutant flips and would overwrite GET with "*".
	//
	// The earlier version used Path "/**" which leaked '*' from the path
	// into the wildcard assertion and let the mutant survive even with
	// two rules.
	cfg := &config.Config{
		Rules: []config.RuleConfig{
			{Match: config.MatchConfig{Method: "", Path: "/_ping"}, Action: "deny"},
			{Match: config.MatchConfig{Method: "GET", Path: "/healthz"}, Action: "allow"},
		},
	}

	var out bytes.Buffer
	p := ui.New(&out)
	printRules(&out, p, cfg, 2)

	output := out.String()
	if !strings.Contains(output, "deny") {
		t.Fatalf("expected 'deny' in output, got: %s", output)
	}
	if !strings.Contains(output, "*") {
		t.Fatalf("expected wildcard method '*' for empty-method rule, got: %s", output)
	}
	// The GET rule must render its literal method, not get overwritten with
	// '*' by a `method != ""` mutant.
	if !strings.Contains(output, "GET") {
		t.Fatalf("expected 'GET' method literal for the explicit-method rule (mutant `method != \"\"` would overwrite it with '*'), got: %s", output)
	}
}

// ---- printClientProfiles: non-default profile and deny rule ----

func TestPrintClientProfiles_NonDefaultAndDenyRule(t *testing.T) {
	cfg := &config.Config{
		Clients: config.ClientsConfig{
			DefaultProfile: "readonly",
			Profiles: []config.ClientProfileConfig{
				{
					Name: "readonly",
					Rules: []config.RuleConfig{
						{Match: config.MatchConfig{Method: "GET", Path: "/_ping"}, Action: "allow"},
					},
				},
				{
					Name: "admin",
					Rules: []config.RuleConfig{
						// Empty method + deny to exercise both new branches.
						{Match: config.MatchConfig{Method: "", Path: "/**"}, Action: "deny"},
					},
				},
			},
		},
	}

	var out bytes.Buffer
	p := ui.New(&out)
	printClientProfiles(&out, p, cfg)

	output := out.String()
	if !strings.Contains(output, "readonly (default)") {
		t.Fatalf("expected '(default)' label, got: %s", output)
	}
	if !strings.Contains(output, "admin") {
		t.Fatalf("expected admin profile, got: %s", output)
	}
	if !strings.Contains(output, "deny") {
		t.Fatalf("expected deny action in output, got: %s", output)
	}
	if !strings.Contains(output, "*") {
		t.Fatalf("expected wildcard method in output, got: %s", output)
	}
}

// ---- runVersion: json output and unknown format ----

func TestRunVersion_JSONOutput(t *testing.T) {
	var out bytes.Buffer
	cmd := newVersionCmdForTest()
	cmd.SetOut(&out)

	oldVersionOutput := versionOutput
	versionOutput = "json"
	t.Cleanup(func() { versionOutput = oldVersionOutput })

	if err := runVersion(cmd, nil); err != nil {
		t.Fatalf("runVersion(json) error = %v", err)
	}

	output := out.String()
	if !strings.Contains(output, `"version"`) {
		t.Fatalf("expected version field in JSON output, got: %s", output)
	}
	if !strings.Contains(output, `"commit"`) {
		t.Fatalf("expected commit field in JSON output, got: %s", output)
	}
	if !strings.Contains(output, `"built"`) {
		t.Fatalf("expected built field in JSON output, got: %s", output)
	}
}

func TestRunVersion_UnknownFormat(t *testing.T) {
	cmd := newVersionCmdForTest()
	cmd.SetOut(io.Discard)

	oldVersionOutput := versionOutput
	versionOutput = "yaml"
	t.Cleanup(func() { versionOutput = oldVersionOutput })

	err := runVersion(cmd, nil)
	if err == nil {
		t.Fatal("expected runVersion(yaml) to fail for unknown format")
	}
	if !strings.Contains(err.Error(), "unknown output format") {
		t.Fatalf("error = %v, want 'unknown output format'", err)
	}
}

// ---- shortCommit: all branches ----

func TestShortCommit_AllBranches(t *testing.T) {
	// Exactly 7 chars: no truncation.
	if got := shortCommit("abcdefg"); got != "abcdefg" {
		t.Fatalf("shortCommit(7) = %q, want %q", got, "abcdefg")
	}
	// Longer than 7: truncated.
	if got := shortCommit("abcdefgh"); got != "abcdefg" {
		t.Fatalf("shortCommit(8) = %q, want %q", got, "abcdefg")
	}
	// Shorter than 7: returned as-is.
	if got := shortCommit("abc"); got != "abc" {
		t.Fatalf("shortCommit(3) = %q, want %q", got, "abc")
	}
	// Empty: returned as-is.
	if got := shortCommit(""); got != "" {
		t.Fatalf("shortCommit(empty) = %q, want %q", got, "")
	}
}

// ---- runMatch: invalid output format and compat mode output ----

func TestRunMatch_InvalidOutputFormat(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sockguard.yaml")
	if err := os.WriteFile(cfgPath, []byte("upstream:\n  socket: /var/run/docker.sock\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	_, _, err := executeRootCommand(t,
		"-c", cfgPath,
		"match",
		"--method", "GET",
		"--path", "/_ping",
		"-o", "yaml",
	)
	if err == nil {
		t.Fatal("expected match to fail for unsupported output format")
	}
	if !strings.Contains(err.Error(), "unsupported output format") {
		t.Fatalf("error = %v, want 'unsupported output format'", err)
	}
}

func TestRunMatch_CompatModeOutput(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sockguard.yaml")
	if err := os.WriteFile(cfgPath, []byte("upstream:\n  socket: /var/run/docker.sock\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	t.Setenv("CONTAINERS", "1")
	t.Setenv("SOCKGUARD_INSECURE_ALLOW_READ_EXFILTRATION", "true")

	stdout, _, err := executeRootCommand(t,
		"-c", cfgPath,
		"match",
		"--method", "GET",
		"--path", "/containers/json",
	)
	if err != nil {
		t.Fatalf("runMatch() error = %v", err)
	}
	if !strings.Contains(stdout, "tecnativa compatibility") {
		t.Fatalf("expected compat mode in output, got: %s", stdout)
	}
}

// ---- writeMatchText: compat mode line, deny decision, matched deny rule ----

func TestWriteMatchText_CompatAndDenyRule(t *testing.T) {
	var buf bytes.Buffer
	// writeMatchText prints result.Reason (not MatchedRule.Reason), so place
	// the reason at the top-level field.
	writeMatchText(&buf, matchResult{
		Config:         "test.yaml",
		Method:         "POST",
		Path:           "/containers/create",
		NormalizedPath: "/containers/create",
		Decision:       string(filter.ActionDeny),
		Reason:         "deny all",
		CompatMode:     true,
		MatchedRule: &matchedRuleInfo{
			Index:  2,
			Method: "*",
			Path:   "/**",
			Action: string(filter.ActionDeny),
		},
	})

	output := buf.String()
	if !strings.Contains(output, "tecnativa compatibility") {
		t.Fatalf("expected compat mode line, got: %s", output)
	}
	if !strings.Contains(output, "#2") {
		t.Fatalf("expected matched rule index in output, got: %s", output)
	}
	if !strings.Contains(output, "deny all") {
		t.Fatalf("expected deny reason in output, got: %s", output)
	}
}

// ---- runMatch: method/path empty and config-load error ----
//
// These guards inside runMatch are unreachable via cobra (required flags),
// but the package-level vars are accessible in-package so we call runMatch
// directly with controlled state.

func TestRunMatch_EmptyMethod(t *testing.T) {
	oldMethod, oldPath, oldOutput := matchMethod, matchPath, matchOutput
	t.Cleanup(func() { matchMethod, matchPath, matchOutput = oldMethod, oldPath, oldOutput })

	matchMethod = "   " // trimmed → ""
	matchPath = "/_ping"
	matchOutput = "text"

	cmd := &cobra.Command{Use: "match"}
	cmd.SetOut(io.Discard)
	err := runMatch(cmd, nil)
	if err == nil || !strings.Contains(err.Error(), "method is required") {
		t.Fatalf("expected 'method is required' error, got: %v", err)
	}
}

func TestRunMatch_EmptyPath(t *testing.T) {
	oldMethod, oldPath, oldOutput := matchMethod, matchPath, matchOutput
	t.Cleanup(func() { matchMethod, matchPath, matchOutput = oldMethod, oldPath, oldOutput })

	matchMethod = "GET"
	matchPath = "   " // trimmed → ""
	matchOutput = "text"

	cmd := &cobra.Command{Use: "match"}
	cmd.SetOut(io.Discard)
	err := runMatch(cmd, nil)
	if err == nil || !strings.Contains(err.Error(), "path is required") {
		t.Fatalf("expected 'path is required' error, got: %v", err)
	}
}

func TestRunMatch_ConfigLoadError(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bad.yaml")
	// Write invalid YAML that will cause config.Load to return an error.
	if err := os.WriteFile(cfgPath, []byte("upstream: [invalid: yaml\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	_, _, err := executeRootCommand(t,
		"-c", cfgPath,
		"match",
		"--method", "GET",
		"--path", "/_ping",
	)
	if err == nil {
		t.Fatal("expected runMatch to fail for invalid YAML config")
	}
	if !strings.Contains(err.Error(), "config load") {
		t.Fatalf("error = %v, want 'config load'", err)
	}
}

func TestRunMatch_MissingConfigWithoutChangedFlag(t *testing.T) {
	oldCfgFile := cfgFile
	oldMethod, oldPath, oldOutput := matchMethod, matchPath, matchOutput
	t.Cleanup(func() {
		cfgFile = oldCfgFile
		matchMethod, matchPath, matchOutput = oldMethod, oldPath, oldOutput
	})

	cfgFile = filepath.Join(t.TempDir(), "missing.yaml")
	matchMethod = "GET"
	matchPath = "/_ping"
	matchOutput = "text"

	var out bytes.Buffer
	cmd := &cobra.Command{Use: "match"}
	cmd.SetOut(&out)
	cmd.SetContext(context.Background())

	if err := runMatch(cmd, nil); err != nil {
		t.Fatalf("runMatch() = %v, want the built-in defaults", err)
	}
	if !strings.Contains(out.String(), cfgFile+" not found, using built-in defaults") {
		t.Fatalf("output = %q, want the fallback named", out.String())
	}
}

func TestRunMatch_ValidateAndCompileError(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sockguard.yaml")
	// A config that passes config.Validate but fails validateBodyBlindWriteRules
	// because it allows exec endpoints without inspection and without the insecure override.
	yaml := "upstream:\n  socket: /var/run/docker.sock\nrules:\n  - match: {method: POST, path: \"/containers/**\"}\n    action: allow\n  - match: {method: \"*\", path: \"/**\"}\n    action: deny\n"
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	_, _, err := executeRootCommand(t,
		"-c", cfgPath,
		"match",
		"--method", "GET",
		"--path", "/_ping",
	)
	if err == nil {
		t.Fatal("expected runMatch to fail for config validation error")
	}
	if !strings.Contains(err.Error(), "config validation") {
		t.Fatalf("error = %v, want 'config validation'", err)
	}
}

// ---- compileClientProfiles: compileConfiguredRules error via compileFilterRule swap ----

func TestCompileClientProfiles_CompileRuleError(t *testing.T) {
	// Temporarily replace compileFilterRule to force a compile error.
	oldFn := compileFilterRule
	t.Cleanup(func() { compileFilterRule = oldFn })
	compileFilterRule = func(r filter.Rule) (*filter.CompiledRule, error) {
		return nil, fmt.Errorf("injected compile error")
	}

	cfg := config.Defaults()
	cfg.Clients.Profiles = []config.ClientProfileConfig{
		{
			Name:  "any-profile",
			Rules: []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/_ping"}, Action: "allow"}},
		},
	}

	_, err := compileClientProfiles(&cfg)
	if err == nil {
		t.Fatal("expected compileClientProfiles to fail when compileFilterRule errors")
	}
	if !strings.Contains(err.Error(), "any-profile") {
		t.Fatalf("expected profile name in error, got: %v", err)
	}
}

// ---- durationOrZero ----

func TestDurationOrZero(t *testing.T) {
	tests := []struct {
		input string
		want  string // duration string for comparison
	}{
		{"", "0s"},
		{"30s", "30s"},
		{"1m", "1m0s"},
		{"not-a-duration", "0s"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := durationOrZero(tt.input)
			if got.String() != tt.want {
				t.Errorf("durationOrZero(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

// ---- resolveUpstreamSpecs ----

func TestResolveUpstreamSpecs(t *testing.T) {
	discardLogger := newDiscardLogger()

	t.Run("explicit endpoints take precedence", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Upstream.Endpoints = []config.UpstreamEndpoint{
			{Address: "tcp://host1:2376"},
			{Address: "tcp://host2:2376"},
		}
		specs, legacy, err := resolveUpstreamSpecs(&cfg, func(key string) (string, bool) {
			if key == "DOCKER_HOST" {
				return "https://ignored.invalid:2376", true
			}
			return "", false
		}, discardLogger)
		if err != nil {
			t.Fatalf("resolveUpstreamSpecs: %v", err)
		}
		if legacy {
			t.Error("expected legacy=false for explicit endpoints")
		}
		if len(specs) != 2 {
			t.Fatalf("specs len = %d, want 2", len(specs))
		}
		if specs[0].Address != "tcp://host1:2376" {
			t.Errorf("specs[0].Address = %q, want tcp://host1:2376", specs[0].Address)
		}
	})

	t.Run("falls back to socket when no endpoints and no DOCKER_HOST", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Upstream.Socket = "/var/run/docker.sock"
		specs, legacy, err := resolveUpstreamSpecs(&cfg, func(string) (string, bool) { return "", false }, discardLogger)
		if err != nil {
			t.Fatalf("resolveUpstreamSpecs: %v", err)
		}
		if !legacy {
			t.Error("expected legacy=true for socket fallback")
		}
		if len(specs) != 1 || specs[0].Address != "/var/run/docker.sock" {
			t.Fatalf("specs = %v, want [{Address: /var/run/docker.sock}]", specs)
		}
	})

	t.Run("Docker environment log is transport neutral for Unix sockets", func(t *testing.T) {
		cfg := config.Defaults()
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, nil))
		_, legacy, err := resolveUpstreamSpecs(&cfg, func(key string) (string, bool) {
			if key == "DOCKER_HOST" {
				return "unix:///tmp/custom-docker.sock", true
			}
			return "", false
		}, logger)
		if err != nil {
			t.Fatalf("resolveUpstreamSpecs: %v", err)
		}
		if legacy {
			t.Fatal("legacy = true, want false for DOCKER_HOST")
		}
		if strings.Contains(logs.String(), "remote upstream") {
			t.Fatalf("Unix DOCKER_HOST log calls a local socket remote: %s", logs.String())
		}
		if !strings.Contains(logs.String(), "using upstream from DOCKER_HOST environment") {
			t.Fatalf("log = %q, want transport-neutral message", logs.String())
		}
	})
}

// ---- upstreamDisplayFromConfig ----

func TestUpstreamDisplayFromConfig(t *testing.T) {
	t.Run("no endpoints returns socket", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Upstream.Socket = "/var/run/docker.sock"
		got := upstreamDisplayFromConfig(&cfg)
		if got != "unix:///var/run/docker.sock" {
			t.Errorf("upstreamDisplayFromConfig() = %q, want %q", got, "unix:///var/run/docker.sock")
		}
	})

	t.Run("single endpoint returns address", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Upstream.Endpoints = []config.UpstreamEndpoint{{Address: "tcp://primary:2376"}}
		got := upstreamDisplayFromConfig(&cfg)
		if got != "tcp://primary:2376" {
			t.Errorf("upstreamDisplayFromConfig() = %q, want %q", got, "tcp://primary:2376")
		}
	})

	t.Run("multiple endpoints shows failover count", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Upstream.Endpoints = []config.UpstreamEndpoint{
			{Address: "tcp://primary:2376"},
			{Address: "tcp://secondary:2376"},
			{Address: "tcp://tertiary:2376"},
		}
		got := upstreamDisplayFromConfig(&cfg)
		if got != "tcp://primary:2376 (+2 failover)" {
			t.Errorf("upstreamDisplayFromConfig() = %q, want %q", got, "tcp://primary:2376 (+2 failover)")
		}
	})
}

// ---- helpers ----------------------------------------------------------------

func newVersionCmdForTest() *cobra.Command {
	cmd := cobra.Command{Use: "version"}
	c := &cmd
	c.Flags().StringVarP(&versionOutput, "output", "o", "text", "")
	return c
}
