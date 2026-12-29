package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/admin"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/credentialstream"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/metrics"
	"github.com/codeswhat/sockguard/v3/app/internal/reload"
	"github.com/codeswhat/sockguard/v3/app/internal/testhelp"
)

// reloadCoordinatorFixture builds a coordinator wired up to a swappable
// handler over a benign initial config, so individual tests can poke at
// reload outcomes without standing up the whole HTTP server. The test
// metrics registry is also returned for outcome assertions.
type reloadCoordinatorFixture struct {
	coordinator *reloadCoordinator
	swappable   *reload.SwappableHandler
	registry    *metrics.Registry
	versioner   *admin.PolicyVersioner
	cfgPath     string
	loadErr     error
	loadCfg     *config.Config
	validateErr error
	logBuf      *bytes.Buffer
}

func newReloadCoordinatorFixture(t *testing.T, initial *config.Config) *reloadCoordinatorFixture {
	t.Helper()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}

	registry := metrics.NewRegistry()
	runtime := &serveRuntime{metrics: registry, credentialStreams: credentialstream.NewStore()}
	versioner := admin.NewPolicyVersioner()

	deps := newServeTestDeps()
	logBuf := &bytes.Buffer{}
	fixture := &reloadCoordinatorFixture{
		registry:  registry,
		versioner: versioner,
		cfgPath:   cfgPath,
		logBuf:    logBuf,
	}
	deps.loadConfig = func(_ string) (*config.Config, error) {
		if fixture.loadErr != nil {
			return nil, fixture.loadErr
		}
		if fixture.loadCfg != nil {
			return fixture.loadCfg, nil
		}
		clone := *initial
		return &clone, nil
	}
	deps.validateRules = func(_ *config.Config) ([]*filter.CompiledRule, error) {
		if fixture.validateErr != nil {
			return nil, fixture.validateErr
		}
		return nil, nil
	}

	originalTag := "v1"
	originalHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, originalTag)
	})
	swappable := reload.NewSwappableHandler(originalHandler)
	fixture.swappable = swappable

	// Capture structured log output so tests can assert that rejection lines
	// carry the result=<outcome> key the operators rely on for SIEM grep.
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	fixture.coordinator = newReloadCoordinator(reloadCoordinatorParams{
		RootCtx:         context.Background(),
		Cfg:             initial,
		CfgFile:         cfgPath,
		Swappable:       swappable,
		InitialTeardown: func() {},
		Logger:          logger,
		AuditLogger:     nil,
		Deps:            deps,
		Runtime:         runtime,
		Versioner:       versioner,
		BundleVerifier:  nil, // fixture covers the policy_bundle.enabled=false path
	})
	return fixture
}

// reloadCount returns the value of sockguard_config_reload_total{result} and
// a boolean indicating whether the metric line was present in the output. The
// boolean guards against the silent-zero ambiguity: a missing metric line
// returns (0, false) while a genuine zero counter returns (0, true).
func (f *reloadCoordinatorFixture) reloadCount(result string) (uint64, bool) {
	rec := httptest.NewRecorder()
	f.registry.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	needle := fmt.Sprintf("sockguard_config_reload_total{result=%q} ", result)
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if !strings.HasPrefix(line, needle) {
			continue
		}
		rest := strings.TrimPrefix(line, needle)
		var value uint64
		if _, err := fmt.Sscanf(rest, "%d", &value); err != nil {
			return 0, false
		}
		return value, true
	}
	return 0, false
}

// TestStartConfigReloadWarnsOnMalformedDurations proves a malformed
// reload.debounce / reload.poll_interval is named in the log instead of being
// swallowed. Both settings used to fall through to their default on a parse
// error with nothing logged, so an operator who typed "250" (no unit) got the
// 250ms default and a config file that disagreed with the running process
// forever.
func TestStartConfigReloadWarnsOnMalformedDurations(t *testing.T) {
	cfg := config.Defaults()
	cfg.Reload.Enabled = true
	cfg.Reload.Debounce = "250"
	cfg.Reload.PollInterval = "10 seconds"

	fixture := newReloadCoordinatorFixture(t, &cfg)
	collector := &testhelp.CollectingHandler{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stop := startConfigReload(ctx, &cfg, fixture.cfgPath, fixture.coordinator, collector.Logger())
	t.Cleanup(stop)

	records := collector.FindMessage("invalid reload duration; falling back to the default")
	if len(records) != 2 {
		t.Fatalf("warnings = %d, want 2 (one per malformed setting). records=%+v", len(records), collector.Records())
	}

	byKey := make(map[string]testhelp.LogRecord, len(records))
	for _, record := range records {
		key, _ := record.Attrs["key"].(string)
		byKey[key] = record
	}

	want := []struct {
		key      string
		value    string
		fallback string
	}{
		{key: "reload.debounce", value: "250", fallback: "250ms"},
		{key: "reload.poll_interval", value: "10 seconds", fallback: "0s"},
	}
	for _, tt := range want {
		record, ok := byKey[tt.key]
		if !ok {
			t.Fatalf("no warning carried key=%q, got %v", tt.key, byKey)
		}
		if got, _ := record.Attrs["value"].(string); got != tt.value {
			t.Errorf("%s warning value = %q, want %q", tt.key, got, tt.value)
		}
		if got, _ := record.Attrs["default"].(string); got != tt.fallback {
			t.Errorf("%s warning default = %q, want %q", tt.key, got, tt.fallback)
		}
		if record.Attrs["error"] == nil {
			t.Errorf("%s warning carries no error attr, want the parse error", tt.key)
		}
	}
}

// TestReloadDurationFallsBackAndWarnsOnlyWhenMalformed pins the resolver
// itself: an unset or valid setting resolves silently, and a malformed one
// returns the fallback the warning names rather than a zero duration.
func TestReloadDurationFallsBackAndWarnsOnlyWhenMalformed(t *testing.T) {
	tests := []struct {
		name     string
		value    string
		fallback time.Duration
		want     time.Duration
		wantWarn bool
	}{
		{name: "unset uses the fallback", value: "", fallback: reload.DefaultDebounce, want: reload.DefaultDebounce},
		{name: "valid duration is used", value: "5s", fallback: reload.DefaultDebounce, want: 5 * time.Second},
		{name: "malformed falls back and warns", value: "250", fallback: reload.DefaultDebounce, want: reload.DefaultDebounce, wantWarn: true},
		{name: "malformed poll interval keeps polling disabled", value: "10 seconds", fallback: 0, want: 0, wantWarn: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			collector := &testhelp.CollectingHandler{}
			got := reloadDuration(collector.Logger(), "reload.debounce", tt.value, tt.fallback)
			if got != tt.want {
				t.Errorf("reloadDuration() = %v, want %v", got, tt.want)
			}
			gotWarn := collector.HasMessage("invalid reload duration; falling back to the default")
			if gotWarn != tt.wantWarn {
				t.Errorf("warned = %v, want %v. records=%+v", gotWarn, tt.wantWarn, collector.Records())
			}
		})
	}
}

func TestReloadCoordinatorRejectsLoadError(t *testing.T) {
	initial := config.Defaults()
	initial.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"}}
	f := newReloadCoordinatorFixture(t, &initial)

	f.loadErr = errors.New("simulated parse error")
	f.coordinator.reload()

	if got, ok := f.reloadCount("reject_load"); !ok || got != 1 {
		t.Fatalf("reject_load count = %d (found=%v), want 1", got, ok)
	}
	if got, ok := f.reloadCount("ok"); ok && got != 0 {
		t.Fatalf("ok count = %d, want 0 after rejected reload", got)
	}
}

func TestReloadCoordinatorRejectsImmutableChange(t *testing.T) {
	initial := config.Defaults()
	initial.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"}}
	f := newReloadCoordinatorFixture(t, &initial)

	changed := initial
	changed.Listen.Address = "0.0.0.0:1234"
	f.loadCfg = &changed

	f.coordinator.reload()

	if got, ok := f.reloadCount("reject_immutable"); !ok || got != 1 {
		t.Fatalf("reject_immutable count = %d (found=%v), want 1", got, ok)
	}
	if got, ok := f.reloadCount("ok"); ok && got != 0 {
		t.Fatalf("ok count = %d, want 0", got)
	}
	logOutput := f.logBuf.String()
	if !strings.Contains(logOutput, "result=reject_immutable") {
		t.Fatalf("rejection log missing result=reject_immutable key: %s", logOutput)
	}
	if !strings.Contains(logOutput, "changed_fields=listen") {
		t.Fatalf("rejection log missing changed_fields=listen: %s", logOutput)
	}
	if strings.Contains(logOutput, "config reload applied") {
		t.Fatalf("rejection produced an 'applied' log line (pre-v0.8.1 silent-accept bug): %s", logOutput)
	}
}

// TestReloadCoordinatorRejectsAdminPathChange is the regression test for the
// v0.8.0 NAS soak finding: mutating admin.path from /admin/validate to
// /admin/check was reported as applied while the running policy continued
// serving the old path. The rejection must surface in the reject_immutable
// counter and structured log, and policy_version must not advance.
func TestReloadCoordinatorRejectsAdminPathChange(t *testing.T) {
	initial := config.Defaults()
	initial.Admin.Enabled = true
	initial.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"}}
	f := newReloadCoordinatorFixture(t, &initial)

	startVersion := f.versioner.Update(admin.PolicySnapshot{Source: "startup", Rules: len(initial.Rules)})

	changed := initial
	changed.Admin.Path = "/admin/check"
	f.loadCfg = &changed

	f.coordinator.reload()

	if got, ok := f.reloadCount("reject_immutable"); !ok || got != 1 {
		t.Fatalf("reject_immutable count = %d (found=%v), want 1", got, ok)
	}
	if got, ok := f.reloadCount("ok"); ok && got != 0 {
		t.Fatalf("ok count = %d, want 0 (reload must reject, not silently apply)", got)
	}
	if got := f.versioner.Snapshot().Version; got != startVersion {
		t.Fatalf("policy_version = %d after rejected admin.path edit, want startup version %d preserved", got, startVersion)
	}

	logOutput := f.logBuf.String()
	if !strings.Contains(logOutput, "result=reject_immutable") {
		t.Fatalf("admin.path rejection log missing result=reject_immutable key: %s", logOutput)
	}
	if !strings.Contains(logOutput, "changed_fields=admin") {
		t.Fatalf("admin.path rejection log missing changed_fields=admin: %s", logOutput)
	}
}

func TestReloadCoordinatorRejectsValidationError(t *testing.T) {
	initial := config.Defaults()
	initial.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"}}
	f := newReloadCoordinatorFixture(t, &initial)

	f.validateErr = errors.New("rule 2 is malformed")
	f.coordinator.reload()

	if got, ok := f.reloadCount("reject_validation"); !ok || got != 1 {
		t.Fatalf("reject_validation count = %d (found=%v), want 1", got, ok)
	}
}

// TestReloadCoordinatorRejectsNestedHostMountGrants runs the real validator on
// the reload path: a candidate that nests one host-path grant under another
// (here across a global list and a client profile) must be rejected and the
// previously serving config must stay live.
func TestReloadCoordinatorRejectsNestedHostMountGrants(t *testing.T) {
	initial := config.Defaults()
	initial.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"}}
	initial.RequestBody.ContainerCreate.AllowedBindMounts = []string{"/srv/app"}
	f := newReloadCoordinatorFixture(t, &initial)
	f.coordinator.deps.validateRules = validateAndCompileRules

	preReloadIdentity := fmt.Sprintf("%p", f.swappable.Current())

	candidate := initial
	candidate.Clients.Profiles = []config.ClientProfileConfig{{
		Name:  "foo",
		Rules: []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"}},
		RequestBody: config.RequestBodyConfig{
			Service: config.ServiceRequestBodyConfig{AllowedBindMounts: []string{"/srv/app/data"}},
		},
	}}
	f.loadCfg = &candidate
	f.coordinator.reload()

	if got, ok := f.reloadCount("reject_validation"); !ok || got != 1 {
		t.Fatalf("reject_validation count = %d (found=%v), want 1", got, ok)
	}
	if got, ok := f.reloadCount("ok"); ok && got != 0 {
		t.Fatalf("ok count = %d, want 0 (nested grants must not apply)", got)
	}
	if postReloadIdentity := fmt.Sprintf("%p", f.swappable.Current()); postReloadIdentity != preReloadIdentity {
		t.Fatal("swappable handler changed after a rejected reload; old config must stay live")
	}
	if out := f.logBuf.String(); !strings.Contains(out, "result=reject_validation") || !strings.Contains(out, "grant sibling paths") {
		t.Fatalf("rejection log missing result=reject_validation or nested-grant error: %s", out)
	}

	rec := httptest.NewRecorder()
	f.swappable.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "v1" {
		t.Fatalf("post-reject response = (%d, %q), want the original (200, v1)", rec.Code, rec.Body.String())
	}
}

// TestReloadCoordinatorRejectsBadImageTrustKey runs the real validator on the
// reload path: a candidate whose image_trust signing key doesn't parse is
// refused and the previously serving config stays live.
func TestReloadCoordinatorRejectsBadImageTrustKey(t *testing.T) {
	initial := config.Defaults()
	initial.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"}}
	f := newReloadCoordinatorFixture(t, &initial)
	f.coordinator.deps.validateRules = validateAndCompileRules

	preReloadIdentity := fmt.Sprintf("%p", f.swappable.Current())

	candidate := initial
	candidate.RequestBody.ContainerCreate.ImageTrust = config.ImageTrustConfig{
		Mode:               "enforce",
		AllowedRegistries:  []string{"ghcr.io"},
		AllowedSigningKeys: []config.SigningKeyConfig{{PEM: "not-a-key"}},
	}
	f.loadCfg = &candidate
	f.coordinator.reload()

	if got, ok := f.reloadCount("reject_validation"); !ok || got != 1 {
		t.Fatalf("reject_validation count = %d (found=%v), want 1", got, ok)
	}
	if got, ok := f.reloadCount("ok"); ok && got != 0 {
		t.Fatalf("ok count = %d, want 0 (a bad key must not apply)", got)
	}
	if postReloadIdentity := fmt.Sprintf("%p", f.swappable.Current()); postReloadIdentity != preReloadIdentity {
		t.Fatal("swappable handler changed after a rejected reload; old config must stay live")
	}
	if out := f.logBuf.String(); !strings.Contains(out, "request_body.container_create.image_trust.allowed_signing_keys[0]") {
		t.Fatalf("rejection log doesn't name the bad key: %s", out)
	}
}

func TestReloadCoordinatorFailedListenerReloadLeavesOldGenerationServing(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		configure func(*reloadCoordinatorFixture, config.Config)
	}{
		{
			name: "invalid allowlist",
			configure: func(f *reloadCoordinatorFixture, initial config.Config) {
				candidate := initial
				candidate.Listeners = append([]config.ListenerConfig(nil), initial.Listeners...)
				candidate.Listeners[0].AllowedProfiles = []string{"unknown"}
				f.loadCfg = &candidate
				f.validateErr = errors.New("listeners.ci.allowed_profiles references unknown profile")
			},
		},
		{
			name: "immutable address",
			configure: func(f *reloadCoordinatorFixture, initial config.Config) {
				candidate := initial
				candidate.Listeners = append([]config.ListenerConfig(nil), initial.Listeners...)
				candidate.Listeners[1].Address = "127.0.0.1:9999"
				f.loadCfg = &candidate
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			initial := admissionTestConfig()
			f := newReloadCoordinatorFixture(t, &initial)
			tc.configure(f, initial)
			before := f.swappable.Current()
			f.coordinator.reload()
			if got := f.swappable.Current(); fmt.Sprintf("%p", got) != fmt.Sprintf("%p", before) {
				t.Fatal("failed reload swapped the active handler generation")
			}
			rec := httptest.NewRecorder()
			f.swappable.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
			if rec.Code != http.StatusOK || rec.Body.String() != "v1" {
				t.Fatalf("old generation response = (%d,%q), want (200,v1)", rec.Code, rec.Body.String())
			}
			if got := f.coordinator.activeCfg.Listeners[0].AllowedProfiles[0]; got != "ci" {
				t.Fatalf("active config allowlist = %q, want old value ci", got)
			}
		})
	}
}

func TestReloadCoordinatorSwapsOnSuccess(t *testing.T) {
	initial := config.Defaults()
	initial.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"}}
	f := newReloadCoordinatorFixture(t, &initial)

	// Push the coordinator through a successful reload. The fixture's
	// loadCfg is a structurally-equal copy of initial (no immutable
	// changes), and validateRules returns no error.
	clone := initial
	f.loadCfg = &clone

	// Capture the pre-reload swappable target so we can assert it changed.
	preReloadIdentity := fmt.Sprintf("%p", f.swappable.Current())

	f.coordinator.reload()

	if got, ok := f.reloadCount("ok"); !ok || got != 1 {
		t.Fatalf("ok count = %d (found=%v), want 1", got, ok)
	}

	postReloadIdentity := fmt.Sprintf("%p", f.swappable.Current())
	if preReloadIdentity == postReloadIdentity {
		t.Fatal("swappable handler identity unchanged after successful reload")
	}
}

func TestReloadCoordinatorSuccessfulReloadChangesAllowToDenyBehavior(t *testing.T) {
	initial := config.Defaults()
	initial.Response.DenyVerbosity = "verbose"
	initial.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"}}
	f := newReloadCoordinatorFixture(t, &initial)

	before := httptest.NewRecorder()
	f.swappable.ServeHTTP(before, httptest.NewRequest(http.MethodGet, "/x", nil))
	if before.Code != http.StatusOK || before.Body.String() != "v1" {
		t.Fatalf("pre-reload response = (%d, %q), want (200, v1)", before.Code, before.Body.String())
	}

	candidate := initial
	candidate.Rules = []config.RuleConfig{{
		Match:  config.MatchConfig{Method: "GET", Path: "/x"},
		Action: "deny",
		Reason: "reloaded deny policy",
	}}
	f.loadCfg = &candidate
	f.coordinator.deps.validateRules = validateAndCompileRules
	f.coordinator.reload()

	after := httptest.NewRecorder()
	f.swappable.ServeHTTP(after, httptest.NewRequest(http.MethodGet, "/x", nil))
	if after.Code != http.StatusForbidden {
		t.Fatalf("post-reload status = %d, want 403", after.Code)
	}
	if !strings.Contains(after.Body.String(), "reloaded deny policy") {
		t.Fatalf("post-reload body = %q, want configured deny reason", after.Body.String())
	}
}

func TestReloadCoordinatorStopIsIdempotent(t *testing.T) {
	initial := config.Defaults()
	initial.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"}}
	f := newReloadCoordinatorFixture(t, &initial)

	teardownCalls := 0
	f.coordinator.chainTeardown = func() { teardownCalls++ }

	f.coordinator.stop()
	f.coordinator.stop()

	if teardownCalls != 1 {
		t.Fatalf("teardown invoked %d times, want exactly 1", teardownCalls)
	}
}

func TestReloadCoordinatorReloadAfterStopIsNoop(t *testing.T) {
	initial := config.Defaults()
	initial.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"}}
	f := newReloadCoordinatorFixture(t, &initial)

	f.coordinator.stop()
	// reload() after stop() must not bump any counter and must not panic.
	f.coordinator.reload()

	for _, result := range []string{"ok", "reject_load", "reject_validation", "reject_immutable"} {
		if got, ok := f.reloadCount(result); ok && got != 0 {
			t.Fatalf("reload after stop bumped %s = %d, want 0", result, got)
		}
	}
}

func TestReloadCoordinatorBumpsPolicyVersionOnSuccess(t *testing.T) {
	initial := config.Defaults()
	initial.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"}}
	f := newReloadCoordinatorFixture(t, &initial)

	// Seed the versioner with a startup snapshot so the test reload becomes
	// version 2 — matching the production wiring in runServeWithDeps.
	f.versioner.Update(admin.PolicySnapshot{Source: "startup", Rules: len(initial.Rules)})

	clone := initial
	f.loadCfg = &clone
	f.coordinator.reload()

	snap := f.versioner.Snapshot()
	if snap == nil {
		t.Fatalf("Snapshot() = nil after successful reload")
	}
	if snap.Version != 2 {
		t.Fatalf("Version = %d, want 2 (startup=1, reload=2)", snap.Version)
	}
	if snap.Source != "reload" {
		t.Fatalf("Source = %q, want reload", snap.Source)
	}

	// Metrics registry should also reflect the bump.
	rec := httptest.NewRecorder()
	f.registry.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if idx := indexAfter(rec.Body.String(), "sockguard_policy_version "); idx < 0 {
		t.Fatalf("sockguard_policy_version gauge not emitted: %s", rec.Body.String())
	}
}

func TestReloadCoordinatorPreservesPolicyVersionOnReject(t *testing.T) {
	cases := []struct {
		name string
		set  func(f *reloadCoordinatorFixture, initial config.Config)
	}{
		{
			name: "reject_load",
			set: func(f *reloadCoordinatorFixture, _ config.Config) {
				f.loadErr = errors.New("simulated parse error")
			},
		},
		{
			name: "reject_validation",
			set: func(f *reloadCoordinatorFixture, _ config.Config) {
				f.validateErr = errors.New("rule 2 is malformed")
			},
		},
		{
			name: "reject_immutable",
			set: func(f *reloadCoordinatorFixture, initial config.Config) {
				changed := initial
				changed.Listen.Address = "0.0.0.0:1234"
				f.loadCfg = &changed
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			initial := config.Defaults()
			initial.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"}}
			f := newReloadCoordinatorFixture(t, &initial)

			// Seed startup snapshot.
			startVersion := f.versioner.Update(admin.PolicySnapshot{Source: "startup", Rules: len(initial.Rules)})

			tc.set(f, initial)
			f.coordinator.reload()

			if got := f.versioner.Snapshot().Version; got != startVersion {
				t.Fatalf("Version = %d after %s, want startup version %d preserved", got, tc.name, startVersion)
			}
			if got := f.versioner.Snapshot().Source; got != "startup" {
				t.Fatalf("Source = %q after %s, want startup preserved", got, tc.name)
			}
		})
	}
}

// TestReloadCoordinatorClearsInflightGaugeWhenProfileRemoved verifies that a
// successful reload that drops a profile with a concurrency cap causes the
// profile's sockguard_inflight_requests series to disappear from the next scrape.
func TestReloadCoordinatorClearsInflightGaugeWhenProfileRemoved(t *testing.T) {
	t.Parallel()

	// Build initial config with a profile that has a concurrency cap.
	initial := config.Defaults()
	initial.Rules = []config.RuleConfig{
		{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"},
	}
	initial.Clients.Profiles = []config.ClientProfileConfig{
		{
			Name:   "ci",
			Limits: config.LimitsConfig{Concurrency: &config.ConcurrencyConfig{MaxInflight: 5}},
		},
	}
	f := newReloadCoordinatorFixture(t, &initial)

	// Simulate the profile being in-flight: stamp the gauge directly.
	f.registry.SetInflight("ci", 2)

	// Confirm the series is present before reload.
	rec := httptest.NewRecorder()
	f.registry.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), `sockguard_inflight_requests{profile="ci"} 2`) {
		t.Fatalf("pre-reload: ci inflight gauge not present: %s", rec.Body.String())
	}

	// Reload to a config without the ci profile.
	newCfg := initial
	newCfg.Clients.Profiles = nil
	f.loadCfg = &newCfg
	f.coordinator.reload()

	if got, ok := f.reloadCount("ok"); !ok || got != 1 {
		t.Fatalf("reload did not succeed: ok=%d found=%v", got, ok)
	}

	// The series must be gone after reload.
	rec = httptest.NewRecorder()
	f.registry.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if strings.Contains(rec.Body.String(), `sockguard_inflight_requests{profile="ci"}`) {
		t.Fatalf("post-reload: ci inflight gauge still present after profile removal: %s", rec.Body.String())
	}
}

// TestReloadCoordinatorRetainsInflightGaugeForRemainingProfile verifies that
// a reload that removes one profile with a concurrency cap but keeps another
// only deletes the removed profile's series.
func TestReloadCoordinatorRetainsInflightGaugeForRemainingProfile(t *testing.T) {
	t.Parallel()

	initial := config.Defaults()
	initial.Rules = []config.RuleConfig{
		{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"},
	}
	initial.Clients.Profiles = []config.ClientProfileConfig{
		{
			Name:   "ci",
			Limits: config.LimitsConfig{Concurrency: &config.ConcurrencyConfig{MaxInflight: 5}},
		},
		{
			Name:   "prod",
			Limits: config.LimitsConfig{Concurrency: &config.ConcurrencyConfig{MaxInflight: 10}},
		},
	}
	f := newReloadCoordinatorFixture(t, &initial)

	f.registry.SetInflight("ci", 1)
	f.registry.SetInflight("prod", 3)

	// Reload keeping prod, removing ci.
	newCfg := initial
	newCfg.Clients.Profiles = []config.ClientProfileConfig{
		{
			Name:   "prod",
			Limits: config.LimitsConfig{Concurrency: &config.ConcurrencyConfig{MaxInflight: 10}},
		},
	}
	f.loadCfg = &newCfg
	f.coordinator.reload()

	if got, ok := f.reloadCount("ok"); !ok || got != 1 {
		t.Fatalf("reload did not succeed: ok=%d found=%v", got, ok)
	}

	rec := httptest.NewRecorder()
	f.registry.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	if strings.Contains(body, `sockguard_inflight_requests{profile="ci"}`) {
		t.Fatalf("post-reload: ci inflight gauge still present after profile removal: %s", body)
	}
	if !strings.Contains(body, `sockguard_inflight_requests{profile="prod"} 3`) {
		t.Fatalf("post-reload: prod inflight gauge missing or wrong: %s", body)
	}
}

// TestNewReloadCoordinatorPreservesNonNilInitialTeardown pins the
// CONDITIONALS_NEGATION mutant at serve_reload.go:78 (`initialTeardown ==
// nil` → `!= nil`). The constructor's intent is "default a nil teardown
// to a no-op stub." The mutant inverts the guard so a NON-nil caller-
// provided teardown gets overwritten with the stub, silently dropping
// the chain's real teardown — a hot-reload correctness hazard because
// the first reload would then leak the original chain's goroutines
// instead of calling the captured teardown.
//
// We pass a teardown that flips a sentinel, drive coordinator.stop(),
// and assert the sentinel was set. Under the mutant the teardown is
// replaced and the sentinel stays unset.
func TestNewReloadCoordinatorPreservesNonNilInitialTeardown(t *testing.T) {
	var called atomic.Bool
	teardown := func() { called.Store(true) }

	c := newReloadCoordinator(reloadCoordinatorParams{
		RootCtx:         context.Background(),
		Cfg:             &config.Config{},
		CfgFile:         "unused",
		InitialTeardown: teardown,
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	c.stop()

	if !called.Load() {
		t.Fatal("non-nil initialTeardown was not invoked by stop() — mutant `initialTeardown != nil` replaces a real teardown with the stub")
	}
}

// TestReloadCoordinatorLogsRateLimitStateDiscarded pins the fix for a hot
// reload silently zeroing every client's consumed rate-limit quota and
// in-flight concurrency count: buildRateLimitMiddleware builds a brand-new
// sampler and Limiter set on every chain build, so a reload that replaces a
// chain which already had an active rate limiter throws that state away.
// The coordinator must say so.
func TestReloadCoordinatorLogsRateLimitStateDiscarded(t *testing.T) {
	initial := config.Defaults()
	initial.Rules = []config.RuleConfig{
		{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"},
	}
	f := newReloadCoordinatorFixture(t, &initial)
	// Simulate the chain built at startup having had an active rate-limit
	// middleware (e.g. a profile with a concurrency cap), the way serve.go
	// would set InitialLimiterStateActive from buildServeHandlerChainWithRuntime.
	f.coordinator.limiterStateActive = true

	clone := initial
	f.loadCfg = &clone
	f.coordinator.reload()

	if got, ok := f.reloadCount("ok"); !ok || got != 1 {
		t.Fatalf("reload did not succeed: ok=%d found=%v", got, ok)
	}
	if !strings.Contains(f.logBuf.String(), "config reload discarded rate limit and concurrency counters") {
		t.Fatalf("expected rate-limit-state-discarded log line, got: %s", f.logBuf.String())
	}
}

// TestReloadCoordinatorNoRateLimitDiscardLogWhenNoneWasActive verifies the
// discard log stays silent when the chain being replaced never had a rate
// limiter to begin with — there is nothing to discard, so nothing to say.
func TestReloadCoordinatorNoRateLimitDiscardLogWhenNoneWasActive(t *testing.T) {
	initial := config.Defaults()
	initial.Rules = []config.RuleConfig{
		{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"},
	}
	f := newReloadCoordinatorFixture(t, &initial)
	// f.coordinator.limiterStateActive defaults to false: no profile limits,
	// no global concurrency cap on the fixture's initial config.

	clone := initial
	f.loadCfg = &clone
	f.coordinator.reload()

	if got, ok := f.reloadCount("ok"); !ok || got != 1 {
		t.Fatalf("reload did not succeed: ok=%d found=%v", got, ok)
	}
	if strings.Contains(f.logBuf.String(), "discarded rate limit") {
		t.Fatalf("did not expect a rate-limit-state-discarded log line when no limiter was active: %s", f.logBuf.String())
	}
}

// TestReloadCoordinatorRateLimitDiscardLogDoesNotFireAtStartup asserts the
// discard log never fires from constructing a coordinator alone — only
// reload() may emit it. At process startup there is no previous chain to
// discard, so logging there would be a false alarm on the very first request.
// Unlike the other two tests here, this constructs the coordinator directly
// (the way serve.go does at startup) with InitialLimiterStateActive: true set
// through reloadCoordinatorParams, rather than poking the unexported field
// after the fact — so it also pins that newReloadCoordinator itself must
// stay silent, not just that some later mutation doesn't retroactively log.
func TestReloadCoordinatorRateLimitDiscardLogDoesNotFireAtStartup(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	_ = newReloadCoordinator(reloadCoordinatorParams{
		RootCtx:                   context.Background(),
		Cfg:                       &config.Config{},
		CfgFile:                   "unused",
		InitialTeardown:           func() {},
		InitialLimiterStateActive: true,
		Logger:                    logger,
	})

	if strings.Contains(logBuf.String(), "discarded rate limit") {
		t.Fatalf("did not expect a rate-limit-state-discarded log line at startup (before any reload): %s", logBuf.String())
	}
}

// TestReloadDiscardWarningTracksLimiterStateNotMiddlewarePresence pins the
// distinction the discard warning depends on. buildRateLimitMiddleware
// installs the middleware for a profile that sets only limits.priority —
// ratelimit.compileProfile keeps such a profile so the global fairness gate
// can read its tier — but compiles no token bucket and no inflight tracker
// for it. A reload of that config therefore discards nothing, and claiming
// it dropped quota and concurrency counters sends an operator hunting for a
// throttling gap that never happened. Priority also has no effect at all
// without clients.global_concurrency, which is the config this row models.
//
// The flag is driven through the real production path rather than poked onto
// the coordinator: reload() sets it from buildServeHandlerChainWithRuntime,
// so the first reload arms it from the config under test and the second
// reload is the one whose log output is asserted. Before the fix the flag was
// set from "rate-limit middleware != nil", and the priority-only rows warned.
func TestReloadDiscardWarningTracksLimiterStateNotMiddlewarePresence(t *testing.T) {
	const discardMsg = "config reload discarded rate limit and concurrency counters"

	baseCfg := func(limits config.LimitsConfig) config.Config {
		cfg := config.Defaults()
		cfg.Rules = []config.RuleConfig{
			{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"},
		}
		cfg.Clients.Profiles = []config.ClientProfileConfig{{Name: "p1", Limits: limits}}
		return cfg
	}

	withGlobalConcurrency := func(cfg config.Config, maxInflight int64) config.Config {
		cfg.Clients.GlobalConcurrency = &config.GlobalConcurrencyConfig{MaxInflight: maxInflight}
		return cfg
	}

	tests := []struct {
		name     string
		cfg      config.Config
		wantWarn bool
	}{
		{
			// The finding's case: middleware present, no counters behind it.
			name:     "priority only, no global concurrency",
			cfg:      baseCfg(config.LimitsConfig{Priority: "high"}),
			wantWarn: false,
		},
		{
			// Still no bucket and no per-profile tracker, but the global
			// gate owns a GlobalInflightTracker whose count is discarded.
			name:     "priority only with global concurrency",
			cfg:      withGlobalConcurrency(baseCfg(config.LimitsConfig{Priority: "high"}), 8),
			wantWarn: true,
		},
		{
			name:     "rate limit configured",
			cfg:      baseCfg(config.LimitsConfig{Rate: &config.RateLimitConfig{TokensPerSecond: 5, Burst: 5}}),
			wantWarn: true,
		},
		{
			name:     "concurrency cap configured",
			cfg:      baseCfg(config.LimitsConfig{Concurrency: &config.ConcurrencyConfig{MaxInflight: 2}}),
			wantWarn: true,
		},
		{
			name:     "no limits at all",
			cfg:      baseCfg(config.LimitsConfig{}),
			wantWarn: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			f := newReloadCoordinatorFixture(t, &cfg)

			// First reload arms the coordinator's flag from a real chain
			// build over this config; the fixture's loader hands back a
			// fresh clone each call, so nothing immutable drifts.
			f.coordinator.reload()
			if got, ok := f.reloadCount("ok"); !ok || got != 1 {
				t.Fatalf("first reload did not succeed: ok=%d found=%v", got, ok)
			}
			f.logBuf.Reset()

			f.coordinator.reload()
			if got, ok := f.reloadCount("ok"); !ok || got != 2 {
				t.Fatalf("second reload did not succeed: ok=%d found=%v", got, ok)
			}

			if gotWarn := strings.Contains(f.logBuf.String(), discardMsg); gotWarn != tt.wantWarn {
				t.Fatalf("discard warning emitted = %v, want %v; log: %s", gotWarn, tt.wantWarn, f.logBuf.String())
			}
		})
	}
}

// ---------------------------------------------------------------------------
// serve_reload.go:468 — CONDITIONALS_BOUNDARY: `p.Limits.Concurrency.MaxInflight > 0`
// inside profileNamesWithConcurrency. Mutation flips > to >=, which would
// include a profile with MaxInflight == 0 in the in-flight-gauge set even
// though SetInflight is only ever called after a successful Acquire, which
// never happens for a zero cap.
// ---------------------------------------------------------------------------

func TestProfileNamesWithConcurrency_MaxInflightBoundary(t *testing.T) {
	cfg := &config.Config{}
	cfg.Clients.Profiles = []config.ClientProfileConfig{
		{Name: "zero-cap", Limits: config.LimitsConfig{Concurrency: &config.ConcurrencyConfig{MaxInflight: 0}}},
		{Name: "capped", Limits: config.LimitsConfig{Concurrency: &config.ConcurrencyConfig{MaxInflight: 1}}},
		{Name: "no-concurrency-block"},
	}

	got := profileNamesWithConcurrency(cfg)

	if _, ok := got["zero-cap"]; ok {
		t.Fatalf("profileNamesWithConcurrency() included %q with MaxInflight == 0 (the boundary), set = %v", "zero-cap", got)
	}
	if _, ok := got["capped"]; !ok {
		t.Fatalf("profileNamesWithConcurrency() missing %q with MaxInflight == 1, set = %v", "capped", got)
	}
	if _, ok := got["no-concurrency-block"]; ok {
		t.Fatalf("profileNamesWithConcurrency() included %q with no Concurrency block, set = %v", "no-concurrency-block", got)
	}
	if len(got) != 1 {
		t.Fatalf("profileNamesWithConcurrency() = %v, want exactly {\"capped\"}", got)
	}
}

// TestReloadCoordinatorRejectsNilBytesFromByteLoader pins the race where the
// file is absent at load and present again at the later stat: a byte loader
// that saw no file returns nil bytes, and those defaults must not be applied.
func TestReloadCoordinatorRejectsNilBytesFromByteLoader(t *testing.T) {
	initial := config.Defaults()
	initial.Clients.AllowedCIDRs = []string{"10.0.0.0/8"}
	f := newReloadCoordinatorFixture(t, &initial)
	f.coordinator.deps.loadConfigData = func(string) (*config.Config, []byte, error) {
		cfg := config.Defaults()
		return &cfg, nil, nil
	}

	f.coordinator.reload()

	if got, ok := f.reloadCount("reject_load"); !ok || got != 1 {
		t.Fatalf("reject_load count = %d (found=%v), want 1", got, ok)
	}
	if got := f.coordinator.activeCfg.Clients.AllowedCIDRs; len(got) != 1 || got[0] != "10.0.0.0/8" {
		t.Fatalf("active allowed_cidrs changed: %v", got)
	}
}

// TestReloadCoordinatorRejectsMissingConfigFile pins that a reload firing
// while the config file is absent (a non-atomic replace in flight) is refused
// instead of applying built-in defaults, and that a later valid file reloads.
func TestReloadCoordinatorRejectsMissingConfigFile(t *testing.T) {
	initial := config.Defaults()
	initial.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"}}
	initial.Clients.AllowedCIDRs = []string{"10.0.0.0/8"}
	f := newReloadCoordinatorFixture(t, &initial)
	f.coordinator.deps.loadConfigData = config.LoadWithData

	if err := os.Remove(f.cfgPath); err != nil {
		t.Fatalf("remove cfg: %v", err)
	}
	f.coordinator.reload()

	if got, ok := f.reloadCount("reject_load"); !ok || got != 1 {
		t.Fatalf("reject_load count = %d (found=%v), want 1", got, ok)
	}
	if got, ok := f.reloadCount("ok"); ok && got != 0 {
		t.Fatalf("ok count = %d, want 0 after missing-file reload", got)
	}
	active := f.coordinator.activeCfg
	if len(active.Rules) != 1 || active.Rules[0].Match.Path != "/x" {
		t.Fatalf("active rules changed: %+v", active.Rules)
	}
	if len(active.Clients.AllowedCIDRs) != 1 || active.Clients.AllowedCIDRs[0] != "10.0.0.0/8" {
		t.Fatalf("active allowed_cidrs changed: %v", active.Clients.AllowedCIDRs)
	}

	// A later valid replacement still reloads.
	if err := os.WriteFile(f.cfgPath, []byte("rules:\n  - match: {method: GET, path: \"/x\"}\n    action: allow\nclients:\n  allowed_cidrs: [\"10.0.0.0/8\"]\n"), 0o600); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	f.coordinator.reload()
	if got, ok := f.reloadCount("reject_load"); !ok || got != 1 {
		t.Fatalf("reject_load count after valid file = %d (found=%v), want still 1", got, ok)
	}
}

// TestReloadCoordinatorKeepsPolicyWhenFileVanishesMidReload removes the file
// after the reload has started but before the loader reads it, which is the
// window an editor's atomic rename or a ConfigMap swap opens.
func TestReloadCoordinatorKeepsPolicyWhenFileVanishesMidReload(t *testing.T) {
	initial := config.Defaults()
	initial.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "allow"}}
	initial.Clients.AllowedCIDRs = []string{"10.0.0.0/8"}
	f := newReloadCoordinatorFixture(t, &initial)

	var buf bytes.Buffer
	f.coordinator.logger = slog.New(slog.NewTextHandler(&buf, nil))
	f.coordinator.deps.loadConfigRequired = func(path string) (*config.Config, []byte, error) {
		if err := os.Remove(path); err != nil {
			t.Fatalf("remove cfg: %v", err)
		}
		return config.LoadWithDataRequired(path)
	}

	f.coordinator.reload()

	if got, ok := f.reloadCount("reject_load"); !ok || got != 1 {
		t.Fatalf("reject_load count = %d (found=%v), want 1", got, ok)
	}
	if got, ok := f.reloadCount("ok"); ok && got != 0 {
		t.Fatalf("ok count = %d, want 0", got)
	}
	active := f.coordinator.activeCfg
	if len(active.Rules) != 1 || active.Rules[0].Match.Path != "/x" {
		t.Fatalf("active rules changed: %+v", active.Rules)
	}
	if len(active.Clients.AllowedCIDRs) != 1 || active.Clients.AllowedCIDRs[0] != "10.0.0.0/8" {
		t.Fatalf("active allowed_cidrs changed: %v", active.Clients.AllowedCIDRs)
	}
	logged := buf.String()
	if !strings.Contains(logged, "config reload rejected: load failed") || !strings.Contains(logged, "no such file") {
		t.Fatalf("reload failure not logged with the read error:\n%s", logged)
	}
}
