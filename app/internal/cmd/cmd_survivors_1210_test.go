package cmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/admin"
	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/metrics"
	"github.com/codeswhat/sockguard/v3/app/internal/reload"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

// credential_warning.go warnIfHeaderCredentialsExpiring counts the credentials
// that still authenticate. A profile that mixes an always-valid credential with
// one that expires soon or later is not "every credential expired", and a
// profile with no credentials at all has nothing to warn about.
func TestKillHeaderCredentialLiveCountPerProfile(t *testing.T) {
	now := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	cred := func(id, expires string) config.ClientHeaderCredentialConfig {
		return config.ClientHeaderCredentialConfig{ID: id, SHA256: strings.Repeat("a", 64), Expires: expires}
	}
	tests := []struct {
		name  string
		creds []config.ClientHeaderCredentialConfig
	}{
		{"no expiry beside a far-future expiry", []config.ClientHeaderCredentialConfig{cred("open", ""), cred("far", "2028-01-01T00:00:00Z")}},
		{"no expiry beside an expiry within the week", []config.ClientHeaderCredentialConfig{cred("open", ""), cred("soon", "2027-01-16T00:00:00Z")}},
		{"far-future expiry beside one within the week", []config.ClientHeaderCredentialConfig{cred("far", "2028-01-01T00:00:00Z"), cred("soon", "2027-01-16T00:00:00Z")}},
		{"an expiry that does not parse still counts as live", []config.ClientHeaderCredentialConfig{cred("odd", "not-a-time"), cred("far", "2028-01-01T00:00:00Z")}},
		{"a profile with no credentials", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{{Profile: "ci", Credentials: tt.creds}}
			var buf bytes.Buffer
			warnIfHeaderCredentialsExpiring(&cfg, slog.New(slog.NewTextHandler(&buf, nil)), now)
			if strings.Contains(buf.String(), "every header credential") {
				t.Errorf("warned that every credential expired:\n%s", buf.String())
			}
		})
	}
}

// match_explain.go matchNotInspected names header credentials only when the
// config has header credential profiles.
func TestKillMatchNotInspectedHeaderCredentialsNote(t *testing.T) {
	hasNote := func(cfg *config.Config) bool {
		for _, note := range matchNotInspected(cfg, matchSelection{Strategy: matchSelectionNone}, &matchBody{}) {
			if strings.HasPrefix(note, "header credentials") {
				return true
			}
		}
		return false
	}
	cfg := config.Defaults()
	if hasNote(&cfg) {
		t.Error("a config without header credential profiles got the header credentials note")
	}
	cfg.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{{Profile: "ci"}}
	if !hasNote(&cfg) {
		t.Error("a config with a header credential profile lacks the header credentials note")
	}
}

// rule_reachability.go catalogAllowWitness: when the first candidate scan
// leaves the step count exactly on the cap, the search still takes that
// candidate's transition before the advance pushes it over.
func TestKillCatalogAllowWitnessStepCapAfterCandidateScan(t *testing.T) {
	catalog, err := compileCatalogMachine("/images/json", catalogIdentifierSegment)
	if err != nil {
		t.Fatal(err)
	}
	rule, err := compileCatalogRuleMachine("/images/**", "allow")
	if err != nil {
		t.Fatal(err)
	}
	machines := []catalogRuleMachine{catalog, rule}

	// The cost of the closure and candidate scan for the start state, the
	// same work catalogAllowWitness does before its first transition.
	product := newReachabilityProduct(machines)
	start := make([]uint64, product.words)
	var probe catalogReachabilityBudget
	for i := range machines {
		reachabilityAddClosure(machines[i].program, product.state(start, i), machines[i].program.Start, &probe)
	}
	reachabilityCandidateRunes(product, start, &reachabilityCandidates{}, &probe)

	budget := catalogReachabilityBudget{steps: maxCatalogReachabilitySteps - probe.steps}
	_, result := catalogAllowWitness(machines, &budget)
	if result != catalogReachabilityIndeterminate {
		t.Fatalf("result = %v, want indeterminate once the advance passes the cap", result)
	}
	if budget.transitions != 1 {
		t.Fatalf("transitions = %d, want 1: a scan that lands on the cap is still within it", budget.transitions)
	}
}

// approvalsSuggestionAdmin builds the admin chain over env with the given
// versioner and chain options and puts it on env.
func (e *approvalsAdminEnv) useAdminChain(versioner *admin.PolicyVersioner, opts ...adminChainOption) {
	all := append([]adminChainOption{withAdminApprovals(e.runtime.approvals, e.runtime.approvalAudit)}, opts...)
	e.admin = buildAdminHandlerChain(&e.cfg, newDiscardLogger(), e.auditLogger, versioner, nil, all...)
}

// askAtPolicyVersion inserts a hold ask on the create rule as a chain of the
// given policy generation would have.
func (e *approvalsAdminEnv) askAtPolicyVersion(t *testing.T, version int64) approvals.Entry {
	t.Helper()
	var d approvals.Digest
	copy(d[:], fmt.Sprintf("create#%d", version))
	entry, _, err := e.runtime.approvals.Insert(approvals.NewAsk{
		Fingerprint: approvals.Fingerprint{Epoch: e.runtime.approvals.Epoch(), Digest: d},
		Profile:     filter.HoldAnonymousProfile,
		Render:      []byte("sockguard approval request\n"),
		Info:        approvals.Info{Listener: "default", Method: "POST", Path: "/containers/create", Rule: 1, PolicyVersion: version},
	})
	if err != nil {
		t.Fatalf("Insert: %v", err)
	}
	return entry
}

// serve.go buildAdminHandlerChain: the approvals suggester is pinned to the
// chain's own policy generation when one was named, and to the versioner's
// current generation otherwise. With neither it skips the check.
func TestKillAdminChainSuggestionPolicyGeneration(t *testing.T) {
	seeded := func(updates int) *admin.PolicyVersioner {
		v := admin.NewPolicyVersioner()
		for range updates {
			v.Update(admin.PolicySnapshot{Rules: 3})
		}
		return v
	}
	tests := []struct {
		name        string
		versioner   *admin.PolicyVersioner
		opts        []adminChainOption
		askVersion  int64
		wantSnippet bool
	}{
		{"versioner generation matches the ask", seeded(2), nil, 2, true},
		{"versioner generation differs from the ask", seeded(2), nil, 1, false},
		{"named generation matches the ask", seeded(1), []adminChainOption{withAdminPolicyVersion(7)}, 7, true},
		{"named generation differs from the ask", seeded(1), []adminChainOption{withAdminPolicyVersion(7)}, 1, false},
		{"versioner without a snapshot skips the check", admin.NewPolicyVersioner(), nil, 5, true},
		{"no versioner skips the check", nil, nil, 5, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newRememberEnv(t)
			env.useAdminChain(tt.versioner, tt.opts...)
			entry := env.askAtPolicyVersion(t, tt.askVersion)
			got := env.approveRemember(t, entry.ID)
			if got.Suggestion == nil {
				t.Fatalf("decision = %+v, want a suggestion", got)
			}
			if (got.Suggestion.Snippet != "") != tt.wantSnippet {
				t.Fatalf("suggestion = %+v, want snippet = %v", got.Suggestion, tt.wantSnippet)
			}
			if !tt.wantSnippet && !strings.Contains(got.Suggestion.Reason, "policy changed since this request was held") {
				t.Errorf("reason = %q, want the policy-changed refusal", got.Suggestion.Reason)
			}
		})
	}
}

// serve_approvals.go approvalObserver: the decision-latency histogram counts an
// approval or denial that carries a decision time, and nothing else.
func TestKillApprovalObserverDecisionLatencyCount(t *testing.T) {
	decided := time.Unix(2000, 0)
	tests := []struct {
		name  string
		event approvals.EventType
		at    time.Time
		want  int
	}{
		{"approved", approvals.EventApproved, decided, 1},
		{"denied", approvals.EventDenied, decided, 1},
		{"approved without a decision time", approvals.EventApproved, time.Time{}, 0},
		{"denied without a decision time", approvals.EventDenied, time.Time{}, 0},
		{"expired", approvals.EventExpired, decided, 0},
		{"requested", approvals.EventRequested, decided, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg := metrics.NewRegistry()
			reg.SetApprovalStats(func() metrics.ApprovalStats { return metrics.ApprovalStats{} })
			observe := approvalObserver(newDiscardLogger(), reg, nil)
			observe(approvals.Event{Type: tt.event, Profile: "ci", Entry: approvals.Entry{
				ID: "abc", Created: decided.Add(-2 * time.Second), Decided: tt.at,
			}})
			rec := httptest.NewRecorder()
			reg.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			want := fmt.Sprintf("sockguard_approval_decision_seconds_count %d", tt.want)
			body := rec.Body.String()
			if !strings.Contains(body, want+"\n") {
				t.Errorf("metrics lack %q:\n%s", want, body)
			}
		})
	}
}

// serve_approvals.go approvalAuditor.stamped: a record with no policy version
// takes the versioner's current generation, and a missing versioner or an
// unpublished one leaves it unknown.
func TestKillApprovalAuditorStampsThePolicyVersion(t *testing.T) {
	seeded := admin.NewPolicyVersioner()
	seeded.Update(admin.PolicySnapshot{Rules: 1})
	seeded.Update(admin.PolicySnapshot{Rules: 1})

	tests := []struct {
		name      string
		versioner *admin.PolicyVersioner
		recorded  int64
		want      int64
	}{
		{"unstamped record takes the current generation", seeded, 0, 2},
		{"stamped record keeps its own generation", seeded, 9, 9},
		{"versioner with no snapshot", admin.NewPolicyVersioner(), 0, 0},
		{"no versioner", nil, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := logging.NewAuditLogger(io.Discard)
			closeAuditLoggerForTest(t, l)
			auditor := &approvalAuditor{}
			auditor.bind(l, tt.versioner)
			rec := logging.ApprovalAudit{PolicyVersion: tt.recorded}
			if got := auditor.stamped(&rec); got != l {
				t.Fatalf("stamped returned %v, want the bound audit logger", got)
			}
			if rec.PolicyVersion != tt.want {
				t.Errorf("PolicyVersion = %d, want %d", rec.PolicyVersion, tt.want)
			}
		})
	}
}

// serve_approvals.go approvalFilterOptions: a Podman upstream holds a request
// that Podman's compat API could stream, which a Docker upstream would not.
func TestKillApprovalFilterOptionsFollowTheUpstreamFlavor(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	for flavor, want := range map[upstreamflavor.Flavor]bool{
		upstreamflavor.Docker: false,
		upstreamflavor.Podman: true,
	} {
		opts := approvalFilterOptions(&env.cfg, env.runtime, flavor, 0, 0)
		if opts == nil {
			t.Fatalf("%s: no options", flavor)
		}
		req := httptest.NewRequest(http.MethodGet, "/containers/abc/top?stream=true", nil)
		if got := opts.IsStreaming(httptest.NewRecorder(), req); got != want {
			t.Errorf("%s: IsStreaming(top?stream=true) = %v, want %v", flavor, got, want)
		}
	}
}

// serve_approvals.go approvalGates: the visibility gate appears when the root
// config or any one profile limits what responses show, by any one of the four
// lists, and not otherwise.
func TestKillApprovalGatesVisibilityFromAnyProfileList(t *testing.T) {
	profile := func(r config.ClientProfileResponseConfig) []config.ClientProfileConfig {
		return []config.ClientProfileConfig{{Name: "web", Response: r}}
	}
	tests := []struct {
		name     string
		profiles []config.ClientProfileConfig
		root     func(*config.ResponseConfig)
		want     bool
	}{
		{"nothing configured", nil, nil, false},
		{"a profile that limits nothing", profile(config.ClientProfileResponseConfig{}), nil, false},
		{"profile resource labels", profile(config.ClientProfileResponseConfig{VisibleResourceLabels: []string{"app=web"}}), nil, true},
		{"profile name patterns", profile(config.ClientProfileResponseConfig{NamePatterns: []string{"web-*"}}), nil, true},
		{"profile image patterns", profile(config.ClientProfileResponseConfig{ImagePatterns: []string{"nginx*"}}), nil, true},
		{"profile networks", profile(config.ClientProfileResponseConfig{VisibleNetworks: []string{"front"}}), nil, true},
		{"root resource labels", nil, func(r *config.ResponseConfig) { r.VisibleResourceLabels = []string{"app=web"} }, true},
		{"root name patterns", nil, func(r *config.ResponseConfig) { r.NamePatterns = []string{"web-*"} }, true},
		{"root image patterns", nil, func(r *config.ResponseConfig) { r.ImagePatterns = []string{"nginx*"} }, true},
		{"root networks", nil, func(r *config.ResponseConfig) { r.VisibleNetworks = []string{"front"} }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Clients.Profiles = tt.profiles
			if tt.root != nil {
				tt.root(&cfg.Response)
			}
			got := strings.Contains(strings.Join(approvalGates(&cfg), ","), "visibility")
			if got != tt.want {
				t.Errorf("visibility gate = %v, want %v (gates %v)", got, tt.want, approvalGates(&cfg))
			}
		})
	}
}

// serve_approvals.go activateApprovalEpoch: a reserved epoch activates quietly,
// and one that was never reserved is logged as a failure.
func TestKillActivateApprovalEpochLogsOnlyFailures(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	reserved := env.runtime.approvals.ReserveEpoch()
	activateApprovalEpoch(env.runtime, reserved, logger)
	if buf.Len() != 0 {
		t.Fatalf("activating a reserved epoch logged: %s", buf.String())
	}
	if got := env.runtime.approvals.Epoch(); got != reserved {
		t.Fatalf("active epoch = %d, want %d", got, reserved)
	}

	activateApprovalEpoch(env.runtime, reserved+50, logger)
	if !strings.Contains(buf.String(), "failed to activate the reloaded policy epoch") {
		t.Fatalf("an epoch that was never reserved was not logged: %q", buf.String())
	}
}

// serve_deps.go verifyApprovalAdminSocket: a configured gid has to be the
// socket's own gid.
func TestKillVerifyApprovalAdminSocketGroup(t *testing.T) {
	path := shortSocketPath(t, "verify-gid")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("no Stat_t on this platform")
	}
	same := int(st.Gid)
	other := same + 1

	if err := verifyApprovalAdminSocket(path, info, nil, 0o600, nil, &same); err != nil {
		t.Errorf("a socket in the configured group was refused: %v", err)
	}
	if err := verifyApprovalAdminSocket(path, info, nil, 0o600, nil, nil); err != nil {
		t.Errorf("no configured group was refused: %v", err)
	}
	err = verifyApprovalAdminSocket(path, info, nil, 0o600, nil, &other)
	if err == nil || !strings.Contains(err.Error(), "gid") {
		t.Errorf("a socket in another group: err = %v, want a gid refusal", err)
	}
}

// serve_reload.go reload: the chain a reload builds is stamped with the
// generation the versioner is about to publish, so an ask made after the
// reload names the new policy version.
func TestKillReloadStampsTheNextPolicyVersionOnTheNewChain(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	cfgPath := t.TempDir() + "/cfg.yaml"
	if err := os.WriteFile(cfgPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	deps := newServeTestDeps()
	deps.loadConfig = func(string) (*config.Config, error) {
		clone := env.cfg
		return &clone, nil
	}
	deps.validateRules = func(*config.Config) ([]*filter.CompiledRule, error) {
		return approvalsTestRules(t), nil
	}
	swappable := reload.NewSwappableHandler(env.main)
	coordinator := newReloadCoordinator(reloadCoordinatorParams{
		RootCtx:         context.Background(),
		Cfg:             &env.cfg,
		CfgFile:         cfgPath,
		Swappable:       swappable,
		InitialTeardown: func() {},
		Logger:          newDiscardLogger(),
		AuditLogger:     env.auditLogger,
		Deps:            deps,
		Runtime:         env.runtime,
		Versioner:       env.versioner,
	})
	before := env.versioner.Snapshot().Version
	coordinator.reload()
	t.Cleanup(coordinator.stop)

	after := env.versioner.Snapshot()
	if after == nil || after.Version != before+1 {
		t.Fatalf("published version = %+v, want %d", after, before+1)
	}
	env.main = swappable
	status, id := env.hold(t)
	if status != http.StatusForbidden || id == "" {
		t.Fatalf("hold after reload = %d id %q", status, id)
	}
	entry, err := env.runtime.approvals.Get(id)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if entry.Info.PolicyVersion != after.Version {
		t.Fatalf("ask stamped with policy version %d, want the published %d", entry.Info.PolicyVersion, after.Version)
	}
}
