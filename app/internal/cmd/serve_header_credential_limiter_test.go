package cmd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/clientacl"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/metrics"
)

// scrapeMetrics renders the registry the way /metrics does.
func scrapeMetrics(t *testing.T, registry *metrics.Registry) string {
	t.Helper()
	rec := httptest.NewRecorder()
	registry.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return rec.Body.String()
}

// TestServeChainThrottlesFailedCredentialsAndCountsAuthentications drives the
// serve chain: ten failures answer 401, the eleventh 429, a valid credential
// from the same source is still admitted, and the metrics carry no credential
// id on the failure side.
func TestServeChainThrottlesFailedCredentialsAndCountsAuthentications(t *testing.T) {
	cred := newHeaderCredential(t, "tenant-a")
	stranger := newHeaderCredential(t, "stranger")
	h, _, _ := headerCredentialChain(t, func(cfg *config.Config) {
		cfg.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{headerCredentialAssignments("app-a", cred)}
	})

	get := func(wire string) *httptest.ResponseRecorder {
		return serveCredentialRequest(h, "default", http.MethodGet, "/v1.45/containers/json", "", wire)
	}
	for i := 1; i <= 10; i++ {
		if rec := get(stranger.Wire()); rec.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d: status = %d, want 401", i, rec.Code)
		}
	}
	rec := get(stranger.Wire())
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("eleventh failure: status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("429 carries no Retry-After")
	}
	if !strings.Contains(rec.Body.String(), "too many failed client credential attempts") {
		t.Errorf("429 body = %s", rec.Body)
	}
	if strings.Contains(rec.Body.String(), "stranger") {
		t.Errorf("429 body names the presented credential id: %s", rec.Body)
	}

	for i := 0; i < 3; i++ {
		if rec := get(cred.Wire()); rec.Code != http.StatusOK {
			t.Fatalf("valid credential from a throttled source: status = %d, want 200; body %s", rec.Code, rec.Body)
		}
	}

	// Three admitted requests above plus this scrape, which presents the credential too.
	out := serveCredentialRequest(h, "default", http.MethodGet, "/metrics", "", cred.Wire()).Body.String()
	if !strings.Contains(out, `sockguard_client_credential_authentications_total{credential_id="tenant-a",profile="app-a"} 4`) {
		t.Errorf("authentication counter missing or wrong:\n%s", grepLines(out, "client_credential"))
	}
	if !strings.Contains(out, `reason_code="client_credential_throttled"`) {
		t.Errorf("throttled denials are not counted by reason code:\n%s", grepLines(out, "denied"))
	}
	if !strings.Contains(out, `reason_code="client_credential_unknown"`) {
		t.Errorf("unknown-credential denials are not counted by reason code:\n%s", grepLines(out, "denied"))
	}
	if strings.Contains(out, "stranger") {
		t.Errorf("a presented-but-unknown credential id reached the metrics:\n%s", grepLines(out, "stranger"))
	}
}

func grepLines(s, needle string) string {
	var kept []string
	for _, line := range strings.Split(s, "\n") {
		if strings.Contains(line, needle) {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

// TestReloadKeepsTheCredentialFailureBudget proves the failure budget is
// process state: a reload rebuilds the chain around the same limiter, so a
// guessing client does not get a fresh budget for each config change.
func TestReloadKeepsTheCredentialFailureBudget(t *testing.T) {
	credOld := newHeaderCredential(t, "old-key")
	credNew := newHeaderCredential(t, "new-key")
	stranger := newHeaderCredential(t, "stranger")

	base := config.Defaults()
	base.Health.Enabled = false
	base.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "deny", Reason: "policy deny"}}
	base.Clients.Profiles = []config.ClientProfileConfig{{Name: "ci", Rules: base.Rules}}
	base.Listen = config.ListenConfig{Socket: "/run/hc-budget.sock", SocketMode: config.HardenedListenSocketMode}
	cfgWith := func(wire string) *config.Config {
		c := base
		cred := credOld
		if wire == "new" {
			cred = credNew
		}
		c.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{headerCredentialAssignments("ci", cred)}
		return &c
	}

	f := newReloadCoordinatorFixture(t, cfgWith("old"))
	f.coordinator.deps.validateRules = validateAndCompileRules
	f.coordinator.runtime.credentialLimiter = clientacl.NewCredentialFailureLimiter(func() time.Time { return time.Unix(0, 0) })

	f.loadCfg = cfgWith("old")
	f.coordinator.reload()
	if got, ok := f.reloadCount("ok"); !ok || got != 1 {
		t.Fatalf("first reload ok count = %d (found=%v), want 1; log: %s", got, ok, f.logBuf)
	}

	status := func() int {
		return serveCredentialRequest(f.swappable, "default", http.MethodGet, "/x", "", stranger.Wire()).Code
	}
	for i := 1; i <= 10; i++ {
		if got := status(); got != http.StatusUnauthorized {
			t.Fatalf("failure %d: status = %d, want 401", i, got)
		}
	}
	if got := status(); got != http.StatusTooManyRequests {
		t.Fatalf("eleventh failure: status = %d, want 429", got)
	}

	f.loadCfg = cfgWith("new")
	f.coordinator.reload()
	if got, _ := f.reloadCount("ok"); got != 2 {
		t.Fatalf("second reload ok count = %d, want 2; log: %s", got, f.logBuf)
	}
	if got := status(); got != http.StatusTooManyRequests {
		t.Fatalf("first failure after a reload: status = %d, want 429 (the budget must survive it)", got)
	}
	if got := serveCredentialRequest(f.swappable, "default", http.MethodGet, "/x", "", credNew.Wire()).Code; got != http.StatusForbidden {
		t.Fatalf("valid credential after a reload: status = %d, want 403 from policy", got)
	}
}

func TestNewServeRuntimeOwnsOneCredentialLimiter(t *testing.T) {
	cfg := config.Defaults()
	runtime, err := newServeRuntime(&cfg, newDiscardLogger(), newServeTestDeps())
	if err != nil {
		t.Fatalf("newServeRuntime: %v", err)
	}
	if runtime.credentialLimiter == nil {
		t.Fatal("serve runtime has no credential failure limiter")
	}
}

func TestPublishHeaderCredentialExpiry(t *testing.T) {
	soon := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	later := time.Date(2027, 6, 1, 12, 0, 0, 0, time.UTC)
	cfg := config.Defaults()
	cfg.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{
		{Profile: "ci", Credentials: []config.ClientHeaderCredentialConfig{
			{ID: "expiring", SHA256: strings.Repeat("a", 64), Expires: soon.Format(time.RFC3339)},
			{ID: "forever", SHA256: strings.Repeat("b", 64)},
			{ID: "zero", SHA256: strings.Repeat("e", 64), Expires: "0001-01-01T00:00:00Z"},
		}},
		{Profile: "ops", Credentials: []config.ClientHeaderCredentialConfig{
			{ID: "later", SHA256: strings.Repeat("c", 64), Expires: later.Format(time.RFC3339)},
			{ID: "broken", SHA256: strings.Repeat("d", 64), Expires: "not a time"},
		}},
	}

	registry := metrics.NewRegistry()
	publishHeaderCredentialExpiry(&cfg, registry)
	out := scrapeMetrics(t, registry)

	want := []string{
		`sockguard_client_credential_expiry_timestamp_seconds{credential_id="expiring",profile="ci"} 1803859200`,
		`sockguard_client_credential_expiry_timestamp_seconds{credential_id="later",profile="ops"} 1811851200`,
		// An explicitly configured zero timestamp is an expiry in the distant past,
		// not "no expiry", so it keeps its series.
		`sockguard_client_credential_expiry_timestamp_seconds{credential_id="zero",profile="ci"} -62135596800`,
	}
	for _, line := range want {
		if !strings.Contains(out, line) {
			t.Errorf("missing %q in:\n%s", line, grepLines(out, "expiry"))
		}
	}
	for _, absent := range []string{`credential_id="forever"`, `credential_id="broken"`} {
		if strings.Contains(out, absent) {
			t.Errorf("a credential without a usable expiry has a series (%s):\n%s", absent, grepLines(out, "expiry"))
		}
	}

	// A config with the credentials gone replaces the set; a nil registry is fine.
	cfg.Clients.HeaderCredentialProfiles = nil
	publishHeaderCredentialExpiry(&cfg, registry)
	if out := scrapeMetrics(t, registry); strings.Contains(out, "sockguard_client_credential_expiry_timestamp_seconds{") {
		t.Errorf("removed credentials kept their expiry series:\n%s", grepLines(out, "expiry"))
	}
	publishHeaderCredentialExpiry(&cfg, nil)
}

func TestReloadRepublishesCredentialExpiry(t *testing.T) {
	credA := newHeaderCredential(t, "key-a")
	credB := newHeaderCredential(t, "key-b")

	base := config.Defaults()
	base.Health.Enabled = false
	base.Listen = config.ListenConfig{Socket: "/run/hc-expiry.sock", SocketMode: config.HardenedListenSocketMode}
	base.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "deny", Reason: "policy deny"}}
	base.Clients.Profiles = []config.ClientProfileConfig{{Name: "ci", Rules: base.Rules}}
	cfgWith := func(id string, expires time.Time) *config.Config {
		c := base
		entry := headerCredentialAssignments("ci", credA)
		if id == "key-b" {
			entry = headerCredentialAssignments("ci", credB)
		}
		entry.Credentials[0].Expires = expires.Format(time.RFC3339)
		c.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{entry}
		return &c
	}
	future := time.Now().Add(90 * 24 * time.Hour).UTC().Truncate(time.Second)

	f := newReloadCoordinatorFixture(t, cfgWith("key-a", future))
	f.coordinator.deps.validateRules = validateAndCompileRules

	f.loadCfg = cfgWith("key-a", future)
	f.coordinator.reload()
	if got, ok := f.reloadCount("ok"); !ok || got != 1 {
		t.Fatalf("first reload ok count = %d (found=%v), want 1; log: %s", got, ok, f.logBuf)
	}
	if out := scrapeMetrics(t, f.registry); !strings.Contains(out, `credential_id="key-a"`) {
		t.Fatalf("reload did not publish key-a's expiry:\n%s", grepLines(out, "expiry"))
	}

	f.loadCfg = cfgWith("key-b", future)
	f.coordinator.reload()
	out := scrapeMetrics(t, f.registry)
	if !strings.Contains(out, `credential_id="key-b"`) || strings.Contains(out, `sockguard_client_credential_expiry_timestamp_seconds{credential_id="key-a"`) {
		t.Fatalf("reload did not replace the expiry series:\n%s", grepLines(out, "expiry"))
	}
}

// TestCredentialMetricsConcurrentWithReloadPublish runs authentications, scrapes
// and expiry republishes together. Run under -race.
func TestCredentialMetricsConcurrentWithReloadPublish(t *testing.T) {
	registry := metrics.NewRegistry()
	cfg := config.Defaults()
	cfg.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{
		{Profile: "ci", Credentials: []config.ClientHeaderCredentialConfig{{ID: "a", SHA256: strings.Repeat("a", 64), Expires: "2027-03-01T00:00:00Z"}}},
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				registry.ObserveClientCredentialAuthentication("ci", "a")
				publishHeaderCredentialExpiry(&cfg, registry)
				_ = scrapeMetrics(t, registry)
			}
		}()
	}
	wg.Wait()
}
