package reload

import (
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

func TestImmutableDiffEqualConfigs(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := config.Defaults()
	if diff := ImmutableDiff(&a, &b); len(diff) != 0 {
		t.Fatalf("ImmutableDiff(equal) = %v, want empty", diff)
	}
}

func TestImmutableDiffDetectsListenChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.Listen.Address = "127.0.0.1:9999"
	got := ImmutableDiff(&a, &b)
	if !equalUnordered(got, []string{"listen"}) {
		t.Fatalf("ImmutableDiff(listen.address change) = %v, want [listen]", got)
	}
}

func TestImmutableDiffDetectsLegacyListenHeaderCredentialsChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.Listen.HeaderCredentials = config.HeaderCredentialsRequired
	got := ImmutableDiff(&a, &b)
	if !equalUnordered(got, []string{"listen"}) {
		t.Fatalf("ImmutableDiff(listen.header_credentials change) = %v, want [listen]", got)
	}
}

func TestImmutableDiffHeaderCredentialProfilesAreReloadMutable(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{{
		Profile:     "ci",
		Credentials: []config.ClientHeaderCredentialConfig{{ID: "ci-1", SHA256: "sha256:" + strings.Repeat("a", 64)}},
	}}
	if got := ImmutableDiff(&a, &b); len(got) != 0 {
		t.Fatalf("ImmutableDiff(header credential profiles change) = %v, want empty", got)
	}
}

func TestImmutableDiffCredentialExpiryStreamsAreReloadMutable(t *testing.T) {
	oldCfg, newCfg := config.Defaults(), config.Defaults()
	newCfg.Clients.EndStreamsOnCredentialExpiry = true
	if oldCfg.Clients.EndStreamsOnCredentialExpiry {
		t.Fatal("end_streams_on_credential_expiry is on by default")
	}
	if got := ImmutableDiff(&oldCfg, &newCfg); len(got) != 0 {
		t.Fatalf("ImmutableDiff() = %v, want none", got)
	}
}

func TestImmutableDiffDetectsUpstreamSocketChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.Upstream.Socket = "/tmp/other.sock"
	got := ImmutableDiff(&a, &b)
	if !equalUnordered(got, []string{"upstream.socket"}) {
		t.Fatalf("ImmutableDiff(upstream change) = %v, want [upstream.socket]", got)
	}
}

func TestImmutableDiffDetectsUpstreamEndpointsChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	// Assign a fresh slice rather than appending so a's (shared) backing array
	// is not mutated by the test.
	b.Upstream.Endpoints = []config.UpstreamEndpoint{{Address: "tcp://dockerd:2376", InsecureAllowPlainTCP: true}}
	got := ImmutableDiff(&a, &b)
	if !equalUnordered(got, []string{"upstream.endpoints"}) {
		t.Fatalf("ImmutableDiff(endpoints change) = %v, want [upstream.endpoints]", got)
	}
}

func TestImmutableDiffDetectsUpstreamFailoverChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.Upstream.Failover.HealthInterval = "10s"
	got := ImmutableDiff(&a, &b)
	if !equalUnordered(got, []string{"upstream.failover"}) {
		t.Fatalf("ImmutableDiff(failover change) = %v, want [upstream.failover]", got)
	}
}

func TestImmutableDiffUpstreamRequestTimeoutIsMutable(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	// request_timeout is intentionally NOT immutable — a reload that changes only
	// it must produce an empty diff so the new deadline takes effect live.
	b.Upstream.RequestTimeout = "30s"
	got := ImmutableDiff(&a, &b)
	if len(got) != 0 {
		t.Fatalf("ImmutableDiff(request_timeout change) = %v, want empty (mutable field)", got)
	}
}

func TestImmutableDiffResourceLimitRequirementsAreReloadMutable(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.RequestBody.ContainerUpdate.AllowResourceUpdates = true
	b.RequestBody.ContainerUpdate.RequireMemoryLimit = true
	b.RequestBody.ContainerUpdate.RequireCPULimit = true
	b.RequestBody.ContainerUpdate.RequireCPULimitHard = true
	b.RequestBody.ContainerUpdate.RequirePidsLimit = true
	b.RequestBody.Service.RequireCPULimit = true
	b.RequestBody.Service.RequireCPULimitHard = true

	if diff := ImmutableDiff(&a, &b); len(diff) != 0 {
		t.Fatalf("ImmutableDiff(resource-limit requirement changes) = %v, want empty (reload-mutable)", diff)
	}
}

func TestImmutableDiffDetectsLogChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.Log.Level = "debug"
	got := ImmutableDiff(&a, &b)
	if !equalUnordered(got, []string{"log"}) {
		t.Fatalf("ImmutableDiff(log change) = %v, want [log]", got)
	}
}

func TestImmutableDiffDetectsHealthChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.Health.Path = "/healthz"
	got := ImmutableDiff(&a, &b)
	if !equalUnordered(got, []string{"health"}) {
		t.Fatalf("ImmutableDiff(health change) = %v, want [health]", got)
	}
}

func TestImmutableDiffDetectsMetricsChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.Metrics.Enabled = true
	got := ImmutableDiff(&a, &b)
	if !equalUnordered(got, []string{"metrics"}) {
		t.Fatalf("ImmutableDiff(metrics change) = %v, want [metrics]", got)
	}
}

func TestImmutableDiffDetectsOTLPChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	for name, mutate := range map[string]func(*config.Config){
		"enabled":  func(c *config.Config) { c.OTLP.Enabled = true },
		"endpoint": func(c *config.Config) { c.OTLP.Endpoint = "https://collector.example/v1/traces" },
		"headers":  func(c *config.Config) { c.OTLP.Headers = map[string]string{"authorization": "x"} },
		"ratio":    func(c *config.Config) { c.OTLP.SampleRatio = 0.5 },
	} {
		b := a
		mutate(&b)
		got := ImmutableDiff(&a, &b)
		if !equalUnordered(got, []string{"otlp"}) {
			t.Fatalf("ImmutableDiff(otlp %s change) = %v, want [otlp]", name, got)
		}
	}
	if !slices.Contains(ImmutableFields, "otlp") {
		t.Fatal("ImmutableFields does not contain otlp")
	}
}

func TestImmutableDiffDetectsAdminChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.Admin.Enabled = true
	got := ImmutableDiff(&a, &b)
	if !equalUnordered(got, []string{"admin"}) {
		t.Fatalf("ImmutableDiff(admin change) = %v, want [admin]", got)
	}
}

func TestImmutableDiffDetectsPolicyBundleEnableChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.PolicyBundle.Enabled = true
	got := ImmutableDiff(&a, &b)
	if !equalUnordered(got, []string{"policy_bundle.enabled"}) {
		t.Fatalf("ImmutableDiff(policy_bundle.enabled change) = %v", got)
	}
}

func TestImmutableDiffDetectsPolicyBundleTrustChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.PolicyBundle.AllowedSigningKeys = []config.PolicyBundleSigningKey{{PEM: "new-key"}}
	got := ImmutableDiff(&a, &b)
	if !equalUnordered(got, []string{"policy_bundle.allowed_signing_keys"}) {
		t.Fatalf("ImmutableDiff(allowed_signing_keys change) = %v", got)
	}
}

func TestImmutableDiffDetectsPolicyBundleKeylessChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.PolicyBundle.AllowedKeyless = []config.PolicyBundleKeyless{
		{Issuer: "https://example.com", SubjectPattern: ".*"},
	}
	got := ImmutableDiff(&a, &b)
	if !equalUnordered(got, []string{"policy_bundle.allowed_keyless"}) {
		t.Fatalf("ImmutableDiff(allowed_keyless change) = %v", got)
	}
}

func TestImmutableDiffDetectsPolicyBundleRekorChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.PolicyBundle.RequireRekorInclusion = !a.PolicyBundle.RequireRekorInclusion
	got := ImmutableDiff(&a, &b)
	if !equalUnordered(got, []string{"policy_bundle.require_rekor_inclusion"}) {
		t.Fatalf("ImmutableDiff(require_rekor_inclusion change) = %v", got)
	}
}

func TestImmutableDiffDetectsPolicyBundleTimeoutChange(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.PolicyBundle.VerifyTimeout = "42s"
	got := ImmutableDiff(&a, &b)
	if !equalUnordered(got, []string{"policy_bundle.verify_timeout"}) {
		t.Fatalf("ImmutableDiff(verify_timeout change) = %v", got)
	}
}

// SignaturePath is intentionally mutable so an operator can re-sign the
// same YAML without restart.
func TestImmutableDiffIgnoresPolicyBundleSignaturePath(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.PolicyBundle.SignaturePath = "/etc/sockguard/cfg.bundle.json.new"
	if diff := ImmutableDiff(&a, &b); len(diff) != 0 {
		t.Fatalf("ImmutableDiff(signature_path change) = %v, want empty (mutable)", diff)
	}
}

// Reloadable fields must not register as a change — these are exactly the
// surface hot-reload exists to update.
func TestImmutableDiffIgnoresReloadableFields(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.Rules = append([]config.RuleConfig{}, b.Rules...)
	b.Rules = append(b.Rules, config.RuleConfig{
		Match:  config.MatchConfig{Method: "GET", Path: "/foo"},
		Action: "allow",
	})
	b.Clients.AllowedCIDRs = []string{"10.0.0.0/8"}
	b.Ownership.Owner = "alice"
	b.Response.RedactContainerEnv = !a.Response.RedactContainerEnv
	b.RequestBody.ContainerCreate.AllowPrivileged = !a.RequestBody.ContainerCreate.AllowPrivileged
	b.InsecureAllowBodyBlindWrites = !a.InsecureAllowBodyBlindWrites

	if diff := ImmutableDiff(&a, &b); len(diff) != 0 {
		t.Fatalf("ImmutableDiff(reloadable-only change) = %v, want empty", diff)
	}
}

func TestImmutableDiffMultipleChanges(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.Listen.Address = "0.0.0.0:2375"
	b.Log.Level = "debug"
	b.Admin.Enabled = true

	got := ImmutableDiff(&a, &b)
	want := []string{"listen", "log", "admin"}
	if !equalUnordered(got, want) {
		t.Fatalf("ImmutableDiff(multi) = %v, want %v", got, want)
	}
}

func TestImmutableDiffDetectsReloadFields(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	b := a
	b.Reload.Enabled = !a.Reload.Enabled
	b.Reload.Debounce = "999ms"
	b.Reload.PollInterval = "30s"

	got := ImmutableDiff(&a, &b)
	want := []string{"reload.enabled", "reload.debounce", "reload.poll_interval"}
	if !equalUnordered(got, want) {
		t.Fatalf("ImmutableDiff(reload change) = %v, want %v", got, want)
	}
}

func TestImmutableDiffNilInputs(t *testing.T) {
	t.Parallel()
	a := config.Defaults()
	if diff := ImmutableDiff(nil, &a); len(diff) != 0 {
		t.Fatalf("ImmutableDiff(nil, cfg) = %v, want empty", diff)
	}
	if diff := ImmutableDiff(&a, nil); len(diff) != 0 {
		t.Fatalf("ImmutableDiff(cfg, nil) = %v, want empty", diff)
	}
}

func equalUnordered(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ac := append([]string(nil), a...)
	bc := append([]string(nil), b...)
	sort.Strings(ac)
	sort.Strings(bc)
	return reflect.DeepEqual(ac, bc)
}
