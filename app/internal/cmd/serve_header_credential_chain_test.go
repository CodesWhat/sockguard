package cmd

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/clientacl"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func newHeaderCredential(t *testing.T, id string) headercredential.Credential {
	t.Helper()
	cred, err := headercredential.Generate(id)
	if err != nil {
		t.Fatalf("Generate(%q): %v", id, err)
	}
	return cred
}

func headerCredentialAssignments(profile string, creds ...headercredential.Credential) config.ClientHeaderCredentialProfileConfig {
	entry := config.ClientHeaderCredentialProfileConfig{Profile: profile}
	for _, c := range creds {
		entry.Credentials = append(entry.Credentials, config.ClientHeaderCredentialConfig{ID: c.ID, SHA256: "sha256:" + c.DigestHex()})
	}
	return entry
}

// serveCredentialRequest drives a built chain directly, stamping the listener
// identity the accept loop would: a named unix listener.
func serveCredentialRequest(h http.Handler, listener, method, path, body, wire string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "@"
	if wire != "" {
		req.Header.Set(headercredential.HeaderName, wire)
	}
	req = req.WithContext(inbound.WithIdentity(req.Context(), inbound.Identity{Name: listener, Role: inbound.RoleMain, Network: inbound.NetworkUnix}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func headerCredentialChain(t *testing.T, tweak func(*config.Config)) (http.Handler, *ownerScopesDaemon, *config.Config) {
	t.Helper()
	socketPath := shortSocketPath(t, "hc-chain")
	_ = os.Remove(socketPath)
	daemon := &ownerScopesDaemon{containers: map[string]map[string]string{}}
	startUnixHTTPUpstream(t, socketPath, daemon)

	cfg := ownerScopesConfig(socketPath)
	cfg.Clients.SourceIPProfiles = nil
	cfg.Metrics.Enabled = true
	if tweak != nil {
		tweak(&cfg)
	}
	rules, err := compileRuleConfigsForTest(cfg.Rules)
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	logger, deps := newDiscardLogger(), newServeTestDeps()
	runtime, err := newServeRuntime(&cfg, logger, deps)
	if err != nil {
		t.Fatalf("newServeRuntime: %v", err)
	}
	runtime.credentialLimiter = clientacl.NewCredentialFailureLimiter(func() time.Time { return time.Unix(0, 0) })
	handler, teardown, _ := buildServeHandlerChainWithRuntime(serveHandlerBuild{
		Cfg: &cfg, Logger: logger, Rules: rules, Deps: deps, Runtime: runtime,
	})
	t.Cleanup(teardown)
	return handler, daemon, &cfg
}

// TestServeChainHeaderCredentialsIsolateTenants runs two tenants through the
// whole serve chain on one listener, each holding only its own credential.
func TestServeChainHeaderCredentialsIsolateTenants(t *testing.T) {
	credA := newHeaderCredential(t, "tenant-a")
	credB := newHeaderCredential(t, "tenant-b")
	forgedA := headercredential.Credential{ID: credA.ID, Secret: credB.Secret}

	h, daemon, _ := headerCredentialChain(t, func(cfg *config.Config) {
		cfg.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{
			headerCredentialAssignments("app-a", credA),
			headerCredentialAssignments("app-b", credB),
		}
	})

	create := func(wire, name string) int {
		return serveCredentialRequest(h, "default", http.MethodPost, "/v1.45/containers/create?name="+name, `{"Image":"alpine"}`, wire).Code
	}
	if got := create(credA.Wire(), "a1"); got != http.StatusCreated {
		t.Fatalf("A create status = %d, want 201", got)
	}
	if got := create(credB.Wire(), "b1"); got != http.StatusCreated {
		t.Fatalf("B create status = %d, want 201", got)
	}
	if got := create("", "r1"); got != http.StatusCreated {
		t.Fatalf("anonymous create status = %d, want 201 under the root owner on an optional listener", got)
	}
	for name, want := range map[string]string{"a1": "A", "b1": "B", "r1": "root-owner"} {
		if got, ok := daemon.labelOf(name); !ok || got != want {
			t.Errorf("container %s owner = %q (found %v), want %q", name, got, ok, want)
		}
	}

	list := func(wire string) string {
		rec := serveCredentialRequest(h, "default", http.MethodGet, "/v1.45/containers/json?all=1", "", wire)
		if rec.Code != http.StatusOK {
			t.Fatalf("list status = %d, body %s", rec.Code, rec.Body)
		}
		return rec.Body.String()
	}
	if body := list(credA.Wire()); !strings.Contains(body, `"a1"`) || strings.Contains(body, `"b1"`) || strings.Contains(body, `"r1"`) {
		t.Errorf("A list = %s, want only a1", body)
	}
	if body := list(credB.Wire()); !strings.Contains(body, `"b1"`) || strings.Contains(body, `"a1"`) {
		t.Errorf("B list = %s, want only b1", body)
	}

	// B cannot touch A's container, and a forged credential gets nothing.
	if rec := serveCredentialRequest(h, "default", http.MethodDelete, "/v1.45/containers/a1", "", credB.Wire()); rec.Code != http.StatusForbidden {
		t.Errorf("B delete of A's container status = %d, want 403", rec.Code)
	}
	for name, wire := range map[string]string{"forged secret": forgedA.Wire(), "garbage": "junk"} {
		rec := serveCredentialRequest(h, "default", http.MethodDelete, "/v1.45/containers/a1", "", wire)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: status = %d, want 401", name, rec.Code)
		}
		if rec.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("%s: no WWW-Authenticate challenge", name)
		}
	}
	for _, a := range daemon.actions() {
		t.Errorf("daemon received %q; no rejected or foreign request may reach it", a)
	}
	if _, ok := daemon.labelOf("a1"); !ok {
		t.Error("A's container was removed")
	}
}

// TestServeChainRequiredHeaderCredentialsGateEveryRoute proves a required
// listener denies a credential-less request on the health, readiness and
// metrics routes too, because identity sits outside them in the chain.
func TestServeChainRequiredHeaderCredentialsGateEveryRoute(t *testing.T) {
	cred := newHeaderCredential(t, "tenant-a")
	h, _, _ := headerCredentialChain(t, func(cfg *config.Config) {
		cfg.Health.Enabled = true
		cfg.Listen.HeaderCredentials = config.HeaderCredentialsRequired
		cfg.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{headerCredentialAssignments("app-a", cred)}
	})
	for _, path := range []string{"/v1.45/containers/json", "/health", "/metrics"} {
		if rec := serveCredentialRequest(h, "default", http.MethodGet, path, "", ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s without a credential: status = %d, want 401", path, rec.Code)
		}
		if rec := serveCredentialRequest(h, "default", http.MethodGet, path, "", cred.Wire()); rec.Code == http.StatusUnauthorized {
			t.Errorf("%s with a valid credential: status = 401", path)
		}
	}
	for _, wire := range []string{"", cred.Wire()} {
		if rec := serveCredentialRequest(h, "default", http.MethodOptions, "*", "", wire); rec.Code != http.StatusBadRequest {
			t.Errorf("OPTIONS * on required listener: status = %d, want 400 from request-target guard", rec.Code)
		}
	}
}

// TestServeChainListenerAllowedProfilesRunAfterCredentialSelection proves a
// credential selects its profile first and the listener allowlist then judges
// that profile once, with no retry through another selector.
func TestServeChainListenerAllowedProfilesRunAfterCredentialSelection(t *testing.T) {
	credA := newHeaderCredential(t, "tenant-a")
	credB := newHeaderCredential(t, "tenant-b")
	h, _, _ := headerCredentialChain(t, func(cfg *config.Config) {
		cfg.Listen = config.ListenConfig{}
		cfg.Listeners = []config.ListenerConfig{{
			Name:            "only-a",
			ListenConfig:    config.ListenConfig{Socket: "/run/only-a.sock", SocketMode: config.HardenedListenSocketMode},
			AllowedProfiles: []string{"app-a"},
		}}
		cfg.Clients.DefaultProfile = "app-a" // would admit anything unselected
		cfg.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{
			headerCredentialAssignments("app-a", credA),
			headerCredentialAssignments("app-b", credB),
		}
	})
	if rec := serveCredentialRequest(h, "only-a", http.MethodGet, "/v1.45/containers/json", "", credA.Wire()); rec.Code != http.StatusOK {
		t.Fatalf("A on its listener: status = %d, want 200", rec.Code)
	}
	rec := serveCredentialRequest(h, "only-a", http.MethodGet, "/v1.45/containers/json", "", credB.Wire())
	if rec.Code != http.StatusForbidden {
		t.Fatalf("B on A's listener: status = %d, want 403 (no retry through the default profile)", rec.Code)
	}
	if rec := serveCredentialRequest(h, "only-a", http.MethodGet, "/v1.45/containers/json", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("no credential on an optional listener: status = %d, want 200 via the default profile", rec.Code)
	}
}

// TestServeChainHeaderCredentialLoggingCarriesTheIDOnly checks the access and
// audit sinks name the credential id on success and nothing secret ever.
func TestServeChainHeaderCredentialLoggingCarriesTheIDOnly(t *testing.T) {
	cred := newHeaderCredential(t, "tenant-a")
	var appLog, auditOut canaryBuffer
	logger := slog.New(slog.NewJSONHandler(&appLog, &slog.HandlerOptions{Level: slog.LevelDebug}))
	auditLogger := logging.NewAuditLogger(&auditOut)

	socketPath := shortSocketPath(t, "hc-log")
	_ = os.Remove(socketPath)
	startUnixHTTPUpstream(t, socketPath, &ownerScopesDaemon{containers: map[string]map[string]string{}})
	cfg := ownerScopesConfig(socketPath)
	cfg.Clients.SourceIPProfiles = nil
	cfg.Log.AccessLog = true
	cfg.Log.Audit.Enabled = true
	cfg.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{headerCredentialAssignments("app-a", cred)}
	rules, err := compileRuleConfigsForTest(cfg.Rules)
	if err != nil {
		t.Fatal(err)
	}
	h := buildServeHandler(t, &cfg, logger, auditLogger, rules, newServeTestDeps())

	if rec := serveCredentialRequest(h, "default", http.MethodGet, "/v1.45/containers/json", "", cred.Wire()); rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec := serveCredentialRequest(h, "default", http.MethodGet, "/v1.45/containers/json", "", "junk"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", rec.Code)
	}
	closeAuditLoggerForTest(t, auditLogger)

	if !strings.Contains(appLog.String(), `"client_credential_id":"tenant-a"`) {
		t.Errorf("access log lacks client_credential_id: %s", appLog.String())
	}
	if !strings.Contains(auditOut.String(), `"actor_credential_id":"tenant-a"`) {
		t.Errorf("audit log lacks actor_credential_id: %s", auditOut.String())
	}
	if !strings.Contains(auditOut.String(), `"reason_code":"client_credential_malformed"`) {
		t.Errorf("audit log lacks the malformed reason code: %s", auditOut.String())
	}
	for sink, content := range map[string]string{"app log": appLog.String(), "audit log": auditOut.String()} {
		for _, secret := range []string{cred.Secret, cred.DigestHex(), "junk"} {
			if strings.Contains(content, secret) {
				t.Errorf("%s contains %q", sink, secret)
			}
		}
	}
}

// TestReloadSwapsHeaderCredentials covers the reload contract: the credential
// set is mutable, so a removed credential stops working and a new one starts
// on the next request, while an edit that would leave a required listener with
// no credentials is refused and the running set stays.
func TestReloadSwapsHeaderCredentials(t *testing.T) {
	credOld := newHeaderCredential(t, "old-key")
	credNew := newHeaderCredential(t, "new-key")

	base := config.Defaults()
	base.Health.Enabled = false
	base.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/x"}, Action: "deny", Reason: "policy deny"}}
	base.Clients.Profiles = []config.ClientProfileConfig{{Name: "ci", Rules: base.Rules}}
	base.Listen = config.ListenConfig{Socket: "/run/hc-reload.sock", SocketMode: config.HardenedListenSocketMode}
	withCreds := func(creds ...headercredential.Credential) *config.Config {
		c := base
		c.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{headerCredentialAssignments("ci", creds...)}
		return &c
	}

	initial := withCreds(credOld)
	f := newReloadCoordinatorFixture(t, initial)
	f.coordinator.deps.validateRules = validateAndCompileRules

	// status distinguishes the credential layer (401) from the policy behind it
	// (the configured deny, 403).
	status := func(wire string) int {
		return serveCredentialRequest(f.swappable, "default", http.MethodGet, "/x", "", wire).Code
	}

	f.loadCfg = withCreds(credOld)
	f.coordinator.reload()
	if got, ok := f.reloadCount("ok"); !ok || got != 1 {
		t.Fatalf("first reload ok count = %d (found=%v), want 1; log: %s", got, ok, f.logBuf)
	}
	if got := status(credOld.Wire()); got != http.StatusForbidden {
		t.Fatalf("old credential status = %d, want 403 from policy", got)
	}
	if got := status(credNew.Wire()); got != http.StatusUnauthorized {
		t.Fatalf("not-yet-added credential status = %d, want 401", got)
	}

	// Swap the credential: the old one stops, the new one starts.
	f.loadCfg = withCreds(credNew)
	f.coordinator.reload()
	if got, _ := f.reloadCount("ok"); got != 2 {
		t.Fatalf("second reload ok count = %d, want 2; log: %s", got, f.logBuf)
	}
	if got := status(credOld.Wire()); got != http.StatusUnauthorized {
		t.Fatalf("removed credential status = %d, want 401 on the very next request", got)
	}
	if got := status(credNew.Wire()); got != http.StatusForbidden {
		t.Fatalf("added credential status = %d, want 403 from policy", got)
	}

	// Optional listeners continue to reject presented credentials after the last
	// assignment is removed. Requests without a credential still use policy.
	optionalEmpty := base
	f.loadCfg = &optionalEmpty
	f.coordinator.reload()
	if got, _ := f.reloadCount("ok"); got != 3 {
		t.Fatalf("third reload ok count = %d, want 3; log: %s", got, f.logBuf)
	}
	if got := status(credNew.Wire()); got != http.StatusUnauthorized {
		t.Fatalf("credential status after clearing assignments = %d, want 401", got)
	}
	if got := status(""); got != http.StatusForbidden {
		t.Fatalf("no credential after clearing assignments: status = %d, want 403 from policy", got)
	}
	f.loadCfg = &optionalEmpty
	f.coordinator.reload()
	if got, _ := f.reloadCount("ok"); got != 4 {
		t.Fatalf("fourth reload ok count = %d, want 4; log: %s", got, f.logBuf)
	}
	if got := status(credNew.Wire()); got != http.StatusUnauthorized {
		t.Fatalf("credential status after another empty reload = %d, want 401", got)
	}

	// A reload that empties the set while the listener is required is refused.
	required := withCreds(credNew)
	required.Listen.HeaderCredentials = config.HeaderCredentialsRequired
	f2 := newReloadCoordinatorFixture(t, required)
	f2.coordinator.deps.validateRules = validateAndCompileRules
	empty := withCreds()
	empty.Clients.HeaderCredentialProfiles = nil
	empty.Listen.HeaderCredentials = config.HeaderCredentialsRequired
	f2.loadCfg = empty
	f2.coordinator.reload()
	if got, ok := f2.reloadCount("reject_validation"); !ok || got != 1 {
		t.Fatalf("reject_validation count = %d (found=%v), want 1; log: %s", got, ok, f2.logBuf)
	}

	// Switching the listener mode is immutable.
	f3 := newReloadCoordinatorFixture(t, withCreds(credNew))
	f3.coordinator.deps.validateRules = validateAndCompileRules
	flipped := withCreds(credNew)
	flipped.Listen.HeaderCredentials = config.HeaderCredentialsRequired
	f3.loadCfg = flipped
	f3.coordinator.reload()
	if got, ok := f3.reloadCount("reject_immutable"); !ok || got != 1 {
		t.Fatalf("reject_immutable count = %d (found=%v), want 1; log: %s", got, ok, f3.logBuf)
	}
}

func TestClientHeaderCredentialOptionsMapsConfig(t *testing.T) {
	cred := newHeaderCredential(t, "tenant-a")
	cfg := config.Defaults()
	cfg.Listeners = []config.ListenerConfig{
		{Name: "strict", ListenConfig: config.ListenConfig{Socket: "/run/s.sock", HeaderCredentials: config.HeaderCredentialsRequired}},
		{Name: "lax", ListenConfig: config.ListenConfig{Socket: "/run/l.sock", HeaderCredentials: config.HeaderCredentialsOptional}},
	}
	entry := headerCredentialAssignments("ci", cred)
	entry.Credentials[0].Expires = "2027-04-15T00:00:00Z"
	cfg.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{entry}

	got := clientHeaderCredentialOptions(&cfg)
	if len(got.Profiles) != 1 || got.Profiles[0].Profile != "ci" || len(got.Profiles[0].Credentials) != 1 {
		t.Fatalf("profiles = %#v", got.Profiles)
	}
	c := got.Profiles[0].Credentials[0]
	if c.ID != "tenant-a" || c.SHA256 != "sha256:"+cred.DigestHex() || !c.Expires.Equal(time.Date(2027, 4, 15, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("credential = %#v", c)
	}
	if !c.HasExpiry {
		t.Fatalf("HasExpiry = false for a credential with expires set: %#v", c)
	}
	if len(got.RequiredListeners) != 1 || got.RequiredListeners[0] != "strict" {
		t.Fatalf("RequiredListeners = %v, want [strict]", got.RequiredListeners)
	}
}

func TestWarnIfHeaderCredentialsExpiring(t *testing.T) {
	now := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	mk := func(entries ...config.ClientHeaderCredentialProfileConfig) *config.Config {
		cfg := config.Defaults()
		cfg.Clients.HeaderCredentialProfiles = entries
		return &cfg
	}
	cred := func(id, expires string) config.ClientHeaderCredentialConfig {
		return config.ClientHeaderCredentialConfig{ID: id, SHA256: strings.Repeat("a", 64), Expires: expires}
	}
	tests := []struct {
		name string
		cfg  *config.Config
		want []string
		deny []string
	}{
		{"no expiry is silent", mk(config.ClientHeaderCredentialProfileConfig{Profile: "ci", Credentials: []config.ClientHeaderCredentialConfig{cred("a", "")}}),
			nil, []string{"expire"}},
		{"far future is silent", mk(config.ClientHeaderCredentialProfileConfig{Profile: "ci", Credentials: []config.ClientHeaderCredentialConfig{cred("a", "2028-01-01T00:00:00Z")}}),
			nil, []string{"expire"}},
		{"within seven days", mk(config.ClientHeaderCredentialProfileConfig{Profile: "ci", Credentials: []config.ClientHeaderCredentialConfig{cred("soon", "2027-01-16T00:00:00Z")}}),
			[]string{"expires soon", "credential_id=soon"}, []string{"every header credential"}},
		{"expired with a live sibling", mk(config.ClientHeaderCredentialProfileConfig{Profile: "ci", Credentials: []config.ClientHeaderCredentialConfig{cred("gone", "2027-01-01T00:00:00Z"), cred("live", "")}}),
			[]string{"has expired", "credential_id=gone"}, []string{"every header credential"}},
		{"all expired", mk(config.ClientHeaderCredentialProfileConfig{Profile: "ci", Credentials: []config.ClientHeaderCredentialConfig{cred("gone", "2027-01-01T00:00:00Z")}}),
			[]string{"has expired", "every header credential for a client profile has expired", "profile=ci"}, nil},
		{"explicit zero timestamp is expired, not unexpiring", mk(config.ClientHeaderCredentialProfileConfig{Profile: "ci", Credentials: []config.ClientHeaderCredentialConfig{cred("zero", "0001-01-01T00:00:00Z")}}),
			[]string{"has expired", "credential_id=zero", "every header credential for a client profile has expired"}, nil},
		{"exactly now is expired", mk(config.ClientHeaderCredentialProfileConfig{Profile: "ci", Credentials: []config.ClientHeaderCredentialConfig{cred("edge", "2027-01-10T00:00:00Z")}}),
			[]string{"has expired"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			warnIfHeaderCredentialsExpiring(tc.cfg, slog.New(slog.NewTextHandler(&buf, nil)), now)
			out := buf.String()
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("output %q lacks %q", out, want)
				}
			}
			for _, deny := range tc.deny {
				if strings.Contains(out, deny) {
					t.Errorf("output %q contains %q", out, deny)
				}
			}
			if strings.Contains(out, strings.Repeat("a", 64)) {
				t.Errorf("warning prints the digest: %s", out)
			}
		})
	}
}

func TestHeaderCredentialProfilesCountAsAssigned(t *testing.T) {
	cfg := config.Defaults()
	cfg.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{{Profile: "ci"}}

	if _, ok := replayAssignedProfiles(cfg.Clients)["ci"]; !ok {
		t.Error("replayAssignedProfiles ignores header credential profiles")
	}

	var buf bytes.Buffer
	warnAssignedProfilesWithoutLimits(&cfg, nil, slog.New(slog.NewTextHandler(&buf, nil)))
	if !strings.Contains(buf.String(), "profile=ci") {
		t.Errorf("warnAssignedProfilesWithoutLimits skipped a header credential profile: %q", buf.String())
	}

	notes := matchNotInspected(&cfg, matchSelection{}, &matchBody{})
	found := false
	for _, n := range notes {
		found = found || strings.Contains(n, "header credentials")
	}
	if !found {
		t.Errorf("matchNotInspected notes = %v, want a header credentials note", notes)
	}
}

// TestCredentialCanaryFeatureOnPlaintextTCP runs the canary with the feature
// enabled over plaintext TCP, where every presented credential is refused for
// its transport. A configured credential crossing that wire is named by id and
// flagged for rotation, and none of the secret, its digest or a malformed
// value may reach a response, the daemon or any log.
func TestCredentialCanaryFeatureOnPlaintextTCP(t *testing.T) {
	socketPath := shortSocketPath(t, "canary-on")
	up := startCanaryUpstream(t, socketPath)

	cfg := config.Defaults()
	cfg.Upstream.Socket = socketPath
	cfg.Health.Enabled = false
	cfg.Log.AccessLog = true
	cfg.Log.Audit.Enabled = true
	cfg.Rules = []config.RuleConfig{
		{Match: config.MatchConfig{Method: http.MethodGet, Path: "/containers/json"}, Action: "allow"},
	}
	cfg.Clients.Profiles = []config.ClientProfileConfig{{Name: "ci", Rules: cfg.Rules}}
	cfg.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{{
		Profile:     "ci",
		Credentials: []config.ClientHeaderCredentialConfig{{ID: canaryCredential().ID, SHA256: canaryCredential().DigestHex()}},
	}}

	var appLog, auditOut canaryBuffer
	logger := newCanaryLogger(&appLog)
	auditLogger := logging.NewAuditLogger(&auditOut)
	rules, err := compileRuleConfigsForTest(cfg.Rules)
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	handler := buildServeHandler(t, &cfg, logger, auditLogger, rules, newServeTestDeps())
	addr, _ := startProxyChainServer(t, handler)

	req := canaryRequest{name: "plain", method: http.MethodGet, target: "/v1.45/containers/json"}
	for carrier, line := range canaryCarrierLines() {
		resp := canaryExchange(t, addr, req.raw(line))
		assertCanaryAbsent(t, carrier+" response", resp)
		if !strings.HasPrefix(resp, "HTTP/1.1 401") {
			t.Errorf("%s carrier: response = %.40q, want 401", carrier, resp)
		}
	}

	if got := up.String(); strings.Contains(got, "GET ") {
		t.Errorf("a refused credential request reached the daemon: %q", got)
	}
	assertCanaryAbsent(t, "upstream bytes", up.String())

	closeAuditLoggerForTest(t, auditLogger)
	assertCanaryAbsent(t, "application and access log", appLog.String())
	assertCanaryAbsent(t, "audit log", auditOut.String())
	if !strings.Contains(appLog.String(), "rotate it") || !strings.Contains(appLog.String(), `"credential_id":"canary"`) {
		t.Errorf("exposure log missing, the canary result is vacuous: %s", appLog.String())
	}
	if !strings.Contains(auditOut.String(), "client_credential_transport_not_allowed") {
		t.Errorf("audit log lacks the transport reason code: %s", auditOut.String())
	}
}
