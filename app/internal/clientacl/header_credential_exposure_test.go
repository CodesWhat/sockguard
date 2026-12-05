package clientacl

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// exposureChain builds a chain over the given credentials with a controllable
// clock and a JSON log buffer.
func exposureChain(t *testing.T, creds ...headercredential.Credential) (*credChain, *limiterClock, *bytes.Buffer) {
	t.Helper()
	clock := newLimiterClock()
	var logs bytes.Buffer
	chain := newCredChain(t, slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		limitedOptions(clock, NewCredentialFailureLimiter(clock.Now), creds...))
	return chain, clock, &logs
}

// TestHeaderCredentialFirstExposureIsNeverSampledAway: past the budget, audit and
// log lines are sampled to one per source and cause. Junk failures over
// plaintext use the same cause as a real exposed credential, so they must not be
// able to use up the slot that carries the first rotate-it line.
func TestHeaderCredentialFirstExposureIsNeverSampledAway(t *testing.T) {
	cred := mustCredential(t, "team-a")
	junk := mustCredential(t, "nobody")
	chain, _, logs := exposureChain(t, cred)

	for i := 0; i < credentialFailureBurst+3; i++ {
		req, _ := credRequest(junk.Wire(), transportPlainTCP, "local")
		chain.do(req)
	}
	// The source is throttled and its transport_not_allowed slot is spent.
	req, meta := credRequest(junk.Wire(), transportPlainTCP, "local")
	if rec := chain.do(req); rec.Code != http.StatusTooManyRequests || !meta.SkipAudit {
		t.Fatalf("junk past the budget: status %d skipAudit %v, want 429 and sampled out", rec.Code, meta.SkipAudit)
	}

	logs.Reset()
	req, meta = credRequest(cred.Wire(), transportPlainTCP, "local")
	if rec := chain.do(req); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("exposed credential: status %d, want 429 from the throttled source", rec.Code)
	}
	if meta.SkipAudit {
		t.Fatal("the first exposure was sampled out of the audit log")
	}
	out := logs.String()
	if got := strings.Count(out, "rotate it"); got != 1 {
		t.Fatalf("rotate-it lines = %d, want 1:\n%s", got, out)
	}
	if !strings.Contains(out, `"credential_id":"team-a"`) {
		t.Fatalf("exposure log does not name the configured credential id: %s", out)
	}
	if strings.Contains(out, `"suppressed"`) {
		t.Fatalf("the first alert carries a suppressed count: %s", out)
	}
	if strings.Contains(out, cred.Secret) {
		t.Fatal("exposure log leaks the secret")
	}

	// Sampling still applies to everything else.
	req, meta = credRequest(junk.Wire(), transportPlainTCP, "local")
	chain.do(req)
	if !meta.SkipAudit {
		t.Fatal("junk failures stopped being sampled")
	}
}

// TestHeaderCredentialExposureRepeatsAreCappedPerCredential: anyone still holding
// a configured credential can present it over plaintext, so repeats are held to
// one per credential per interval, and the next alert reports what was held back.
func TestHeaderCredentialExposureRepeatsAreCappedPerCredential(t *testing.T) {
	cred := mustCredential(t, "team-a")
	other := mustCredential(t, "team-b")
	chain, clock, logs := exposureChain(t, cred, other)

	present := func(c headercredential.Credential) *logging.RequestMeta {
		req, meta := credRequest(c.Wire(), transportPlainTCP, "local")
		chain.do(req)
		return meta
	}
	rotateLines := func() int {
		n := strings.Count(logs.String(), "rotate it")
		logs.Reset()
		return n
	}

	// First exposure of each credential goes out and keeps its audit event.
	if meta := present(cred); meta.SkipAudit {
		t.Fatal("first exposure of team-a lost its audit event")
	}
	if got := rotateLines(); got != 1 {
		t.Fatalf("first team-a exposure: rotate-it lines = %d, want 1", got)
	}

	// Repeats inside the interval are an ordinary denial: no rotate-it line.
	for i := 0; i < 5; i++ {
		present(cred)
	}
	if got := rotateLines(); got != 0 {
		t.Fatalf("held-back exposures logged %d rotate-it lines, want 0", got)
	}

	// The cap is per credential: another configured credential still gets its
	// first alert while team-a is held back.
	present(other)
	if out := logs.String(); strings.Count(out, "rotate it") != 1 || !strings.Contains(out, `"credential_id":"team-b"`) {
		t.Fatalf("team-b first exposure was not logged on its own: %s", out)
	}
	logs.Reset()

	// Once the interval has passed the next one is emitted and says how many
	// were held back (the five above).
	clock.advance(credentialExposureInterval)
	if meta := present(cred); meta.SkipAudit {
		t.Fatal("the exposure after the interval lost its audit event")
	}
	out := logs.String()
	if strings.Count(out, "rotate it") != 1 || !strings.Contains(out, `"suppressed":5`) {
		t.Fatalf("want one rotate-it line carrying suppressed=5, got: %s", out)
	}
	logs.Reset()

	// The count resets after it is reported.
	clock.advance(credentialExposureInterval)
	present(cred)
	if out := logs.String(); strings.Count(out, "rotate it") != 1 || strings.Contains(out, `"suppressed"`) {
		t.Fatalf("a quiet interval should report no suppressed count: %s", out)
	}
}

// TestHeaderCredentialExpiredExposureFallsUnderTheSameCap: a former tenant whose
// expired credential is still configured must not be able to force an unsampled
// record on every request. The transport check runs before expiry, so such an
// attempt is an exposure like any other.
func TestHeaderCredentialExpiredExposureFallsUnderTheSameCap(t *testing.T) {
	cred := mustCredential(t, "former-tenant")
	clock := newLimiterClock()
	var logs bytes.Buffer
	opts := limitedOptions(clock, NewCredentialFailureLimiter(clock.Now), cred)
	opts.HeaderCredentials.Profiles[0].Credentials[0].Expires = clock.Now().Add(-time.Hour)
	opts.HeaderCredentials.Profiles[0].Credentials[0].HasExpiry = true
	chain := newCredChain(t, slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})), opts)

	// A burst far past the failure budget, all inside one second.
	unsampled := 0
	for i := 0; i < 200; i++ {
		req, meta := credRequest(cred.Wire(), transportPlainTCP, "local")
		chain.do(req)
		if !meta.SkipAudit {
			unsampled++
		}
	}
	if got := strings.Count(logs.String(), "rotate it"); got != 1 {
		t.Fatalf("rotate-it lines for 200 requests inside the interval = %d, want 1:\n%s", got, logs.String())
	}
	// The first alert, plus the ten the failure budget lets through unsampled
	// anyway. The cap must not add a forced audit event per request on top.
	if unsampled > credentialFailureBurst+1 {
		t.Fatalf("unsampled audit events = %d, want at most %d", unsampled, credentialFailureBurst+1)
	}

	logs.Reset()
	clock.advance(credentialExposureInterval)
	req, _ := credRequest(cred.Wire(), transportPlainTCP, "local")
	chain.do(req)
	if out := logs.String(); strings.Count(out, "rotate it") != 1 || !strings.Contains(out, `"suppressed":199`) {
		t.Fatalf("want one rotate-it line carrying suppressed=199 after the interval, got: %s", out)
	}
}

func TestHeaderCredentialExposureSurvivesChainRebuild(t *testing.T) {
	clock := newLimiterClock()
	limiter := NewCredentialFailureLimiter(clock.Now)
	credential := mustCredential(t, "team-a")
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	build := func(creds ...headercredential.Credential) *credChain {
		opts := limitedOptions(clock, limiter, creds...)
		if len(creds) == 0 {
			opts.HeaderCredentials.Profiles = nil
		}
		return newCredChain(t, logger, opts)
	}
	present := func(chain *credChain, cred headercredential.Credential) {
		req, _ := credRequest(cred.Wire(), transportPlainTCP, "local")
		chain.do(req)
	}
	first := build(credential)
	present(first, credential)
	present(first, credential)
	logs.Reset()

	invalid := Options{AllowedCIDRs: []string{"invalid"}, HeaderCredentials: HeaderCredentialOptions{Limiter: limiter}}
	if _, err := compileOptions(invalid); err == nil {
		t.Fatal("invalid client ACL config compiled")
	}
	rebuilt := build(credential)
	present(rebuilt, credential)
	if strings.Contains(logs.String(), "rotate it") {
		t.Fatal("rebuilding the chain reset the exposure cooldown")
	}
	present(first, credential)
	clock.advance(credentialExposureInterval)
	present(rebuilt, credential)
	if !strings.Contains(logs.String(), `"suppressed":3`) {
		t.Fatal("the next alert lost the suppressed count across the rebuild")
	}

	logs.Reset()
	rotated := mustCredential(t, "team-a")
	present(build(rotated), rotated)
	if !strings.Contains(logs.String(), "rotate it") {
		t.Fatal("the old credential's cooldown hid the first alert after rotation")
	}

	logs.Reset()
	build()
	present(build(rotated), rotated)
	if !strings.Contains(logs.String(), "rotate it") {
		t.Fatal("removing the credential did not clear its exposure state")
	}
}

func TestExposureSamplerIsBoundedByConfiguredIDs(t *testing.T) {
	clock := newLimiterClock()
	limiter := NewCredentialFailureLimiter(clock.Now)
	s := limiter.exposureSampler(clock.Now, map[string]headerCredentialEntry{"a": {}})
	for i := 0; i < 1000; i++ {
		s.allow("not-configured")
	}
	if len(s.states) != 1 {
		t.Fatalf("sampler tracks %d ids, want only the configured one", len(s.states))
	}
}
