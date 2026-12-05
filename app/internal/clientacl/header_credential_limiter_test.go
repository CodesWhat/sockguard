package clientacl

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
)

// limiterClock is a settable clock for the limiter and for credential expiry.
type limiterClock struct {
	mu  sync.Mutex
	now time.Time
}

func newLimiterClock() *limiterClock {
	return &limiterClock{now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func (c *limiterClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *limiterClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestCredentialFailureLimiterBudget(t *testing.T) {
	clock := newLimiterClock()
	l := NewCredentialFailureLimiter(clock.Now)

	for i := 1; i <= credentialFailureBurst; i++ {
		v := l.fail("a", "client_credential_unknown")
		if v.throttled || !v.emit {
			t.Fatalf("failure %d: %+v, want inside the budget and emitted", i, v)
		}
	}
	v := l.fail("a", "client_credential_unknown")
	if !v.throttled {
		t.Fatalf("failure %d was not throttled", credentialFailureBurst+1)
	}
	if v.retryAfter != credentialFailureRefill {
		t.Fatalf("retryAfter = %s, want %s with the bucket empty", v.retryAfter, credentialFailureRefill)
	}

	// One refill interval buys exactly one more failure.
	clock.advance(credentialFailureRefill)
	if v := l.fail("a", "client_credential_unknown"); v.throttled {
		t.Fatalf("failure after one refill interval was throttled: %+v", v)
	}
	if v := l.fail("a", "client_credential_unknown"); !v.throttled {
		t.Fatal("a second failure inside the same interval was not throttled")
	}

	// Another source has its own bucket.
	if v := l.fail("b", "client_credential_unknown"); v.throttled {
		t.Fatalf("a fresh source was throttled: %+v", v)
	}

	// A long quiet period refills to the burst and no further.
	clock.advance(24 * time.Hour)
	for i := 1; i <= credentialFailureBurst; i++ {
		if v := l.fail("a", "client_credential_unknown"); v.throttled {
			t.Fatalf("failure %d after a long pause was throttled", i)
		}
	}
	if v := l.fail("a", "client_credential_unknown"); !v.throttled {
		t.Fatal("the bucket refilled past the burst")
	}
}

func TestCredentialFailureLimiterRetryAfterShrinksAsItRefills(t *testing.T) {
	clock := newLimiterClock()
	l := NewCredentialFailureLimiter(clock.Now)
	for i := 0; i < credentialFailureBurst; i++ {
		l.fail("a", "c")
	}
	clock.advance(credentialFailureRefill / 2)
	v := l.fail("a", "c")
	if !v.throttled {
		t.Fatal("half a refill interval should not admit a failure")
	}
	if want := credentialFailureRefill / 2; v.retryAfter != want {
		t.Fatalf("retryAfter = %s, want %s", v.retryAfter, want)
	}
	if got := retryAfterSeconds(v.retryAfter); got != "3" {
		t.Fatalf("Retry-After = %q, want 3", got)
	}
	if got := retryAfterSeconds(0); got != "1" {
		t.Fatalf("Retry-After for a zero wait = %q, want 1", got)
	}
}

func TestCredentialFailureLimiterRefillsAtExactBoundary(t *testing.T) {
	clock := newLimiterClock()
	limiter := NewCredentialFailureLimiter(clock.Now)
	for range credentialFailureBurst {
		limiter.fail("a", "unknown")
	}
	for elapsed := time.Second; elapsed < credentialFailureRefill; elapsed += time.Second {
		clock.advance(time.Second)
		verdict := limiter.fail("a", "unknown")
		if want := credentialFailureRefill - elapsed; !verdict.throttled || verdict.retryAfter != want {
			t.Fatalf("after %s: %+v, want throttling for %s", elapsed, verdict, want)
		}
	}
	clock.advance(time.Second)
	if verdict := limiter.fail("a", "unknown"); verdict.throttled {
		t.Fatalf("failure at the exact refill boundary was throttled: %+v", verdict)
	}
}

func TestCredentialFailureLimiterSamplesAuditPastTheBudget(t *testing.T) {
	clock := newLimiterClock()
	l := NewCredentialFailureLimiter(clock.Now)
	for i := 0; i < credentialFailureBurst; i++ {
		if v := l.fail("a", "unknown"); !v.emit {
			t.Fatalf("failure %d inside the budget was not emitted", i+1)
		}
	}
	if v := l.fail("a", "unknown"); !v.throttled || !v.emit {
		t.Fatalf("first throttled failure = %+v, want throttled and emitted", v)
	}
	if v := l.fail("a", "unknown"); !v.throttled || v.emit {
		t.Fatalf("second throttled failure in the same second = %+v, want throttled and sampled out", v)
	}
	if v := l.fail("a", "mismatch"); !v.throttled || !v.emit {
		t.Fatalf("a different cause = %+v, want its own first emit", v)
	}
	clock.advance(credentialAuditWindow)
	if v := l.fail("a", "unknown"); !v.throttled || !v.emit {
		t.Fatalf("after the window = %+v, want emitted again", v)
	}
	// Sampling is per source: another source over budget still gets its first.
	for i := 0; i < credentialFailureBurst; i++ {
		l.fail("b", "unknown")
	}
	if v := l.fail("b", "unknown"); !v.emit {
		t.Fatalf("first throttled failure of another source = %+v, want emitted", v)
	}
}

func TestCredentialFailureLimiterEvictsLeastRecentlyFailing(t *testing.T) {
	clock := newLimiterClock()
	l := NewCredentialFailureLimiter(clock.Now)
	l.max = 3

	for i := 0; i < credentialFailureBurst; i++ {
		l.fail("b", "c")
	}
	if v := l.fail("b", "c"); !v.throttled {
		t.Fatal("b should be throttled before eviction")
	}
	l.fail("a", "c")
	l.fail("c", "c")
	l.fail("d", "c") // a fourth source: b is the least recently failing
	if got := l.Len(); got != 3 {
		t.Fatalf("Len = %d, want the cap of 3", got)
	}
	if v := l.fail("b", "c"); v.throttled {
		t.Fatalf("b kept its spent budget after eviction: %+v", v)
	}

	// Touching a source keeps it: after this a is the most recent and c is next out.
	l.fail("a", "c")
	l.fail("e", "c")
	if _, ok := l.sources["a"]; !ok {
		t.Fatal("a recently failing source was evicted")
	}
	if _, ok := l.sources["c"]; ok {
		t.Fatal("the least recently failing source was not evicted")
	}
}

func TestCredentialFailureLimiterDefaultCap(t *testing.T) {
	l := NewCredentialFailureLimiter(nil)
	if l.max != credentialFailureSources {
		t.Fatalf("cap = %d, want %d", l.max, credentialFailureSources)
	}
	if v := l.fail("a", "c"); v.throttled {
		t.Fatal("first failure throttled")
	}
}

func TestCredentialSource(t *testing.T) {
	mk := func(remote, listener string, peer *unixPeerCredentials) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = remote
		ctx := req.Context()
		if listener != "" {
			ctx = inbound.WithIdentity(ctx, inbound.Identity{Name: listener, Role: inbound.RoleMain})
		}
		if peer != nil {
			ctx = withUnixPeerCredentials(ctx, *peer)
		}
		return req.WithContext(ctx)
	}
	tests := []struct {
		name string
		req  *http.Request
		want string
	}{
		{"tcp v4", mk("192.0.2.10:4000", "ci", nil), "ci|ip:192.0.2.10"},
		{"tcp v4 other port is the same source", mk("192.0.2.10:9", "ci", nil), "ci|ip:192.0.2.10"},
		{"tcp v4-mapped v6", mk("[::ffff:192.0.2.10]:4000", "ci", nil), "ci|ip:192.0.2.10"},
		{"tcp v6 is cut to its /64", mk("[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:4000", "ci", nil), "ci|ip:2001:db8:1:2::"},
		{"tcp v6 same /64", mk("[2001:db8:1:2::1]:4000", "ci", nil), "ci|ip:2001:db8:1:2::"},
		{"tcp v6 other /64", mk("[2001:db8:1:3::1]:4000", "ci", nil), "ci|ip:2001:db8:1:3::"},
		{"unix with peer uid", mk("@", "local", &unixPeerCredentials{UID: 501, GID: 20, PID: 9}), "local|uid:501"},
		{"unix peer wins over an address", mk("192.0.2.10:1", "local", &unixPeerCredentials{UID: 7}), "local|uid:7"},
		{"unix without peer credentials", mk("@", "local", nil), "local|"},
		{"empty remote", mk("", "local", nil), "local|"},
		{"no listener identity", mk("192.0.2.10:1", "", nil), "|ip:192.0.2.10"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := credentialSource(tc.req); got != tc.want {
				t.Fatalf("credentialSource = %q, want %q", got, tc.want)
			}
		})
	}
}

func limitedOptions(clock *limiterClock, limiter *CredentialFailureLimiter, creds ...headercredential.Credential) Options {
	hc := credOptions("ci", creds...)
	hc.Now = clock.Now
	hc.Limiter = limiter
	return Options{HeaderCredentials: hc}
}

func TestHeaderCredentialEleventhFailureIsThrottled(t *testing.T) {
	cred := mustCredential(t, "team-a")
	clock := newLimiterClock()
	limiter := NewCredentialFailureLimiter(clock.Now)
	chain := newCredChain(t, testLogger(), limitedOptions(clock, limiter, cred))
	stranger := mustCredential(t, "stranger")

	for i := 1; i <= credentialFailureBurst; i++ {
		req, _ := credRequest(stranger.Wire(), transportTLS, "ci")
		rec := chain.do(req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d: status = %d, want 401", i, rec.Code)
		}
	}

	req, meta := credRequest(stranger.Wire(), transportTLS, "ci")
	rec := chain.do(req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("eleventh failure: status = %d, want 429", rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got != "6" {
		t.Errorf("Retry-After = %q, want 6", got)
	}
	if got := rec.Header().Get("Connection"); got != "close" {
		t.Errorf("Connection = %q, want close", got)
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != "" {
		t.Errorf("a throttle carries no challenge, got %q", got)
	}
	if got := strings.TrimSpace(rec.Body.String()); got != `{"message":"too many failed client credential attempts"}` {
		t.Errorf("body = %s", got)
	}
	if meta.ReasonCode != "client_credential_throttled" || meta.Decision != "deny" {
		t.Errorf("meta = %q/%q, want deny and client_credential_throttled", meta.Decision, meta.ReasonCode)
	}
	if chain.calls.Load() != 0 {
		t.Fatal("a refused request reached the handler")
	}

	// The same source with a valid credential still gets in, at that moment.
	good, _ := credRequest(cred.Wire(), transportTLS, "ci")
	if rec := chain.do(good); rec.Code != http.StatusNoContent {
		t.Fatalf("valid credential from an over-budget source: status = %d, want 204", rec.Code)
	}
	if chain.profile != "ci" || chain.cred != "team-a" {
		t.Fatalf("valid credential selected %q/%q", chain.profile, chain.cred)
	}

	// And the valid request spent nothing: the source is still throttled.
	again, _ := credRequest(stranger.Wire(), transportTLS, "ci")
	if rec := chain.do(again); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("failure after a success: status = %d, want 429", rec.Code)
	}

	// Time hands budget back, one failure per interval.
	clock.advance(credentialFailureRefill)
	later, _ := credRequest(stranger.Wire(), transportTLS, "ci")
	if rec := chain.do(later); rec.Code != http.StatusUnauthorized {
		t.Fatalf("failure after a refill interval: status = %d, want 401", rec.Code)
	}
}

func TestHeaderCredentialThrottleIsPerSource(t *testing.T) {
	cred := mustCredential(t, "team-a")
	clock := newLimiterClock()
	chain := newCredChain(t, testLogger(), limitedOptions(clock, NewCredentialFailureLimiter(clock.Now), cred))

	attempt := func(remote string) int {
		req, _ := credRequest("garbage", transportTLS, "ci")
		req.RemoteAddr = remote
		return chain.do(req).Code
	}
	for i := 0; i < credentialFailureBurst; i++ {
		attempt("192.0.2.10:1000")
	}
	if got := attempt("192.0.2.10:2000"); got != http.StatusTooManyRequests {
		t.Fatalf("same address, new port: status = %d, want 429", got)
	}
	if got := attempt("192.0.2.11:1000"); got != http.StatusUnauthorized {
		t.Fatalf("another address: status = %d, want 401", got)
	}

	// Listeners are separate sources too.
	req, _ := credRequest("garbage", transportTLS, "other")
	req.RemoteAddr = "192.0.2.10:1000"
	if got := chain.do(req).Code; got != http.StatusUnauthorized {
		t.Fatalf("same address on another listener: status = %d, want 401", got)
	}

	// On a unix socket the source is the peer uid.
	unix := func(uid uint32) int {
		req, _ := credRequest("garbage", transportUnix, "local")
		req = req.WithContext(withUnixPeerCredentials(req.Context(), unixPeerCredentials{UID: uid}))
		return chain.do(req).Code
	}
	for i := 0; i < credentialFailureBurst; i++ {
		unix(501)
	}
	if got := unix(501); got != http.StatusTooManyRequests {
		t.Fatalf("same uid: status = %d, want 429", got)
	}
	if got := unix(502); got != http.StatusUnauthorized {
		t.Fatalf("another uid: status = %d, want 401", got)
	}
}

func TestHeaderCredentialMissingOnRequiredListenerCountsAsAFailure(t *testing.T) {
	cred := mustCredential(t, "team-a")
	clock := newLimiterClock()
	opts := limitedOptions(clock, NewCredentialFailureLimiter(clock.Now), cred)
	opts.HeaderCredentials.RequiredListeners = []string{"ci"}
	chain := newCredChain(t, testLogger(), opts)

	for i := 1; i <= credentialFailureBurst; i++ {
		req, _ := credRequest("", transportTLS, "ci")
		if rec := chain.do(req); rec.Code != http.StatusUnauthorized {
			t.Fatalf("missing %d: status = %d, want 401", i, rec.Code)
		}
	}
	req, meta := credRequest("", transportTLS, "ci")
	if rec := chain.do(req); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("eleventh missing: status = %d, want 429", rec.Code)
	}
	if meta.ReasonCode != "client_credential_throttled" {
		t.Fatalf("reason code = %q", meta.ReasonCode)
	}
}

func TestHeaderCredentialLimiterIsSharedAcrossChains(t *testing.T) {
	cred := mustCredential(t, "team-a")
	clock := newLimiterClock()
	limiter := NewCredentialFailureLimiter(clock.Now)

	before := newCredChain(t, testLogger(), limitedOptions(clock, limiter, cred))
	for i := 0; i < credentialFailureBurst; i++ {
		req, _ := credRequest("garbage", transportTLS, "ci")
		before.do(req)
	}

	// A reload builds a new chain from a new config around the same limiter.
	rotated := mustCredential(t, "team-b")
	after := newCredChain(t, testLogger(), limitedOptions(clock, limiter, rotated))
	req, _ := credRequest("garbage", transportTLS, "ci")
	if rec := after.do(req); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("first failure on the rebuilt chain: status = %d, want 429 (the budget must survive a rebuild)", rec.Code)
	}

	// A chain given no limiter owns a private one, so it starts fresh.
	private := newCredChain(t, testLogger(), limitedOptions(clock, nil, rotated))
	req, _ = credRequest("garbage", transportTLS, "ci")
	if rec := private.do(req); rec.Code != http.StatusUnauthorized {
		t.Fatalf("private limiter: status = %d, want 401", rec.Code)
	}
}

func TestHeaderCredentialAuditSamplingPastTheBudget(t *testing.T) {
	cred := mustCredential(t, "team-a")
	clock := newLimiterClock()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	chain := newCredChain(t, logger, limitedOptions(clock, NewCredentialFailureLimiter(clock.Now), cred))

	skipped := func() (code int, skip bool) {
		req, meta := credRequest("garbage", transportTLS, "ci")
		code = chain.do(req).Code
		return code, meta.SkipAudit
	}
	for i := 1; i <= credentialFailureBurst; i++ {
		if code, skip := skipped(); code != http.StatusUnauthorized || skip {
			t.Fatalf("failure %d inside the budget: code %d skip %v, want 401 and audited", i, code, skip)
		}
	}
	if code, skip := skipped(); code != http.StatusTooManyRequests || skip {
		t.Fatalf("first throttled failure: code %d skip %v, want 429 and audited", code, skip)
	}
	for i := 0; i < 5; i++ {
		if code, skip := skipped(); code != http.StatusTooManyRequests || !skip {
			t.Fatalf("repeat throttled failure: code %d skip %v, want 429 and sampled out", code, skip)
		}
	}
	clock.advance(credentialAuditWindow)
	if code, skip := skipped(); code != http.StatusTooManyRequests || skip {
		t.Fatalf("throttled failure after the window: code %d skip %v, want 429 and audited", code, skip)
	}

	// The failure log is sampled with the audit event, and names the cause.
	lines := strings.Count(logBuf.String(), `"msg":"client credential rejected"`)
	if want := credentialFailureBurst + 2; lines != want {
		t.Fatalf("failure log lines = %d, want %d", lines, want)
	}
	if !strings.Contains(logBuf.String(), `"reason_code":"client_credential_throttled","cause":"client_credential_malformed"`) {
		t.Fatalf("throttled log line lacks the cause: %s", logBuf.String())
	}
}

func TestHeaderCredentialOnAuthenticatedFiresOnlyForVerifiedCredentials(t *testing.T) {
	cred := mustCredential(t, "team-a")
	clock := newLimiterClock()
	type seen struct{ profile, id string }
	var got []seen
	var mu sync.Mutex
	opts := limitedOptions(clock, NewCredentialFailureLimiter(clock.Now), cred)
	opts.HeaderCredentials.OnAuthenticated = func(profile, id string) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, seen{profile, id})
	}
	chain := newCredChain(t, testLogger(), opts)

	for _, wire := range []string{"garbage", mustCredential(t, "other").Wire(), "", cred.Wire(), cred.Wire()} {
		req, _ := credRequest(wire, transportTLS, "ci")
		chain.do(req)
	}
	if len(got) != 2 || got[0] != (seen{"ci", "team-a"}) || got[1] != got[0] {
		t.Fatalf("OnAuthenticated calls = %+v, want two for ci/team-a", got)
	}
}

// TestHeaderCredentialLimiterConcurrent runs failing and succeeding clients
// together. With the clock frozen the budget is exact, so exactly burst
// failures are answered 401 whatever the interleaving, every other failure is
// 429, and every valid credential is admitted. Run under -race.
func TestHeaderCredentialLimiterConcurrent(t *testing.T) {
	cred := mustCredential(t, "team-a")
	clock := newLimiterClock()
	var auths atomic.Int64
	opts := limitedOptions(clock, NewCredentialFailureLimiter(clock.Now), cred)
	opts.HeaderCredentials.OnAuthenticated = func(string, string) { auths.Add(1) }
	// The shared credChain handler records into plain fields, so this test
	// builds its own chain whose handler is stateless.
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	chain := &credChain{handler: headercredential.Middleware()(middlewareWithDeps(testLogger(), opts, fakeResolver{}.resolveClient)(next))}

	const failures, successes = 200, 200
	var unauthorized, throttled, admitted, other atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < failures; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := credRequest("garbage", transportTLS, "ci")
			switch chain.do(req).Code {
			case http.StatusUnauthorized:
				unauthorized.Add(1)
			case http.StatusTooManyRequests:
				throttled.Add(1)
			default:
				other.Add(1)
			}
		}()
	}
	for i := 0; i < successes; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := credRequest(cred.Wire(), transportTLS, "ci")
			if chain.do(req).Code == http.StatusNoContent {
				admitted.Add(1)
			} else {
				other.Add(1)
			}
		}()
	}
	wg.Wait()

	if unauthorized.Load() != credentialFailureBurst {
		t.Errorf("401 count = %d, want exactly %d", unauthorized.Load(), credentialFailureBurst)
	}
	if throttled.Load() != failures-credentialFailureBurst {
		t.Errorf("429 count = %d, want %d", throttled.Load(), failures-credentialFailureBurst)
	}
	if admitted.Load() != successes || auths.Load() != successes {
		t.Errorf("admitted %d, authentications %d, want %d each", admitted.Load(), auths.Load(), successes)
	}
	if other.Load() != 0 {
		t.Errorf("%d requests got an unexpected status", other.Load())
	}
}

func TestCredentialFailureLimiterConcurrentSources(t *testing.T) {
	l := NewCredentialFailureLimiter(nil)
	l.max = 64
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				l.fail("src-"+string(rune('a'+(g+i)%26)), "c")
			}
		}()
	}
	wg.Wait()
	if got := l.Len(); got > 64 {
		t.Fatalf("Len = %d, over the cap of 64", got)
	}
}
