package ratelimit

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/metrics"
)

// okHandler is a trivial 200 OK handler used in middleware tests.
var okHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
})

func resolveProfileFn(profile string) func(*http.Request) (string, bool) {
	return func(_ *http.Request) (string, bool) {
		return profile, profile != ""
	}
}

// ---------------------------------------------------------------------------
// No-op when Profiles map is empty.
// ---------------------------------------------------------------------------

func TestMiddleware_NoLimitsIsPassthrough(t *testing.T) {
	t.Parallel()
	mw := mustMiddleware(t, newTestLogger(), nil, nil, MiddlewareOptions{})
	h := mw(okHandler)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}

// ---------------------------------------------------------------------------
// Rate limit: allow up to burst, then deny with 429.
// ---------------------------------------------------------------------------

func TestMiddleware_RateLimit_AllowAndDeny(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	sampler, stop := NewAuditSampler()
	defer stop()
	clk := newFixedClock(time.Unix(0, 0))

	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			"ci": {Rate: &RateOptions{TokensPerSecond: 100, Burst: 2}},
		},
		ResolveProfile: resolveProfileFn("ci"),
		Now:            clk.Now,
	}
	h := mustMiddleware(t, newTestLogger(), reg, sampler, opts)(okHandler)

	// First two should be OK (burst=2).
	for i := range 2 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i+1, rec.Code)
		}
	}

	// Third should be 429.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}

	// Body should decode to a ThrottleResponse with rate-limit fields populated.
	var body ThrottleResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Reason != string(ReasonRateLimit) {
		t.Fatalf("expected reason=%q, got %q", ReasonRateLimit, body.Reason)
	}
	if body.Message == "" {
		t.Fatal("expected non-empty message for the Docker error contract")
	}
	if body.RetryAfterSeconds <= 0 {
		t.Fatalf("expected retry_after_seconds > 0, got %d", body.RetryAfterSeconds)
	}

	// Retry-After header should match.
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header to be set")
	}
}

// ---------------------------------------------------------------------------
// Concurrency cap: allow up to max_inflight, then deny with 429.
// ---------------------------------------------------------------------------

func TestMiddleware_ConcurrencyCap_AllowAndDeny(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	sampler, stop := NewAuditSampler()
	defer stop()

	// Use a barrier to hold the first request in-flight while we send the second.
	enter := make(chan struct{})
	release := make(chan struct{})
	blockingHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enter <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	})

	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			"ci": {Concurrency: &ConcurrencyOptions{MaxInflight: 1}},
		},
		ResolveProfile: resolveProfileFn("ci"),
	}
	h := mustMiddleware(t, newTestLogger(), reg, sampler, opts)(blockingHandler)

	// Start the first request in the background; it will block in blockingHandler.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
	}()

	// Wait until the first request has entered the handler.
	<-enter

	// Second request should be denied immediately.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}

	var body ThrottleResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body.Reason != string(ReasonConcurrency) {
		t.Fatalf("expected reason=%q, got %q", ReasonConcurrency, body.Reason)
	}
	if body.Message == "" {
		t.Fatal("expected non-empty message for the Docker error contract")
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("concurrency 429 should set Retry-After")
	}
	if body.RetryAfterSeconds != 0 {
		t.Fatalf("concurrency 429 should omit retry_after_seconds, got %d", body.RetryAfterSeconds)
	}

	// Release the first request and wait for it to finish.
	release <- struct{}{}
	wg.Wait()
}

// ---------------------------------------------------------------------------
// Anonymous client bucketing: empty profile → AnonymousClientID.
// ---------------------------------------------------------------------------

func TestMiddleware_AnonymousClientID(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	clk := newFixedClock(time.Unix(0, 0))

	// Requests with empty profile are bucketed under _anonymous.
	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			AnonymousClientID: {Rate: &RateOptions{TokensPerSecond: 100, Burst: 1}},
		},
		ResolveProfile: resolveProfileFn(""), // empty → anonymous
		Now:            clk.Now,
	}
	h := mustMiddleware(t, newTestLogger(), reg, nil, opts)(okHandler)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for anonymous after burst exhausted, got %d", rec2.Code)
	}
}

// ---------------------------------------------------------------------------
// Profile not in map → passthrough.
// ---------------------------------------------------------------------------

func TestMiddleware_UnknownProfilePassthrough(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			"ci": {Rate: &RateOptions{TokensPerSecond: 1, Burst: 1}},
		},
		ResolveProfile: resolveProfileFn("operator"), // "operator" not in map
	}
	h := mustMiddleware(t, newTestLogger(), reg, nil, opts)(okHandler)

	for i := range 5 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200 for unlimted profile, got %d", i+1, rec.Code)
		}
	}
}

// ---------------------------------------------------------------------------
// A rate-denied request gets a 429 and does not reach the inner handler.
// ---------------------------------------------------------------------------

func TestMiddleware_DeniedRateRequestNotCountedAsInflight(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	sampler, stop := NewAuditSampler()
	defer stop()
	clk := newFixedClock(time.Unix(0, 0))

	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			"ci": {
				Rate:        &RateOptions{TokensPerSecond: 100, Burst: 1},
				Concurrency: &ConcurrencyOptions{MaxInflight: 10},
			},
		},
		ResolveProfile: resolveProfileFn("ci"),
		Now:            clk.Now,
	}

	reached := 0
	h := mustMiddleware(t, newTestLogger(), reg, sampler, opts)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached++
		w.WriteHeader(http.StatusOK)
	}))

	// First request passes.
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec1.Code != http.StatusOK {
		t.Fatalf("first request should be 200, got %d", rec1.Code)
	}

	// Second request should be denied (rate exhausted), and NOT counted as inflight.
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("second request should be 429, got %d", rec2.Code)
	}
	// The status codes above only prove what the recorder saw; a
	// middleware that wrote 429 itself and then still called through to
	// the inline handler would pass them too, since
	// httptest.ResponseRecorder keeps the first WriteHeader call and
	// ignores the handler's later 200. The reached counter is what
	// actually proves the second, denied request never reaches the inner
	// handler: it must be 1 (from the first request only), not 2.
	if reached != 1 {
		t.Fatalf("inner handler reach count = %d, want 1 (the denied second request must not reach it)", reached)
	}
}

// ---------------------------------------------------------------------------
// Burst=0 defaults to TokensPerSecond.
// ---------------------------------------------------------------------------

func TestMiddleware_BurstZeroDefaultsToRate(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	clk := newFixedClock(time.Unix(0, 0))
	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			// Burst=0 → defaults to TokensPerSecond=2 in compileProfile.
			"ci": {Rate: &RateOptions{TokensPerSecond: 2, Burst: 0}},
		},
		ResolveProfile: resolveProfileFn("ci"),
		Now:            clk.Now,
	}
	h := mustMiddleware(t, newTestLogger(), reg, nil, opts)(okHandler)

	// Should admit exactly 2 requests (burst=2 by default).
	for i := range 2 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i+1, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd request should be 429 (burst=2 by default), got %d", rec.Code)
	}
}

// ---------------------------------------------------------------------------
// Concurrent requests under both rate and concurrency limits (-race).
// ---------------------------------------------------------------------------

func TestMiddleware_ConcurrentUnderRace(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	sampler, stop := newAuditSamplerWithClock(func() time.Time { return time.Now() })
	defer stop()

	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			"ci": {
				Rate:        &RateOptions{TokensPerSecond: 1000, Burst: 100},
				Concurrency: &ConcurrencyOptions{MaxInflight: 20},
			},
		},
		ResolveProfile: resolveProfileFn("ci"),
	}
	h := mustMiddleware(t, newTestLogger(), reg, sampler, opts)(okHandler)

	const goroutines = 50
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for range goroutines {
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
			// Either 200 or 429 are acceptable; we're just checking for races.
		}()
	}
	wg.Wait()
}

func TestMiddlewareRefillsIndependentProfileBurstsAfterIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := mustMiddleware(t, newTestLogger(), nil, nil, MiddlewareOptions{
			Profiles: map[string]ProfileOptions{
				"ci":     {Rate: &RateOptions{TokensPerSecond: 1, Burst: 3}},
				"deploy": {Rate: &RateOptions{TokensPerSecond: 1, Burst: 5}},
			},
			ResolveProfile: func(r *http.Request) (string, bool) {
				return r.Header.Get("X-Test-Profile"), true
			},
		})(okHandler)
		request := func(profile string) int {
			r := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
			r.Header.Set("X-Test-Profile", profile)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w.Code
		}
		for range 3 {
			if got := request("ci"); got != http.StatusOK {
				t.Fatalf("initial ci burst returned status %d", got)
			}
		}
		if got := request("ci"); got != http.StatusTooManyRequests {
			t.Fatalf("exhausted ci profile returned status %d", got)
		}
		if got := request("deploy"); got != http.StatusOK {
			t.Fatalf("deploy profile returned status %d after ci exhausted its burst", got)
		}

		time.Sleep(12 * time.Minute)
		synctest.Wait()

		type result struct {
			profile string
			status  int
		}
		const requestsPerProfile = 20
		results := make(chan result, requestsPerProfile*2)
		var wg sync.WaitGroup
		for _, profile := range []string{"ci", "deploy"} {
			for range requestsPerProfile {
				wg.Go(func() { results <- result{profile, request(profile)} })
			}
		}
		wg.Wait()
		close(results)
		admitted := map[string]int{}
		for res := range results {
			switch res.status {
			case http.StatusOK:
				admitted[res.profile]++
			case http.StatusTooManyRequests:
			default:
				t.Errorf("profile %q returned unexpected status %d", res.profile, res.status)
			}
		}
		if admitted["ci"] != 3 || admitted["deploy"] != 5 {
			t.Errorf("admitted %v after idle, want ci=3 and deploy=5", admitted)
		}
	})
}

// ---------------------------------------------------------------------------
// Endpoint cost weighting: expensive endpoints withdraw more tokens.
// ---------------------------------------------------------------------------

func TestMiddleware_EndpointCost_WeightsExpensiveEndpoint(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	clk := newFixedClock(time.Unix(0, 0))

	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			"ci": {
				Rate: &RateOptions{
					TokensPerSecond: 100, // refill faster than burst
					Burst:           10,
					EndpointCosts: []EndpointCost{
						{PathGlob: "/build", Cost: 5},
					},
				},
			},
		},
		ResolveProfile: resolveProfileFn("ci"),
		Now:            clk.Now, // frozen — no refill between requests
	}
	h := mustMiddleware(t, newTestLogger(), reg, nil, opts)(okHandler)

	// Two cost-5 builds drain the burst-10 bucket.
	for i := range 2 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/build", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("build %d: expected 200, got %d", i+1, rec.Code)
		}
	}

	// Third build is denied: frozen clock means no refill since burst was drained.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/build", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd cost-5 build from burst=10, got %d", rec.Code)
	}
}

func TestMiddleware_EndpointCost_MethodFilter(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()

	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			"ci": {
				Rate: &RateOptions{
					TokensPerSecond: 100,
					Burst:           10,
					EndpointCosts: []EndpointCost{
						{PathGlob: "/containers/create", Methods: []string{"POST"}, Cost: 10},
					},
				},
			},
		},
		ResolveProfile: resolveProfileFn("ci"),
	}
	h := mustMiddleware(t, newTestLogger(), reg, nil, opts)(okHandler)

	// GET on the same path should default to cost=1 — 10 GETs all admitted.
	for i := range 10 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/create", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %d: expected 200 (method-mismatched rule, cost defaults to 1), got %d", i+1, rec.Code)
		}
	}
}

func TestMiddleware_EndpointCost_UnmatchedFallsBackToOne(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	clk := newFixedClock(time.Unix(0, 0))

	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			"ci": {
				Rate: &RateOptions{
					TokensPerSecond: 100,
					Burst:           3,
					EndpointCosts: []EndpointCost{
						{PathGlob: "/build", Cost: 10},
					},
				},
			},
		},
		ResolveProfile: resolveProfileFn("ci"),
		Now:            clk.Now,
	}
	h := mustMiddleware(t, newTestLogger(), reg, nil, opts)(okHandler)

	// /containers/json doesn't match the /build rule; cost defaults to 1, so
	// burst=3 admits exactly 3 requests.
	for i := range 3 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("unmatched request %d: expected 200, got %d", i+1, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 4th unmatched request, got %d", rec.Code)
	}
}

func TestMiddleware_EndpointCost_FirstMatchWins(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	clk := newFixedClock(time.Unix(0, 0))

	// Two overlapping rules: the first (cost=10) is matched, even though the
	// second (cost=1) also matches /build. Order in declaration is authoritative.
	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			"ci": {
				Rate: &RateOptions{
					TokensPerSecond: 100,
					Burst:           5,
					EndpointCosts: []EndpointCost{
						{PathGlob: "/build", Cost: 5},
						{PathGlob: "/**", Cost: 1},
					},
				},
			},
		},
		ResolveProfile: resolveProfileFn("ci"),
		Now:            clk.Now,
	}
	h := mustMiddleware(t, newTestLogger(), reg, nil, opts)(okHandler)

	// First /build (cost=5) drains burst.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/build", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("first /build: expected 200, got %d", rec.Code)
	}
	// Second /build is denied — if /** (cost=1) won we'd still have tokens.
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/build", nil))
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 (first-match cost=5 drained burst=5), got %d", rec2.Code)
	}
}

// ---------------------------------------------------------------------------
// Throttle audit record includes the cost field.
// ---------------------------------------------------------------------------

func TestMiddleware_ThrottleAudit_IncludesCost(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	sampler, stop := NewAuditSampler()
	defer stop()

	// Capture log records to inspect the cost attribute.
	buf := &threadSafeBuffer{}
	logger := slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			"ci": {
				Rate: &RateOptions{
					TokensPerSecond: 100,
					Burst:           4,
					EndpointCosts: []EndpointCost{
						{PathGlob: "/build", Cost: 5}, // cost > burst-remaining → first call 429s
					},
				},
			},
		},
		ResolveProfile: resolveProfileFn("ci"),
	}
	h := mustMiddleware(t, logger, reg, sampler, opts)(okHandler)

	// Drain by issuing one cost-5 build on a burst=4 bucket — first call 429s.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/build", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 (cost=5 > burst=4), got %d", rec.Code)
	}

	logs := buf.String()
	if !strings.Contains(logs, `"cost":5`) {
		t.Fatalf("expected cost=5 in audit record, got:\n%s", logs)
	}
	if !strings.Contains(logs, `"reason":"rate_limit_exceeded"`) {
		t.Fatalf("expected reason=rate_limit_exceeded in audit record, got:\n%s", logs)
	}
}

// threadSafeBuffer is a minimal io.Writer that allows concurrent reads/writes
// without depending on bytes.Buffer's non-thread-safe internals. The middleware
// logger writes from the request goroutine; the test reads from the test
// goroutine. A mutex around a strings.Builder is sufficient.
type threadSafeBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *threadSafeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *threadSafeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// ---------------------------------------------------------------------------
// Rollout mode: warn / audit pass deny decisions through with a would_deny
// audit marker. The throttle counter must still fire with the matching mode
// label so dashboards can compare warn / audit volume against enforce.
// ---------------------------------------------------------------------------

func TestMiddleware_RolloutMode_RateLimitPassesThrough(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"warn", "audit"} {
		t.Run("mode="+mode, func(t *testing.T) {
			reg := metrics.NewRegistry()
			sampler, stop := NewAuditSampler()
			defer stop()
			clk := newFixedClock(time.Unix(0, 0))

			opts := MiddlewareOptions{
				Profiles: map[string]ProfileOptions{
					"ci": {Rate: &RateOptions{TokensPerSecond: 100, Burst: 1}},
				},
				ResolveProfile: resolveProfileFn("ci"),
				Now:            clk.Now,
			}
			reached := 0
			h := mustMiddleware(t, newTestLogger(), reg, sampler, opts)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached++
				w.WriteHeader(http.StatusOK)
			}))

			// Burst 1: first request consumes the token.
			rec1 := httptest.NewRecorder()
			req1 := withRolloutMode(httptest.NewRequest(http.MethodGet, "/containers/json", nil), mode)
			h.ServeHTTP(rec1, req1)
			if rec1.Code != http.StatusOK {
				t.Fatalf("first request: expected 200, got %d", rec1.Code)
			}

			// Second request would normally be rate-limited (429). Under
			// warn / audit it must pass through to the inner handler.
			rec2 := httptest.NewRecorder()
			meta2 := metaWithRolloutMode(mode)
			req2 := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
			req2 = req2.WithContext(metaContext(req2, meta2))
			h.ServeHTTP(rec2, req2)
			if rec2.Code != http.StatusOK {
				t.Fatalf("rate-limited request under mode=%s should pass through, got %d (body %q)", mode, rec2.Code, rec2.Body.String())
			}
			if reached != 2 {
				t.Fatalf("inner handler reach count = %d, want 2 (both requests should pass through under mode=%s)", reached, mode)
			}
			if meta2.Decision != "would_deny" {
				t.Fatalf("expected meta.Decision=would_deny on throttled-but-passed request, got %q", meta2.Decision)
			}
		})
	}
}

func TestMiddleware_RolloutMode_ConcurrencyPassesThrough(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	sampler, stop := NewAuditSampler()
	defer stop()

	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			"ci": {Concurrency: &ConcurrencyOptions{MaxInflight: 1}},
		},
		ResolveProfile: resolveProfileFn("ci"),
	}
	block := make(chan struct{})
	release := make(chan struct{})
	reached := 0
	var mu sync.Mutex
	h := mustMiddleware(t, newTestLogger(), reg, sampler, opts)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reached++
		mu.Unlock()
		if r.URL.RawQuery == "hold=1" {
			close(block)
			<-release
		}
		w.WriteHeader(http.StatusOK)
	}))

	// First request occupies the single inflight slot.
	done := make(chan struct{})
	go func() {
		rec := httptest.NewRecorder()
		req := withRolloutMode(httptest.NewRequest(http.MethodGet, "/containers/json?hold=1", nil), "warn")
		h.ServeHTTP(rec, req)
		close(done)
	}()
	<-block

	// Second request hits the cap. Under warn it must pass through.
	rec := httptest.NewRecorder()
	meta := metaWithRolloutMode("warn")
	req := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
	req = req.WithContext(metaContext(req, meta))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("concurrency-capped request under warn should pass through, got %d", rec.Code)
	}
	if meta.Decision != "would_deny" {
		t.Fatalf("expected meta.Decision=would_deny on capped-but-passed request, got %q", meta.Decision)
	}

	close(release)
	<-done
	mu.Lock()
	defer mu.Unlock()
	if reached != 2 {
		t.Fatalf("inner reach count = %d, want 2", reached)
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func newTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// mustMiddleware constructs Middleware and registers its Limiter stop function
// with t.Cleanup so per-profile eviction goroutines exit at test end.
func mustMiddleware(t *testing.T, logger *slog.Logger, reg *metrics.Registry, sampler *AuditSampler, opts MiddlewareOptions) func(http.Handler) http.Handler {
	t.Helper()
	mw, stop := Middleware(logger, reg, sampler, opts)
	t.Cleanup(stop)
	return mw
}

// metaWithRolloutMode returns a fresh RequestMeta carrying the rollout posture
// the deny gates read to decide between enforce and pass-through.
func metaWithRolloutMode(mode string) *logging.RequestMeta {
	return &logging.RequestMeta{RolloutMode: mode}
}

// metaContext attaches a RequestMeta to the request context. ratelimit reads
// it via logging.MetaForRequest.
func metaContext(r *http.Request, meta *logging.RequestMeta) context.Context {
	return logging.WithMeta(r.Context(), meta)
}

// withRolloutMode is a convenience that builds a request-with-context for the
// happy-path "first request consumes the bucket" cases where the test does
// not need a handle to the meta afterwards.
func withRolloutMode(r *http.Request, mode string) *http.Request {
	return r.WithContext(logging.WithMeta(r.Context(), metaWithRolloutMode(mode)))
}

// ---------------------------------------------------------------------------
// Construction fast path: every profile compiles to nil and there is no
// global concurrency gate → Middleware must return the literal noop wrapper,
// not a throttleHandler-backed closure that merely behaves the same for a
// single request. markerHandler is a pointer type (not a func value) so the
// two http.Handler interface values can be compared directly with !=.
// ---------------------------------------------------------------------------

type markerHandler struct{}

func (*markerHandler) ServeHTTP(http.ResponseWriter, *http.Request) {}

func TestMiddleware_AllProfilesNilNoGlobalConcurrency_IsPassthroughNoop(t *testing.T) {
	t.Parallel()
	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			// Zero-value ProfileOptions compiles to nil: no Rate, no
			// Concurrency, and PriorityNormal (the zero value) — so hasAny
			// never flips true and globalMax stays 0.
			"ci": {},
		},
	}
	mw := mustMiddleware(t, newTestLogger(), nil, nil, opts)

	next := &markerHandler{}
	wrapped := mw(next)
	if wrapped != http.Handler(next) {
		t.Fatal("expected the literal no-op fast path (identical handler returned) when every profile compiles to nil and no global concurrency gate is configured")
	}
}

// ---------------------------------------------------------------------------
// checkRateLimit reuses an already-normalized path from request meta instead
// of recomputing from the raw URL. A prior middleware in the chain (e.g.
// clientacl) may have already stamped meta.NormPath; re-normalizing here
// would be redundant and, per the doc comment on serve(), NormalizePath is
// otherwise the only per-request string scan most requests do.
// ---------------------------------------------------------------------------

func TestMiddleware_CachedNormPathReusedOverRawPath(t *testing.T) {
	t.Parallel()
	reg := metrics.NewRegistry()
	clk := newFixedClock(time.Unix(0, 0))

	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			"ci": {
				Rate: &RateOptions{
					TokensPerSecond: 100,
					Burst:           2,
					EndpointCosts: []EndpointCost{
						{PathGlob: "/build", Cost: 2},
						{PathGlob: "/drain", Cost: 1},
					},
				},
			},
		},
		ResolveProfile: resolveProfileFn("ci"),
		Now:            clk.Now,
	}
	h := mustMiddleware(t, newTestLogger(), reg, nil, opts)(okHandler)

	// Drain one token from the shared bucket (burst=2, cost=1) so it holds
	// exactly 1 token when the cached-path request below arrives. The clock
	// is fixed, so nothing refills between the two requests.
	drainReq := httptest.NewRequest(http.MethodGet, "/drain", nil)
	drainRec := httptest.NewRecorder()
	h.ServeHTTP(drainRec, drainReq)
	if drainRec.Code != http.StatusOK {
		t.Fatalf("setup: expected /drain to be admitted, got %d", drainRec.Code)
	}

	// The raw request path ("/other") does not match the /build cost rule,
	// but meta.NormPath is pre-stamped to "/build" as if an earlier
	// middleware already normalized it. If checkRateLimit recomputes from
	// the raw path instead of reusing the cached value, cost falls back to
	// 1 and the request is admitted against the 1 remaining token. Reusing
	// the cached value applies cost=2, which exceeds the 1 remaining token.
	meta := &logging.RequestMeta{NormPath: "/build"}
	req := httptest.NewRequest(http.MethodGet, "/other", nil)
	req = req.WithContext(metaContext(req, meta))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 (cached NormPath=/build → cost=2 > 1 remaining token), got %d", rec.Code)
	}
}

// ---------------------------------------------------------------------------
// rolloutModeOf: nil meta and an empty RolloutMode both normalize to
// "enforce"; a non-empty RolloutMode passes through unchanged.
// ---------------------------------------------------------------------------

func TestRolloutModeOf(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		meta *logging.RequestMeta
		want string
	}{
		{"nil meta", nil, "enforce"},
		{"empty rollout mode", &logging.RequestMeta{RolloutMode: ""}, "enforce"},
		{"explicit enforce", &logging.RequestMeta{RolloutMode: "enforce"}, "enforce"},
		{"warn", &logging.RequestMeta{RolloutMode: "warn"}, "warn"},
		{"audit", &logging.RequestMeta{RolloutMode: "audit"}, "audit"},
	}
	for _, tc := range cases {
		if got := rolloutModeOf(tc.meta); got != tc.want {
			t.Errorf("%s: rolloutModeOf() = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// Global inflight gauge counts warn / audit pass-throughs.
// ---------------------------------------------------------------------------

// TestGlobalInflight_CountsPassThroughInWarnMode verifies that a request
// denied by the priority floor under warn (or audit) rollout mode is still
// counted in the global in-flight gauge for the duration of the request.
// Without the fix, the gauge stayed at 0 during the pass-through, giving
// operators misleading numbers when sizing a new global cap via dashboards.
func TestGlobalInflight_CountsPassThroughInWarnMode(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"warn", "audit"} {
		t.Run("mode="+mode, func(t *testing.T) {
			// Use a GlobalInflightTracker directly so we can assert Current()
			// while a request is in flight through the throttleHandler.
			tracker := &GlobalInflightTracker{}
			// Pre-hold one slot so the low floor (floor(2*0.5) = 1) is already
			// reached when the request under test arrives.
			if ok, _, _ := tracker.Acquire(PriorityHigh, 2); !ok {
				t.Fatal("setup: high acquire denied")
			}

			enter := make(chan struct{})
			leave := make(chan struct{})

			// Inner handler signals entry and blocks until the test releases it.
			blocking := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				close(enter)
				<-leave
				w.WriteHeader(http.StatusOK)
			})

			reg := metrics.NewRegistry()
			h := &throttleHandler{
				logger:   newTestLogger(),
				registry: reg,
				compiled: map[string]*compiledProfile{
					"scraper": {priority: PriorityLow},
				},
				// globalMax=2, low priority threshold = floor(2*0.5) = 1, and one
				// slot is already held, so the gate denies.
				globalTracker: tracker,
				globalMax:     2,
				resolve:       resolveProfileFn("scraper"),
			}

			meta := metaWithRolloutMode(mode)
			req := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
			req = req.WithContext(metaContext(req, meta))
			rec := httptest.NewRecorder()

			done := make(chan struct{})
			go func() {
				defer close(done)
				h.serve(rec, req, blocking)
			}()

			// Wait until the inner handler is executing — the pass-through
			// request is in-flight at this point.
			<-enter

			// The global gauge MUST count the pass-through (held slot + request).
			if got := tracker.Current(); got != 2 {
				t.Errorf("mode=%s: global inflight during pass-through = %d, want 2", mode, got)
			}

			// Release the handler and wait for the goroutine to finish.
			close(leave)
			<-done

			// After the request completes only the pre-held slot remains.
			if got := tracker.Current(); got != 1 {
				t.Errorf("mode=%s: global inflight after completion = %d, want 1", mode, got)
			}

			// The request should have passed through (200) with a would_deny decision.
			if rec.Code != http.StatusOK {
				t.Errorf("mode=%s: expected 200 pass-through, got %d", mode, rec.Code)
			}
			if meta.Decision != logging.DecisionWouldDeny {
				t.Errorf("mode=%s: expected decision=%q, got %q", mode, logging.DecisionWouldDeny, meta.Decision)
			}
		})
	}
}

// A fractional rate with burst omitted resolves to a one-token bucket, so the
// first request is admitted, an immediate repeat is not, and one more is
// admitted after 1/rate seconds. Before the floor the bucket held 0.5 tokens
// and every request was denied forever.
func TestMiddleware_RateLimit_FractionalRateOmittedBurstAdmitsRequests(t *testing.T) {
	t.Parallel()
	clk := newFixedClock(time.Unix(0, 0))
	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			"slow": {Rate: &RateOptions{TokensPerSecond: 0.5}},
		},
		ResolveProfile: resolveProfileFn("slow"),
		Now:            clk.Now,
	}
	h := mustMiddleware(t, newTestLogger(), metrics.NewRegistry(), nil, opts)(okHandler)

	do := func() int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
		return rec.Code
	}
	if got := do(); got != http.StatusOK {
		t.Fatalf("first request = %d, want 200", got)
	}
	if got := do(); got != http.StatusTooManyRequests {
		t.Fatalf("immediate repeat = %d, want 429", got)
	}
	clk.Advance(time.Second)
	if got := do(); got != http.StatusTooManyRequests {
		t.Fatalf("after 1s at 0.5/s = %d, want 429", got)
	}
	clk.Advance(time.Second)
	if got := do(); got != http.StatusOK {
		t.Fatalf("after 2s at 0.5/s = %d, want 200", got)
	}
}

// A rate of 5 with burst omitted keeps burst == rate; the floor only lifts
// rates below one token.
func TestMiddleware_RateLimit_OmittedBurstEqualsRateAboveOne(t *testing.T) {
	t.Parallel()
	clk := newFixedClock(time.Unix(0, 0))
	opts := MiddlewareOptions{
		Profiles:       map[string]ProfileOptions{"p": {Rate: &RateOptions{TokensPerSecond: 3}}},
		ResolveProfile: resolveProfileFn("p"),
		Now:            clk.Now,
	}
	h := mustMiddleware(t, newTestLogger(), metrics.NewRegistry(), nil, opts)(okHandler)
	for i := range 3 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d = %d, want 200", i+1, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("fourth request = %d, want 429", rec.Code)
	}
}
