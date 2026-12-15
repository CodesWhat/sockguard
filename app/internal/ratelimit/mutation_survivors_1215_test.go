package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func TestMaxPackedBurstIsLargestIntegerPart(t *testing.T) {
	t.Parallel()
	if MaxPackedBurst != 65535 {
		t.Fatalf("MaxPackedBurst = %v, want 65535 (the 16-bit integer part of the 16.16 token field)", MaxPackedBurst)
	}
}

// The sampler's eviction TTL has to outlive an idle entry for a full minute.
// A TTL of zero would drop every entry on the first tick and re-emit the audit
// record inside its suppression window.
func TestAuditSamplerEvictTTLKeepsEntriesForAMinute(t *testing.T) {
	t.Parallel()
	if auditEvictTTL != 60*time.Second {
		t.Fatalf("auditEvictTTL = %v, want 60s", auditEvictTTL)
	}
	clk := newFixedClock(time.Unix(1_000, 0))
	s, stop := newAuditSamplerWithClock(clk.Now)
	t.Cleanup(stop)

	if !s.ShouldEmit("c", ReasonRateLimit) {
		t.Fatal("first emission was suppressed")
	}
	count := func() int {
		n := 0
		s.lastHit.Range(func(_, _ any) bool { n++; return true })
		return n
	}

	steps := []struct {
		name    string
		advance time.Duration
		want    int
	}{
		{"idle 59s is kept", 59 * time.Second, 1},
		{"idle exactly the TTL is kept", time.Second, 1},
		{"idle past the TTL is evicted", time.Second, 0},
	}
	for _, st := range steps {
		clk.Advance(st.advance)
		s.evict(auditEvictTTL)
		if got := count(); got != st.want {
			t.Fatalf("%s: entries = %d, want %d", st.name, got, st.want)
		}
	}
}

// The throttle handler stamps the normalized path on the request meta when no
// earlier middleware has, so later stages reuse it. A nil meta must not panic.
func TestMiddlewareStampsNormPathOnMeta(t *testing.T) {
	t.Parallel()
	opts := MiddlewareOptions{
		Profiles: map[string]ProfileOptions{
			"ci": {Rate: &RateOptions{TokensPerSecond: 100, Burst: 10}},
		},
		ResolveProfile: resolveProfileFn("ci"),
	}
	h := mustMiddleware(t, newTestLogger(), nil, nil, opts)(okHandler)

	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(http.MethodGet, "/v1.45/containers/json", nil)
	req = req.WithContext(metaContext(req, meta))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if meta.NormPath != "/containers/json" {
		t.Fatalf("meta.NormPath = %q, want %q", meta.NormPath, "/containers/json")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("no-meta request status = %d, want 200", rec.Code)
	}
}
