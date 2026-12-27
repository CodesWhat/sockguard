package ratelimit

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/metrics"
)

func TestRateLimitBodyReasonCodeMatchesAccessLog(t *testing.T) {
	reg := metrics.NewRegistry()
	sampler, stop := NewAuditSampler()
	defer stop()
	clk := newFixedClock(time.Unix(0, 0))
	var access bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&access, nil))
	mw := mustMiddleware(t, newTestLogger(), reg, sampler, MiddlewareOptions{
		Profiles:       map[string]ProfileOptions{"ci": {Rate: &RateOptions{TokensPerSecond: 100, Burst: 1}}},
		ResolveProfile: resolveProfileFn("ci"),
		Now:            clk.Now,
	})
	handler := logging.AccessLogMiddleware(logger)(mw(okHandler))

	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/containers/json", nil))
	access.Reset()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}

	var body ThrottleResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	var logged struct {
		ReasonCode string `json:"reason_code"`
	}
	if err := json.Unmarshal(access.Bytes(), &logged); err != nil {
		t.Fatalf("decode access log %q: %v", access.String(), err)
	}
	if logged.ReasonCode != string(ReasonRateLimit) {
		t.Fatalf("logged reason_code = %q, want %q", logged.ReasonCode, ReasonRateLimit)
	}
	if body.ReasonCode != logged.ReasonCode {
		t.Fatalf("body reason_code = %q, access log = %q", body.ReasonCode, logged.ReasonCode)
	}
	if body.Message == "" {
		t.Fatal("body lost the docker-compat message field")
	}
}

func TestRateLimitBodyDropsReasonCodeUnderMinimalKeepsReason(t *testing.T) {
	reg := metrics.NewRegistry()
	sampler, stop := NewAuditSampler()
	defer stop()
	clk := newFixedClock(time.Unix(0, 0))
	var access bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&access, nil))
	mw := mustMiddleware(t, newTestLogger(), reg, sampler, MiddlewareOptions{
		Profiles:       map[string]ProfileOptions{"ci": {Rate: &RateOptions{TokensPerSecond: 100, Burst: 1}}},
		ResolveProfile: resolveProfileFn("ci"),
		Now:            clk.Now,
	})
	handler := logging.MinimalDenyBodiesMiddleware(true, nil)(logging.AccessLogMiddleware(logger)(mw(okHandler)))

	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/containers/json", nil))
	access.Reset()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/json", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if _, has := body["reason_code"]; has {
		t.Fatalf("minimal body carries reason_code: %s", rec.Body.String())
	}
	if body["reason"] != string(ReasonRateLimit) {
		t.Fatalf("reason = %v, want %q", body["reason"], ReasonRateLimit)
	}
	var logged struct {
		ReasonCode string `json:"reason_code"`
	}
	if err := json.Unmarshal(access.Bytes(), &logged); err != nil {
		t.Fatalf("decode access log %q: %v", access.String(), err)
	}
	if logged.ReasonCode != string(ReasonRateLimit) {
		t.Fatalf("logged reason_code = %q, want %q", logged.ReasonCode, ReasonRateLimit)
	}
}
