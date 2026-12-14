package cmd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestHealthOnPingPathLabelsSpanAndMetricAlike answers /_ping from the health
// endpoint, ahead of the filter, so nothing stamps a normalized path. The span
// and the Prometheus series must carry the same route label for it.
func TestHealthOnPingPathLabelsSpanAndMetricAlike(t *testing.T) {
	collector, got := newOTLPTestCollector(t)

	cfg := config.Defaults()
	cfg.Upstream.Socket = shortSocketPath(t, "otlp-health-upstream")
	startUnixDockerStub(t, cfg.Upstream.Socket)
	cfg.Log.AccessLog = false
	cfg.Health.Enabled = true
	cfg.Health.Path = "/_ping"
	cfg.Metrics.Enabled = true
	cfg.OTLP.Enabled = true
	cfg.OTLP.Endpoint = collector.URL + "/v1/traces"
	cfg.OTLP.FlushInterval = "10ms"

	rules, err := compileRuleConfigsForTest([]config.RuleConfig{
		{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
	})
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}

	deps := newServeTestDeps()
	runtime, err := newServeRuntime(&cfg, newDiscardLogger(), deps)
	if err != nil {
		t.Fatalf("newServeRuntime: %v", err)
	}
	handler, teardown, _ := buildServeHandlerChainWithRuntime(serveHandlerBuild{
		Cfg: &cfg, Logger: newDiscardLogger(), Rules: rules, Deps: deps, Runtime: runtime,
	})
	t.Cleanup(teardown)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_ping", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_ping = %d, want the health answer 200; body %s", rec.Code, rec.Body.String())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := runtime.otlp.Close(ctx); err != nil {
		t.Fatalf("close exporter: %v", err)
	}
	spans := decodeOTLPWiringSpans(t, got.all())
	if len(spans) != 1 {
		t.Fatalf("spans = %d, want 1; payload %s", len(spans), got.all())
	}
	spanRoute := spans[0]["http.route"]

	metricsRec := httptest.NewRecorder()
	handler.ServeHTTP(metricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	var series string
	for _, line := range strings.Split(metricsRec.Body.String(), "\n") {
		if strings.HasPrefix(line, "sockguard_http_requests_total{") && strings.Contains(line, `method="GET"`) {
			series = line
		}
	}
	if series == "" {
		t.Fatalf("no GET request series in metrics:\n%s", metricsRec.Body.String())
	}
	if want := `route="` + spanRoute + `"`; !strings.Contains(series, want) {
		t.Fatalf("span http.route = %q but the Prometheus series is %s", spanRoute, series)
	}
	if spanRoute != "unknown" {
		t.Fatalf("http.route = %q, want unknown for a request the filter never saw", spanRoute)
	}
}
