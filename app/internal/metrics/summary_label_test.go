package metrics

import (
	"net/http"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// TestSummaryRouteLabelMatchesRequestLabel holds the span label and the
// Prometheus label to one source: the route the filter stamped on the meta.
func TestSummaryRouteLabelMatchesRequestLabel(t *testing.T) {
	tests := []struct {
		name     string
		method   string
		normPath string
		want     string
	}{
		{"ordinary route", http.MethodPost, "/containers/abc/start", "/containers/{id}/start"},
		{"escaped scp path with trailing slash", http.MethodPost, "/libpod/images/scp/a%2Fb/push/", "/libpod/images/scp/{id}"},
		{"doubled version prefix stays unknown", http.MethodGet, "/v1.41/v1.41/containers/json", "unknown"},
		{"trailing-slash row", http.MethodGet, "/debug/pprof", "/debug/pprof/"},
		{"no path", http.MethodGet, "", "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := &logging.RequestMeta{}
			meta.SetNormPath(tt.method, tt.normPath)
			req := &http.Request{Method: tt.method}
			got := routeLabel(req, meta)
			summary := logging.RequestSummary{
				Method:         tt.method,
				NormalizedPath: meta.NormPath,
				Route:          meta.Route,
				RouteFound:     meta.RouteFound,
			}
			span := SummaryRouteLabel(summary)
			if got != tt.want {
				t.Fatalf("routeLabel = %q, want %q", got, tt.want)
			}
			if span != got {
				t.Fatalf("SummaryRouteLabel = %q, routeLabel = %q: span and metric disagree", span, got)
			}
			// An unstamped summary is looked up without a second normalize.
			unstamped := SummaryRouteLabel(logging.RequestSummary{Method: tt.method, NormalizedPath: tt.normPath})
			if unstamped != got {
				t.Fatalf("unstamped SummaryRouteLabel = %q, want %q", unstamped, got)
			}
		})
	}
}

// TestUnstampedRequestIsUnknownForSpanAndMetric covers a request that answered
// before the filter stamped a path, such as a health endpoint configured on a
// path that is also a table row. The raw request path is not read, so the
// Prometheus label and the span agree on "unknown".
func TestUnstampedRequestIsUnknownForSpanAndMetric(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "/_ping", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := routeLabel(req, &logging.RequestMeta{}); got != "unknown" {
		t.Fatalf("routeLabel = %q, want unknown", got)
	}
	if got := routeLabel(req, nil); got != "unknown" {
		t.Fatalf("routeLabel without meta = %q, want unknown", got)
	}
	if got := SummaryRouteLabel(logging.RequestSummary{Method: http.MethodGet}); got != "unknown" {
		t.Fatalf("SummaryRouteLabel = %q, want unknown", got)
	}
}
