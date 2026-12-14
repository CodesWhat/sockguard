package otlp

import (
	"net/http"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/metrics"
)

func spanRoute(t *testing.T, s Span) string {
	t.Helper()
	for _, a := range s.Attrs {
		if a.Key == "http.route" {
			return a.Str
		}
	}
	t.Fatal("span has no http.route attribute")
	return ""
}

// TestSpanRouteMatchesMetricsLabel holds http.route to the label Prometheus
// puts on the same request: both read the route the filter stamped, and
// neither normalizes an already-normalized path a second time.
func TestSpanRouteMatchesMetricsLabel(t *testing.T) {
	tests := []struct {
		name     string
		method   string
		normPath string
		want     string
	}{
		{"ordinary route", http.MethodPost, "/containers/abc/start", "/containers/{id}/start"},
		{"escaped scp path with trailing slash", http.MethodPost, "/libpod/images/scp/a%2Fb/push/", "/libpod/images/scp/{id}"},
		{"doubled version prefix", http.MethodGet, "/v1.41/v1.41/containers/json", "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := &logging.RequestMeta{}
			meta.SetNormPath(tt.method, tt.normPath)
			s := logging.RequestSummary{
				Method:         tt.method,
				NormalizedPath: meta.NormPath,
				Route:          meta.Route,
				RouteFound:     meta.RouteFound,
				TraceID:        "0af7651916cd43dd8448eb211c80319c",
				SpanID:         "b7ad6b7169203331",
			}
			got := spanRoute(t, buildSpan(s))
			if got != tt.want {
				t.Fatalf("http.route = %q, want %q", got, tt.want)
			}
			if label := metrics.SummaryRouteLabel(s); label != got {
				t.Fatalf("metrics label = %q, span route = %q", label, got)
			}
		})
	}
}
