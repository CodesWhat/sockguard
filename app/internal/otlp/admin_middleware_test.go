package otlp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func adminChain(e *Exporter, classify func(*http.Request) string, sample func() bool, h http.Handler) http.Handler {
	return logging.TraceContextMiddlewareWithRootSampler(sample)(
		logging.RequestIDMiddleware()(AdminMiddleware(e, classify)(h)))
}

func TestAdminMiddlewareExportsClassifiedRouteNotClientPath(t *testing.T) {
	c := newCollector(t, nil)
	e := newTestExporter(t, testOptions(c.srv.URL))
	classify := func(r *http.Request) string {
		if r.URL.Path == "/admin/policy/version" {
			return "policy_version"
		}
		return "unknown"
	}
	h := adminChain(e, classify, allowAll, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, path := range []string{"/admin/policy/version", "/admin/secret-client-path?x=1"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}
	closeExporter(t, e)

	spans := decodeSpans(t, c)
	if len(spans) != 2 {
		t.Fatalf("spans = %d, want 2", len(spans))
	}
	routes := map[string]bool{}
	for _, s := range spans {
		routes[s.Attrs["http.route"]] = true
	}
	if !routes["policy_version"] || !routes["unknown"] {
		t.Errorf("routes = %v, want policy_version and unknown", routes)
	}
	if raw := c.raw(); strings.Contains(raw, "secret-client-path") {
		t.Error("exported payload leaked the client-supplied path")
	}
}

func TestAdminMiddlewareSkipsUnsampledRequests(t *testing.T) {
	c := newCollector(t, nil)
	e := newTestExporter(t, testOptions(c.srv.URL))
	h := adminChain(e, func(*http.Request) string { return "r" }, func() bool { return false },
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/admin/x", nil))
	closeExporter(t, e)

	if got := len(decodeSpans(t, c)); got != 0 {
		t.Errorf("spans = %d, want 0 for an unsampled request", got)
	}
}

func TestAdminMiddlewarePassesThroughWithoutExporterOrClassifier(t *testing.T) {
	c := newCollector(t, nil)
	e := newTestExporter(t, testOptions(c.srv.URL))
	tests := []struct {
		name     string
		exporter *Exporter
		classify func(*http.Request) string
	}{
		{"nil exporter", nil, func(*http.Request) string { return "r" }},
		{"nil classifier", e, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				w.WriteHeader(http.StatusTeapot)
			})
			h := AdminMiddleware(tt.exporter, tt.classify)(inner)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/x", nil))
			if !called || rec.Code != http.StatusTeapot {
				t.Errorf("called = %v, code = %d, want handler invoked unchanged", called, rec.Code)
			}
		})
	}
	closeExporter(t, e)
	if got := len(decodeSpans(t, c)); got != 0 {
		t.Errorf("spans = %d, want 0", got)
	}
}

func TestSleepCtx(t *testing.T) {
	t.Run("timer elapses", func(t *testing.T) {
		if !sleepCtx(context.Background(), time.Millisecond) {
			t.Error("sleepCtx = false, want true when the timer fires first")
		}
	})
	t.Run("context cancelled first", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if sleepCtx(ctx, time.Hour) {
			t.Error("sleepCtx = true, want false when the context is already done")
		}
	})
}
