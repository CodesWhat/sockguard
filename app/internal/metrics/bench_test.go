package metrics

import (
	"net/http"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// routeCategoryBenchPaths are the shapes routeLabel sees on a live proxy: a
// version-prefixed list, its unversioned equivalent, a container action, the
// two static endpoints every client polls, a registry-namespaced image path
// (the longest real shape) and a path no row matches.
var routeCategoryBenchPaths = []struct {
	name   string
	method string
	path   string
}{
	{"versioned_container_list", http.MethodGet, "/v1.45/containers/json"},
	{"container_list", http.MethodGet, "/containers/json"},
	{"versioned_container_start", http.MethodPost, "/v1.45/containers/abc123def456/start"},
	{"ping", http.MethodGet, "/_ping"},
	{"events", http.MethodGet, "/events"},
	{"versioned_image_list", http.MethodGet, "/v1.45/images/json"},
	{"namespaced_image_inspect", http.MethodGet, "/v1.45/images/ghcr.io/codeswhat/sockguard:2.1.0/json"},
	{"unknown", http.MethodGet, "/v1.45/nonexistent/thing"},
}

var routeCategorySink string

func BenchmarkRouteCategory(b *testing.B) {
	for _, p := range routeCategoryBenchPaths {
		b.Run(p.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				routeCategorySink = RouteCategory(p.method, p.path)
			}
		})
	}
}

// BenchmarkRouteLabel is the live path: the access log middleware has stamped
// the matched row on the request meta, so labeling is one slice index.
func BenchmarkRouteLabel(b *testing.B) {
	for _, p := range routeCategoryBenchPaths {
		req := &http.Request{Method: p.method}
		meta := &logging.RequestMeta{}
		meta.SetNormPath(p.method, apipath.NormalizePath(p.path))
		b.Run(p.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				routeCategorySink = routeLabel(req, meta)
			}
		})
	}
}

// TestRouteCategoryDoesNotAllocate pins the reason labels are precomputed per
// table row: labeling runs on every request, so a per-call segment slice or a
// concatenated label is per-request garbage.
func TestRouteCategoryDoesNotAllocate(t *testing.T) {
	if raceBuild {
		t.Skip("race instrumentation perturbs allocation counts")
	}
	for _, p := range routeCategoryBenchPaths {
		t.Run(p.name, func(t *testing.T) {
			allocs := testing.AllocsPerRun(1000, func() {
				routeCategorySink = RouteCategory(p.method, p.path)
			})
			if allocs != 0 {
				t.Fatalf("RouteCategory(%q, %q) allocations = %.0f, want 0", p.method, p.path, allocs)
			}
			req := &http.Request{Method: p.method}
			meta := &logging.RequestMeta{}
			meta.SetNormPath(p.method, apipath.NormalizePath(p.path))
			allocs = testing.AllocsPerRun(1000, func() {
				routeCategorySink = routeLabel(req, meta)
			})
			if allocs != 0 {
				t.Fatalf("routeLabel(%q, %q) allocations = %.0f, want 0", p.method, p.path, allocs)
			}
		})
	}
}
