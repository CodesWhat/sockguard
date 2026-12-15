package metrics

import (
	"net/http"
	"testing"
)

// One mutant in this package stays alive on purpose, verified by hand-applying
// the mutation and re-running the package: metrics.go ObserveConfigReload,
// `ts < 0` on time.Now().UnixNano(). `<= 0` differs only for a clock reading
// of exactly the Unix epoch. The guard is there for the 2262 int64 overflow,
// and killing it would need a clock seam this package does not have.

// TestRouteCategoryHonorsVersionSegmentClassBoundaries walks the version
// segment boundaries through the exported entry point, so a version prefix
// that stops being recognized shows up as a route label regression.
func TestRouteCategoryHonorsVersionSegmentClassBoundaries(t *testing.T) {
	tests := []struct {
		name string
		path string
		want string
	}{
		{name: "v0 prefix", path: "/v0/containers/json", want: "/containers/json"},
		{name: "v19 prefix", path: "/v19/containers/json", want: "/containers/json"},
		{name: "v1a prefix", path: "/v1a/containers/json", want: "/containers/json"},
		{name: "v1z prefix", path: "/v1z/containers/json", want: "/containers/json"},
		{name: "v1A prefix", path: "/v1A/containers/json", want: "/containers/json"},
		{name: "v1Z prefix", path: "/v1Z/containers/json", want: "/containers/json"},
		{name: "podman dev prefix", path: "/v5.8.1-dev/containers/json", want: "/containers/json"},
		{name: "underscore is not a version prefix", path: "/v1_/containers/json", want: "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := RouteCategory(http.MethodGet, tt.path); got != tt.want {
				t.Fatalf("RouteCategory(GET, %q) = %q, want %q", tt.path, got, tt.want)
			}
		})
	}
}
