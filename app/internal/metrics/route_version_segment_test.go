package metrics

import "testing"

// Two mutants in this file's subject stay alive on purpose, both verified by
// hand-applying the mutation and re-running this package:
//
//   - metrics.go appendRouteSegments, `i >= 0` on the IndexByte result: `rest`
//     is taken after every leading slash has been skipped, so IndexByte can
//     never return 0 and `> 0` is the same predicate.
//   - metrics.go ObserveConfigReload, `ts < 0` on time.Now().UnixNano():
//     `<= 0` differs only for a clock reading of exactly the Unix epoch. The
//     guard is there for the 2262 int64 overflow, and killing it would need a
//     clock seam this package does not have.

// TestRouteCategoryHonorsVersionSegmentClassBoundaries walks the same
// boundaries through the exported entry point, so a version prefix that stops
// being recognized shows up as a route label regression and not only as a
// helper-level difference.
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
			if got := RouteCategory(tt.path); got != tt.want {
				t.Fatalf("RouteCategory(%q) = %q, want %q", tt.path, got, tt.want)
			}
		})
	}
}

// TestAppendRouteSegmentsToleratesDegenerateSlashPaths calls the splitter
// directly with the inputs RouteCategory filters out before it ever gets
// there. The trailing-slash trim runs before the start/end sanity check, so
// an empty or all-slash path is what proves the loop's lower bound holds.
func TestAppendRouteSegmentsToleratesDegenerateSlashPaths(t *testing.T) {
	tests := []struct {
		name string
		path string
		want []string
	}{
		{name: "empty", path: "", want: nil},
		{name: "root", path: "/", want: nil},
		{name: "double slash", path: "//", want: nil},
		{name: "only slashes", path: "/////", want: nil},
		{name: "trailing slash trimmed", path: "/containers/json/", want: []string{"containers", "json"}},
		{name: "interior empty segment kept", path: "/containers//json", want: []string{"containers", "", "json"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := appendRouteSegments(nil, tt.path)
			if len(got) != len(tt.want) {
				t.Fatalf("appendRouteSegments(nil, %q) = %q, want %q", tt.path, got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("appendRouteSegments(nil, %q) = %q, want %q", tt.path, got, tt.want)
				}
			}
		})
	}
}
