package metrics

import (
	"regexp"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// maxRouteLabels is the ceiling on distinct route label values, the unknown
// fallback included. Every series carries the label, so the ceiling bounds the
// route dimension of each metric. The table has one row per method and path
// template and rows share labels, so the label set is smaller than the table;
// the ceiling sits about a third above today's 293 labels (312 rows) so new rows
// fit, and a bump is a deliberate edit that shows up in review. 400 label
// values times the method, profile and status dimensions stays far inside
// what a Prometheus server handles.
const maxRouteLabels = 400

// routeLabelShape is what a label may look like: a path of literal segments
// and {id}, {name} or {destination} slots. No constraint suffix, no wildcard,
// no query, nothing a client could have typed.
var routeLabelShape = regexp.MustCompile(`^(unknown|/|(/([A-Za-z0-9._-]+|\{(id|name|destination)\}))+/?)$`)

// allRouteLabels is every label routeLabel can return: one per table row, plus
// the unknown fallback.
func allRouteLabels() map[string]struct{} {
	set := map[string]struct{}{unknownRouteLabel: {}}
	for _, e := range route.Entries() {
		set[routeTemplateLabel(e)] = struct{}{}
	}
	return set
}

// TestRouteLabelSetIsFixedAndBounded enumerates every table row and holds the
// whole label set to a fixed, finite, client-independent shape under a limit.
func TestRouteLabelSetIsFixedAndBounded(t *testing.T) {
	entries := route.Entries()
	if len(routeLabels) != len(entries) {
		t.Fatalf("routeLabels has %d entries, table has %d rows", len(routeLabels), len(entries))
	}
	set := allRouteLabels()
	t.Logf("%d rows, %d distinct labels (limit %d)", len(entries), len(set), maxRouteLabels)
	if len(set) > maxRouteLabels {
		t.Fatalf("%d distinct route labels, limit %d", len(set), maxRouteLabels)
	}
	if len(set) > len(entries)+1 {
		t.Fatalf("%d distinct route labels from %d rows: more than one per row plus unknown", len(set), len(entries))
	}
	for label := range set {
		if !routeLabelShape.MatchString(label) {
			t.Errorf("route label %q is not a plain template", label)
		}
	}
	for i, e := range entries {
		if routeLabels[i] != routeTemplateLabel(e) {
			t.Errorf("row %d %s %s: label %q, want %q", i, e.Method, e.Pattern, routeLabels[i], routeTemplateLabel(e))
		}
		if routeLabels[i] == unknownRouteLabel {
			t.Errorf("row %d %s %s labeled unknown", i, e.Method, e.Pattern)
		}
	}
}

// TestRouteLabelFollowsTheMatchedRow runs every sample through the same lookup
// the middleware does and checks the label is the matched row's label, that it
// is in the fixed set, and that an unmatched sample reads unknown.
func TestRouteLabelFollowsTheMatchedRow(t *testing.T) {
	set := allRouteLabels()
	for _, s := range route.Samples() {
		norm := apipath.NormalizePath(s.Path)
		got := RouteCategory(s.Method, s.Path)
		if _, ok := set[got]; !ok {
			t.Errorf("%s %s: label %q outside the fixed set", s.Method, s.Path, got)
		}
		m, ok := route.Lookup(s.Method, norm)
		want := unknownRouteLabel
		if ok {
			want = routeTemplateLabel(m.Entry())
		}
		if got != want {
			t.Errorf("%s %s: label %q, want %q", s.Method, s.Path, got, want)
		}
	}
}

func TestRouteTemplateLabel(t *testing.T) {
	tests := []struct {
		entry route.Entry
		want  string
	}{
		{route.Entry{Pattern: "/_ping"}, "/_ping"},
		{route.Entry{Pattern: "/containers/{name:.*}/logs", Kind: route.KindContainer}, "/containers/{id}/logs"},
		{route.Entry{Pattern: "/networks/{id:.+}", Kind: route.KindNetwork}, "/networks/{id}"},
		{route.Entry{Pattern: "/plugins/{name:.*}", Kind: route.KindPlugin}, "/plugins/{name}"},
		{route.Entry{Pattern: "/libpod/manifests/{name:.*}/registry/{destination:.*}", Kind: route.KindManifest}, "/libpod/manifests/{id}/registry/{destination}"},
		{route.Entry{Pattern: "/debug/pprof/"}, "/debug/pprof/"},
	}
	for _, tt := range tests {
		if got := routeTemplateLabel(tt.entry); got != tt.want {
			t.Errorf("routeTemplateLabel(%q) = %q, want %q", tt.entry.Pattern, got, tt.want)
		}
	}
}
