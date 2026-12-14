package visibility

import (
	"net/http"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// TestRouteGuardsMatchTable runs each table-backed path predicate over every
// route.Sample and holds it to the pattern of the GET row the path resolves
// to, so a row added, renamed or re-tagged cannot move a guard unnoticed.
func TestRouteGuardsMatchTable(t *testing.T) {
	for _, s := range route.Samples() {
		norm := apipath.NormalizePath(s.Path)
		get := ""
		if m, ok := route.Lookup(http.MethodGet, norm); ok {
			get = m.Entry().Pattern
		}
		kind, listOK := patternListKind(norm)
		wantList := get == "/containers/json" || get == "/libpod/containers/json" ||
			get == "/images/json" || get == "/libpod/images/json"
		if listOK != wantList {
			t.Errorf("patternListKind(%q) ok = %v, table row %q says %v", norm, listOK, get, wantList)
		}
		if listOK && (kind == route.KindContainer) != (get == "/containers/json" || get == "/libpod/containers/json") {
			t.Errorf("patternListKind(%q) kind = %v for table row %q", norm, kind, get)
		}
		if got, want := isNodeListPath(norm), get == "/nodes"; got != want {
			t.Errorf("isNodeListPath(%q) = %v, table row %q says %v", norm, got, get, want)
		}
		if tg := readTarget(norm); tg.ok && tg.kind == dockerresource.KindImage {
			want := get == "/images/{name:.*}/get" || get == "/libpod/images/{name:.*}/get"
			if got := tg.isImageSave(); got != want {
				t.Errorf("isImageSave(%q) = %v, table row %q says %v", norm, got, get, want)
			}
		}
	}
}

// TestEndsInReadsTheLastPathSegment pins the two spellings a route can end in:
// its literal tail, or the name when the row ends in the name. A libpod network
// named "exists" is GET /libpod/networks/{name}, and its path has always read
// as the exists probe, so it skips the inspect filter.
func TestEndsInReadsTheLastPathSegment(t *testing.T) {
	for _, tc := range []struct {
		path string
		seg  string
		want bool
	}{
		{"/libpod/networks/net/exists", "exists", true},
		{"/libpod/networks/exists", "exists", true},
		{"/libpod/networks/net/json", "exists", false},
		{"/libpod/networks/net", "exists", false},
		{"/libpod/containers/c/attach", "attach", true},
		{"/images/a/b/get", "get", true},
		{"/images/a/b/json", "get", false},
	} {
		tg := pathTarget(tc.path)
		if !tg.ok {
			t.Fatalf("pathTarget(%q) named nothing", tc.path)
		}
		if got := tg.endsIn(tc.seg); got != tc.want {
			t.Errorf("pathTarget(%q).endsIn(%q) = %v, want %v", tc.path, tc.seg, got, tc.want)
		}
	}
}
