package metrics

import (
	"net/http"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// maxRouteLabelBytes bounds a label: the longest template in the table is far
// shorter, so a longer one means client bytes got in.
const maxRouteLabelBytes = 200

// FuzzRouteLabel holds the label for any method and path to the fixed set the
// table defines plus "unknown", to at most 200 bytes, and to text that comes
// from a table pattern and never from the input.
func FuzzRouteLabel(f *testing.F) {
	for _, s := range route.Samples() {
		f.Add(s.Method, s.Path)
	}
	for _, p := range []string{"", "/", "//", "/containers/%00/json", "/libpod/../info", "/v1.45", "/unknown/thing"} {
		f.Add("GET", p)
	}
	allowed := allRouteLabels()
	var patternText strings.Builder
	for _, e := range route.Entries() {
		patternText.WriteString(e.Pattern)
		patternText.WriteByte('\n')
	}
	patterns := patternText.String()
	f.Fuzz(func(t *testing.T, method, path string) {
		got := RouteCategory(method, path)
		if _, ok := allowed[got]; !ok {
			t.Fatalf("RouteCategory(%q, %q) = %q, outside the finite label set", method, path, got)
		}
		if len(got) > maxRouteLabelBytes {
			t.Fatalf("RouteCategory(%q, %q) is %d bytes", method, path, len(got))
		}
		if got != unknownRouteLabel {
			// Every byte run the label holds outside its own slots must be
			// pattern text: a label is a pattern with parameters renamed.
			for _, part := range strings.FieldsFunc(got, func(r rune) bool { return r == '{' || r == '}' }) {
				if part == "id" || part == "name" || part == "destination" {
					continue
				}
				if !strings.Contains(patterns, part) {
					t.Fatalf("RouteCategory(%q, %q) = %q carries %q, which no table pattern has", method, path, got, part)
				}
			}
		}
		if again := RouteCategory(method, path); again != got {
			t.Fatalf("RouteCategory(%q, %q) is not deterministic: %q then %q", method, path, got, again)
		}
		// The stamped-request path agrees with the raw one.
		meta := &logging.RequestMeta{NormPath: apipath.NormalizePath(path)}
		req := &http.Request{Method: method}
		if via := routeLabel(req, meta); via != got {
			t.Fatalf("routeLabel(%q, %q) = %q, RouteCategory = %q", method, path, via, got)
		}
	})
}
