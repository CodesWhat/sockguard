package filter

import (
	"net/http"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// TestRouteGuardsMatchTable runs each table-backed path predicate over every
// route.Sample and holds it to the pattern of the POST row the path resolves
// to, so a row added, renamed or re-tagged cannot move a guard unnoticed.
func TestRouteGuardsMatchTable(t *testing.T) {
	for _, s := range route.Samples() {
		norm := NormalizePath(s.Path)
		pattern := ""
		if m, ok := route.Lookup(http.MethodPost, norm); ok {
			pattern = m.Entry().Pattern
		}
		checks := []struct {
			name string
			got  bool
			want bool
		}{
			{"IsBuildkitTunnelPath", IsBuildkitTunnelPath(norm), pattern == "/session" || pattern == "/grpc"},
			{"isNetworkCreatePath", isNetworkCreatePath(norm), pattern == "/networks/create"},
			{"isNetworkActionPath connect", isNetworkActionPath(norm, "connect"), pattern == "/networks/{id:.*}/connect"},
			{"isNetworkActionPath disconnect", isNetworkActionPath(norm, "disconnect"), pattern == "/networks/{id:.*}/disconnect"},
			{"isServiceCreatePath", isServiceCreatePath(norm), pattern == "/services/create"},
			{"isServiceWritePath", isServiceWritePath(norm), pattern == "/services/create" || pattern == "/services/{id}/update"},
			{"isCompatBuildPath", isCompatBuildPath(norm), pattern == "/build"},
			{"IsPodmanVolumePrunePath", IsPodmanVolumePrunePath(norm), pattern == "/volumes/prune" || pattern == "/libpod/volumes/prune"},
		}
		for _, c := range checks {
			if c.got != c.want {
				t.Errorf("%s(%q) = %v, table row %q says %v", c.name, norm, c.got, pattern, c.want)
			}
		}
		id, ok := serviceUpdateIdentifier(norm)
		if wantOK := pattern == "/services/{id}/update"; ok != wantOK {
			t.Errorf("serviceUpdateIdentifier(%q) ok = %v, table row %q says %v", norm, ok, pattern, wantOK)
		} else if ok && id == "" {
			t.Errorf("serviceUpdateIdentifier(%q) returned an empty id", norm)
		}
	}
}
