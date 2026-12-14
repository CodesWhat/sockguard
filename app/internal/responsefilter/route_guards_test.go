package responsefilter

import (
	"net/http"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// TestRouteGuardsMatchTable runs each table-backed path predicate over every
// route.Sample and holds it to the pattern of the row the path resolves to, so
// a row added, renamed or re-tagged cannot move a guard unnoticed.
func TestRouteGuardsMatchTable(t *testing.T) {
	for _, s := range route.Samples() {
		norm := apipath.NormalizePath(s.Path)
		var get, post string
		if m, ok := route.Lookup(http.MethodGet, norm); ok {
			get = m.Entry().Pattern
		}
		if m, ok := route.Lookup(http.MethodPost, norm); ok {
			post = m.Entry().Pattern
		}
		rt := pathRoute(norm)
		checks := []struct {
			name string
			got  bool
			want bool
		}{
			{"container list", rt.isList(route.KindContainer, "json"), get == "/containers/json" || get == "/libpod/containers/json"},
			{"network list", rt.isList(route.KindNetwork, "networks"), get == "/networks"},
			{"volume list", rt.isList(route.KindVolume, "volumes"), get == "/volumes"},
			{"swarm unlockkey", rt.isList(route.KindSwarm, "unlockkey"), get == "/swarm/unlockkey"},
			{"info", rt.isList(route.KindNone, "info"), get == "/info" || get == "/libpod/info"},
			{"IsImageListPath", IsImageListPath(norm), get == "/images/json" || get == "/libpod/images/json"},
			{"isImageAttestationsPath", isImageAttestationsPath(norm), get == "/images/{name:.*}/attestations"},
			{"isNetworkCreate", isNetworkCreate(norm), post == "/networks/create"},
		}
		for _, c := range checks {
			if c.got != c.want {
				t.Errorf("%s(%q) = %v, table rows GET %q POST %q say %v", c.name, norm, c.got, get, post, c.want)
			}
		}
	}
}
