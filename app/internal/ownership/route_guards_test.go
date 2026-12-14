package ownership

import (
	"net/http"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// TestRouteGuardsMatchTable runs each table-backed path predicate over every
// route.Sample and holds it to the pattern of the row the path resolves to, so
// a row added, renamed or re-tagged cannot move an owner check unnoticed.
func TestRouteGuardsMatchTable(t *testing.T) {
	pattern := func(method, norm string) string {
		if m, ok := route.Lookup(method, norm); ok {
			return m.Entry().Pattern
		}
		return ""
	}
	post, _ := http.NewRequest(http.MethodPost, "http://h/", nil)
	for _, s := range route.Samples() {
		norm := filter.NormalizePath(s.Path)
		get, p := pattern(http.MethodGet, norm), pattern(http.MethodPost, norm)
		pr := postRouteFor(post, norm)
		checks := []struct {
			name string
			got  bool
			want bool
		}{
			{"isImageBatchExportPath", isImageBatchExportPath(norm), get == "/images/get" || get == "/libpod/images/export"},
			{"isCompatImageBatchExportPath", isCompatImageBatchExportPath(norm), get == "/images/get"},
			{"isNetworkListPath", isNetworkListPath(norm), get == "/networks" || get == "/libpod/networks/json"},
			{"isNodeListPath", isNodeListPath(norm), get == "/nodes"},
			{"isImageListPath", isImageListPath(norm), get == "/images/json" || get == "/libpod/images/json"},
			{"containerCreate", pr.containerCreate(), p == "/containers/create"},
			{"secretCreate", pr.secretCreate(), p == "/secrets/create"},
			{"volumeCreate", pr.volumeCreate(), p == "/volumes/create"},
			{"libpodVolumeCreate", pr.libpodVolumeCreate(), p == "/libpod/volumes/create"},
			{"networkCreate", pr.networkCreate(), p == "/networks/create"},
			{"configCreate", pr.configCreate(), p == "/configs/create"},
			{"serviceCreate", pr.serviceCreate(), p == "/services/create"},
			{"compatBuild", pr.compatBuild(), p == "/build"},
		}
		for _, c := range checks {
			if c.got != c.want {
				t.Errorf("%s(%q) = %v, table rows GET %q POST %q say %v", c.name, norm, c.got, get, p, c.want)
			}
		}
	}
}
