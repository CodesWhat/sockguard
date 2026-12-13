package apipath

import (
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"github.com/codeswhat/sockguard/v3/app/internal/route/routetest"
)

// TestRouteParity runs apipath's predicates over every route.Sample and holds
// them to the route table. A disagreement not in knownDrift fails; so does a
// knownDrift entry that no longer disagrees.
func TestRouteParity(t *testing.T) {
	found := routetest.Found{}
	for _, s := range route.Samples() {
		norm := NormalizePath(s.Path)
		m, matched := route.Lookup(s.Method, norm)
		var e route.Entry
		if matched {
			e = m.Entry()
		}

		// Namespace: only meaningful once the table has claimed the path.
		if matched && IsLibpodPath(norm) != (e.Flavor == route.FlavorLibpod) {
			found.Add(s, "libpod-namespace", norm)
		}

		// Hijack candidates are the table's Upgrade streams.
		wantHijack := matched && e.Stream == route.StreamUpgrade && e.Method == "POST"
		if got := IsHijackCandidatePath(s.Method, norm); got != wantHijack {
			found.Add(s, "hijack", detail(norm, got, wantHijack))
		}

		if s.Method == "POST" {
			// The method-less predicates are compared on POST samples against
			// the POST route.
			post := matched && e.Method == "POST"
			isPattern := func(p string) bool { return post && e.Pattern == p }
			checks := []struct {
				facet string
				got   bool
				want  bool
			}{
				{"container-attach", IsContainerAttachPath(norm), isPattern("/containers/{name:.*}/attach")},
				{"exec-start", IsExecStartPath(norm), isPattern("/exec/{name:.*}/start")},
				{"libpod-container-attach", IsLibpodContainerAttachPath(norm), isPattern("/libpod/containers/{name}/attach")},
				{"libpod-exec-start", IsLibpodExecStartPath(norm), isPattern("/libpod/exec/{id}/start")},
				{"node-update", IsNodeUpdatePath(norm), isPattern("/nodes/{id}/update")},
			}
			for _, c := range checks {
				if c.got != c.want {
					found.Add(s, c.facet, detail(norm, c.got, c.want))
				}
			}
		}

		// The Docker container route parser, on the container routes the table
		// owns.
		if matched && e.Kind == route.KindContainer && e.Flavor != route.FlavorLibpod && strings.HasPrefix(e.Pattern, "/containers/{") {
			name, action, ok := DockerContainerRoute(s.Method, norm)
			wantAction := ""
			if _, tail, found := strings.Cut(e.Pattern, "}/"); found {
				wantAction = tail
			}
			if !ok || name != m.Name(norm) || action != wantAction {
				found.Add(s, "container-route", norm+": got ("+name+", "+action+", "+boolStr(ok)+"), want ("+m.Name(norm)+", "+wantAction+", true)")
			}
		}
	}
	routetest.Compare(t, found, knownDrift)
}

func detail(path string, got, want bool) string {
	return path + ": got " + boolStr(got) + ", want " + boolStr(want)
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// knownDrift is every current disagreement between apipath and the route
// table, each with why it exists.
//
// The one disagreement is exec start. moby registers
// POST /exec/{name:.*}/start (api/server/router/container/container.go), so an
// exec ID with a slash in it routes to the handler. IsExecStartPath cuts one
// segment and refuses it, which also means a hijack on that path is not
// recognized here. Exec IDs are hex, so no real client sends one; slice 12d
// settles the grammar after checking the daemon.
var knownDrift = routetest.Drift{
	"POST /exec/{name:.*}/start | exec-start": "IsExecStartPath takes exactly one segment after /exec/; moby registers {name:.*}",
	"POST /exec/{name:.*}/start | hijack":     "IsHijackCandidatePath inherits IsExecStartPath's single-segment reading",
}
