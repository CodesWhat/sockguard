package approvals

import (
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"github.com/codeswhat/sockguard/v3/app/internal/route/routetest"
)

// wantRouteKind is the renderer the route table implies. The container create
// flags read Docker's create body, so libpod's own create (a different body)
// has none; exec create has one body shape in both families.
func wantRouteKind(e route.Entry) string {
	switch {
	case e.Hook == route.HookContainerCreate:
		return containerCreateRoute
	case e.Hook == route.HookLibpodContainerCreate:
		return libpodContainerCreateRoute
	case e.Hook == route.HookExec && e.Effect == route.EffectCreate:
		return execCreateRoute
	}
	return ""
}

// TestRouteParity runs routeKind over every POST route.Sample, on the
// normalized path the hold hands it, and holds the renderer it picks to the
// route table's.
func TestRouteParity(t *testing.T) {
	found := routetest.Found{}
	for _, s := range route.Samples() {
		if s.Method != "POST" {
			continue
		}
		norm := apipath.NormalizePath(s.Path)
		want := ""
		if m, ok := route.Lookup(s.Method, norm); ok {
			want = wantRouteKind(m.Entry())
		}
		if got := routeKind(norm); got != want {
			found.Add(s, "route-kind", norm+": got "+quote(got)+", want "+quote(want))
		}
	}
	routetest.Compare(t, found, knownDrift)
}

func quote(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// knownDrift is every current disagreement between routeKind and the route
// table, each with why it exists.
var knownDrift = routetest.Drift{}
