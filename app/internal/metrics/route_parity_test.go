package metrics

import (
	"regexp"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"github.com/codeswhat/sockguard/v3/app/internal/route/routetest"
)

var routeParam = regexp.MustCompile(`\{[^{}]+\}`)

// wantCategory is the metrics label the route table implies for a matched
// route: the template with its first parameter written as the family's id slot
// ({id}, or {name} for plugins). The label is what RouteCategory documents:
// low cardinality, one label per route.
func wantCategory(e route.Entry) string {
	slot := "{id}"
	if e.Kind == route.KindPlugin {
		slot = "{name}"
	}
	first := true
	return routeParam.ReplaceAllStringFunc(e.Pattern, func(string) string {
		if first {
			first = false
			return slot
		}
		return "{destination}"
	})
}

// TestRouteParity runs RouteCategory over every route.Sample, on the
// normalized path the middleware hands it, and holds the label to the one the
// route table implies. Only paths the table owns are compared: the label for
// a path that is no route is not a table question.
func TestRouteParity(t *testing.T) {
	found := routetest.Found{}
	for _, s := range route.Samples() {
		norm := apipath.NormalizePath(s.Path)
		m, ok := route.Lookup(s.Method, norm)
		if !ok {
			continue
		}
		want := wantCategory(m.Entry())
		if got := RouteCategory(norm); got != want {
			found.Add(s, "category", norm+": got "+got+", want "+want)
		}
	}
	routetest.Compare(t, found, knownDrift)
}

// metricsFamilies are the first segments RouteCategory has a family for.
var metricsFamilies = map[string]bool{
	"_ping": true, "version": true, "events": true, "info": true, "build": true, "system": true,
	"containers": true, "exec": true, "images": true, "volumes": true, "networks": true,
	"secrets": true, "configs": true, "services": true, "swarm": true, "nodes": true, "plugins": true,
}

func firstSegment(pattern string) string {
	rest := strings.TrimPrefix(pattern, "/")
	seg, _, _ := strings.Cut(rest, "/")
	return seg
}

// knownDrift is every current disagreement between RouteCategory and the route
// table, each with why it exists. Three classes are generated from the table
// (a whole family RouteCategory does not have); the rest are listed by row.
var knownDrift = func() routetest.Drift {
	const facet = "category"
	libpod := routetest.Rows(facet,
		"metrics has no libpod families, so every /libpod route reads unknown",
		func(e route.Entry) bool { return e.Flavor == route.FlavorLibpod })
	noFamily := routetest.Rows(facet,
		"RouteCategory has no family for this path and labels it unknown, which keeps the label set small; the table lists it as a route",
		func(e route.Entry) bool {
			return e.Flavor != route.FlavorLibpod && !metricsFamilies[firstSegment(e.Pattern)]
		})

	const slashName = "a name with a slash reads as an action: routeWithID takes the last segment as the action, so /volumes/a/b is /volumes/{id}/{action}"
	const staticTail = "staticTail ignores the method, so a resource named like a collection action (/configs/create) reads as that action"
	const pluginName = "pluginRoute does not join a multi-segment plugin name, so /plugins/a/b/disable reads /plugins/{name}/{action}"
	const noAction = "the family's action list lacks this suffix, so it reads {action}"
	listed := routetest.Drift{}
	for _, row := range []string{
		"DELETE /containers/{name:.*}", "DELETE /images/{name:.*}", "DELETE /networks/{id:.*}",
		"DELETE /volumes/{name:.*}", "GET /networks/{id:.+}", "GET /volumes/{name:.*}", "PUT /volumes/{name:.*}",
		"DELETE /plugins/{name:.*}",
	} {
		listed[row+" | "+facet] = slashName
	}
	for _, row := range []string{
		"DELETE /configs/{id}", "GET /configs/{id}", "DELETE /secrets/{id}", "GET /secrets/{id}",
		"DELETE /services/{id}", "GET /services/{id}",
	} {
		listed[row+" | "+facet] = staticTail
	}
	for _, row := range []string{
		"GET /plugins/{name:.*}/json", "POST /plugins/{name:.*}/disable", "POST /plugins/{name:.*}/enable",
		"POST /plugins/{name:.*}/push", "POST /plugins/{name:.*}/set", "POST /plugins/{name:.*}/upgrade",
	} {
		listed[row+" | "+facet] = pluginName
	}
	for _, row := range []string{
		"GET /containers/{name:.*}/attach/ws", "GET /images/{name:.*}/attestations", "POST /swarm/unlock",
	} {
		listed[row+" | "+facet] = noAction
	}
	listed["POST /build/prune | "+facet] = "the build case returns /build for every path under it, so /build/prune is not distinguished"
	return routetest.Merge(libpod, noFamily, listed)
}()
