package proxy

import (
	"net/http"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// routeClass is the route table row a request resolves to, as proxy's
// timeout, stream and hijack classifiers read it. The filter middleware stamps
// the row on the request metadata once; a request without a stamp is looked up
// from its normalized path.
type routeClass struct {
	// ok is false when the request matches no row the proxy classifies.
	ok     bool
	id     route.ID
	stream route.Stream
	kind   route.Kind
	name   route.NameRule
	flavor route.Flavor
	// native is true for a libpod row, or a Docker row read under the libpod
	// grammar. It selects Podman's native query decoder.
	native bool
}

// routeForRequest resolves r's route. Like requestNormalizedPath it prefers the
// path the filter middleware stored on the request metadata, and falls back to
// normalizing the URL when there is none.
func routeForRequest(w http.ResponseWriter, r *http.Request) routeClass {
	if meta := logging.MetaForRequest(w, r); meta != nil && meta.NormPath != "" {
		return resolveRoute(r.Method, meta.NormPath, meta.Route, meta.RouteFound)
	}
	return resolveRoute(r.Method, filter.NormalizePath(r.URL.Path), route.Match{}, false)
}

// routeForPath resolves a method and normalized path with no request.
func routeForPath(method, path string) routeClass {
	return resolveRoute(method, path, route.Match{}, false)
}

// resolveRoute looks path up in the route table unless the caller already did
// (found is true and m is that lookup's result).
//
// One reading stays as the proxy has always had it, through a route.Legacy
// override: a /libpod path that no libpod row owns is looked up again with the
// prefix cut and read under the Docker row's grammar (route.OverrideLibpodGrammar),
// so GET /libpod/containers/a/b/logs streams. Podman matches the escaped path,
// where a%2Fb is one name, and the normalized path here has it split. The route
// parity test records it as drift.
func resolveRoute(method, path string, m route.Match, found bool) routeClass {
	if !found {
		m, found = route.Lookup(method, path)
	}
	if found {
		return routeClass{}.with(m)
	}
	if route.IsLibpodPath(path) {
		stripped := path[len(route.LibpodRoot):]
		if m, found = route.Lookup(method, stripped); found &&
			route.Legacy(route.ConsumerProxy, m.ID) == route.OverrideLibpodGrammar {
			rc := routeClass{}.with(m)
			rc.native = true
			return rc
		}
	}
	return routeClass{}
}

func (rc routeClass) with(m route.Match) routeClass {
	c := m.Class()
	rc.ok = true
	rc.id = m.ID
	rc.stream = c.Stream
	rc.kind = c.Kind
	rc.name = c.Name
	rc.flavor = c.Flavor
	rc.native = c.Flavor == route.FlavorLibpod
	return rc
}

// alwaysStreams reports whether the route alone requires the streaming or
// upgrade path, whatever the query or engine flavor.
func (rc routeClass) alwaysStreams() bool {
	return rc.ok && (rc.stream == route.StreamAlways || rc.stream == route.StreamUpgrade)
}
