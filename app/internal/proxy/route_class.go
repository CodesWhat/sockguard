package proxy

import (
	"net/http"
	"slices"
	"strings"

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
	// native is true when the normalized path starts with /libpod. It selects
	// Podman's native query decoder whatever row the path resolved to.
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
// Two readings stay as the proxy has always had them, through route.Legacy
// overrides, and the route parity test records each as drift:
//   - a /libpod path that no libpod row owns is looked up again with the prefix
//     cut and read under the Docker row's grammar, so GET
//     /libpod/containers/a/b/logs streams here although Podman 404s it;
//   - a few libpod-only rows (image pull and export, play kube, the pod and
//     system prunes, pod stop and restart) also count without the /libpod
//     prefix;
//   - a Docker exec start row with a nested name is no match, because the
//     hijack layer reads {id} as one segment.
func resolveRoute(method, path string, m route.Match, found bool) routeClass {
	stripped, native := strings.CutPrefix(path, "/libpod")
	rc := routeClass{native: native}
	if !found {
		m, found = route.Lookup(method, path)
	}
	if found && acceptsRoute(m, path) {
		return rc.with(m)
	}
	if native {
		if m, found = route.Lookup(method, stripped); found &&
			route.Legacy(route.ConsumerProxy, m.ID) == route.OverrideLibpodGrammar &&
			acceptsRoute(m, stripped) {
			return rc.with(m)
		}
	}
	if !native && !found && unprefixedLibpodCandidate(path) {
		if m, found = route.Lookup(method, "/libpod"+path); found &&
			route.Legacy(route.ConsumerProxy, m.ID) == route.OverrideUnprefixedLibpod {
			return rc.with(m)
		}
	}
	return rc
}

// unprefixedLibpodRoots holds the first path segment of every libpod row that
// carries route.OverrideUnprefixedLibpod ("/images", "/play", "/pods",
// "/system"), cut of its /libpod prefix.
var unprefixedLibpodRoots = func() []string {
	var roots []string
	for i, e := range route.Entries() {
		if route.Legacy(route.ConsumerProxy, route.ID(i)) != route.OverrideUnprefixedLibpod {
			continue
		}
		rest := strings.TrimPrefix(e.Pattern, "/libpod")
		if j := strings.IndexByte(rest[1:], '/'); j >= 0 {
			rest = rest[:j+1]
		}
		if !slices.Contains(roots, rest) {
			roots = append(roots, rest)
		}
	}
	return roots
}()

// unprefixedLibpodCandidate reports whether path starts the way one of the
// rows with route.OverrideUnprefixedLibpod does, so the second lookup (which
// builds a string) runs only for them.
func unprefixedLibpodCandidate(path string) bool {
	if len(path) < 2 || path[0] != '/' {
		return false
	}
	i := strings.IndexByte(path[1:], '/')
	if i < 0 {
		return false
	}
	return slices.Contains(unprefixedLibpodRoots, path[:i+1])
}

func acceptsRoute(m route.Match, path string) bool {
	if route.Legacy(route.ConsumerProxy, m.ID) == route.OverrideSingleSegment {
		return !strings.Contains(m.Name(path), "/")
	}
	return true
}

func (rc routeClass) with(m route.Match) routeClass {
	c := m.Class()
	rc.ok = true
	rc.id = m.ID
	rc.stream = c.Stream
	rc.kind = c.Kind
	rc.name = c.Name
	rc.flavor = c.Flavor
	return rc
}

// alwaysStreams reports whether the route alone requires the streaming or
// upgrade path, whatever the query or engine flavor.
func (rc routeClass) alwaysStreams() bool {
	return rc.ok && (rc.stream == route.StreamAlways || rc.stream == route.StreamUpgrade)
}
