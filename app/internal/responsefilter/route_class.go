package responsefilter

import (
	"net/http"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// route_class.go reads the route table for the inspect and history routes the
// filter redacts. A route is one table row, named by the kind of resource it
// acts on and the literal tail of its pattern: "json" for
// /containers/{name:.*}/json, "history" for /images/{name:.*}/history, and ""
// for a route that ends in the name itself (/volumes/{name:.*}, /services/{id}).
//
// Every one of these routes is a GET row, and the filter has always read them
// without looking at the request method: a write whose path spells another
// route's inspect (DELETE /containers/x/json) is redacted as that inspect. The
// parity test records that as drift. So the lookup asks as GET whatever the
// method was, and only a GET request can reuse the row the filter middleware
// stamped on the request metadata.

// responseRoute is the GET row a response's request path resolves to.
type responseRoute struct {
	// ok is false when no row matches, when the row names no resource, or when
	// the row is one the filter reads as a single segment and the path's name
	// is not.
	ok   bool
	kind route.Kind
	// tail is the literal last segment of the row's pattern, or "" when the
	// pattern ends in the name.
	tail string
	// list is true for a row that names no single resource: a collection read
	// such as /containers/json, /networks or /info. ok stays false for it, so
	// is never reads a list as an inspect.
	list bool
}

// tails holds route.Entry.Tail for every row, indexed by route.ID, so a request
// never walks a pattern.
var tails = func() []string {
	entries := route.Entries()
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Tail()
	}
	return out
}()

// requestRoute resolves the route of the request a response answers. It reads
// the row the filter middleware stamped on the request metadata when the
// request is a GET for the same normalized path, and looks the path up
// otherwise.
func requestRoute(req *http.Request, normPath string) responseRoute {
	if req.Method == http.MethodGet {
		if meta := logging.Meta(req.Context()); meta != nil && meta.RouteFound && meta.NormPath == normPath {
			return classify(meta.Route, normPath)
		}
	}
	return pathRoute(normPath)
}

// pathRoute resolves a normalized path with no request.
func pathRoute(normPath string) responseRoute {
	m, ok := route.Lookup(http.MethodGet, normPath)
	if !ok {
		return responseRoute{}
	}
	return classify(m, normPath)
}

func classify(m route.Match, normPath string) responseRoute {
	// Moby registers volume names greedy, and the filter takes one segment, so
	// a volume named a/b is left unredacted (design drift item 1).
	if route.Legacy(route.ConsumerResponseFilter, m.ID) == route.OverrideSingleSegment &&
		strings.Contains(m.Name(normPath), "/") {
		return responseRoute{}
	}
	c := m.Class()
	// A list or an action with no name is not an inspect.
	if c.Name == route.NameNone {
		return responseRoute{kind: c.Kind, tail: tails[m.ID], list: true}
	}
	return responseRoute{ok: true, kind: c.Kind, tail: tails[m.ID]}
}

// is reports whether the route acts on kind and ends in tail.
func (rt responseRoute) is(kind route.Kind, tail string) bool {
	return rt.ok && rt.kind == kind && rt.tail == tail
}

// isList reports whether the route is a read that names no single resource,
// acts on kind and ends in tail.
func (rt responseRoute) isList(kind route.Kind, tail string) bool {
	return rt.list && rt.kind == kind && rt.tail == tail
}

// isNetworkCreate reports whether normPath is POST /networks/create, the
// compat route that answers with the new network's ID.
func isNetworkCreate(normPath string) bool {
	m, ok := route.Lookup(http.MethodPost, normPath)
	if !ok {
		return false
	}
	c := m.Class()
	return c.Hook == route.HookNetwork && c.Flavor == route.FlavorCompat && tails[m.ID] == "create"
}

// inspectRoute names a route by the kind it acts on and its literal tail, for a
// table entry that matches an inspect route.
type inspectRoute struct {
	kind route.Kind
	tail string
}
