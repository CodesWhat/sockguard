package visibility

import (
	"net/http"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// endsIn reports whether the matched route ends in the literal segment seg.
// It reads the route row's tail, never the request path: a route that ends in
// the name has no tail, so a resource that happens to be named seg is not
// mistaken for the route's literal segment.
func (t visibilityTarget) endsIn(seg string) bool {
	return t.tail == seg
}

// patternListKind resolves normPath as one of the container or image list
// reads, Docker's and Podman's, whose bodies the pattern axes filter. ok is
// false for any other path.
func patternListKind(normPath string) (kind route.Kind, ok bool) {
	m, found := route.Lookup(http.MethodGet, normPath)
	if !found || rows[m.ID].tail != "json" {
		return route.KindNone, false
	}
	c := m.Class()
	if c.Name != route.NameNone || (c.Kind != route.KindContainer && c.Kind != route.KindImage) {
		return route.KindNone, false
	}
	return c.Kind, true
}

// isNodeListPath reports whether normPath is GET /nodes, whose label filter
// key is the swarm node's own.
func isNodeListPath(normPath string) bool {
	m, ok := route.Lookup(http.MethodGet, normPath)
	if !ok {
		return false
	}
	c := m.Class()
	return c.Kind == route.KindNode && c.Name == route.NameNone
}

// isImageSave reports the single-image save routes, which forward the
// reference as submitted rather than the inspected image ID.
func (t visibilityTarget) isImageSave() bool {
	return t.kind == dockerresource.KindImage && t.endsIn("get")
}
