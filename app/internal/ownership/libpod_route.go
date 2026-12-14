package ownership

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// libpod_route.go resolves which resource a Podman-native /libpod request
// names from the route table, the counterpart of docker_route.go.
//
// Podman registers its per-resource names as one segment, so the name is the
// first segment after the family prefix. The one greedy container route
// (healthcheck) keeps that reading through route.OverrideSingleSegment. A
// request the table has no row for still names a resource, checked fail
// closed, see unroutedLibpodResource.
//
// The image SCP route is read from the escaped view of the path, because
// Podman's router matches the escaped path while ownership reads the decoded
// one everywhere else. Both views stay separate: normPath names every other
// resource, routePath decides whether the request is an SCP.

// scpSource says what an image SCP request names as its source.
type scpSource uint8

const (
	// scpNone: the request is not an image SCP.
	scpNone scpSource = iota
	// scpLocal: the source is an image in this daemon's store.
	scpLocal
	// scpRemote: the source is an image in another daemon's store, which a
	// local inspect cannot classify.
	scpRemote
	// scpMalformed: the source names no local image to ask about.
	scpMalformed
)

// libpodTarget is the resource a /libpod request names.
type libpodTarget struct {
	kind route.Kind
	id   string
	// scp is set only for an image SCP, whose id is the local source image
	// when scp is scpLocal.
	scp scpSource
}

// libpodResource returns the resource a /libpod request names. normPath is the
// decoded view, routePath the escaped one (the same string unless the request
// is an image SCP). ok is false when the request names no resource this owner
// check scopes: a collection route, a create, a prune, a request outside
// /libpod.
func libpodResource(method, normPath, routePath string) (libpodTarget, bool) {
	m, found := route.Lookup(method, normPath)
	return libpodResourceAt(m, found, method, normPath, routePath)
}

// libpodResourceAt is libpodResource for a caller that already looked the row
// for normPath up. found is false when the table has no row for the method and
// normPath.
func libpodResourceAt(m route.Match, found bool, method, normPath, routePath string) (libpodTarget, bool) {
	if !strings.HasPrefix(normPath, libpodPrefix) {
		return libpodTarget{}, false
	}
	if method == http.MethodPost {
		rm, rfound := m, found
		if routePath != normPath {
			rm, rfound = route.Lookup(method, routePath)
		}
		if t, ok := libpodSCPTarget(rm, rfound, routePath); ok {
			return t, true
		}
	}
	// The decoded view can land on the SCP row while the escaped view is not
	// an SCP (a percent-encoded slash splits "scp" from its name there), so
	// Podman routes no SCP and ownership reads the path as an image named by
	// the whole remainder.
	if !found || isSCPRow(m.Entry()) {
		return unroutedLibpodResource(method, normPath)
	}
	c := m.Class()
	if c.Flavor != route.FlavorLibpod {
		return libpodTarget{}, false
	}
	switch c.Kind {
	case route.KindContainer, route.KindExec, route.KindPod, route.KindNetwork, route.KindVolume,
		route.KindImage, route.KindSecret:
	default:
		return libpodTarget{}, false
	}
	if c.Name != route.NameSegment && c.Name != route.NameGreedy {
		return libpodTarget{}, false
	}
	name := m.Name(normPath)
	if route.Legacy(route.ConsumerOwnership, m.ID) == route.OverrideSingleSegment {
		name, _, _ = strings.Cut(name, "/")
	}
	if name == "" {
		return libpodTarget{}, false
	}
	return libpodTarget{kind: c.Kind, id: name, scp: scpNone}, true
}

// libpodIdentifierOf is the identifier of a /libpod request when it names a
// resource of kind. A remote or malformed image SCP source names no local
// image, so it has no identifier.
func libpodIdentifierOf(kind route.Kind, method, normPath string) (string, bool) {
	t, ok := libpodResource(method, normPath, normPath)
	if !ok || t.kind != kind || t.scp == scpRemote || t.scp == scpMalformed {
		return "", false
	}
	return t.id, true
}

// libpodSCPTarget reads an image SCP from the row routePath resolves to. The
// SCP row is the one escaped route whose name is the whole remainder: push,
// tag and untag are escaped too, but they carry a literal tail, and Podman
// registers them first, so POST /libpod/images/scp/app/push is a push of the
// image "scp/app" and resolves to the push row instead.
//
// The bare route /libpod/images/scp/, whose source is empty, has no row
// because the table's greedy name is non-empty, while Podman's {name:.*}
// matches the empty string and dispatches it to the SCP handler. It is an SCP
// with no source to ask about.
func libpodSCPTarget(rm route.Match, rfound bool, routePath string) (libpodTarget, bool) {
	var source string
	switch {
	case rfound && isSCPRow(rm.Entry()):
		source = rm.Name(routePath)
	case routePath == libpodPrefix+"images/scp/":
	default:
		return libpodTarget{}, false
	}
	// The route is known to be SCP, so its variable is unescaped exactly once,
	// matching handlers/utils.GetName. This keeps an encoded slash inside the
	// source instead of mistaking it for an action-route separator.
	if decoded, err := url.PathUnescape(source); err == nil {
		source = decoded
	}
	switch {
	case strings.Contains(source, "@localhost::"):
		// ParseImageSCPArg's v5.8.1 semantics: user@localhost::image names a
		// local image, and any other source containing "::" is remote.
		source = strings.Split(source, "::")[1]
	case strings.Contains(source, "::"):
		return libpodTarget{kind: route.KindImage, scp: scpRemote}, true
	}
	if source == "" {
		return libpodTarget{kind: route.KindImage, scp: scpMalformed}, true
	}
	return libpodTarget{kind: route.KindImage, id: source, scp: scpLocal}, true
}

// isSCPRow reports whether e is POST /libpod/images/scp/{name:.*}: the escaped
// image route that ends in its name.
func isSCPRow(e route.Entry) bool {
	return e.Escaped && e.Flavor == route.FlavorLibpod && e.Kind == route.KindImage && e.Name == route.NameGreedy && e.Tail() == ""
}
