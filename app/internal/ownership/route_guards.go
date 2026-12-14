package ownership

import (
	"net/http"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// route_guards.go holds the read-side path predicates that classify a path from
// the table's GET rows. Each took no method before the move and every caller
// that reads one gates on its own method, so they all resolve the GET row, the
// same way postRoute resolves the POST row for the body-mutation predicates.

// getEntry is the GET row normPath resolves to.
func getEntry(normPath string) (route.Entry, bool) {
	m, ok := route.Lookup(http.MethodGet, normPath)
	if !ok {
		return route.Entry{}, false
	}
	return m.Entry(), true
}

// isImageBatchExportRow matches the two exports that name their images in the
// query: Docker's GET /images/get and Podman's GET /libpod/images/export.
func isImageBatchExportRow(e route.Entry) bool {
	return e.Kind == route.KindImage && e.Effect == route.EffectExfil && e.Name == route.NameNone
}

// isCompatImageBatchExportPath matches Docker's GET /images/get.
func isCompatImageBatchExportPath(normPath string) bool {
	e, ok := getEntry(normPath)
	return ok && isImageBatchExportRow(e) && e.Flavor == route.FlavorCompat
}

// isImageBatchExportPath matches both spellings of the query-named image
// export.
func isImageBatchExportPath(normPath string) bool {
	e, ok := getEntry(normPath)
	return ok && isImageBatchExportRow(e)
}

// isNetworkListPath matches the network list: Docker's GET /networks and
// Podman's GET /libpod/networks/json.
func isNetworkListPath(normPath string) bool {
	e, ok := getEntry(normPath)
	return ok && e.Kind == route.KindNetwork && e.Effect == route.EffectRead && e.Name == route.NameNone
}

// isNodeListPath matches GET /nodes.
func isNodeListPath(normPath string) bool {
	e, ok := getEntry(normPath)
	return ok && e.Kind == route.KindNode && e.Name == route.NameNone
}

// isImageListPath matches the image list: Docker's GET /images/json and
// Podman's GET /libpod/images/json.
func isImageListPath(normPath string) bool {
	e, ok := getEntry(normPath)
	return ok && e.Kind == route.KindImage && e.Name == route.NameNone && e.Tail() == "json"
}
