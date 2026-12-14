package filter

import (
	"net/http"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// postRoute resolves a normalized path against the table's POST rows. The
// path predicates below were written without a method, and every caller that
// gates on one already requires POST, so they all read the POST row.
func postRoute(normPath string) (route.Match, route.Entry, bool) {
	m, ok := route.Lookup(http.MethodPost, normPath)
	if !ok {
		return route.Match{}, route.Entry{}, false
	}
	return m, m.Entry(), true
}

// isNetworkCreatePath matches POST /networks/create.
func isNetworkCreatePath(normPath string) bool {
	_, e, ok := postRoute(normPath)
	return ok && e.Hook == route.HookNetwork && e.Effect == route.EffectCreate
}

// isServiceCreatePath matches POST /services/create.
func isServiceCreatePath(normPath string) bool {
	_, e, ok := postRoute(normPath)
	return ok && e.Hook == route.HookService && e.Effect == route.EffectCreate
}

// isCompatBuildPath matches Docker's POST /build. The libpod build rows carry
// the same Hook but are a different route with their own guards.
func isCompatBuildPath(normPath string) bool {
	_, e, ok := postRoute(normPath)
	return ok && e.Hook == route.HookBuild && e.Flavor == route.FlavorCompat
}
