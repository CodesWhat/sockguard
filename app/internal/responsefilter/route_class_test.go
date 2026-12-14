package responsefilter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// libpodCollectionKinds names the table kind of each /libpod collection the
// inspect tests walk.
var libpodCollectionKinds = map[string]route.Kind{
	"containers": route.KindContainer,
	"volumes":    route.KindVolume,
	"networks":   route.KindNetwork,
	"secrets":    route.KindSecret,
	"pods":       route.KindPod,
}

// libpodInspect is the libpod dispatch's reading of a /libpod/{kind}/{name}/json
// route. The dispatch only runs on a /libpod path.
func libpodInspect(normPath string, kind route.Kind) bool {
	return route.IsLibpodPath(normPath) && pathRoute(normPath).is(kind, libpodInspectSuffix)
}

// networkInspect is the libpod network dispatch's own reading of a route:
// the /json spelling on any method, the bare spelling on GET only.
func networkInspect(method, normPath string) bool {
	if !route.IsLibpodPath(normPath) {
		return false
	}
	rt := pathRoute(normPath)
	return rt.is(route.KindNetwork, libpodInspectSuffix) ||
		method == http.MethodGet && rt.is(route.KindNetwork, "")
}

func TestRequestRouteReadsTheStampedRouteForGET(t *testing.T) {
	t.Parallel()
	const normPath = "/containers/web/json"
	meta := &logging.RequestMeta{}
	meta.SetNormPath(http.MethodGet, normPath)
	ctx := logging.WithMeta(context.Background(), meta)

	get := httptest.NewRequest(http.MethodGet, normPath, nil).WithContext(ctx)
	if rt := requestRoute(get, normPath); !rt.is(route.KindContainer, "json") {
		t.Errorf("GET route = %+v, want the container inspect", rt)
	}
	// A write reads the GET row whatever its own stamp says.
	del := httptest.NewRequest(http.MethodDelete, normPath, nil).WithContext(ctx)
	if rt := requestRoute(del, normPath); !rt.is(route.KindContainer, "json") {
		t.Errorf("DELETE route = %+v, want the container inspect", rt)
	}
	// A stamp for another path is not used.
	other := httptest.NewRequest(http.MethodGet, "/volumes/v", nil).WithContext(ctx)
	if rt := requestRoute(other, "/volumes/v"); !rt.is(route.KindVolume, "") {
		t.Errorf("route for a path the stamp does not cover = %+v, want the volume inspect", rt)
	}
}
