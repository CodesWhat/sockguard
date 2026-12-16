package responsefilter

// Survivors from the 2026-12-15 gremlins run (49697352122) in this package,
// re-applied by hand with go test -overlay. The write-method stamp reuse in
// requestRoute was a real gap (tested below). The rest cannot change behavior:
//
// filter.go NewWithProfiles (len(profiles) > 0): with >= an empty map is built
// instead of nil, and the lookup guards on len(f.profiles) == 0 anyway.
//
// filter.go stripClassicMetadataShell (offset < len(body)): at offset ==
// len(body) the Index search finds nothing and returns body, the same as the
// loop ending.
//
// filter.go streaming array loop (out.Len() > 0): out always holds the element
// just encoded, so the length is never zero and >= 0 is the same test.
//
// filter.go trailingJSONError (offset > int64(len(body))): at offset ==
// len(body) the remainder is empty and the loop returns nil, as the guard does.
//
// filter.go splitBindSpec (idx >= 0 on bind[2:]): isWindowsAbsolutePath
// requires bind[2] to be a slash, so idx is never 0 and > 0 is the same test.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// A non-GET request stamped with its own route row must still resolve to the
// GET row for the path. POST /networks/create is stamped as the create route
// (no resource name), while the GET row for the same path is the network
// inspect of a network named "create". Reusing the stamp for a write would
// read the response as a list and skip the inspect redaction.
func TestMutationCRPRequestRouteIgnoresAWriteStamp(t *testing.T) {
	t.Parallel()
	const normPath = "/networks/create"
	meta := &logging.RequestMeta{}
	meta.SetNormPath(http.MethodPost, normPath)
	if !meta.RouteFound {
		t.Fatal("precondition: POST /networks/create must stamp a route row")
	}
	ctx := logging.WithMeta(context.Background(), meta)
	post := httptest.NewRequest(http.MethodPost, normPath, nil).WithContext(ctx)
	if rt := requestRoute(post, normPath); !rt.is(route.KindNetwork, "") {
		t.Fatalf("POST route = %+v, want the GET network inspect row", rt)
	}
}
