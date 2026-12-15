package visibility

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// TestDefaultBodyReadTimeoutIsThirtySeconds pins the create preflight's body
// read deadline to the filter's inspection deadline it mirrors. The constant
// is only ever read when a caller passes no timeout, and the tests that cover
// that path compare against the constant itself, so a mangled value would
// otherwise go unnoticed.
func TestDefaultBodyReadTimeoutIsThirtySeconds(t *testing.T) {
	t.Parallel()
	if defaultBodyReadTimeout != 30*time.Second {
		t.Fatalf("defaultBodyReadTimeout = %v, want 30s", defaultBodyReadTimeout)
	}
}

func stampedRequest(t *testing.T, method, path string) *http.Request {
	t.Helper()
	meta := &logging.RequestMeta{}
	meta.SetNormPath(method, path)
	if !meta.RouteFound {
		t.Fatalf("no route stamped for %s %s", method, path)
	}
	return httptest.NewRequest(method, path, nil).WithContext(logging.WithMeta(context.Background(), meta))
}

// TestRequestTargetIgnoresAStampForAnotherPath pins `meta.NormPath == normPath`:
// a route stamped for one path must never describe a different path the caller
// asks about.
func TestRequestTargetIgnoresAStampForAnotherPath(t *testing.T) {
	t.Parallel()
	req := stampedRequest(t, http.MethodGet, "/containers/web/json")
	got := requestTarget(httptest.NewRecorder(), req, "/images/img/json")
	if !got.ok || got.kind != dockerresource.KindImage || got.identifier != "img" {
		t.Fatalf("requestTarget = %+v, want the img image, not the stamped container route", got)
	}
}

// TestRequestTargetStampedPostIsADataPost pins the GET-only first branch: a
// stamped POST must reach the post resolution and come back marked as a data
// post, not be read through the GET path.
func TestRequestTargetStampedPostIsADataPost(t *testing.T) {
	t.Parallel()
	const path = "/containers/web/attach"
	req := stampedRequest(t, http.MethodPost, path)
	got := requestTarget(httptest.NewRecorder(), req, path)
	if !got.ok || !got.post || got.kind != dockerresource.KindContainer || got.identifier != "web" {
		t.Fatalf("requestTarget(stamped POST attach) = %+v, want the web container as a data post", got)
	}
}

// TestRequestTargetPostResolutionOnlyTrustsAPostStamp pins the POST-only second
// branch: a stamp that does not belong to a POST request must not stand in for
// the POST route lookup. The stamp here is deliberately inconsistent with the
// request (SetNormPath never produces it), because for a consistent stamp
// every non-POST row is a non-data row and both resolutions agree.
func TestRequestTargetPostResolutionOnlyTrustsAPostStamp(t *testing.T) {
	t.Parallel()
	const path = "/containers/web/attach"
	getRoute, ok := route.Lookup(http.MethodGet, "/containers/web/json")
	if !ok {
		t.Fatal("no GET route for /containers/web/json")
	}
	meta := &logging.RequestMeta{NormPath: path, Route: getRoute, RouteFound: true}
	req := httptest.NewRequest(http.MethodPut, path, nil).WithContext(logging.WithMeta(context.Background(), meta))
	got := requestTarget(httptest.NewRecorder(), req, path)
	if !got.ok || !got.post || got.identifier != "web" {
		t.Fatalf("requestTarget = %+v, want the web container as a data post from the POST route", got)
	}
}
