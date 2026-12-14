package ownership

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

// moby registers the image routes as /images/{name:.*}/<tail> with a greedy
// name, and the delete as /images/{name:.*}. An image whose own name ends in a
// tail word ("foo/json", "x/push") is addressable, so the name the daemon acts
// on is whatever the matched row captures for the method, never the path with a
// tail word cut off.
func TestImageNameEndingInATailWordIsReadWhole(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		method, path, want string
	}{
		{http.MethodDelete, "/images/foo/json", "foo/json"},
		{http.MethodDelete, "/images/x/push", "x/push"},
		{http.MethodDelete, "/images/x/tag", "x/tag"},
		{http.MethodDelete, "/images/x/get", "x/get"},
		{http.MethodDelete, "/images/x/history", "x/history"},
		{http.MethodDelete, "/images/x/attestations", "x/attestations"},
		{http.MethodGet, "/images/foo/json/json", "foo/json"},
		{http.MethodPost, "/images/x/push/push", "x/push"},
		{http.MethodPost, "/images/x/push/tag", "x/push"},
	} {
		got, ok := imageIdentifier(tc.method, tc.path)
		if !ok || got != tc.want {
			t.Errorf("imageIdentifier(%s, %s) = %q, %v; want %q", tc.method, tc.path, got, ok, tc.want)
		}
	}
}

func TestImageRoutesRefuseAnotherOwnersImageNamedWithATailWord(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, method, target, wantInspect string
	}{
		{"delete", http.MethodDelete, "/v1.45/images/mine/json", "mine/json"},
		{"push", http.MethodPost, "/v1.45/images/mine/push/push?tag=v1", "mine/push:v1"},
		{"tag", http.MethodPost, "/v1.45/images/mine/push/tag?repo=mine%2Fnew&tag=v1", "mine/push"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fi := &recordingInspector{resources: map[string]map[string]inspectResult{
				string(dockerresource.KindImage): {
					"mine":         ownerLabel("job-123"),
					tc.wantInspect: ownerLabel("job-999"),
				},
			}}
			forwarded := false
			handler := middlewareWithDeps(testLogger(), Options{Owner: "job-123", LabelKey: embeddedTestLabel}, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				forwarded = true
				w.WriteHeader(http.StatusOK)
			}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.target, nil))
			if rec.Code != http.StatusForbidden || forwarded {
				t.Fatalf("%s %s = %d forwarded=%v, want 403 and not forwarded", tc.method, tc.target, rec.Code, forwarded)
			}
			for _, c := range fi.calls {
				if c.id == "mine" {
					t.Fatalf("inspect calls = %+v: the owned image %q was checked instead of %q", fi.calls, "mine", tc.wantInspect)
				}
			}
		})
	}
}

// A path that only ends in a tail word is not the push or retag route when no
// name stands before it, so the per-route reference checks must not claim it.
func TestImagePushAndTagRouteTestsFollowTheTable(t *testing.T) {
	t.Parallel()
	if isImagePushRoutePath(http.MethodPost, "/images/push") {
		t.Error("POST /images/push has no name before the tail and is not the push route")
	}
	if isImageTagRoutePath(http.MethodPost, "/images/tag") {
		t.Error("POST /images/tag has no name before the tail and is not the tag route")
	}
	if !isImagePushRoutePath(http.MethodPost, "/images/x/push") || !isImageTagRoutePath(http.MethodPost, "/images/x/tag") {
		t.Error("the push and tag routes must still be recognized")
	}
	if !isImageTagRoutePath(http.MethodPost, "/libpod/images/x/tag") || isImageTagRoutePath(http.MethodPost, "/libpod/images/x/untag") {
		t.Error("libpod tag is a retag route and untag is not")
	}
}
