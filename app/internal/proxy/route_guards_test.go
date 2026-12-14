package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Podman registers its native routes only under /libpod, so a bare
// /images/pull, /play/kube, /pods/prune or /system/prune is a path no engine
// serves. The proxy used to read these as the libpod rows with the prefix cut,
// which exempted them from the request deadline; they match no row now.
func TestBareLibpodRoutesMatchNoRow(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/images/pull"},
		{http.MethodGet, "/images/export"},
		{http.MethodPost, "/play/kube"},
		{http.MethodPost, "/pods/prune"},
		{http.MethodPost, "/pods/a/stop"},
		{http.MethodPost, "/pods/a/restart"},
		{http.MethodPost, "/libpodx/images/pull"},
		{http.MethodPost, "/libpod"},
	} {
		if rc := routeForPath(tc.method, tc.path); rc.ok {
			t.Errorf("routeForPath(%s %s) matched row %d, want no row", tc.method, tc.path, rc.id)
		}
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if isLongLivedUpstreamRequestForFlavor(httptest.NewRecorder(), req, true) {
			t.Errorf("%s %s keeps no deadline, want the ordinary one", tc.method, tc.path)
		}
	}
	// The prefixed spelling is what Podman serves, and stays exempt.
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/libpod/images/pull"},
		{http.MethodGet, "/libpod/images/export"},
		{http.MethodPost, "/libpod/play/kube"},
		{http.MethodPost, "/libpod/pods/prune"},
		{http.MethodPost, "/libpod/system/prune"},
	} {
		if rc := routeForPath(tc.method, tc.path); !rc.ok || !rc.native {
			t.Errorf("routeForPath(%s %s) = %+v, want a native row", tc.method, tc.path, rc)
		}
	}
}

// A nested libpod name is read under the Docker row's grammar, because
// Podman's router matches the escaped path where a%2Fb is one name.
func TestNestedLibpodNameKeepsTheDockerGrammar(t *testing.T) {
	t.Parallel()
	rc := routeForPath(http.MethodGet, "/libpod/containers/a/b/logs")
	if !rc.ok || !rc.native {
		t.Fatalf("routeForPath(GET /libpod/containers/a/b/logs) = %+v, want a native row", rc)
	}
}
