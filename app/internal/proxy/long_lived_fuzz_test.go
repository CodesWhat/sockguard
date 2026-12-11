package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// FuzzIsLongLivedUpstreamRequest checks the deadline-exemption classifier. It
// must not panic for any method, path or query, must be deterministic, and a
// GET under /libpod/manifests/ must never be exempted as a manifest push,
// since only POST pushes a manifest list.
func FuzzIsLongLivedUpstreamRequest(f *testing.F) {
	f.Add("POST", "/libpod/manifests/example.com/foo/push", "", false)
	f.Add("POST", "/v3.0.0/libpod/manifests/foo/push", "", true)
	f.Add("GET", "/libpod/manifests/foo/push", "", true)
	f.Add("GET", "/v3.0.0/libpod/manifests/foo/push", "", false)
	f.Add("GET", "/libpod/manifests/foo/registry/dest", "", false)
	f.Add("GET", "/libpod/manifests/../events", "", false)
	f.Add("POST", "/libpod/manifests/a/registry/b", "x=1", true)
	f.Add("POST", "/v1.x/libpod/manifests/foo/push", "", false)
	f.Add("GET", "/containers/abc/logs", "follow=1", false)
	f.Add("GET", "/system/df", "", true)
	f.Add("POST", "/containers/abc/stop", "t=-1", false)
	f.Add("get", "/events", "", false)
	f.Add("", "", "", false)
	f.Add("POST", "//libpod//manifests//a//push//", "%zz", true)

	f.Fuzz(func(t *testing.T, method, path, rawQuery string, podman bool) {
		if len(path) > 2048 || len(rawQuery) > 512 {
			t.Skip()
		}
		req := &http.Request{
			Method: method,
			URL:    &url.URL{Path: path, RawQuery: rawQuery},
			Header: http.Header{},
		}
		got := isLongLivedUpstreamRequestForFlavor(httptest.NewRecorder(), req, podman)
		if got != isLongLivedUpstreamRequestForFlavor(httptest.NewRecorder(), req, podman) {
			t.Fatalf("not deterministic for %s %q", method, path)
		}
		if method == http.MethodGet && got {
			norm := filter.NormalizePath(path)
			if strings.HasPrefix(norm, "/libpod/manifests/") {
				t.Fatalf("GET %q (normalized %q) was exempted as a manifest push", path, norm)
			}
		}
	})
}
