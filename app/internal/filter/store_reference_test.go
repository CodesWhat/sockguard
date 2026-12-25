package filter

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Podman opens, and creates, an image store named by path in an image
// reference, so no request may carry one in its path or query.
func TestMiddlewareRefusesImageStoreReferences(t *testing.T) {
	t.Parallel()
	const store = "containers-storage:[vfs@/x/graph+/x/run]name"
	esc := func(s string) string { return url.PathEscape(s) }
	q := url.QueryEscape
	cases := []struct {
		name, method, target string
		refused              bool
	}{
		{"inspect", "GET", "/images/" + esc(store) + "/json", true},
		{"inspect unescaped slashes", "GET", "/v1.41/images/containers-storage:%5Bvfs@/x/graph%5Dname/json", true},
		{"inspect encoded twice", "GET", "/images/" + esc(esc(store)) + "/json", true},
		{"no transport", "GET", "/images/%5Bvfs@/x/graph%5Dname/json", true},
		{"no transport encoded twice", "GET", "/images/%255Bvfs@/x/graph%255Dname/json", true},
		{"driver only", "GET", "/libpod/images/containers-storage:%5Bvfs@%5Dname/json", true},
		{"libpod exists", "GET", "/v5.0.0/libpod/images/" + esc(store) + "/exists", true},
		{"manifest", "GET", "/libpod/manifests/" + esc(store) + "/json", true},
		{"delete", "DELETE", "/images/" + esc(store), true},
		{"filter list", "GET", "/images/json?filters=" + q(`{"before":["`+store+`"]}`), true},
		{"filter key", "GET", "/images/json?filters=" + q(`{"reference":{"`+store+`":true}}`), true},
		{"filter escaped", "GET", "/images/json?filters=" + q(`{"before":["containers-storage:\u005bvfs@/x]name"]}`), true},
		{"export names", "GET", "/images/get?names=a&names=" + q(store), true},
		{"pull reference", "POST", "/libpod/images/pull?reference=" + q(store), true},
		{"build from", "POST", "/build?from=" + q(store), true},
		{"build cachefrom", "POST", "/build?cachefrom=" + q(`["`+store+`"]`), true},

		{"plain image", "GET", "/images/registry.example/app:1/json", false},
		{"IPv6 registry", "GET", "/images/%5B::1%5D:5000/app/json", false},
		{"commit comment", "POST", "/commit?container=a&comment=" + q("[skip ci] snapshot"), false},
		{"commit comment with a tag", "POST", "/commit?container=a&comment=" + q("[:rocket:] release"), false},
		{"options without a driver", "GET", "/images/" + esc("[:overlay.mount_program=/x]name") + "/json", true},
		{"commit comment like a store", "POST", "/commit?container=a&comment=" + q("[vfs@/x]note"), false},
		{"store after other brackets", "GET", "/images/a%5Bb/%5Bc%5D/%5Bvfs@/x%5Dname/json", true},
		{"archive path", "GET", "/containers/a/archive?path=" + q("[id]"), false},
		{"build argument list", "POST", "/build?buildargs=" + q(`{"LIST":"[a,b]"}`), false},
		{"run root only", "GET", "/images/" + esc("[+/x]name") + "/json", true},
		{"options only", "GET", "/images/" + esc("[overlay@:overlay.mount_program=/x]name") + "/json", true},
		{"default store", "GET", "/images/containers-storage:app/json", false},
		{"IPv6 registry in a list", "POST", "/build?cachefrom=" + q(`["[::1]:5000/app"]`), false},
		{"image list with slashes", "POST", "/build?cachefrom=" + q(`["registry.example/app"]`), false},
		{"build tag is the build policy's", "POST", "/build?t=" + q(store), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := httptest.NewRequest(tc.method, tc.target, http.NoBody)
			if got := requestNamesImageStore(r, NormalizePath(r.URL.Path)); got != tc.refused {
				t.Errorf("requestNamesImageStore = %v, want %v", got, tc.refused)
			}
			if !tc.refused {
				return
			}
			rule, err := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionAllow, Index: 0})
			if err != nil {
				t.Fatal(err)
			}
			reached := false
			h := MiddlewareWithOptions([]*CompiledRule{rule}, testLogger(), Options{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if reached || w.Code != http.StatusForbidden {
				t.Errorf("reached upstream = %v, status = %d", reached, w.Code)
			}
		})
	}
}

// The check runs before any rule, so a denied client can reach it too.
func TestPathNamesImageStoreIsBounded(t *testing.T) {
	t.Parallel()
	open := "/" + strings.Repeat("/[x", 300_000)
	start := time.Now()
	if pathNamesImageStore(open) {
		t.Error("a path without a closing bracket holds no selector")
	}
	if !pathNamesImageStore(open + "]") {
		t.Error("a path over the limit wasn't refused")
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("the scan took %v", took)
	}
}
