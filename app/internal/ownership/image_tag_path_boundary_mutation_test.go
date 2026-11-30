package ownership

import (
	"net/http"
	"net/url"
	"testing"
)

func TestIsImageTagRoutePathSuffixBoundary(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		method string
		path   string
		want   bool
	}{
		{"compat route", http.MethodPost, "/images/x/tag", true},
		{"compat name with slashes", http.MethodPost, "/images/reg.io/team/app/tag", true},
		{"compat suffix alone", http.MethodPost, "/images//tag", false},
		{"compat prefix and bare tag", http.MethodPost, "/images/tag", false},
		{"compat name ending in tag", http.MethodPost, "/images/xtag", false},
		{"compat prefix only", http.MethodPost, "/images/", false},
		{"compat tag segment not last", http.MethodPost, "/images/x/tag/y", false},
		{"libpod route", http.MethodPost, "/libpod/images/x/tag", true},
		{"libpod suffix alone", http.MethodPost, "/libpod/images//tag", false},
		{"libpod prefix and bare tag", http.MethodPost, "/libpod/images/tag", false},
		{"libpod name ending in tag", http.MethodPost, "/libpod/images/xtag", false},
		{"libpod prefix only", http.MethodPost, "/libpod/images/", false},
		{"libpod untag is not a retag", http.MethodPost, "/libpod/images/x/untag", false},
		{"other prefix", http.MethodPost, "/containers/x/tag", false},
		{"get method", http.MethodGet, "/images/x/tag", false},
		{"delete method", http.MethodDelete, "/libpod/images/x/tag", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := isImageTagRoutePath(tt.method, tt.path); got != tt.want {
				t.Fatalf("isImageTagRoutePath(%s, %q) = %v, want %v", tt.method, tt.path, got, tt.want)
			}
		})
	}
}

func TestCompatPathReadAsLibpodPieceCountBoundary(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		u    url.URL
		want bool
	}{
		{"two pieces", url.URL{Path: "/libpod"}, false},
		{"two pieces versioned", url.URL{Path: "/v1.41"}, false},
		{"three pieces naming libpod", url.URL{Path: "/v1.41/libpod"}, true},
		{"three pieces not naming libpod", url.URL{Path: "/v1.41/images"}, false},
		{"four pieces naming libpod", url.URL{Path: "/v1.41/libpod/images"}, true},
		{"many pieces naming libpod", url.URL{Path: "/v1.41/libpod/images/x/tag"}, true},
		{"libpod in the wrong position", url.URL{Path: "/libpod/v1.41/images"}, false},
		{"escaped slash keeps libpod joined", url.URL{Path: "/v1.41/libpod/x", RawPath: "/v1.41/libpod%2Fx"}, false},
		{"empty", url.URL{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			u := tt.u
			if got := compatPathReadAsLibpod(&u); got != tt.want {
				t.Fatalf("compatPathReadAsLibpod(%q) = %v, want %v", u.EscapedPath(), got, tt.want)
			}
		})
	}
}
