package ownership

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestRemovesLinkAlias(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, method, query string
		want                bool
	}{
		{"not a delete", http.MethodGet, "link=1", false},
		{"link true", http.MethodDelete, "link=1", true},
		{"link unparsable", http.MethodDelete, "link=maybe", true},
		{"link false", http.MethodDelete, "link=0", false},
		{"no link", http.MethodDelete, "force=1", false},
		{"differently cased key is ignored by docker", http.MethodDelete, "Link=1", false},
		{"malformed query fails closed", http.MethodDelete, "link=%zz", true},
	} {
		r := httptest.NewRequest(tc.method, "/containers/web", nil)
		r.URL = &url.URL{Path: "/containers/web", RawQuery: tc.query}
		if got := removesLinkAlias(r); got != tc.want {
			t.Errorf("%s: removesLinkAlias = %v, want %v", tc.name, got, tc.want)
		}
	}
}
