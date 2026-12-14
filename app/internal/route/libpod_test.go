package route

import (
	"net/url"
	"strings"
	"testing"
)

func TestIsLibpodPath(t *testing.T) {
	for path, want := range map[string]bool{
		"/libpod/containers/create":      true,
		"/libpod/info":                   true,
		"/libpod":                        false,
		"/libpodx/containers/create":     false,
		"/containers/create":             false,
		"/":                              false,
		"":                               false,
		"/v5.0.0/libpod/containers/json": false,
	} {
		if got := IsLibpodPath(path); got != want {
			t.Errorf("IsLibpodPath(%q) = %v, want %v", path, got, want)
		}
	}
}

// The prefix check and the table's Flavor are one answer for every row and
// sample path.
func TestIsLibpodPathMatchesFlavor(t *testing.T) {
	for _, e := range Entries() {
		if got := IsLibpodPath(e.Pattern); got != (e.Flavor == FlavorLibpod) {
			t.Errorf("%s %s: IsLibpodPath = %v, Flavor = %d", e.Method, e.Pattern, got, e.Flavor)
		}
	}
	for _, s := range Samples() {
		m, ok := Lookup(s.Method, s.Path)
		if !ok {
			continue
		}
		if got := IsLibpodPath(s.Path); got != (m.Entry().Flavor == FlavorLibpod) {
			t.Errorf("%s %s: IsLibpodPath = %v, Flavor = %d", s.Method, s.Path, got, m.Entry().Flavor)
		}
	}
}

func TestPodmanNativeDecoder(t *testing.T) {
	for target, want := range map[string]bool{
		"/v5.0.0/libpod/containers/json":  true,
		"/v5.0.0/libpod":                  true,
		"/containers/libpod/tag":          true,
		"/images/libpod/tag":              true,
		"/libpod/containers/json":         false,
		"/v5.0.0/images/json":             false,
		"/containers/%6cibpod/tag":        false,
		"/images/libpod%2Fapp/tag":        false,
		"/v5.0.0/libpodx/containers/json": false,
		"/libpod":                         false,
		"/a/libpod":                       true,
		"libpod":                          false,
		"":                                false,
	} {
		u, err := url.Parse(target)
		if err != nil {
			t.Fatal(err)
		}
		if got := PodmanNativeDecoder(u.EscapedPath()); got != want {
			t.Errorf("PodmanNativeDecoder(%q) = %v, want %v", target, got, want)
		}
	}
	// It must split the way strings.SplitN does, which is what Podman's own
	// Split-based check reads.
	for _, p := range []string{"", "/", "//", "/a", "/a/", "/a/b", "/a/libpod", "/a/libpod/", "a/b/libpod", "x//libpod"} {
		parts := strings.SplitN(p, "/", 4)
		want := len(parts) >= 3 && parts[2] == "libpod"
		if got := PodmanNativeDecoder(p); got != want {
			t.Errorf("PodmanNativeDecoder(%q) = %v, SplitN says %v", p, got, want)
		}
	}
}
