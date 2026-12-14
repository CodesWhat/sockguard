package route_test

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

var fuzzMethods = []string{"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "get", "", "OPTIONS"}

// fuzzParamRE finds a template parameter in a row's pattern.
var fuzzParamRE = regexp.MustCompile(`\{[^{}]+\}`)

// fuzzPatternRegexp compiles a row's template into a regexp written
// independently of the matcher: "{x}" is one non-empty segment, "{x:.*}" and
// "{x:.+}" a non-empty run of segments. A literal row registered with a
// trailing slash also answers without it, which is what normalization yields.
func fuzzPatternRegexp(t testing.TB, pattern string) *regexp.Regexp {
	t.Helper()
	var sb strings.Builder
	sb.WriteString("^")
	pos := 0
	hasParam := false
	for _, loc := range fuzzParamRE.FindAllStringIndex(pattern, -1) {
		hasParam = true
		sb.WriteString(regexp.QuoteMeta(pattern[pos:loc[0]]))
		if strings.Contains(pattern[loc[0]:loc[1]], ":.") {
			sb.WriteString("(.+)")
		} else {
			sb.WriteString("([^/]+)")
		}
		pos = loc[1]
	}
	tail := pattern[pos:]
	if !hasParam && len(tail) > 1 && strings.HasSuffix(tail, "/") {
		sb.WriteString(regexp.QuoteMeta(strings.TrimSuffix(tail, "/")) + "/?")
	} else {
		sb.WriteString(regexp.QuoteMeta(tail))
	}
	sb.WriteString("$")
	re, err := regexp.Compile(sb.String())
	if err != nil {
		t.Fatalf("pattern %q does not compile: %v", pattern, err)
	}
	return re
}

func fuzzPatternRegexps(t testing.TB) []*regexp.Regexp {
	entries := route.Entries()
	out := make([]*regexp.Regexp, len(entries))
	for i, e := range entries {
		out[i] = fuzzPatternRegexp(t, e.Pattern)
	}
	return out
}

// checkLookup asserts the invariants of one Lookup call on a path as given.
func checkLookup(t *testing.T, res []*regexp.Regexp, method, path string) {
	t.Helper()
	m, ok := route.Lookup(method, path)
	m2, ok2 := route.Lookup(method, path)
	if ok != ok2 || m != m2 {
		t.Fatalf("Lookup(%q, %q) is not deterministic: %+v/%v then %+v/%v", method, path, m, ok, m2, ok2)
	}
	if !ok {
		return
	}
	e := m.Entry()
	if e.Method != method {
		t.Fatalf("Lookup(%q, %q) returned a %s row %q", method, path, e.Method, e.Pattern)
	}
	if int(m.ID) >= len(res) {
		t.Fatalf("Lookup(%q, %q) returned out-of-range ID %d", method, path, m.ID)
	}
	sub := res[m.ID].FindStringSubmatch(path)
	if sub == nil {
		t.Fatalf("Lookup(%q, %q) returned row %q, whose template does not match the path", method, path, e.Pattern)
	}
	name := m.Name(path)
	switch e.Name {
	case route.NameSegment, route.NameGreedy:
		if name == "" {
			t.Fatalf("Lookup(%q, %q) row %q has a name rule but an empty name", method, path, e.Pattern)
		}
		if !strings.Contains(path, name) {
			t.Fatalf("Lookup(%q, %q) name %q is not part of the path", method, path, name)
		}
		if e.Name == route.NameSegment && strings.Contains(name, "/") {
			t.Fatalf("Lookup(%q, %q) segment name %q holds a slash", method, path, name)
		}
	default:
		if name != "" {
			t.Fatalf("Lookup(%q, %q) row %q has no path name rule but name %q", method, path, e.Pattern, name)
		}
	}
}

// FuzzLookup holds Lookup to the table: a hit is a row for the same method
// whose template matches the path, a name rule yields a non-empty name, and
// the answer is the same every time. It runs on the path as given and on the
// path as the filter looks it up, apipath.NormalizePath(path).
func FuzzLookup(f *testing.F) {
	for _, s := range route.Samples() {
		f.Add(s.Method, s.Path)
	}
	for _, p := range []string{"", "/", "//", "/containers//json", "/libpod/", "/v1.45/_ping", "/libpod/../containers/json", "/containers/%2e%2e/json"} {
		f.Add("GET", p)
	}
	res := fuzzPatternRegexps(f)
	f.Fuzz(func(t *testing.T, method, path string) {
		checkLookup(t, res, method, path)
		norm := apipath.NormalizePath(path)
		checkLookup(t, res, method, norm)
		if got, want := route.IsPing(norm), pingRow(method, norm); method == "GET" && got != want {
			t.Fatalf("IsPing(%q) = %v, Lookup says %v", norm, got, want)
		}
	})
}

func pingRow(method, norm string) bool {
	m, ok := route.Lookup(method, norm)
	if !ok {
		return false
	}
	p := m.Entry().Pattern
	return p == "/_ping" || p == "/libpod/_ping"
}

// FuzzIsLibpodPath checks the prefix test against strings.HasPrefix on the
// normalized path, and against the table's Flavor for every row sample.
func FuzzIsLibpodPath(f *testing.F) {
	for _, s := range route.Samples() {
		f.Add(s.Path)
	}
	for _, p := range []string{"", "/libpod", "/libpod/", "/libpodx/a", "/v5.0.0/libpod/info", "/libpod/../containers/create", "//libpod/info", "/LIBPOD/info"} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, path string) {
		for _, p := range []string{path, apipath.NormalizePath(path)} {
			if got, want := route.IsLibpodPath(p), strings.HasPrefix(p, "/libpod/"); got != want {
				t.Fatalf("IsLibpodPath(%q) = %v, HasPrefix says %v", p, got, want)
			}
		}
		norm := apipath.NormalizePath(path)
		for _, method := range fuzzMethods {
			m, ok := route.Lookup(method, norm)
			if ok && m.Entry().Flavor == route.FlavorLibpod && !route.IsLibpodPath(norm) {
				t.Fatalf("%s %q resolves to libpod row %q but IsLibpodPath is false", method, norm, m.Entry().Pattern)
			}
		}
	})
}

// FuzzPodmanNativeDecoder checks the decoder against Podman's own formulation:
// split the escaped path on "/" and compare the third piece with "libpod".
func FuzzPodmanNativeDecoder(f *testing.F) {
	for _, s := range route.Samples() {
		f.Add(s.Path)
	}
	for _, p := range []string{"", "/", "//", "/a", "/a/", "/a/libpod", "/a/libpod/", "a/b/libpod", "x//libpod", "/containers/%6cibpod/tag", "/images/libpod%2Fapp/tag", "/v5.0.0/libpod/info", "%", "/%zz/libpod"} {
		f.Add(p)
	}
	check := func(t *testing.T, escaped string) {
		t.Helper()
		parts := strings.SplitN(escaped, "/", 4)
		want := len(parts) >= 3 && parts[2] == "libpod"
		if got := route.PodmanNativeDecoder(escaped); got != want {
			t.Fatalf("PodmanNativeDecoder(%q) = %v, SplitN says %v", escaped, got, want)
		}
	}
	f.Fuzz(func(t *testing.T, raw string) {
		check(t, raw)
		// The caller passes URL.EscapedPath(), so run the real thing on any
		// input url.Parse accepts, including odd escapes.
		if u, err := url.Parse(raw); err == nil {
			check(t, u.EscapedPath())
		}
		u := &url.URL{Path: raw}
		check(t, u.EscapedPath())
	})
}
