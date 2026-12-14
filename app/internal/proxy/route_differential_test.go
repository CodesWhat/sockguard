package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// differentialPaths builds request paths from every table pattern: each
// parameter is filled with plain, nested and route-shaped identifiers, under
// version and /libpod prefixes, and every Docker pattern is also tried under
// /libpod (and every libpod pattern without it), because the classifiers cut
// that prefix.
func differentialPaths() []string {
	idents := []string{"abc", "a/b", "registry", "x/registry/y", "logs", "attach", "stats", "push", "libpod", "a/b/c"}
	prefixes := []string{"", "/v1.45", "/v5.8.1-dev", "/v3.4.0", "/v4.0.0"}
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, e := range route.Entries() {
		forms := []string{e.Pattern}
		if rest, ok := strings.CutPrefix(e.Pattern, "/libpod"); ok {
			forms = append(forms, rest)
		} else {
			forms = append(forms, "/libpod"+e.Pattern)
		}
		for _, form := range forms {
			for _, id := range idents {
				body := form
				for strings.Contains(body, "{") {
					i := strings.Index(body, "{")
					j := strings.Index(body, "}")
					body = body[:i] + id + body[j+1:]
				}
				for _, prefix := range prefixes {
					if strings.HasPrefix(body, "/libpod") && prefix != "" {
						add(prefix + body)
					}
					add(prefix + body)
					if prefix != "" || !strings.HasPrefix(body, "/libpod") {
						add(filter.NormalizePath(prefix + body))
					}
				}
			}
		}
	}
	for _, p := range []string{
		"/images/export", "/images/get", "/images/a/get", "/containers/attach/ws", "/containers/stats",
		"/libpod/containers/stats", "/libpod/services/x/logs", "/libpod/tasks/x/logs", "/libpod/images/create",
		"/libpod/plugins/pull", "/libpod/plugins/a/push", "/libpod/containers/prune", "/libpod/pods/x/top",
		"/pods/x/top", "/libpod/pods/a/b/top", "/libpod/system/df", "/libpod/libpod/events", "/libpodx/events",
		"/libpod", "/libpod/", "/", "/events/", "/session", "/grpc", "/libpod/session", "/libpod/grpc",
		"/libpod/manifests/registry/x", "/libpod/manifests/a/push", "/libpod/manifests/a/b/push",
		"/containers/libpod/logs", "/containers/libpod/stats", "/containers/libpod/top",
		"/libpod/exec/a/b/start", "/exec/a/b/start", "/libpod/containers/a/b/attach", "/containers/a/b/attach",
		"/libpod/commit", "/libpod/play/kube", "/libpod/kube/play", "/play/kube", "/kube/play",
	} {
		add(p)
	}
	return out
}

func differentialQueries() []string {
	return []string{"", "follow=1", "follow=0", "follow=true", "stream=1", "stream=0", "stream=false&stream=1",
		"Stream=1&stream=0", "follow=", "stream=", "t=5", "timeout=9&t=2"}
}

// TestClassifiersMatchPreRouteTable holds the table-driven classifiers to the
// answers the path-matching versions gave, over every table pattern in
// nested, prefixed and libpod-cut forms. The parity test checks the table
// against the classifiers on one sample per row; this checks that moving the
// classifiers onto the table changed nothing else.
func TestClassifiersMatchPreRouteTable(t *testing.T) {
	methods := []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead}
	var diffs []string
	seenDiff := map[string]bool{}
	ruleHits := map[string]int{}
	// note keeps one line per function, method, version-less path and pair of
	// answers, so a disagreement on a path is not repeated for every query and
	// flavor. A difference an acceptedPreRouteDifferences rule explains is
	// counted against it instead of reported.
	note := func(fn, method, path, got, want, detail string) {
		bare := bareVersion(path)
		if rule, ok := acceptedPreRouteDifference(method, bare); ok {
			ruleHits[rule]++
			return
		}
		key := fn + "|" + method + "|" + bare + "|" + got + "|" + want
		if !seenDiff[key] && len(diffs) < 80 {
			seenDiff[key] = true
			diffs = append(diffs, fmt.Sprintf("%s(%s %s) = %s, was %s (%s)", fn, method, path, got, want, detail))
		}
	}
	count := 0
	for _, p := range differentialPaths() {
		for _, method := range methods {
			norm := filter.NormalizePath(p)
			if got, want := IsAlwaysStreamingPath(method, norm), oldIsAlwaysStreamingPath(method, norm); got != want {
				note("IsAlwaysStreamingPath", method, norm, boolText(got), boolText(want), "")
			}
			if got, want := isHijackRequest(nil, &http.Request{Method: method, URL: &url.URL{Path: p}}), filter.IsHijackCandidatePath(method, norm); got != want {
				note("isHijackRequest", method, p, boolText(got), boolText(want), "")
			}
			for _, query := range differentialQueries() {
				r := &http.Request{Method: method, URL: &url.URL{Path: p, RawQuery: query}, Header: http.Header{}}
				w := httptest.NewRecorder()
				for _, podman := range []bool{false, true} {
					for _, mixed := range []bool{false, true} {
						count++
						gotMode, gotGrace := upstreamExemptionForSet(w, r, podman, mixed)
						wantMode, wantGrace := oldUpstreamExemptionForSet(w, r, podman, mixed)
						if gotMode != wantMode || gotGrace != wantGrace {
							note("exemption", method, p, exemptionName(gotMode)+"/"+gotGrace.String(), exemptionName(wantMode)+"/"+wantGrace.String(), fmt.Sprintf("query %q podman=%v mixed=%v", query, podman, mixed))
						}
					}
					for _, forApproval := range []bool{false, true} {
						if got, want := isStreamingRequest(w, r, podman, forApproval), oldIsStreamingRequest(w, r, podman, forApproval); got != want {
							note("streaming", method, p, boolText(got), boolText(want), fmt.Sprintf("query %q podman=%v approval=%v", query, podman, forApproval))
						}
					}
				}
			}
		}
	}
	if len(diffs) > 0 {
		t.Errorf("%d classifier runs checked; the table-driven classifiers disagree with the old ones (first %d):\n%s", count, len(diffs), strings.Join(diffs, "\n"))
	}
	for _, rule := range acceptedPreRouteRules {
		if ruleHits[rule.name] == 0 {
			t.Errorf("accepted difference %q no longer occurs; delete it", rule.name)
		}
	}
	t.Logf("%d classifier runs compared with the pre-route-table answers", count)
}

func bareVersion(path string) string {
	for _, v := range []string{"/v5.8.1-dev", "/v1.45", "/v3.4.0", "/v4.0.0"} {
		if rest, ok := strings.CutPrefix(path, v); ok {
			return rest
		}
	}
	return path
}

type acceptedRule struct {
	name  string
	match func(method, path string) bool
}

// acceptedPreRouteRules are the requests where the table-driven classifiers
// are narrower than the path matching they replaced. In every one the old
// answer exempted a request from its deadline or stream cap, and in every one
// the route table has no such route, so the daemon answers 404 at once or, for
// the manifest names, the old match misread a name as part of the path. None
// makes a request less restricted than before.
var acceptedPreRouteRules = []acceptedRule{
	{"empty name", func(method, p string) bool {
		switch p {
		case "/images/push", "/plugins/push", "/libpod/images/push", "/libpod/plugins/push", "/containers/attach/ws":
			return true
		}
		return false
	}},
	{"manifest named registry", func(method, p string) bool {
		return method == http.MethodPost && strings.HasPrefix(p, "/libpod/manifests/registry/")
	}},
	// Podman registers its native routes only under /libpod. The old
	// classifiers cut that prefix first, so a bare /images/pull or /pods/a/stop
	// classified as the libpod route although no engine serves the bare path.
	{"libpod route without the prefix", func(method, p string) bool {
		if route.IsLibpodPath(p) {
			return false
		}
		if _, ok := route.Lookup(method, p); ok {
			return false
		}
		_, ok := route.Lookup(method, route.LibpodRoot+p)
		return ok
	}},
}

func acceptedPreRouteDifference(method, bare string) (string, bool) {
	for _, rule := range acceptedPreRouteRules {
		if rule.match(method, bare) {
			return rule.name, true
		}
	}
	return "", false
}

// TestRouteClassFromStampedMeta checks that a route the filter middleware
// stamped on the request metadata classifies the same as one looked up from the
// path, for every corpus path.
func TestRouteClassFromStampedMeta(t *testing.T) {
	for _, p := range differentialPaths() {
		norm := filter.NormalizePath(p)
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut} {
			meta := &logging.RequestMeta{}
			meta.SetNormPath(method, norm)
			r := httptest.NewRequest(method, "http://sockguard.test/", nil)
			r.URL.Path = p
			r = r.WithContext(logging.WithMeta(r.Context(), meta))
			if got, want := routeForRequest(httptest.NewRecorder(), r), routeForPath(method, norm); got != want {
				t.Fatalf("%s %s: stamped route %+v, looked up %+v", method, p, got, want)
			}
		}
	}
}

// TestPassClientUpgradeMatchesPreRouteTable holds the Docker-only upgrade check
// to apipath's attach and exec start predicates.
func TestPassClientUpgradeMatchesPreRouteTable(t *testing.T) {
	var got bool
	h := PassClientUpgrade(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = passClientUpgrade(r) }))
	for _, p := range differentialPaths() {
		norm := filter.NormalizePath(p)
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			got = false
			r := &http.Request{Method: method, URL: &url.URL{Path: p}, Header: http.Header{}}
			h.ServeHTTP(httptest.NewRecorder(), r)
			want := method == http.MethodPost && (apipath.IsContainerAttachPath(norm) || apipath.IsExecStartPath(norm))
			if got != want {
				t.Errorf("PassClientUpgrade(%s %s) = %v, was %v", method, p, got, want)
			}
		}
	}
}
