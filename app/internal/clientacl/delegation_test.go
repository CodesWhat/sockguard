package clientacl

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const testPrefix = "com.sockguard.allow."

func TestPatternCovers(t *testing.T) {
	tests := []struct {
		name   string
		parent string
		child  string
		want   bool
	}{
		{"identical", "/containers/*/json", "/containers/*/json", true},
		{"deep parent covers literal", "/containers/**", "/containers/abc/json", true},
		{"deep parent covers bare prefix", "/containers/**", "/containers", true},
		{"deep parent covers single star child", "/containers/**", "/containers/*/json", true},
		{"deep parent covers nested deep child via slash", "/containers/**", "/containers/a/**", true},
		{"catch-all covers anything rooted", "/**", "/events", true},
		{"deep parent does not cover sibling prefix", "/containers/**", "/containersx", false},
		{"deep parent rejects child that collapses the slash", "/containers/**", "/containers/**x", false},
		{"deep parent rejects collapsible deep child", "/containers/**", "/containers/**/json", false},
		{"deep parent rejects other tree", "/containers/**", "/images/json", false},
		{"wildcard in parent prefix is not a literal prefix", "/containers/*/**", "/containers/**", false},
		{"single star parent covers literal", "/containers/*/json", "/containers/abc/json", true},
		{"single star parent does not span slash", "/containers/*/json", "/containers/a/b/json", false},
		{"single star parent does not cover wider star child", "/containers/*/json", "/containers/**", false},
		{"single star parent does not cover star child", "/containers/*", "/containers/a*", false},
		{"literal parent covers only itself", "/events", "/events/x", false},
		{"deep parent trailing literal covers literal", "/a/**/b", "/a/x/y/b", true},
		{"deep parent trailing literal rejects miss", "/a/**/b", "/a/x/y/c", false},
	}
	g := &callerGrants{patterns: map[string][]string{}, regexps: map[string]*regexp.Regexp{}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := g.patternCovers(tt.parent, tt.child); got != tt.want {
				t.Fatalf("patternCovers(%q, %q) = %v, want %v", tt.parent, tt.child, got, tt.want)
			}
		})
	}
}

func TestCallerGrantsCovers(t *testing.T) {
	g := newCallerGrants(map[string]string{
		testPrefix + "get":   "/containers/json, /events",
		testPrefix + "POST":  "/containers/create",
		testPrefix + "bogus": "/x",
		testPrefix + "put":   "no-slash",
		"unrelated":          "/**",
	}, testPrefix)

	tests := []struct {
		method, pattern string
		want            bool
	}{
		{http.MethodGet, "/events", true},
		{http.MethodGet, "/containers/json", true},
		{http.MethodGet, "/containers/create", false},
		{http.MethodPost, "/containers/create", true},
		{http.MethodPost, "/events", false},
		{http.MethodDelete, "/events", false},
		{http.MethodPut, "/no-slash", false},
	}
	for _, tt := range tests {
		if got := g.covers(tt.method, tt.pattern); got != tt.want {
			t.Errorf("covers(%s, %q) = %v, want %v", tt.method, tt.pattern, got, tt.want)
		}
	}
}

type delegationRun struct {
	status     int
	nextCalls  int
	nextBody   string
	meta       *logging.RequestMeta
	respBody   string
	reasonCode string
}

func runDelegation(t *testing.T, callerLabels map[string]string, method, path, body, mode string) delegationRun {
	t.Helper()
	var out delegationRun
	handler := middlewareWithDeps(testLogger(), Options{
		ContainerLabels: ContainerLabelOptions{Enabled: true, LabelPrefix: testPrefix},
	}, fakeResolver{
		found:  true,
		client: resolvedClient{Labels: callerLabels},
	}.resolveClient)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out.nextCalls++
		if r.Body != nil {
			b, _ := io.ReadAll(r.Body)
			out.nextBody = string(b)
		}
		w.WriteHeader(http.StatusCreated)
	}))

	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.RemoteAddr = "172.18.0.5:45678"
	out.meta = &logging.RequestMeta{RolloutMode: mode}
	req = req.WithContext(logging.WithMeta(req.Context(), out.meta))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	out.status = rec.Code
	out.respBody = rec.Body.String()
	out.reasonCode = out.meta.ReasonCode
	return out
}

func TestDelegationDeniesWiderChildLabels(t *testing.T) {
	caller := map[string]string{
		testPrefix + "get":  "/containers/json,/events",
		testPrefix + "post": "/containers/create,/libpod/containers/create,/services/create,/services/*/update",
	}
	tests := []struct {
		name   string
		path   string
		body   string
		denied bool
	}{
		{"docker child narrower", "/v1.45/containers/create", `{"Image":"x","Labels":{"com.sockguard.allow.get":"/events"}}`, false},
		{"docker child identical", "/containers/create", `{"Labels":{"com.sockguard.allow.get":"/containers/json,/events"}}`, false},
		{"docker child wider path", "/containers/create", `{"Labels":{"com.sockguard.allow.get":"/**"}}`, true},
		{"docker child other method", "/containers/create", `{"Labels":{"com.sockguard.allow.delete":"/containers/json"}}`, true},
		{"docker child method key case", "/containers/create", `{"Labels":{"com.sockguard.allow.GET":"/events"}}`, false},
		{"docker child lower-case labels field", "/containers/create", `{"labels":{"com.sockguard.allow.get":"/**"}}`, true},
		{"docker child malformed grant", "/containers/create", `{"Labels":{"com.sockguard.allow.get":""}}`, true},
		{"docker child unsupported method key", "/containers/create", `{"Labels":{"com.sockguard.allow.bogus":"/events"}}`, true},
		{"docker child rootless grant", "/containers/create", `{"Labels":{"com.sockguard.allow.get":"events"}}`, true},
		{"docker child no ACL labels", "/containers/create", `{"Labels":{"app":"web"}}`, false},
		{"docker child no labels", "/containers/create", `{"Image":"x"}`, false},
		{"docker child null labels", "/containers/create", `{"Labels":null}`, false},
		{"docker empty body", "/containers/create", ``, false},
		{"docker malformed JSON", "/containers/create", `{"Labels":`, true},
		{"docker non-string label value", "/containers/create", `{"Labels":{"a":1}}`, true},
		{"docker duplicate labels key", "/containers/create", `{"Labels":{"com.sockguard.allow.get":"/events"},"labels":{"com.sockguard.allow.get":"/**"}}`, true},
		{"libpod child wider", "/v5.0.0/libpod/containers/create", `{"labels":{"com.sockguard.allow.get":"/**"}}`, true},
		{"libpod child narrower", "/libpod/containers/create", `{"labels":{"com.sockguard.allow.get":"/events"}}`, false},
		{"service container labels wider", "/services/create", `{"TaskTemplate":{"ContainerSpec":{"Labels":{"com.sockguard.allow.get":"/**"}}}}`, true},
		{"service container labels narrower", "/services/create", `{"TaskTemplate":{"ContainerSpec":{"Labels":{"com.sockguard.allow.get":"/events"}}}}`, false},
		{"service top-level labels wider", "/services/create", `{"Labels":{"com.sockguard.allow.get":"/**"}}`, true},
		{"service update wider", "/services/web/update?version=3", `{"TaskTemplate":{"ContainerSpec":{"Labels":{"com.sockguard.allow.post":"/**"}}}}`, true},
		{"service update narrower", "/services/web/update?version=3", `{"TaskTemplate":{"ContainerSpec":{"Labels":{"com.sockguard.allow.post":"/containers/create"}}}}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := runDelegation(t, caller, http.MethodPost, tt.path, tt.body, "enforce")
			if tt.denied {
				if got.status != http.StatusForbidden || got.nextCalls != 0 {
					t.Fatalf("status=%d next=%d, want 403 and 0; body %s", got.status, got.nextCalls, got.respBody)
				}
				if got.reasonCode != reasonCodeClientLabelACLDelegationDenied || got.meta.Decision != logging.DecisionDeny {
					t.Fatalf("meta = %+v, want deny/%s", got.meta, reasonCodeClientLabelACLDelegationDenied)
				}
				return
			}
			if got.status != http.StatusCreated || got.nextCalls != 1 {
				t.Fatalf("status=%d next=%d, want 201 and 1; body %s", got.status, got.nextCalls, got.respBody)
			}
			if got.nextBody != tt.body {
				t.Fatalf("downstream body = %q, want %q", got.nextBody, tt.body)
			}
		})
	}
}

func TestDelegationLeavesOtherRequestsAlone(t *testing.T) {
	caller := map[string]string{testPrefix + "post": "/**", testPrefix + "get": "/**"}
	wide := `{"Labels":{"com.sockguard.allow.get":"/**"}}`
	tests := []struct {
		name, method, path string
	}{
		{"get request", http.MethodGet, "/containers/create"},
		{"other post", http.MethodPost, "/containers/abc/start"},
		{"exec create", http.MethodPost, "/containers/abc/exec"},
		{"service path without update", http.MethodPost, "/services/web/rollback"},
		{"libpod pod create", http.MethodPost, "/libpod/pods/create"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := runDelegation(t, map[string]string{testPrefix + "post": "/**", testPrefix + "get": "/**"}, tt.method, tt.path, wide, "enforce")
			if got.nextCalls != 1 || got.nextBody != wide {
				t.Fatalf("next=%d body=%q, want pass-through with body intact", got.nextCalls, got.nextBody)
			}
		})
	}
	// A caller whose own grants are the catch-all may hand out anything.
	got := runDelegation(t, caller, http.MethodPost, "/containers/create", wide, "enforce")
	if got.status != http.StatusCreated {
		t.Fatalf("catch-all caller status = %d, want 201", got.status)
	}
}

func TestDelegationSkipsCallersWithoutACLLabels(t *testing.T) {
	wide := `{"Labels":{"com.sockguard.allow.get":"/**"}}`
	for name, labels := range map[string]map[string]string{
		"no labels":       nil,
		"unrelated label": {"app": "compose"},
	} {
		t.Run(name, func(t *testing.T) {
			got := runDelegation(t, labels, http.MethodPost, "/containers/create", wide, "enforce")
			if got.status != http.StatusCreated || got.nextCalls != 1 || got.nextBody != wide {
				t.Fatalf("status=%d next=%d body=%q, want untouched pass-through", got.status, got.nextCalls, got.nextBody)
			}
		})
	}
}

func TestDelegationDeniesOversizedBody(t *testing.T) {
	caller := map[string]string{testPrefix + "post": "/containers/create"}
	body := `{"Image":"` + strings.Repeat("a", (1<<20)+10) + `"}`
	got := runDelegation(t, caller, http.MethodPost, "/containers/create", body, "enforce")
	if got.status != http.StatusForbidden || got.reasonCode != reasonCodeClientLabelACLDelegationDenied {
		t.Fatalf("status=%d code=%q, want 403/%s", got.status, got.reasonCode, reasonCodeClientLabelACLDelegationDenied)
	}
	if !strings.Contains(got.respBody, "could not be inspected") {
		t.Fatalf("body = %q, want the could-not-inspect message", got.respBody)
	}
}

func TestDelegationRolloutModes(t *testing.T) {
	caller := map[string]string{testPrefix + "post": "/containers/create"}
	wide := `{"Labels":{"com.sockguard.allow.get":"/**"}}`
	for _, mode := range []string{"warn", "audit"} {
		t.Run(mode, func(t *testing.T) {
			got := runDelegation(t, caller, http.MethodPost, "/containers/create", wide, mode)
			if got.status != http.StatusCreated || got.nextCalls != 1 || got.nextBody != wide {
				t.Fatalf("status=%d next=%d body=%q, want forwarded with body intact", got.status, got.nextCalls, got.nextBody)
			}
			if got.meta.Decision != logging.DecisionWouldDeny || got.reasonCode != reasonCodeClientLabelACLDelegationDenied {
				t.Fatalf("meta = %+v, want would_deny/%s", got.meta, reasonCodeClientLabelACLDelegationDenied)
			}
		})
	}
}

func TestDelegationStillRequiresCallerToBeAllowedTheRequest(t *testing.T) {
	caller := map[string]string{testPrefix + "get": "/events"}
	got := runDelegation(t, caller, http.MethodPost, "/containers/create", `{"Labels":{"x":"y"}}`, "enforce")
	if got.reasonCode != reasonCodeClientLabelPolicyDenied {
		t.Fatalf("reason = %q, want %s", got.reasonCode, reasonCodeClientLabelPolicyDenied)
	}
}

func TestDelegationConcurrentRequests(t *testing.T) {
	caller := map[string]string{testPrefix + "post": "/containers/create", testPrefix + "get": "/containers/**"}
	handler := middlewareWithDeps(testLogger(), Options{
		ContainerLabels: ContainerLabelOptions{Enabled: true, LabelPrefix: testPrefix},
	}, fakeResolver{found: true, client: resolvedClient{Labels: caller}}.resolveClient)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusCreated) }))

	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body, want := `{"Labels":{"com.sockguard.allow.get":"/containers/abc/json"}}`, http.StatusCreated
			if i%2 == 0 {
				body, want = `{"Labels":{"com.sockguard.allow.get":"/**"}}`, http.StatusForbidden
			}
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))
			req.RemoteAddr = "172.18.0.5:45678"
			req = req.WithContext(logging.WithMeta(req.Context(), &logging.RequestMeta{}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != want {
				t.Errorf("request %d status = %d, want %d", i, rec.Code, want)
			}
		}()
	}
	wg.Wait()
}
