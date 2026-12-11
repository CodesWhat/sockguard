package clientacl

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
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

// noImageLabels is an inspector for an image that carries no labels.
func noImageLabels(context.Context, string) (map[string]string, error) { return nil, nil }

func runDelegation(t *testing.T, callerLabels map[string]string, method, path, body, mode string) delegationRun {
	t.Helper()
	return runDelegationWith(t, callerLabels, noImageLabels, method, path, body, mode)
}

func runDelegationWith(t *testing.T, callerLabels map[string]string, inspect imageLabelInspector, method, path, body, mode string) delegationRun {
	t.Helper()
	var out delegationRun
	handler := middlewareWithImageInspector(testLogger(), Options{
		ContainerLabels: ContainerLabelOptions{Enabled: true, LabelPrefix: testPrefix},
	}, fakeResolver{
		found:  true,
		client: resolvedClient{ID: "resolved-parent", Labels: callerLabels},
	}.resolveClient, inspect)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

func TestComposeCreateInheritsCreatorACL(t *testing.T) {
	t.Parallel()
	parent := map[string]string{
		testPrefix + "get":  "/events",
		testPrefix + "post": "/containers/create,/libpod/containers/create,/libpod/pods/create",
	}
	for _, path := range []string{"/v1.45/containers/create", "/libpod/containers/create", "/libpod/pods/create"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			created := runDelegation(t, parent, http.MethodPost, path,
				`{"labels":{"com.docker.compose.project":"example"},"HostConfig":{"Memory":9007199254740993}}`, "enforce")
			if created.status != http.StatusCreated {
				t.Fatalf("create status = %d, want 201", created.status)
			}
			var stored struct {
				Labels     map[string]string
				HostConfig struct{ Memory int64 }
			}
			if err := json.Unmarshal([]byte(created.nextBody), &stored); err != nil {
				t.Fatal(err)
			}
			var provenance struct{ Creator string }
			if err := json.Unmarshal([]byte(stored.Labels[testPrefix+"delegated"]), &provenance); err != nil {
				t.Fatalf("missing managed creator label: %v", err)
			}
			if provenance.Creator != "resolved-parent" || stored.Labels["com.docker.compose.project"] != "example" ||
				stored.HostConfig.Memory != 9007199254740993 {
				t.Fatalf("creation did not preserve its creator, label and memory limit: %+v", stored)
			}
			if got := runDelegation(t, stored.Labels, http.MethodGet, "/events", "", "enforce"); got.nextCalls != 1 {
				t.Fatalf("child's inherited event access: status=%d, next=%d", got.status, got.nextCalls)
			}
			if got := runDelegation(t, stored.Labels, http.MethodGet, "/version", "", "enforce"); got.status != http.StatusForbidden || got.nextCalls != 0 {
				t.Fatalf("child's other read: status=%d, next=%d, want 403/0", got.status, got.nextCalls)
			}
			grandchild := runDelegation(t, stored.Labels, http.MethodPost, "/containers/create", `{"Image":"example"}`, "enforce")
			if grandchild.status != http.StatusCreated {
				t.Fatalf("grandchild create status = %d, want 201", grandchild.status)
			}
			stored.Labels = nil
			if err := json.Unmarshal([]byte(grandchild.nextBody), &stored); err != nil {
				t.Fatal(err)
			}
			if got := runDelegation(t, stored.Labels, http.MethodGet, "/events", "", "enforce"); got.nextCalls != 1 {
				t.Fatalf("grandchild's inherited event access: status=%d, next=%d", got.status, got.nextCalls)
			}
		})
	}
}

func assertDelegationStampOnly(t *testing.T, actual, expected string) {
	t.Helper()
	if expected == "" {
		if actual != "" {
			t.Fatalf("expected empty body, got %s", actual)
		}
		return
	}
	normalize := func(body string) map[string]any {
		dec := json.NewDecoder(strings.NewReader(body))
		dec.UseNumber()
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			t.Fatal(err)
		}
		for field, value := range doc {
			if !strings.EqualFold(field, "labels") {
				continue
			}
			delete(doc, field)
			if labels, ok := value.(map[string]any); ok {
				delete(labels, testPrefix+delegatedLabelSuffix)
				if len(labels) > 0 {
					doc["labels"] = labels
				}
			}
		}
		return doc
	}
	if !reflect.DeepEqual(normalize(actual), normalize(expected)) {
		t.Fatalf("delegation changed another field: got %s, want %s", actual, expected)
	}
}

func TestDelegatedACLRetainsNarrowerGrants(t *testing.T) {
	t.Parallel()
	parent := map[string]string{
		testPrefix + "get":  "/events,/version",
		testPrefix + "post": "/containers/create",
	}
	create := runDelegation(t, parent, http.MethodPost, "/containers/create",
		`{"Image":"example","Labels":{"com.sockguard.allow.get":"/events","com.sockguard.allow.delegated":"provided by caller"}}`, "enforce")
	if create.status != http.StatusCreated {
		t.Fatalf("create status = %d, want 201", create.status)
	}
	var stored struct{ Labels map[string]string }
	if err := json.Unmarshal([]byte(create.nextBody), &stored); err != nil {
		t.Fatal(err)
	}
	if got := runDelegation(t, stored.Labels, http.MethodGet, "/events", "", "enforce"); got.nextCalls != 1 {
		t.Fatalf("child's own event grant: status=%d, next=%d", got.status, got.nextCalls)
	}
	if got := runDelegation(t, stored.Labels, http.MethodGet, "/version", "", "enforce"); got.status != http.StatusForbidden {
		t.Fatalf("child's omitted version grant: status=%d, want 403", got.status)
	}
	stored.Labels[testPrefix+"get"] = "/events,/version"
	if got := runDelegation(t, stored.Labels, http.MethodGet, "/version", "", "enforce"); got.status != http.StatusBadGateway || got.nextCalls != 0 {
		t.Fatalf("incompatible stored grants: status=%d, next=%d, want 502 and 0", got.status, got.nextCalls)
	}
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
		{"service container labels narrower", "/services/create", `{"TaskTemplate":{"ContainerSpec":{"Labels":{"com.sockguard.allow.get":"/events"}}}}`, true},
		{"service top-level labels wider", "/services/create", `{"Labels":{"com.sockguard.allow.get":"/**"}}`, true},
		{"service update wider", "/services/web/update?version=3", `{"TaskTemplate":{"ContainerSpec":{"Labels":{"com.sockguard.allow.post":"/**"}}}}`, true},
		{"service update narrower", "/services/web/update?version=3", `{"TaskTemplate":{"ContainerSpec":{"Labels":{"com.sockguard.allow.post":"/containers/create"}}}}`, true},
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
			assertDelegationStampOnly(t, got.nextBody, tt.body)
		})
	}
}

// Swarm task containers inherit the labels of an image the nodes pull, which
// the manager cannot inspect. A label-restricted caller is refused a service
// create or update even when the body carries no labels at all.
func TestDelegationRefusesServicesForRestrictedCallers(t *testing.T) {
	restricted := map[string]string{
		testPrefix + "get":  "/containers/json,/events",
		testPrefix + "post": "/services/create,/services/*/update",
	}
	unrestricted := map[string]string{}
	for _, m := range grantMethods {
		unrestricted[testPrefix+strings.ToLower(m)] = "/**"
	}
	paths := []string{"/services/create", "/v1.45/services/create", "/services/web/update?version=3"}
	bodies := map[string]string{
		"empty label map": `{"Labels":{},"TaskTemplate":{"ContainerSpec":{"Image":"app:1","Labels":{}}}}`,
		"no labels":       `{"TaskTemplate":{"ContainerSpec":{"Image":"app:1"}}}`,
		"empty body":      ``,
	}
	for _, path := range paths {
		for name, body := range bodies {
			t.Run("denied "+name+" "+path, func(t *testing.T) {
				got := runDelegation(t, restricted, http.MethodPost, path, body, "enforce")
				if got.status != http.StatusForbidden || got.nextCalls != 0 {
					t.Fatalf("status=%d next=%d, want 403 and 0; body %s", got.status, got.nextCalls, got.respBody)
				}
				if got.reasonCode != reasonCodeClientLabelACLDelegationDenied || got.meta.Decision != logging.DecisionDeny {
					t.Fatalf("meta = %+v, want deny/%s", got.meta, reasonCodeClientLabelACLDelegationDenied)
				}
				if !strings.Contains(got.respBody, "Swarm service") {
					t.Fatalf("body = %q, want the service message", got.respBody)
				}
			})
			t.Run("admitted for unrestricted "+name+" "+path, func(t *testing.T) {
				got := runDelegation(t, unrestricted, http.MethodPost, path, body, "enforce")
				if got.status != http.StatusCreated || got.nextCalls != 1 || got.nextBody != body {
					t.Fatalf("status=%d next=%d body=%q, want forwarded with body intact", got.status, got.nextCalls, got.nextBody)
				}
			})
		}
	}
	t.Run("warn mode forwards and records would-deny", func(t *testing.T) {
		got := runDelegation(t, restricted, http.MethodPost, "/services/create", bodies["empty label map"], "warn")
		if got.nextCalls != 1 || got.meta.Decision != logging.DecisionWouldDeny || got.reasonCode != reasonCodeClientLabelACLDelegationDenied {
			t.Fatalf("next=%d meta=%+v, want forwarded and would_deny/%s", got.nextCalls, got.meta, reasonCodeClientLabelACLDelegationDenied)
		}
	})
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
	}, fakeResolver{found: true, client: resolvedClient{ID: "resolved-parent", Labels: caller}}.resolveClient)(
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

func TestDelegationInspectsImageLabels(t *testing.T) {
	caller := map[string]string{
		testPrefix + "post": "/containers/create,/libpod/containers/create,/libpod/pods/create",
		testPrefix + "get":  "/containers/json,/events",
	}
	wideImage := map[string]string{testPrefix + "get": "/**"}
	narrowImage := map[string]string{testPrefix + "get": "/events"}
	inspector := func(labels map[string]string, err error, seen *string) imageLabelInspector {
		return func(_ context.Context, ref string) (map[string]string, error) {
			if seen != nil {
				*seen = ref
			}
			return labels, err
		}
	}
	tests := []struct {
		name    string
		inspect imageLabelInspector
		path    string
		body    string
		denied  bool
		msg     string
	}{
		{"docker image wider than caller", inspector(wideImage, nil, nil), "/containers/create", `{"Image":"app:1"}`, true, delegationDeniedMessage},
		{"docker image narrower", inspector(narrowImage, nil, nil), "/containers/create", `{"Image":"app:1"}`, false, ""},
		{"docker image without labels", inspector(nil, nil, nil), "/containers/create", `{"Image":"app:1"}`, false, ""},
		{"docker image wide label overridden narrower by body", inspector(wideImage, nil, nil), "/containers/create", `{"Image":"app:1","Labels":{"com.sockguard.allow.get":"/events"}}`, false, ""},
		{"docker image narrow label overridden wider by body", inspector(narrowImage, nil, nil), "/containers/create", `{"Image":"app:1","Labels":{"com.sockguard.allow.get":"/**"}}`, true, delegationDeniedMessage},
		{"docker image wide label on another key survives body", inspector(wideImage, nil, nil), "/containers/create", `{"Image":"app:1","Labels":{"com.sockguard.allow.head":"/events"}}`, true, delegationDeniedMessage},
		{"docker image malformed grant", inspector(map[string]string{testPrefix + "get": "events"}, nil, nil), "/containers/create", `{"Image":"app:1"}`, true, delegationDeniedMessage},
		{"docker image non-ACL labels ignored", inspector(map[string]string{"maintainer": "x"}, nil, nil), "/containers/create", `{"Image":"app:1"}`, false, ""},
		{"docker inspect error", inspector(nil, errors.New("boom"), nil), "/containers/create", `{"Image":"app:1"}`, true, delegationUninspectableMsg},
		{"docker image missing", inspector(nil, errors.New("docker image inspect status 404"), nil), "/containers/create", `{"Image":"gone:1","Labels":{"app":"x"}}`, true, delegationUninspectableMsg},
		{"docker no image skips inspect", inspector(nil, errors.New("must not be called"), nil), "/containers/create", `{"Labels":{"app":"x"}}`, false, ""},
		{"libpod image wider than caller", inspector(wideImage, nil, nil), "/v5.0.0/libpod/containers/create", `{"image":"app:1"}`, true, delegationDeniedMessage},
		{"libpod image narrower", inspector(narrowImage, nil, nil), "/libpod/containers/create", `{"image":"app:1"}`, false, ""},
		{"libpod inspect error", inspector(nil, errors.New("boom"), nil), "/libpod/containers/create", `{"image":"app:1"}`, true, delegationUninspectableMsg},
		{"libpod rootfs has no image", inspector(nil, errors.New("must not be called"), nil), "/libpod/containers/create", `{"rootfs":"/r"}`, false, ""},
		{"pod infra image wider", inspector(wideImage, nil, nil), "/libpod/pods/create", `{"infra_image":"pause:1"}`, true, delegationDeniedMessage},
		{"pod labels wider", inspector(nil, nil, nil), "/libpod/pods/create", `{"labels":{"com.sockguard.allow.get":"/**"}}`, true, delegationDeniedMessage},
		{"pod without infra image", inspector(nil, errors.New("must not be called"), nil), "/libpod/pods/create", `{"labels":{"app":"x"}}`, false, ""},
		{"nil inspector fails closed", nil, "/containers/create", `{"Image":"app:1"}`, true, delegationUninspectableMsg},
		{"nil inspector without image is fine", nil, "/containers/create", `{"Labels":{"app":"x"}}`, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := runDelegationWith(t, caller, tt.inspect, http.MethodPost, tt.path, tt.body, "enforce")
			if tt.denied {
				if got.status != http.StatusForbidden || got.nextCalls != 0 || got.reasonCode != reasonCodeClientLabelACLDelegationDenied {
					t.Fatalf("status=%d next=%d code=%q, want 403/0/%s", got.status, got.nextCalls, got.reasonCode, reasonCodeClientLabelACLDelegationDenied)
				}
				if !strings.Contains(got.respBody, tt.msg) {
					t.Fatalf("body = %q, want %q", got.respBody, tt.msg)
				}
				return
			}
			if got.status != http.StatusCreated || got.nextCalls != 1 {
				t.Fatalf("status=%d next=%d body=%q, want forwarded", got.status, got.nextCalls, got.nextBody)
			}
			assertDelegationStampOnly(t, got.nextBody, tt.body)
		})
	}
}

func TestDelegationInspectsTheReferencedImage(t *testing.T) {
	var seen string
	caller := map[string]string{testPrefix + "post": "/containers/create"}
	got := runDelegationWith(t, caller, func(_ context.Context, ref string) (map[string]string, error) {
		seen = ref
		return nil, nil
	}, http.MethodPost, "/containers/create", `{"Image":"ghcr.io/acme/app:1"}`, "enforce")
	if got.status != http.StatusCreated || seen != "ghcr.io/acme/app:1" {
		t.Fatalf("status=%d inspected=%q, want 201 and the body's image", got.status, seen)
	}
}

func TestDelegationImageInspectRolloutMode(t *testing.T) {
	caller := map[string]string{testPrefix + "post": "/containers/create"}
	wide := func(context.Context, string) (map[string]string, error) {
		return map[string]string{testPrefix + "get": "/**"}, nil
	}
	body := `{"Image":"app:1"}`
	got := runDelegationWith(t, caller, wide, http.MethodPost, "/containers/create", body, "warn")
	if got.status != http.StatusCreated || got.nextCalls != 1 || got.nextBody != body {
		t.Fatalf("status=%d next=%d body=%q, want forwarded with body intact", got.status, got.nextCalls, got.nextBody)
	}
	if got.meta.Decision != logging.DecisionWouldDeny || got.reasonCode != reasonCodeClientLabelACLDelegationDenied {
		t.Fatalf("meta = %+v, want would_deny/%s", got.meta, reasonCodeClientLabelACLDelegationDenied)
	}
}

func TestDelegationRefusesOpaqueRestoresForRestrictedCallers(t *testing.T) {
	path := "/v5.8.1/libpod/containers/example/restore"
	caller := map[string]string{testPrefix + "post": "/libpod/containers/*/restore"}
	got := runDelegation(t, caller, http.MethodPost, path, "", "enforce")
	if got.status != http.StatusForbidden || got.nextCalls != 0 || got.reasonCode != reasonCodeClientLabelACLDelegationDenied {
		t.Fatalf("status=%d, next=%d, reason=%q, want delegation denial", got.status, got.nextCalls, got.reasonCode)
	}
}

func TestDelegationPlayKube(t *testing.T) {
	yaml := "apiVersion: v1\nkind: Pod\nmetadata:\n  labels:\n    com.sockguard.allow.get: /**\n"
	all := map[string]string{}
	for _, m := range grantMethods {
		all[testPrefix+strings.ToLower(m)] = "/**"
	}
	partial := map[string]string{}
	for k, v := range all {
		partial[k] = v
	}
	delete(partial, testPrefix+"trace")
	allowKube := func(labels map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range labels {
			out[k] = v
		}
		out[testPrefix+"post"] = "/libpod/**"
		return out
	}

	for _, path := range []string{"/libpod/play/kube", "/v5.0.0/libpod/kube/play"} {
		t.Run("denied for narrower caller "+path, func(t *testing.T) {
			caller := map[string]string{testPrefix + "post": "/libpod/**", testPrefix + "get": "/containers/**"}
			got := runDelegation(t, caller, http.MethodPost, path, yaml, "enforce")
			if got.status != http.StatusForbidden || got.nextCalls != 0 || got.reasonCode != reasonCodeClientLabelACLDelegationDenied {
				t.Fatalf("status=%d next=%d code=%q, want 403/0/%s", got.status, got.nextCalls, got.reasonCode, reasonCodeClientLabelACLDelegationDenied)
			}
			if !strings.Contains(got.respBody, "kube YAML") {
				t.Fatalf("body = %q, want the kube message", got.respBody)
			}
		})
	}
	t.Run("denied when one method is missing", func(t *testing.T) {
		got := runDelegation(t, allowKube(partial), http.MethodPost, "/libpod/play/kube", yaml, "enforce")
		if got.status != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", got.status)
		}
	})
	t.Run("allowed for an unrestricted caller", func(t *testing.T) {
		got := runDelegation(t, all, http.MethodPost, "/libpod/play/kube", yaml, "enforce")
		if got.status != http.StatusCreated || got.nextCalls != 1 || got.nextBody != yaml {
			t.Fatalf("status=%d next=%d body=%q, want forwarded with body intact", got.status, got.nextCalls, got.nextBody)
		}
	})
	t.Run("warn mode forwards and records would-deny", func(t *testing.T) {
		caller := map[string]string{testPrefix + "post": "/libpod/**"}
		got := runDelegation(t, caller, http.MethodPost, "/libpod/play/kube", yaml, "warn")
		if got.nextCalls != 1 || got.meta.Decision != logging.DecisionWouldDeny {
			t.Fatalf("next=%d meta=%+v, want forwarded and would_deny", got.nextCalls, got.meta)
		}
	})
}

func TestUpstreamResolverImageLabels(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		switch {
		case strings.Contains(gotPath, "missing"):
			http.NotFound(w, r)
		case strings.Contains(gotPath, "garbled"):
			_, _ = w.Write([]byte(`{"Config":`))
		default:
			_, _ = w.Write([]byte(`{"Config":{"Labels":{"com.sockguard.allow.get":"/**"}}}`))
		}
	}))
	defer srv.Close()
	rewrite := func(ref string) (map[string]string, error) {
		return upstreamResolver{client: &http.Client{Transport: rewriteTo{base: srv.URL}}}.imageLabels(context.Background(), ref)
	}

	labels, err := rewrite("ghcr.io/acme/app:1")
	if err != nil || labels[testPrefix+"get"] != "/**" {
		t.Fatalf("labels=%v err=%v, want the baked grant", labels, err)
	}
	if gotPath != "/images/ghcr.io%2Facme%2Fapp:1/json" {
		t.Fatalf("path = %q, want an escaped image inspect path", gotPath)
	}
	if _, err := rewrite("missing:1"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("err = %v, want a 404 error", err)
	}
	if _, err := rewrite("garbled:1"); err == nil {
		t.Fatal("want a decode error")
	}
	if _, err := (upstreamResolver{client: &http.Client{Transport: rewriteTo{base: "http://127.0.0.1:1"}}}).imageLabels(context.Background(), "x"); err == nil {
		t.Fatal("want a transport error")
	}
}

// rewriteTo sends every request to base, keeping the path.
type rewriteTo struct{ base string }

func (rt rewriteTo) RoundTrip(r *http.Request) (*http.Response, error) {
	u, err := url.Parse(rt.base)
	if err != nil {
		return nil, err
	}
	r2 := r.Clone(r.Context())
	r2.URL.Scheme, r2.URL.Host = u.Scheme, u.Host
	return http.DefaultTransport.RoundTrip(r2)
}

func TestDelegationDeniesJoiningAnotherNetworkNamespace(t *testing.T) {
	caller := map[string]string{testPrefix + "post": "/containers/create,/libpod/containers/create,/libpod/pods/create"}
	tests := []struct {
		name   string
		path   string
		body   string
		denied bool
	}{
		{"docker container network mode", "/containers/create", `{"Image":"alpine","HostConfig":{"NetworkMode":"container:privileged-tool"}}`, true},
		{"docker container network mode mixed case field", "/containers/create", `{"Image":"alpine","hostconfig":{"networkmode":"container:privileged-tool"}}`, true},
		{"docker container network mode upper case value", "/containers/create", `{"Image":"alpine","HostConfig":{"NetworkMode":"Container:privileged-tool"}}`, true},
		{"docker ns path network mode", "/containers/create", `{"Image":"alpine","HostConfig":{"NetworkMode":"ns:/proc/1/ns/net"}}`, true},
		{"docker bridge network mode", "/containers/create", `{"Image":"alpine","HostConfig":{"NetworkMode":"bridge"}}`, false},
		{"docker no host config", "/containers/create", `{"Image":"alpine"}`, false},
		{"libpod container netns", "/libpod/containers/create", `{"image":"alpine","netns":{"nsmode":"container","value":"privileged-tool"}}`, true},
		{"libpod path netns", "/libpod/containers/create", `{"image":"alpine","netns":{"nsmode":"path","value":"/proc/1/ns/net"}}`, true},
		{"libpod pod membership", "/libpod/containers/create", `{"image":"alpine","pod":"privileged-pod"}`, true},
		{"libpod bridge netns", "/libpod/containers/create", `{"image":"alpine","netns":{"nsmode":"bridge"}}`, false},
		{"pod container netns", "/libpod/pods/create", `{"netns":{"nsmode":"container","value":"privileged-tool"}}`, true},
		{"pod private netns", "/libpod/pods/create", `{"netns":{"nsmode":"private"}}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := runDelegationWith(t, caller, noImageLabels, http.MethodPost, tt.path, tt.body, "enforce")
			if tt.denied {
				if got.status != http.StatusForbidden || got.nextCalls != 0 || got.reasonCode != reasonCodeClientLabelACLDelegationDenied {
					t.Fatalf("status=%d next=%d code=%q, want 403/0/%s", got.status, got.nextCalls, got.reasonCode, reasonCodeClientLabelACLDelegationDenied)
				}
				if !strings.Contains(got.respBody, delegationNetNSDeniedMsg) {
					t.Fatalf("body = %q, want %q", got.respBody, delegationNetNSDeniedMsg)
				}
				return
			}
			if got.status != http.StatusCreated || got.nextCalls != 1 {
				t.Fatalf("status=%d next=%d, want forwarded", got.status, got.nextCalls)
			}
		})
	}

	body := `{"Image":"alpine","HostConfig":{"NetworkMode":"container:privileged-tool"}}`
	t.Run("warn mode records would-deny and forwards", func(t *testing.T) {
		got := runDelegationWith(t, caller, noImageLabels, http.MethodPost, "/containers/create", body, "warn")
		if got.status != http.StatusCreated || got.nextCalls != 1 || got.meta.ReasonCode != reasonCodeClientLabelACLDelegationDenied {
			t.Fatalf("status=%d next=%d code=%q, want forwarded with would-deny", got.status, got.nextCalls, got.meta.ReasonCode)
		}
	})
	t.Run("unrestricted caller may join", func(t *testing.T) {
		all := map[string]string{}
		for _, m := range []string{"get", "head", "post", "put", "delete", "patch", "options", "connect", "trace"} {
			all[testPrefix+m] = "/**"
		}
		got := runDelegationWith(t, all, noImageLabels, http.MethodPost, "/containers/create", body, "enforce")
		if got.status != http.StatusCreated || got.nextCalls != 1 {
			t.Fatalf("status=%d next=%d, want forwarded", got.status, got.nextCalls)
		}
	})
}
