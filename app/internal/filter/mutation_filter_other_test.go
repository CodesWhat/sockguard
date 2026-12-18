package filter

// Survivors of the filter-other mutation leg (files m through z) that no test
// can tell apart from the original:
//
//   - middleware.go inspectSeverity assertion: High-Medium is 1-0, so High+Medium
//     is the same compile-time constant.
//   - registry_auth.go len(decoded) > max: base64 expands, so a decode longer
//     than the cap needs an encoded header already over it, which the check
//     above refuses.
//   - resource_limit_guard.go make(map, a-b): a capacity hint only.
//   - resource_limit_guard.go parseCgroupLimit n < 0 and boundedUint64AsInt64
//     value > MaxInt64: the boundary value returns the same number either way.
//   - rule_query.go a > b: two distinct map keys are never equal.
//   - rules.go len(cr.body) > 0: matchesBody passes a rule with no constraints.
//   - spool_budget.go release n <= 0: release(0) subtracts nothing.

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

// evaluateRequestPolicyBounded logs a failure to apply or clear the read
// deadline, and only a failure.
func TestMutationFilterOtherBoundedPolicyDeadlineLogs(t *testing.T) {
	const (
		notApplied = "slowloris read deadline not applied"
		notCleared = "failed to clear slowloris read deadline"
	)
	boom := errors.New("deadline boom")
	tests := []struct {
		name        string
		errs        []error
		wantApplied bool
		wantCleared bool
	}{
		{name: "both succeed", errs: []error{nil, nil}},
		{name: "both unsupported", errs: []error{http.ErrNotSupported, http.ErrNotSupported}},
		{name: "set fails", errs: []error{boom, nil}, wantApplied: true},
		{name: "clear fails", errs: []error{nil, boom}, wantCleared: true},
		{name: "both fail", errs: []error{boom, boom}, wantApplied: true, wantCleared: true},
	}
	rules := bodyRuleRules(t, map[string][]string{"name": {"team-*"}}, ActionAllow, 0)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger, buf := debugCaptureLogger()
			w := &sequencedDeadlineWriter{ResponseWriter: httptest.NewRecorder(), errs: tt.errs}
			req := postJSON("/libpod/containers/create", `{"name":"team-app"}`)
			evaluateRequestPolicyBounded(logger, w, req, rules, "/libpod/containers/create", "/libpod/containers/create", false)
			if w.calls != 2 {
				t.Fatalf("SetReadDeadline calls = %d, want 2", w.calls)
			}
			out := buf.String()
			assertLogged(t, out, notApplied, "DEBUG", boom.Error(), tt.wantApplied)
			assertLogged(t, out, notCleared, "ERROR", boom.Error(), tt.wantCleared)
		})
	}
}

// An endpoint config decoded with no bytes at all is an error, never an index
// out of range.
func TestMutationFilterOtherEndpointConfigEmptyInput(t *testing.T) {
	var c networkEndpointConfig
	if err := c.UnmarshalJSON(nil); err == nil {
		t.Fatal("UnmarshalJSON(nil) = nil, want a decode error")
	}
	if err := c.UnmarshalJSON([]byte("  ")); err == nil {
		t.Fatal("UnmarshalJSON(blank) = nil, want a decode error")
	}
}

// Decoding into a map that already has entries keeps them.
func TestMutationFilterOtherEndpointConfigMapKeepsExistingEntries(t *testing.T) {
	existing := &networkEndpointConfig{}
	m := endpointConfigMap{"keep": existing}
	if err := m.UnmarshalJSON([]byte(`{"new":{}}`)); err != nil {
		t.Fatalf("UnmarshalJSON: %v", err)
	}
	if m["keep"] != existing {
		t.Fatalf("existing entry replaced: %v", m)
	}
	if _, ok := m["new"]; !ok {
		t.Fatalf("decoded entry missing: %v", m)
	}
}

func TestMutationFilterOtherCountObjectKeys(t *testing.T) {
	tests := []struct {
		name string
		data string
		want int
	}{
		{"empty object", `{}`, 0},
		{"one key", `{"a":1}`, 1},
		{"two keys", `{"a":1,"b":2}`, 2},
		{"nested objects and arrays", `{"a":{"b":1,"c":2},"d":[1,{"e":3}],"f":4}`, 3},
		{"structural bytes inside strings", `{"a:b{[":"x:y]}"}`, 1},
		{"escaped quote inside a key", `{"a\"b:c":1,"d":2}`, 2},
		{"escaped backslash before the closing quote", `{"a\\":1,"b":2}`, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := countObjectKeys([]byte(tt.data)); got != tt.want {
				t.Fatalf("countObjectKeys(%s) = %d, want %d", tt.data, got, tt.want)
			}
		})
	}
}

func offlineRequest(method, path, body string) *http.Request {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != "" {
		req.ContentLength = int64(len(body))
	}
	return req
}

func TestMutationFilterOtherInspectBodyOffline(t *testing.T) {
	const (
		execNote     = "exec target protection label"
		upstreamNote = "upstream engine checks"
		startNote    = "exec start check"
	)
	hasNote := func(res OfflineBodyResult, sub string) bool {
		for _, n := range res.NotEvaluated {
			if strings.Contains(n, sub) {
				return true
			}
		}
		return false
	}
	tests := []struct {
		name         string
		method, path string
		body         string
		inspected    bool
		denied       bool
		wantNotes    []string
		wantNoNotes  []string
	}{
		{name: "container create allowed", method: http.MethodPost, path: "/containers/create", body: `{"Image":"alpine"}`,
			inspected: true, wantNotes: []string{upstreamNote}, wantNoNotes: []string{execNote, startNote}},
		{name: "container create privileged is denied", method: http.MethodPost, path: "/containers/create", body: `{"Image":"alpine","HostConfig":{"Privileged":true}}`,
			inspected: true, denied: true, wantNotes: []string{upstreamNote}, wantNoNotes: []string{execNote, startNote}},
		{name: "exec create", method: http.MethodPost, path: "/containers/abc/exec", body: `{"Cmd":["ls"]}`,
			inspected: true, denied: true, wantNotes: []string{execNote}, wantNoNotes: []string{upstreamNote, startNote}},
		{name: "build", method: http.MethodPost, path: "/build", body: "",
			inspected: true, wantNotes: []string{upstreamNote}, wantNoNotes: []string{execNote, startNote}},
		{name: "image push", method: http.MethodPost, path: "/images/example.com/app/push", body: "",
			inspected: true, wantNotes: []string{upstreamNote}, wantNoNotes: []string{execNote, startNote}},
		{name: "exec start posts nothing to inspect", method: http.MethodPost, path: "/exec/abc/start", body: `{}`,
			wantNotes: []string{startNote}, wantNoNotes: []string{execNote, upstreamNote}},
		{name: "libpod exec start posts nothing to inspect", method: http.MethodPost, path: "/libpod/exec/abc/start", body: `{}`,
			wantNotes: []string{startNote}, wantNoNotes: []string{execNote, upstreamNote}},
		{name: "exec start path on another method is not the start check", method: http.MethodGet, path: "/exec/abc/start",
			wantNoNotes: []string{execNote, upstreamNote, startNote}},
		{name: "container stop has no body inspector", method: http.MethodPost, path: "/containers/abc/stop",
			wantNoNotes: []string{execNote, upstreamNote, startNote}},
		{name: "read has no body inspector", method: http.MethodGet, path: "/containers/json",
			wantNoNotes: []string{execNote, upstreamNote, startNote}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := InspectBodyOffline(nil, offlineRequest(tt.method, tt.path, tt.body), PolicyConfig{}, MutationOptions{})
			if res.Inspected != tt.inspected {
				t.Errorf("Inspected = %v, want %v (%+v)", res.Inspected, tt.inspected, res)
			}
			if res.Denied != tt.denied {
				t.Errorf("Denied = %v, want %v (%+v)", res.Denied, tt.denied, res)
			}
			if tt.denied && (res.Reason == "" || res.ReasonCode == "" || res.Status == 0) {
				t.Errorf("denied result carries no reason, code or status: %+v", res)
			}
			if !tt.denied && (res.Reason != "" || res.ReasonCode != "" || res.Status != 0 || res.Hard) {
				t.Errorf("allowed result carries denial fields: %+v", res)
			}
			for _, n := range tt.wantNotes {
				if !hasNote(res, n) {
					t.Errorf("NotEvaluated %q missing %q", res.NotEvaluated, n)
				}
			}
			for _, n := range tt.wantNoNotes {
				if hasNote(res, n) {
					t.Errorf("NotEvaluated %q has unexpected %q", res.NotEvaluated, n)
				}
			}
			if len(res.NotEvaluated) != len(tt.wantNotes) {
				t.Errorf("NotEvaluated = %q, want %d notes", res.NotEvaluated, len(tt.wantNotes))
			}
		})
	}
}

// A nil logger is replaced, and a logger that is passed is the one used.
func TestInspectBodyOfflineReportsNodeLabelLookupOnly(t *testing.T) {
	for _, tc := range []struct {
		name       string
		body       io.Reader
		wantStatus int
		wantLookup bool
	}{
		{"missing node inspector", strings.NewReader(`{"Labels":{}}`), http.StatusBadGateway, true},
		{"unreadable body", iotest.ErrReader(errors.New("read failed")), http.StatusForbidden, false},
		{"denied role change", strings.NewReader(`{"Role":"manager"}`), http.StatusForbidden, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/nodes/test-node/update?version=1", tc.body)
			result := InspectBodyOffline(nil, request, PolicyConfig{}, MutationOptions{})
			if !result.Inspected || !result.Denied || result.Status != tc.wantStatus {
				t.Fatalf("unexpected inspection result: %+v, want denial with status %d", result, tc.wantStatus)
			}
			if tc.wantLookup {
				if len(result.NotEvaluated) != 1 || !strings.Contains(result.NotEvaluated[0], "current node labels") {
					t.Errorf("NotEvaluated = %q, want the skipped node label lookup", result.NotEvaluated)
				}
			} else if len(result.NotEvaluated) != 0 {
				t.Errorf("NotEvaluated = %q, want no skipped lookups", result.NotEvaluated)
			}
		})
	}
}

func TestMutationFilterOtherInspectBodyOfflineLogger(t *testing.T) {
	badBody := func() *http.Request {
		return offlineRequest(http.MethodPost, "/containers/create", `{"Image":`)
	}
	res := InspectBodyOffline(nil, badBody(), PolicyConfig{}, MutationOptions{})
	if !res.Denied {
		t.Fatalf("malformed create body not denied: %+v", res)
	}
	logger, buf := debugCaptureLogger()
	res = InspectBodyOffline(logger, badBody(), PolicyConfig{}, MutationOptions{})
	if !res.Denied {
		t.Fatalf("malformed create body not denied: %+v", res)
	}
	if buf.Len() == 0 {
		t.Fatal("the supplied logger saw nothing, want the inspector to log through it")
	}
}

func TestMutationFilterOtherUpperHTTPMethodASCII(t *testing.T) {
	for _, method := range []string{
		"get", "GET", "Get", "gEt", "a", "z", "A", "Z", "m", "`", "{", "`a{z`", "post!", "g\x7fet",
		"\x80", "\x80a", "a\x80", "gét", "ſet",
	} {
		if got, want := upperHTTPMethodASCII(method), strings.ToUpper(method); got != want {
			t.Errorf("upperHTTPMethodASCII(%q) = %q, want %q", method, got, want)
		}
	}
}

func stampRequest(method, path, body string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.ContentLength = int64(len(body))
	return req
}

func stampedBody(t *testing.T, r *http.Request) string {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("read stamped body: %v", err)
	}
	if int64(len(b)) != r.ContentLength {
		t.Errorf("ContentLength = %d, body is %d bytes", r.ContentLength, len(b))
	}
	return string(b)
}

func TestMutationFilterOtherStampWorkloadCreateLabel(t *testing.T) {
	tests := []struct {
		name string
		path string
		body string
		want string
	}{
		{"docker create", "/containers/create", `{"Image":"x","Labels":{"a":"b"}}`, `{"Image":"x","Labels":{"a":"b","k":"v"}}`},
		{"docker create without labels", "/v1.45/containers/create", `{"Image":"x"}`, `{"Image":"x","Labels":{"k":"v"}}`},
		{"libpod container create", "/libpod/containers/create", `{"image":"x","labels":{"a":"b"}}`, `{"image":"x","labels":{"a":"b","k":"v"}}`},
		{"libpod pod create", "/v5.0.0/libpod/pods/create", `{"name":"p"}`, `{"labels":{"k":"v"},"name":"p"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := stampRequest(http.MethodPost, tt.path, tt.body)
			if err := StampWorkloadCreateLabel(httptest.NewRecorder(), req, "k", "v"); err != nil {
				t.Fatalf("StampWorkloadCreateLabel: %v", err)
			}
			if got := stampedBody(t, req); got != tt.want {
				t.Fatalf("stamped body = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestMutationFilterOtherStampWorkloadCreateLabelRefusals(t *testing.T) {
	tests := []struct {
		name string
		path string
		body string
	}{
		{"route takes no create labels", "/services/create", `{}`},
		{"unrelated route", "/containers/json", `{}`},
		{"body is not JSON", "/containers/create", `{"Image":`},
		{"labels is not an object", "/containers/create", `{"Labels":"nope"}`},
		{"empty body", "/containers/create", ``},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := stampRequest(http.MethodPost, tt.path, tt.body)
			if err := StampWorkloadCreateLabel(httptest.NewRecorder(), req, "k", "v"); err == nil {
				t.Fatal("StampWorkloadCreateLabel = nil, want an error")
			}
		})
	}
}

func TestMutationFilterOtherStampWorkloadCreateLabelBodyReadError(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/containers/create", nil)
	req.Body = failingBody{}
	if err := StampWorkloadCreateLabel(httptest.NewRecorder(), req, "k", "v"); err == nil {
		t.Fatal("StampWorkloadCreateLabel = nil, want the read error")
	}
}

// The stamped body may be exactly the create cap and no larger.
func TestMutationFilterOtherStampWorkloadCreateLabelSizeCap(t *testing.T) {
	build := func(pad int) string {
		return `{"Labels":{"pad":"` + strings.Repeat("x", pad) + `"}}`
	}
	stamped := func(pad int) int {
		return len(`{"Labels":{"k":"v","pad":"`+strings.Repeat("x", pad)) + len(`"}}`)
	}
	exact := maxContainerCreateBodyBytes - stamped(0)

	req := stampRequest(http.MethodPost, "/containers/create", build(exact))
	if err := StampWorkloadCreateLabel(httptest.NewRecorder(), req, "k", "v"); err != nil {
		t.Fatalf("a stamped body of exactly %d bytes was refused: %v", maxContainerCreateBodyBytes, err)
	}
	if got := stampedBody(t, req); len(got) != maxContainerCreateBodyBytes {
		t.Fatalf("stamped body is %d bytes, want %d", len(got), maxContainerCreateBodyBytes)
	}

	req = stampRequest(http.MethodPost, "/containers/create", build(exact+1))
	err := StampWorkloadCreateLabel(httptest.NewRecorder(), req, "k", "v")
	if err == nil || !isBodyTooLargeError(err) {
		t.Fatalf("a stamped body one byte over the cap gave %v, want a body-too-large error", err)
	}
}

func TestMutationFilterOtherInternalNetworkModeRefs(t *testing.T) {
	tests := []struct {
		mode        string
		wantRefs    []string
		wantRefusal string
	}{
		{mode: "none"},
		{mode: "", wantRefusal: "an empty NetworkMode is not allowed"},
		{mode: "default", wantRefusal: "is the default bridge network"},
		{mode: "bridge", wantRefusal: "is not an internal network"},
		{mode: "host", wantRefusal: "is not an internal network"},
		{mode: "container:abc", wantRefusal: "joins a namespace"},
		{mode: "Container:abc", wantRefusal: "joins a namespace"},
		{mode: "ns:/proc/1/ns/net", wantRefusal: "joins a namespace"},
		{mode: "slirp4netns", wantRefusal: "joins a namespace"},
		{mode: "SLIRP4NETNS", wantRefusal: "joins a namespace"},
		{mode: "pasta", wantRefusal: "joins a namespace"},
		{mode: "Pasta", wantRefusal: "joins a namespace"},
		{mode: "service:web", wantRefusal: "joins a namespace"},
		{mode: "Host", wantRefs: []string{"Host"}},
		{mode: "None", wantRefs: []string{"None"}},
		{mode: "internal-net", wantRefs: []string{"internal-net"}},
	}
	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			var refs networkRefs
			internalNetworkModeRefs(tt.mode, &refs)
			if !slices.Equal(refs.refs, tt.wantRefs) {
				t.Errorf("refs = %q, want %q", refs.refs, tt.wantRefs)
			}
			if tt.wantRefusal == "" {
				if refs.refusal != "" {
					t.Errorf("refusal = %q, want none", refs.refusal)
				}
			} else if !strings.Contains(refs.refusal, tt.wantRefusal) {
				t.Errorf("refusal = %q, want it to contain %q", refs.refusal, tt.wantRefusal)
			}
		})
	}
}

func TestMutationFilterOtherBuildInternalNetworks(t *testing.T) {
	tests := []struct {
		name        string
		query       url.Values
		wantRefs    []string
		wantRefusal string
	}{
		{name: "none", query: url.Values{"networkmode": {"none"}}},
		{name: "named network", query: url.Values{"networkmode": {"internal-net"}}, wantRefs: []string{"internal-net"}},
		{name: "absent", query: url.Values{}, wantRefusal: "a build without networkmode=none"},
		{name: "empty", query: url.Values{"networkmode": {""}}, wantRefusal: "a build without networkmode=none"},
		{name: "repeated", query: url.Values{"networkmode": {"none", "host"}}, wantRefusal: "ambiguous networkmode"},
		{name: "host", query: url.Values{"networkmode": {"host"}}, wantRefusal: "is not an internal network"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			refs := buildInternalNetworks(tt.query)
			if !slices.Equal(refs.refs, tt.wantRefs) {
				t.Errorf("refs = %q, want %q", refs.refs, tt.wantRefs)
			}
			if tt.wantRefusal == "" {
				if refs.refusal != "" {
					t.Errorf("refusal = %q, want none", refs.refusal)
				}
			} else if !strings.Contains(refs.refusal, tt.wantRefusal) {
				t.Errorf("refusal = %q, want it to contain %q", refs.refusal, tt.wantRefusal)
			}
		})
	}
}

func TestMutationFilterOtherDockerNetworkModeRefs(t *testing.T) {
	tests := []struct {
		mode        string
		wantRefs    []string
		wantRefusal bool
	}{
		{mode: "", wantRefs: []string{"bridge"}},
		{mode: "default", wantRefs: []string{"bridge"}},
		{mode: "none"},
		{mode: "host", wantRefs: []string{"host"}},
		{mode: "Host", wantRefs: []string{"Host"}},
		{mode: "NONE", wantRefs: []string{"NONE"}},
		{mode: " default", wantRefs: []string{" default"}},
		{mode: "app-net", wantRefs: []string{"app-net"}},
		{mode: "container:abc", wantRefusal: true},
		{mode: "NS:/x", wantRefusal: true},
		{mode: "slirp4netns", wantRefusal: true},
		{mode: "Slirp4netns", wantRefusal: true},
		{mode: "pasta", wantRefusal: true},
		{mode: "PASTA", wantRefusal: true},
		{mode: "service:web", wantRefusal: true},
	}
	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			var refs networkRefs
			dockerNetworkModeRefs(tt.mode, &refs)
			if !slices.Equal(refs.refs, tt.wantRefs) {
				t.Errorf("refs = %q, want %q", refs.refs, tt.wantRefs)
			}
			if (refs.refusal != "") != tt.wantRefusal {
				t.Errorf("refusal = %q, want refusal %v", refs.refusal, tt.wantRefusal)
			}
		})
	}
}

func TestMutationFilterOtherHasSBOMPrefix(t *testing.T) {
	tests := map[string]bool{
		"sbom-":     true,
		"SBOM-":     true,
		"sbom-scan": true,
		"ſbom-":     true,
		"sbom":      false,
		"sbo":       false,
		"":          false,
		"sbomx":     false,
		"xsbom-":    false,
	}
	for key, want := range tests {
		if got := hasSBOMPrefix(key); got != want {
			t.Errorf("hasSBOMPrefix(%q) = %v, want %v", key, got, want)
		}
	}
}

func TestMutationFilterOtherRedactDeniedPath(t *testing.T) {
	tests := map[string]string{
		"":                           "",
		"/secrets/abc":               "/secrets/<redacted>",
		"/v1.45/secrets/abc":         "/v1.45/secrets/<redacted>",
		"/swarm/unlockkey":           "/swarm/<redacted>",
		"/v1.45/swarm/unlockkey":     "/v1.45/swarm/<redacted>",
		"/swarm/unlockkeys":          "/swarm/unlockkeys",
		"/swarm/init":                "/swarm/init",
		"/v1.45/swarm/unlockkey/foo": "/v1.45/swarm/unlockkey/foo",
		"/containers/json":           "/containers/json",
	}
	for in, want := range tests {
		if got := redactDeniedPath(in); got != want {
			t.Errorf("redactDeniedPath(%q) = %q, want %q", in, got, want)
		}
	}
}
