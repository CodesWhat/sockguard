package visibility

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerfilters"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

// podman_events_test.go covers the Docker-compat GET /events on a Podman
// upstream.
//
// The endpoint is not filtered by sockguard: sockguard rewrites the `filters`
// query and the daemon does the work. So proving an event is actually absent
// from the client's response needs an upstream that applies the filter the way
// the real daemon does — including the difference in how the two engines
// evaluate several values under one key, which is the entire reason this file
// exists.

func podmanEventsTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// eventLabelFilterValues returns the `label` values in a forwarded request's
// `filters` parameter, decoded the way dockerd's filters.FromJSON and Podman's
// util.FiltersFromRequest both decode it.
func eventLabelFilterValues(t *testing.T, r *http.Request) []string {
	t.Helper()
	raw := r.URL.Query().Get("filters")
	decoded, err := dockerfilters.Decode(raw)
	if err != nil {
		t.Fatalf("forwarded filters %q did not decode: %v", raw, err)
	}
	return decoded["label"]
}

type eventForTest struct {
	ID     string
	Labels map[string]string
}

// MarshalJSON renders the event the way both Podman event spellings emit a
// container event: the Docker shape, with the labels as Actor.Attributes.
func (e eventForTest) MarshalJSON() ([]byte, error) {
	return json.Marshal(podmanContainerEventRecord(e.ID, e.Labels))
}

// podmanContainerEventRecord is one container event as Podman writes it.
func podmanContainerEventRecord(id string, labels map[string]string) map[string]any {
	return map[string]any{
		"Type":   "container",
		"Action": "start",
		"Actor":  map[string]any{"ID": id, "Attributes": labels},
	}
}

// eventSelectorMatches reports whether one "key" or "key=value" filter value
// matches an event's attributes.
func eventSelectorMatches(labels map[string]string, value string) bool {
	key, want, hasValue := strings.Cut(value, "=")
	got, ok := labels[key]
	if !ok {
		return false
	}
	return !hasValue || got == want
}

// podmanEventsUpstream is Podman's event endpoint: one NDJSON record per event
// whose attributes satisfy AT LEAST ONE forwarded `label` value.
// libpod/events/filters.go's applyFilters returns a match as soon as one
// filter under a key succeeds, over the comment "Filters under the same key
// are disjunctive while each key must match (conjuctive)". /events and
// /libpod/events are one handler (compat.GetEvents, registered on both paths
// in pkg/api/server/register_events.go at v5.8.1), so this is also what a
// Podman upstream does with the Docker-compat spelling.
func podmanEventsUpstream(t *testing.T, events []eventForTest, forwarded *bool) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if forwarded != nil {
			*forwarded = true
		}
		values := eventLabelFilterValues(t, r)
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		for _, event := range events {
			matched := len(values) == 0
			for _, value := range values {
				if eventSelectorMatches(event.Labels, value) {
					matched = true
					break
				}
			}
			if matched {
				if err := enc.Encode(event); err != nil {
					t.Fatalf("encode event: %v", err)
				}
			}
		}
	})
}

// dockerEventsUpstream is dockerd's event endpoint: an event must satisfy
// EVERY forwarded `label` value (daemon/events/filter.go runs them through
// filters.Args.MatchKVList).
func dockerEventsUpstream(t *testing.T, events []eventForTest) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := eventLabelFilterValues(t, r)
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		for _, event := range events {
			matched := true
			for _, value := range values {
				if !eventSelectorMatches(event.Labels, value) {
					matched = false
					break
				}
			}
			if matched {
				if err := enc.Encode(event); err != nil {
					t.Fatalf("encode event: %v", err)
				}
			}
		}
	})
}

// twoSelectorEvents is the fixture the multi-selector cases share: only
// "mine" satisfies both selectors, "theirs" satisfies one of them, and
// "unrelated" satisfies neither.
var twoSelectorEvents = []eventForTest{
	{ID: "mine", Labels: map[string]string{"com.sockguard.visible": "true", "com.sockguard.client": "watchtower"}},
	{ID: "theirs", Labels: map[string]string{"com.sockguard.visible": "true", "com.sockguard.client": "other"}},
	{ID: "unrelated", Labels: map[string]string{"com.sockguard.visible": "false", "com.sockguard.client": "other"}},
}

// TestPodmanCompatEventsEnforcesEverySelector is the load-bearing test.
//
// Against a Podman upstream the daemon's `label` key is disjunctive, so the
// first selector alone goes upstream and the stream check enforces the rest.
// "theirs" satisfies only one selector and must not reach the client.
func TestPodmanCompatEventsEnforcesEverySelector(t *testing.T) {
	t.Parallel()
	var gotLabels []string
	forwarded := false
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{
		VisibleResourceLabels: []string{"com.sockguard.visible=true", "com.sockguard.client=watchtower"},
		UpstreamFlavor:        upstreamflavor.Podman,
	}, visibilityDeps{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotLabels = eventLabelFilterValues(t, r)
		podmanEventsUpstream(t, twoSelectorEvents, &forwarded).ServeHTTP(w, r)
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1.53/events", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if !forwarded {
		t.Fatal("the request never reached the upstream")
	}
	if len(gotLabels) != 1 || gotLabels[0] != "com.sockguard.visible=true" {
		t.Fatalf("forwarded label filter = %v, want exactly selector 0", gotLabels)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"ID":"mine"`) {
		t.Fatalf("body = %s, want the event carrying both selectors", body)
	}
	for _, id := range []string{"theirs", "unrelated"} {
		if strings.Contains(body, `"ID":"`+id+`"`) {
			t.Fatalf("body = %s, want %q withheld", body, id)
		}
	}
}

// TestPodmanCompatEventsWouldLeakUnderAppendInjection is the counterfactual
// that gives the test above its meaning: it drives the SAME fixture through
// the Docker code path (append) against the Podman upstream and shows the
// hidden event arriving, which is why the daemon's label key stays
// single-valued on Podman.
func TestPodmanCompatEventsWouldLeakUnderAppendInjection(t *testing.T) {
	t.Parallel()
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{
		VisibleResourceLabels: []string{"com.sockguard.visible=true", "com.sockguard.client=watchtower"},
		UpstreamFlavor:        upstreamflavor.Docker, // the pre-fix behavior
	}, visibilityDeps{})(podmanEventsUpstream(t, twoSelectorEvents, nil))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1.53/events", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"ID":"theirs"`) {
		t.Fatalf("body = %s, want the disjunctive leak this fix exists to close", rec.Body.String())
	}
}

// TestPodmanCompatEventsInjectsSingleSelector covers the case Podman's filter
// shape CAN express: one selector, written as the sole `label` value, so
// disjunctive and conjunctive evaluation coincide.
func TestPodmanCompatEventsInjectsSingleSelector(t *testing.T) {
	t.Parallel()
	events := []eventForTest{
		{ID: "visible", Labels: map[string]string{"com.sockguard.visible": "true"}},
		{ID: "hidden", Labels: map[string]string{"com.sockguard.visible": "false"}},
	}
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{
		VisibleResourceLabels: []string{"com.sockguard.visible=true"},
		UpstreamFlavor:        upstreamflavor.Podman,
	}, visibilityDeps{})(podmanEventsUpstream(t, events, nil))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1.53/events", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"ID":"visible"`) {
		t.Fatalf("body = %s, want the visible event present", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"ID":"hidden"`) {
		t.Fatalf("body = %s, want the hidden event absent", rec.Body.String())
	}
}

// legacyPodmanEventsUpstream is Podman before v5.7.0 (Ubuntu 24.04 ships 4.9,
// Debian 13 ships 5.4): libpod/events/filters.go skips a label filter value
// without "=" (`if len(filterValueSplit) < 2 { continue }`), so a key-only
// value never matches and an event stream scoped by one is permanently empty.
// Values are otherwise disjunctive, like podmanEventsUpstream.
func legacyPodmanEventsUpstream(t *testing.T, events []eventForTest, gotLabels *[]string) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := eventLabelFilterValues(t, r)
		if gotLabels != nil {
			*gotLabels = values
		}
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		for _, event := range events {
			matched := len(values) == 0
			for _, value := range values {
				if !strings.Contains(value, "=") {
					continue
				}
				if eventSelectorMatches(event.Labels, value) {
					matched = true
					break
				}
			}
			if matched {
				if err := enc.Encode(event); err != nil {
					t.Fatalf("encode event: %v", err)
				}
			}
		}
	})
}

// TestPodmanEventsKeyOnlySelectorNeverSetsTheDaemonFilter proves a key-only
// selector is not sent as the daemon's label value on a Podman that predates
// key-only event label matching, so it cannot leave the stream empty. The
// daemon value is the first selector that carries a value; with none, the
// label key is dropped and the in-stream check alone enforces the policy.
func TestPodmanEventsKeyOnlySelectorNeverSetsTheDaemonFilter(t *testing.T) {
	t.Parallel()
	events := []eventForTest{
		{ID: "mine", Labels: map[string]string{"a": "1", "b": "2"}},
		{ID: "key-only", Labels: map[string]string{"a": "1", "b": "3"}},
		{ID: "unrelated", Labels: map[string]string{"c": "1"}},
	}
	cases := []struct {
		name       string
		labels     []string
		wantFilter []string
		wantIDs    []string
	}{
		{"key-only first, valued second", []string{"a", "b=2"}, []string{"b=2"}, []string{"mine"}},
		{"valued first, key-only second", []string{"b=2", "a"}, []string{"b=2"}, []string{"mine"}},
		{"only a key-only selector", []string{"a"}, nil, []string{"mine", "key-only"}},
		{"several key-only selectors", []string{"a", "b"}, nil, []string{"mine", "key-only"}},
	}
	for _, tc := range cases {
		for _, path := range []string{"/v1.53/events", "/v5.0.0/libpod/events"} {
			t.Run(tc.name+path, func(t *testing.T) {
				t.Parallel()
				var gotLabels []string
				handler := middlewareWithDeps(podmanEventsTestLogger(), Options{
					VisibleResourceLabels: tc.labels,
					UpstreamFlavor:        upstreamflavor.Podman,
				}, visibilityDeps{})(legacyPodmanEventsUpstream(t, events, &gotLabels))

				// A client-supplied label value must not survive either way.
				req := httptest.NewRequest(http.MethodGet, path+`?filters={"label":["c=1"]}`, nil)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)

				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body.String())
				}
				if !slices.Equal(gotLabels, tc.wantFilter) {
					t.Fatalf("forwarded label filter = %v, want %v", gotLabels, tc.wantFilter)
				}
				var gotIDs []string
				for _, line := range strings.Split(strings.TrimSpace(rec.Body.String()), "\n") {
					if line == "" {
						continue
					}
					var ev struct{ Actor struct{ ID string } }
					if err := json.Unmarshal([]byte(line), &ev); err != nil {
						t.Fatalf("decode %q: %v", line, err)
					}
					gotIDs = append(gotIDs, ev.Actor.ID)
				}
				if !slices.Equal(gotIDs, tc.wantIDs) {
					t.Fatalf("delivered events = %v, want %v", gotIDs, tc.wantIDs)
				}
			})
		}
	}
}

// TestPodmanCompatEventsTreatsRepeatedEffectiveSelectorAsOne covers a profile
// that repeats a selector it inherits from the default policy. The merged
// policy is still one distinct constraint, so Podman's single label-filter
// value can enforce it and the event stream must not be refused as though two
// independent selectors were present.
func TestPodmanCompatEventsTreatsRepeatedEffectiveSelectorAsOne(t *testing.T) {
	t.Parallel()
	events := []eventForTest{
		{ID: "visible", Labels: map[string]string{"com.sockguard.visible": "true"}},
		{ID: "hidden", Labels: map[string]string{"com.sockguard.visible": "false"}},
	}
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{
		VisibleResourceLabels: []string{"com.sockguard.visible=true"},
		Profiles: map[string]Policy{
			"watchtower": {VisibleResourceLabels: []string{" com.sockguard.visible = true "}},
		},
		ResolveProfile: func(*http.Request) (string, bool) { return "watchtower", true },
		UpstreamFlavor: upstreamflavor.Podman,
	}, visibilityDeps{})(podmanEventsUpstream(t, events, nil))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1.53/events", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"ID":"visible"`) {
		t.Fatalf("body = %s, want the visible event present", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"ID":"hidden"`) {
		t.Fatalf("body = %s, want the hidden event absent", rec.Body.String())
	}
}

// TestPodmanCompatEventsReplacesClientSuppliedLabelFilter covers the bypass
// that makes replacement necessary rather than merely tidy. A client-supplied
// `label` value sits under the same disjunctive key as the injected selector,
// so appending would let a caller name any label a hidden container carries
// and be handed its events.
func TestPodmanCompatEventsReplacesClientSuppliedLabelFilter(t *testing.T) {
	t.Parallel()
	events := []eventForTest{
		{ID: "visible", Labels: map[string]string{"com.sockguard.visible": "true", "app": "mine"}},
		{ID: "hidden", Labels: map[string]string{"com.sockguard.visible": "false", "app": "theirs"}},
	}
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{
		VisibleResourceLabels: []string{"com.sockguard.visible=true"},
		UpstreamFlavor:        upstreamflavor.Podman,
	}, visibilityDeps{})(podmanEventsUpstream(t, events, nil))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, `/v1.53/events?filters={"label":["app=theirs"]}`, nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"ID":"hidden"`) {
		t.Fatalf("body = %s, want the client-supplied label filter to have been replaced, not ORed", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"ID":"visible"`) {
		t.Fatalf("body = %s, want the visible event present", rec.Body.String())
	}
}

// TestPodmanCompatEventsReplacesLegacyFilterEncoding pins the same
// replacement against Docker's legacy map[string]map[string]bool filter
// spelling, which dockerfilters.Decode also accepts and Podman's
// util.FiltersFromRequest reads too. Rewriting only the modern encoding would
// forward the legacy one untouched.
func TestPodmanCompatEventsReplacesLegacyFilterEncoding(t *testing.T) {
	t.Parallel()
	events := []eventForTest{
		{ID: "visible", Labels: map[string]string{"com.sockguard.visible": "true"}},
		{ID: "hidden", Labels: map[string]string{"com.sockguard.visible": "false", "app": "theirs"}},
	}
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{
		VisibleResourceLabels: []string{"com.sockguard.visible=true"},
		UpstreamFlavor:        upstreamflavor.Podman,
	}, visibilityDeps{})(podmanEventsUpstream(t, events, nil))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, `/v1.53/events?filters={"label":{"app=theirs":true}}`, nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"ID":"hidden"`) {
		t.Fatalf("body = %s, want the legacy-encoded label filter replaced too", rec.Body.String())
	}
}

// TestPodmanCompatEventsPreservesNonLabelFilters checks the narrowing a
// client asked for on a DIFFERENT key survives. Podman's applyFilters is
// conjunctive ACROSS keys, so `type` and `label` compose correctly; dropping
// the client's `type` would break a legitimate query for no safety gain.
func TestPodmanCompatEventsPreservesNonLabelFilters(t *testing.T) {
	t.Parallel()
	var gotFilters map[string][]string
	var gotSince, gotUntil string
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{
		VisibleResourceLabels: []string{"com.sockguard.visible=true"},
		UpstreamFlavor:        upstreamflavor.Podman,
	}, visibilityDeps{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSince, gotUntil = r.URL.Query().Get("since"), r.URL.Query().Get("until")
		decoded, err := dockerfilters.Decode(r.URL.Query().Get("filters"))
		if err != nil {
			t.Fatalf("forwarded filters did not decode: %v", err)
		}
		gotFilters = decoded
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, `/v1.53/events?since=1&until=2&filters={"type":["container"],"label":["app=theirs"]}`, nil))

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if gotSince != "1" || gotUntil != "2" {
		t.Fatalf("forwarded since/until = %q/%q, want 1/2 unchanged", gotSince, gotUntil)
	}
	if len(gotFilters["type"]) != 1 || gotFilters["type"][0] != "container" {
		t.Fatalf("forwarded type filter = %v, want the client's own value preserved", gotFilters["type"])
	}
	if len(gotFilters["label"]) != 1 || gotFilters["label"][0] != "com.sockguard.visible=true" {
		t.Fatalf("forwarded label filter = %v, want exactly the injected selector", gotFilters["label"])
	}
}

// TestPodmanCompatEventsForwardsPatternsOnlyPolicy covers a policy with
// pattern axes and no selectors. There is nothing to inject, so the `filters`
// query is forwarded untouched and the axes are enforced on the stream.
func TestPodmanCompatEventsForwardsPatternsOnlyPolicy(t *testing.T) {
	t.Parallel()
	forwarded := false
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{
		NamePatterns:   []string{"traefik*"},
		UpstreamFlavor: upstreamflavor.Podman,
	}, visibilityDeps{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded = true
		if raw := r.URL.Query().Get("filters"); raw != `{"type":["container"]}` {
			t.Fatalf("forwarded filters = %q, want the client's own untouched", raw)
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, `/v1.53/events?filters={"type":["container"]}`, nil))

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
	}
	if !forwarded {
		t.Fatal("a patterns-only policy must forward /events, not refuse it")
	}
}

// TestDockerCompatEventsIsUnchangedByFlavorDetection is the "Docker behaves
// exactly as it does today" proof. Against a Docker upstream the two
// selectors are appended and ANDed, so the client sees only the event
// satisfying both — no refusal, no replacement, and the client's own label
// filter is preserved rather than dropped.
func TestDockerCompatEventsIsUnchangedByFlavorDetection(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		flavor upstreamflavor.Flavor
	}{
		{name: "explicit docker", flavor: upstreamflavor.Docker},
		{name: "unset field keeps the pre-detection behavior", flavor: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			events := append([]eventForTest(nil), twoSelectorEvents...)
			events = append(events, eventForTest{
				ID:     "kept",
				Labels: map[string]string{"com.sockguard.visible": "true", "com.sockguard.client": "watchtower", "app": "mine"},
			})
			handler := middlewareWithDeps(podmanEventsTestLogger(), Options{
				VisibleResourceLabels: []string{"com.sockguard.visible=true", "com.sockguard.client=watchtower"},
				UpstreamFlavor:        tt.flavor,
			}, visibilityDeps{})(dockerEventsUpstream(t, events))

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, `/v1.53/events?filters={"label":["app=mine"]}`, nil))

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), `"ID":"kept"`) {
				t.Fatalf("body = %s, want the client's own label filter still applied alongside the injected selectors", rec.Body.String())
			}
			for _, id := range []string{"mine", "theirs", "unrelated"} {
				if strings.Contains(rec.Body.String(), `"ID":"`+id+`"`) {
					t.Fatalf("body = %s, want %q filtered out by the conjunction", rec.Body.String(), id)
				}
			}
		})
	}
}

// TestPodmanFlavorLeavesOtherListEndpointsAlone bounds the blast radius: the
// flavor changes /events and the compat secret list, and nothing else.
// Podman's other LIST endpoints run label filters through
// filters.MatchLabelFilters (containers, volumes, networks) or libimage's
// applyFilters (images), all of which require every value to match, so
// appending stays correct there and a multi-selector policy must NOT be
// refused.
//
// /v1.53/secrets was in this list until the compat secret-list refusal
// landed. It never belonged: Podman serves it from compat.ListSecrets, whose
// grammar accepts only name and id and answers 500 for the appended label
// filter this test asserted was correct. See podman_secrets_test.go.
func TestPodmanFlavorLeavesOtherListEndpointsAlone(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/v1.53/containers/json", "/v1.53/images/json", "/v1.53/volumes", "/v1.53/networks"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			var got []string
			handler := middlewareWithDeps(podmanEventsTestLogger(), Options{
				VisibleResourceLabels: []string{"com.sockguard.visible=true", "com.sockguard.client=watchtower"},
				UpstreamFlavor:        upstreamflavor.Podman,
			}, visibilityDeps{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = eventLabelFilterValues(t, r)
				w.WriteHeader(http.StatusNoContent)
			}))

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))

			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
			}
			if len(got) != 2 {
				t.Fatalf("forwarded label filters = %v, want both selectors appended", got)
			}
		})
	}
}

// TestPodmanCompatEventsIgnoresWriteMethods pins that the refusal is scoped
// to read methods. A POST to /events is not an event stream; the middleware's
// method gate already forwards it, and narrowing that here would be an
// unrelated behavior change.
func TestPodmanCompatEventsIgnoresWriteMethods(t *testing.T) {
	t.Parallel()
	forwarded := false
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{
		VisibleResourceLabels: []string{"a=1", "b=2"},
		UpstreamFlavor:        upstreamflavor.Podman,
	}, visibilityDeps{})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forwarded = true
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1.53/events", nil))

	if !forwarded || rec.Code != http.StatusNoContent {
		t.Fatalf("POST /events: forwarded=%v status=%d, want it untouched", forwarded, rec.Code)
	}
}

// TestPodmanCompatEventsRejectsUndecodableFilters covers the fail-closed path
// for a `filters` parameter the shared decoder refuses: the request must be
// answered with a 400 rather than forwarded with the client's original query.
func TestPodmanCompatEventsRejectsUndecodableFilters(t *testing.T) {
	t.Parallel()
	forwarded := false
	handler := middlewareWithDeps(podmanEventsTestLogger(), Options{
		VisibleResourceLabels: []string{"com.sockguard.visible=true"},
		UpstreamFlavor:        upstreamflavor.Podman,
	}, visibilityDeps{})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forwarded = true
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, `/v1.53/events?filters={"label":[1]}`, nil))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
	if forwarded {
		t.Fatal("an undecodable filter must not be forwarded")
	}
}

// TestEventLabelFilterKeyCoversBothSpellings pins the key setPodmanEventLabelFilter
// writes, on both paths that reach it.
//
// The function used to derive that key from compatEventsPath while also
// serving /libpod/events, which was correct by coincidence: the only key
// visibilityLabelFilterKey ever answers differently for is the Swarm node
// list. The assertions below are the two things that coincidence was
// standing in for. First, the key is the one Podman's event handler reads, on
// both spellings. Second, it is the key ownership's own derivation produces
// for those paths, so both layers write the same filter.
func TestEventLabelFilterKeyCoversBothSpellings(t *testing.T) {
	t.Parallel()
	selector := compiledSelector{key: "com.sockguard.visible", value: "true", hasValue: true}

	for _, path := range []string{compatEventsPath, LibpodEventsPath} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			if got := visibilityLabelFilterKey(path); got != eventLabelFilterKey {
				t.Fatalf("visibilityLabelFilterKey(%q) = %q, want %q: the injected key and the key the other isolation layer derives have diverged", path, got, eventLabelFilterKey)
			}

			req := httptest.NewRequest(http.MethodGet, path+`?filters={"label":["app=theirs"]}`, nil)
			forwarded, err := setPodmanEventLabelFilter(req, []compiledSelector{selector})
			if err != nil {
				t.Fatalf("setPodmanEventLabelFilter() error = %v", err)
			}

			decoded, err := dockerfilters.Decode(forwarded.URL.Query().Get("filters"))
			if err != nil {
				t.Fatalf("rewritten filters did not decode: %v", err)
			}
			if len(decoded) != 1 {
				t.Fatalf("rewritten filters = %v, want only the %q key", decoded, eventLabelFilterKey)
			}
			if got := decoded[eventLabelFilterKey]; len(got) != 1 || got[0] != "com.sockguard.visible=true" {
				t.Fatalf("filters[%q] = %v, want exactly the injected selector", eventLabelFilterKey, got)
			}
		})
	}
}

// TestPodmanEventsRefusesStampedKeySelector covers the one refusal left.
// Podman writes its own value over a label named like one of these keys, so
// the stream can only see the stamped value and a selector on it cannot be
// verified. The refusal happens before the upstream is contacted and ignores
// warn mode.
func TestPodmanEventsRefusesStampedKeySelector(t *testing.T) {
	t.Parallel()
	spellings := []struct {
		path string
		code string
	}{
		{"/v1.53/events", reasonCodeVisibilityPodmanEvents},
		{"/v5.0.0/libpod/events", reasonCodeVisibilityLibpodEvents},
	}
	for _, sp := range spellings {
		for _, key := range []string{"image", "name", "podId", "containerExitCode", "oomKilled", "exitCode", "execID", "network", "error"} {
			for _, secondOfTwo := range []bool{false, true} {
				name := sp.path + "/" + key
				labels := []string{key + "=x"}
				if secondOfTwo {
					name += "/second"
					labels = []string{"com.sockguard.visible=true", key + "=x"}
				}
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					handler := middlewareWithDeps(podmanEventsTestLogger(), Options{
						VisibleResourceLabels: labels,
						UpstreamFlavor:        upstreamflavor.Podman,
					}, visibilityDeps{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
						t.Fatal("a refused selector reached the upstream")
					}))
					req := httptest.NewRequest(http.MethodGet, sp.path, nil)
					meta := &logging.RequestMeta{RolloutMode: "warn"}
					req = req.WithContext(logging.WithMeta(req.Context(), meta))
					rec := httptest.NewRecorder()
					handler.ServeHTTP(rec, req)
					if rec.Code != http.StatusForbidden {
						t.Fatalf("status = %d, want 403; body: %s", rec.Code, rec.Body.String())
					}
					if meta.ReasonCode != sp.code {
						t.Fatalf("reason code = %q, want %q", meta.ReasonCode, sp.code)
					}
				})
			}
		}
	}
}
