package ownership

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
	"github.com/codeswhat/sockguard/v3/app/internal/visibility"
)

// forwardedFilters runs one GET through the production middleware nesting —
// visibility wraps ownership wraps upstream, exactly as
// buildServeHandlerLayersWithRuntime assembles it — and returns the decoded
// `filters` query parameter the upstream daemon actually received.
//
// This is the only place the ownership package reaches for the visibility
// package besides the /system/df compose test; the dependency is test-only and
// one-way (visibility never imports ownership), so it introduces no cycle.
func forwardedFilters(t *testing.T, target string, ownerOpts Options, visOpts visibility.Options) map[string][]string {
	t.Helper()

	var forwarded string
	var reached bool
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		forwarded = r.URL.Query().Get("filters")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[]"))
	})

	inner := middlewareWithDeps(testLogger(), ownerOpts, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(upstream)
	handler := visibility.Middleware("", testLogger(), visOpts)(inner)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: status = %d, want 200; body: %s", target, rec.Code, rec.Body.String())
	}
	if !reached {
		t.Fatalf("GET %s never reached the upstream handler", target)
	}

	decoded := map[string][]string{}
	if forwarded != "" {
		if err := json.Unmarshal([]byte(forwarded), &decoded); err != nil {
			t.Fatalf("decode forwarded filters %q: %v", forwarded, err)
		}
	}
	return decoded
}

func assertFilterValues(t *testing.T, got map[string][]string, key string, want []string) {
	t.Helper()
	values := slices.Clone(got[key])
	slices.Sort(values)
	expected := slices.Clone(want)
	slices.Sort(expected)
	if !slices.Equal(values, expected) {
		t.Fatalf("forwarded %q filter = %v, want %v (full filters: %v)", key, got[key], want, got)
	}
}

// TestListLabelFilterComposesOwnerAndVisibilitySelectors is the regression pin
// for the scoping bypass where ownership's owner-label injection discarded the
// visibility selectors that ran before it. Both layers write the same `label`
// filter key, and Docker (api/types/filters.Args.MatchKVList) and Podman
// (containers/common/pkg/filters.MatchLabelFilters) both require EVERY value
// under `label` to match, so the two selector sets must arrive together for
// the daemon to AND them.
func TestListLabelFilterComposesOwnerAndVisibilitySelectors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		target    string
		filterKey string
	}{
		{name: "docker containers", target: "/v1.53/containers/json", filterKey: "label"},
		{name: "docker images", target: "/v1.53/images/json", filterKey: "label"},
		{name: "docker volumes", target: "/v1.53/volumes", filterKey: "label"},
		{name: "docker events", target: "/v1.53/events", filterKey: "label"},
		{name: "docker services", target: "/v1.53/services", filterKey: "label"},
		// /nodes is the one path where the two layers pick a different filter
		// key than everywhere else. They have to pick the same one as each
		// other or the record is filed under a key ownership never reads.
		{name: "docker nodes", target: "/v1.53/nodes", filterKey: "node.label"},
		{name: "libpod containers", target: "/libpod/containers/json", filterKey: "label"},
		{name: "libpod images", target: "/libpod/images/json", filterKey: "label"},
		{name: "libpod pods", target: "/libpod/pods/json", filterKey: "label"},
		{name: "libpod networks", target: "/libpod/networks/json", filterKey: "label"},
		{name: "libpod volumes", target: "/libpod/volumes/json", filterKey: "label"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := forwardedFilters(t, tc.target,
				Options{Owner: "team-a"},
				visibility.Options{VisibleResourceLabels: []string{"tier=prod", "zone=eu"}},
			)
			assertFilterValues(t, got, tc.filterKey, []string{
				ownerLabelForTest + "=team-a",
				"tier=prod",
				"zone=eu",
			})
		})
	}
}

// TestListLabelFilterKeepsVisibilityScopeWhileDroppingClientValues is the
// other half of the composition rule. Ownership must still discard every
// client-supplied value under the label key — Docker's Swarm control-plane
// lists fold `label` into a map keyed by label name, so a client value
// repeating a proxy-enforced key can displace it — while keeping the
// selectors visibility injected on the same request.
func TestListLabelFilterKeepsVisibilityScopeWhileDroppingClientValues(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		clientFilter string
		want         []string
	}{
		{
			name:         "client forges another owner and a looser tier",
			clientFilter: `{"label":["` + ownerLabelForTest + `=victim","tier=dev"]}`,
			want:         []string{ownerLabelForTest + "=team-a", "tier=prod"},
		},
		{
			// The client sent the visibility selector itself, so visibility
			// had no query rewrite to do. The selector is still policy-
			// enforced and must survive ownership's client-value drop.
			name:         "client already sent the visibility selector",
			clientFilter: `{"label":["tier=prod"]}`,
			want:         []string{ownerLabelForTest + "=team-a", "tier=prod"},
		},
		{
			// Filter keys ownership does not enforce are none of its business
			// and must reach the daemon untouched.
			name:         "unrelated filter keys survive",
			clientFilter: `{"label":["tier=dev"],"status":["running"]}`,
			want:         []string{ownerLabelForTest + "=team-a", "tier=prod"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := forwardedFilters(t, "/v1.53/containers/json?filters="+url.QueryEscape(tc.clientFilter),
				Options{Owner: "team-a"},
				visibility.Options{VisibleResourceLabels: []string{"tier=prod"}},
			)
			assertFilterValues(t, got, "label", tc.want)
			for _, value := range got["label"] {
				if strings.Contains(value, "victim") || value == "tier=dev" {
					t.Fatalf("client-supplied label value survived: %v", got["label"])
				}
			}
		})
	}
}

// TestListLabelFilterUnchangedWithoutVisibilitySelectors pins the
// ownership-only path: with nothing injected upstream of it, ownership forwards
// the owner label first, then the client's non-colliding selector.
func TestListLabelFilterUnchangedWithoutVisibilitySelectors(t *testing.T) {
	t.Parallel()
	got := forwardedFilters(t, "/v1.53/containers/json?filters="+url.QueryEscape(`{"label":["tier=dev"]}`),
		Options{Owner: "team-a"},
		visibility.Options{},
	)
	assertFilterValues(t, got, "label", []string{ownerLabelForTest + "=team-a", "tier=dev"})
}

// TestListLabelFilterKeepsUnrelatedFilterKeys pins that neither layer disturbs
// filter keys it does not enforce.
func TestListLabelFilterKeepsUnrelatedFilterKeys(t *testing.T) {
	t.Parallel()
	got := forwardedFilters(t, "/v1.53/containers/json?filters="+url.QueryEscape(`{"status":["running"]}`),
		Options{Owner: "team-a"},
		visibility.Options{VisibleResourceLabels: []string{"tier=prod"}},
	)
	assertFilterValues(t, got, "status", []string{"running"})
	assertFilterValues(t, got, "label", []string{ownerLabelForTest + "=team-a", "tier=prod"})
}

// TestListLabelFilterDeduplicatesOwnerLabelAgainstInjectedSelector covers the
// belt-and-braces case config validation makes unreachable in a running proxy:
// a visibility selector naming the ownership label key with the same value.
// The two must collapse to one filter value rather than being sent twice.
func TestListLabelFilterDeduplicatesOwnerLabelAgainstInjectedSelector(t *testing.T) {
	t.Parallel()
	got := forwardedFilters(t, "/v1.53/containers/json",
		Options{Owner: "team-a", LabelKey: "owner"},
		visibility.Options{VisibleResourceLabels: []string{"owner=team-a"}},
	)
	if values := got["label"]; len(values) != 1 || values[0] != "owner=team-a" {
		t.Fatalf("label filter = %v, want exactly [owner=team-a]", values)
	}
}

// Podman's event handler ORs repeated label-filter values, so the daemon's
// `label` key carries exactly one value on event paths. With both layers active
// ownership writes the owner label alone, and the visibility layer verifies its
// selectors on every event in the stream. Both constraints must hold, and
// nothing is refused. This is the tripwire for the cross-layer contract: if
// visibility ever stops checking its selectors in-stream on a Podman event
// path, owner plus visibility silently becomes owner only and this fails.
func TestPodmanEventsComposeOwnerAndVisibility(t *testing.T) {
	t.Parallel()

	const ownerLabel = "com.sockguard.owner"
	event := func(id string, labels map[string]string) string {
		raw, err := json.Marshal(map[string]any{
			"Type": "container", "Action": "start",
			"Actor": map[string]any{"ID": id, "Attributes": labels},
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	owned := map[string]string{ownerLabel: "team-a"}
	with := func(extra map[string]string) map[string]string {
		out := map[string]string{ownerLabel: "team-a"}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	feed := []string{
		event("owned-only", owned),
		event("owned-prod", with(map[string]string{"tier": "prod"})),
		event("owned-prod-eu", with(map[string]string{"tier": "prod", "region": "eu"})),
		event("owned-staging", with(map[string]string{"tier": "staging", "region": "eu"})),
	}

	tests := []struct {
		name     string
		target   string
		selector []string
		want     []string
	}{
		{"one selector, compat path", "/v1.53/events", []string{"tier=prod"}, []string{"owned-prod", "owned-prod-eu"}},
		{"one selector, libpod path", "/v5.8.1/libpod/events", []string{"tier=prod"}, []string{"owned-prod", "owned-prod-eu"}},
		{"normalized path", "/v1.53/containers/../events", []string{"tier=prod"}, []string{"owned-prod", "owned-prod-eu"}},
		{"two selectors, compat path", "/v1.53/events", []string{"tier=prod", "region=eu"}, []string{"owned-prod-eu"}},
		{"two selectors, libpod path", "/libpod/events", []string{"tier=prod", "region=eu"}, []string{"owned-prod-eu"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var forwardedLabels []string
			upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				decoded := map[string][]string{}
				if raw := r.URL.Query().Get("filters"); raw != "" {
					if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
						t.Errorf("forwarded filters %q: %v", raw, err)
					}
				}
				forwardedLabels = decoded["label"]
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				for _, rec := range feed {
					_, _ = w.Write([]byte(rec + "\n"))
				}
			})
			inner := middlewareWithDeps(testLogger(), Options{Owner: "team-a", UpstreamFlavor: upstreamflavor.Podman}, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(upstream)
			handler := visibility.Middleware("", testLogger(), visibility.Options{
				VisibleResourceLabels: tc.selector,
				UpstreamFlavor:        upstreamflavor.Podman,
			})(inner)

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.target, nil))

			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s: status = %d, want 200; body: %s", tc.target, rec.Code, rec.Body.String())
			}
			if want := []string{ownerLabel + "=team-a"}; !slices.Equal(forwardedLabels, want) {
				t.Fatalf("forwarded label filter = %v, want exactly %v", forwardedLabels, want)
			}
			var got []string
			for _, line := range strings.Split(strings.TrimSpace(rec.Body.String()), "\n") {
				var ev struct {
					Actor struct{ ID string }
				}
				if err := json.Unmarshal([]byte(line), &ev); err != nil {
					t.Fatalf("response line %q: %v", line, err)
				}
				got = append(got, ev.Actor.ID)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("events = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestPodmanCompatSecretsRefusedUnderOwnerAndVisibility is the both-layers
// case for the Docker-compat GET /secrets refusal. Neither layer can push its
// constraint into Podman's secret filter grammar, which accepts only name and
// id, so the exact production nesting has to refuse the request rather than
// let either injection reach a handler that answers 500 for it.
//
// Visibility runs outermost (buildServeHandlerLayersWithRuntime yields
// filter -> visibility -> ownership), so wherever it refuses at all it is the
// layer that answers, and each case asserts the exact code rather than the
// shared suffix: an assertion on the suffix alone would stay green if the
// visibility guard were deleted, because ownership's own refusal would answer
// with a code ending the same way.
//
// The patterns-only case is the one where ownership is the correct answer.
// A visibility policy with no selectors injects nothing into /secrets and is
// forwarded untouched, so the owner refusal behind it is what stops the
// request. Pinning that case to ownership's code is what proves the two
// guards are independently load-bearing rather than one masking the other.
func TestPodmanCompatSecretsRefusedUnderOwnerAndVisibility(t *testing.T) {
	t.Parallel()

	// The visibility middleware's own code is spelled out rather than
	// imported: it is unexported in that package, and a literal is what an
	// operator greps the access log for. internal/visibility pins the same
	// string against its constant in podman_secrets_test.go, so a rename
	// cannot pass both files.
	const visibilityCode = "visibility_podman_secret_list_unscopeable"

	tests := []struct {
		name     string
		target   string
		vis      visibility.Options
		wantCode string
	}{
		{
			name:   "default policy on versioned path",
			target: "/v1.53/secrets",
			vis: visibility.Options{
				VisibleResourceLabels: []string{"tier=prod"},
				UpstreamFlavor:        upstreamflavor.Podman,
			},
			wantCode: visibilityCode,
		},
		{
			name:   "profile policy on normalized path",
			target: "/v1.53/containers/../secrets",
			vis: visibility.Options{
				Profiles: map[string]visibility.Policy{
					"watchtower": {VisibleResourceLabels: []string{"tier=prod"}},
				},
				ResolveProfile: func(*http.Request) (string, bool) { return "watchtower", true },
				UpstreamFlavor: upstreamflavor.Podman,
			},
			wantCode: visibilityCode,
		},
		{
			name:   "patterns-only visibility policy leaves the owner refusal",
			target: "/v1.53/secrets",
			vis: visibility.Options{
				NamePatterns:   []string{"web-*"},
				UpstreamFlavor: upstreamflavor.Podman,
			},
			wantCode: reasonCodeOwnerPodmanSecretList,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reached := false
			upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached = true
				w.WriteHeader(http.StatusNoContent)
			})
			inner := middlewareWithDeps(testLogger(), Options{
				Owner:          "team-a",
				UpstreamFlavor: upstreamflavor.Podman,
			}, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(upstream)
			handler := visibility.Middleware("", testLogger(), tc.vis)(inner)

			meta := &logging.RequestMeta{RolloutMode: "warn"}
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			req = req.WithContext(logging.WithMeta(req.Context(), meta))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if reached {
				t.Fatal("combined owner and visibility policy reached Podman's secret list")
			}
			if rec.Code != http.StatusForbidden {
				t.Fatalf("GET %s: status = %d, want 403; body: %s", tc.target, rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), filter.PodmanCompatSecretListDenyReason) {
				t.Fatalf("body = %q, want the shared deny reason %q", rec.Body.String(), filter.PodmanCompatSecretListDenyReason)
			}
			if meta.ReasonCode != tc.wantCode {
				t.Fatalf("reason code = %q, want %q; the layer that refused is not the one this case pins", meta.ReasonCode, tc.wantCode)
			}
		})
	}
}
