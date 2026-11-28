package visibility

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerfilters"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func TestSwarmCollectionNormalizesManagedSelectors(t *testing.T) {
	t.Parallel()

	for _, path := range []string{"/services", "/tasks", "/secrets", "/configs", "/nodes"} {
		filterKey := "label"
		if path == "/nodes" {
			filterKey = "node.label"
		}
		for _, filters := range []struct {
			name, json string
			want       []string
		}{
			{
				name: "ordered",
				json: `{"FILTER":["project=sample","region=west","tier=prod","origin=demo","region"],"name":["web"]}`,
				want: []string{"project=sample", "origin=demo", "region=west", "tier=prod"},
			},
			{
				name: "legacy",
				json: `{"FILTER":{"region=west":true,"tier=prod":true},"name":{"web":true}}`,
				want: []string{"region=west", "tier=prod"},
			},
		} {
			t.Run(path+"/"+filters.name, func(t *testing.T) {
				t.Parallel()

				client := strings.Replace(filters.json, "FILTER", filterKey, 1)
				req := httptest.NewRequest(http.MethodGet, path+"?limit=10&filters="+url.QueryEscape(client), nil)
				forwarded, err := addVisibilityLabelFilters(req, path, []compiledSelector{
					{key: "region"},
					{key: "tier", value: "prod", hasValue: true},
					{key: "region", value: "west", hasValue: true},
				})
				if err != nil {
					t.Fatal(err)
				}
				got, err := dockerfilters.Decode(forwarded.URL.Query().Get("filters"))
				if err != nil {
					t.Fatal(err)
				}
				if raw := forwarded.URL.Query().Get("filters"); !strings.Contains(raw, `"`+filterKey+`":[`) {
					t.Errorf("filters must be emitted in normalized array form, got %q", raw)
				}
				if !slices.Equal(got[filterKey], filters.want) {
					t.Errorf("%s = %v, want %v", filterKey, got[filterKey], filters.want)
				}
				if !slices.Equal(got["name"], []string{"web"}) || forwarded.URL.Query().Get("limit") != "10" {
					t.Errorf("unrelated filters or query parameters lost: %s", forwarded.URL.RawQuery)
				}
				wantRequired := []string{"region=west", "tier=prod"}
				if got := dockerfilters.InjectedSelectors(forwarded, filterKey); !slices.Equal(got, wantRequired) {
					t.Errorf("recorded selectors = %v, want %v", got, wantRequired)
				}
			})
		}
	}
}

func TestSwarmCollectionRefusesContradictoryProfileScope(t *testing.T) {
	t.Parallel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := middlewareWithDeps(logger, Options{
		VisibleResourceLabels: []string{"team=one"},
		Profiles:              map[string]Policy{"example": {VisibleResourceLabels: []string{"team=two"}}},
		ResolveProfile:        func(*http.Request) (string, bool) { return "example", true },
	}, visibilityDeps{})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		for _, mode := range []string{"enforce", "warn", "audit"} {
			t.Run(method+"/"+mode, func(t *testing.T) {
				t.Parallel()

				req := httptest.NewRequest(method, "/v1.53/services", nil)
				meta := &logging.RequestMeta{RolloutMode: mode}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req.WithContext(logging.WithMeta(req.Context(), meta)))
				if rec.Code != http.StatusForbidden || meta.ReasonCode != "visibility_swarm_labels_unscopeable" {
					t.Fatalf("status = %d, reason = %q", rec.Code, meta.ReasonCode)
				}
			})
		}
	}
}

func TestSwarmCollectionPreservesStackNarrowing(t *testing.T) {
	t.Parallel()
	const stackKey = "com.docker.stack.namespace"

	for _, client := range []string{
		`{"label":["` + stackKey + `=sample","tier=prod","` + stackKey + `"]}`,
		`{"label":{"` + stackKey + `=sample":true,"tier=prod":true}}`,
	} {
		req := httptest.NewRequest(http.MethodGet, "/services?filters="+url.QueryEscape(client), nil)
		forwarded, err := addVisibilityLabelFilters(req, "/services", []compiledSelector{{key: stackKey}})
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := dockerfilters.Decode(forwarded.URL.Query().Get("filters"))
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"tier=prod", stackKey + "=sample"}; !slices.Equal(decoded["label"], want) {
			t.Errorf("forwarded labels = %v, want %v", decoded["label"], want)
		}
		if got := dockerfilters.InjectedSelectors(forwarded, "label"); !slices.Equal(got, []string{stackKey + "=sample"}) {
			t.Errorf("trusted labels = %v, want the stack intersection", got)
		}
	}
}

func TestSwarmCollectionRefusesIncompatibleClientScope(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, required, client string
	}{
		{name: "array policy conflict", required: "team=one", client: `{"label":["team=two"]}`},
		{name: "object policy conflict", required: "team=one", client: `{"label":{"team=two":true}}`},
		{name: "array ambiguous values", required: "team", client: `{"label":["team=one","team=two"]}`},
		{name: "object ambiguous values", required: "team", client: `{"label":{"team=one":true,"team=two":true}}`},
		{name: "ambiguous negation", required: "team", client: `{"label":["team!=two"]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			h := middlewareWithDeps(logger, Options{VisibleResourceLabels: []string{tc.required}}, visibilityDeps{})(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
			)
			req := httptest.NewRequest(http.MethodGet, "/services?filters="+url.QueryEscape(tc.client), nil)
			meta := &logging.RequestMeta{RolloutMode: "warn"}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req.WithContext(logging.WithMeta(req.Context(), meta)))
			if rec.Code != http.StatusForbidden || meta.ReasonCode != "visibility_swarm_labels_unscopeable" {
				t.Fatalf("status = %d, reason = %q", rec.Code, meta.ReasonCode)
			}
		})
	}
}

func TestSwarmCollectionRefusesFalseLegacyFilterEntries(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := middlewareWithDeps(logger, Options{VisibleResourceLabels: []string{"team"}}, visibilityDeps{})(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
	)
	for _, tc := range []struct {
		name, method, path, filters string
	}{
		{name: "managed label", method: http.MethodGet, path: "/services", filters: `{"label":{"team=one":false}}`},
		{name: "unrelated label", method: http.MethodGet, path: "/tasks", filters: `{"label":{"project=demo":false}}`},
		{name: "unrelated name filter", method: http.MethodHead, path: "/nodes", filters: `{"node.label":{"team=one":true},"name":{"worker":false}}`},
		{name: "service mode", method: http.MethodGet, path: "/services", filters: `{"mode":{"global":false}}`},
		{name: "non-Swarm collection", method: http.MethodGet, path: "/containers/json", filters: `{"label":{"team=one":false}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(tc.method, tc.path+"?filters="+url.QueryEscape(tc.filters), nil)
			meta := &logging.RequestMeta{RolloutMode: "warn"}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req.WithContext(logging.WithMeta(req.Context(), meta)))

			wantStatus, wantReason := http.StatusBadRequest, "visibility_filter_invalid"
			if tc.path == "/containers/json" {
				wantStatus, wantReason = http.StatusNoContent, ""
			}
			if rec.Code != wantStatus || meta.ReasonCode != wantReason {
				t.Fatalf("status = %d, reason = %q, want %d and %q", rec.Code, meta.ReasonCode, wantStatus, wantReason)
			}
		})
	}
}
