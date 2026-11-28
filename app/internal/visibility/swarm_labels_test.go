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
				json: `{"FILTER":["project=sample","region=east","tier=prod","origin=demo","region"],"name":["web"]}`,
				want: []string{"project=sample", "origin=demo", "region=west", "tier=prod"},
			},
			{
				name: "legacy",
				json: `{"FILTER":{"region=west":true,"region=east":false,"tier=prod":true},"name":{"web":true}}`,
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
