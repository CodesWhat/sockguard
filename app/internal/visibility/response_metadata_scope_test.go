package visibility

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

// scopeDeps answers label lookups for containers and services from fixed
// tables; anything absent reads as not found.
func scopeDeps(containers, services map[string]map[string]string) visibilityDeps {
	return visibilityDeps{
		inspectResource: func(_ context.Context, kind dockerresource.Kind, id string) (map[string]string, bool, error) {
			switch kind {
			case dockerresource.KindContainer:
				labels, ok := containers[id]
				return labels, ok, nil
			case dockerresource.KindService:
				labels, ok := services[id]
				return labels, ok, nil
			case dockerresource.KindNetwork, dockerresource.KindLibpodNetwork:
				return map[string]string{"tier": "prod"}, true, nil
			}
			return nil, false, errors.New("unexpected kind " + string(kind))
		},
	}
}

func serveScoped(t *testing.T, opts Options, deps visibilityDeps, method, target, upstreamBody string) *httptest.ResponseRecorder {
	t.Helper()
	handler := middlewareWithDeps(testVisibilityLogger(), opts, deps)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Etag", `"upstream"`)
		_, _ = io.WriteString(w, upstreamBody)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestImageReadsDropHiddenContainerFigures(t *testing.T) {
	t.Parallel()

	const summary = `{"Id":"sha256:a","RepoTags":["team/app:1"],"Labels":{"tier":"prod"},"Containers":4,"Manifests":[{"Kind":"image","ImageData":{"Containers":["hidden1","hidden2"],"Platform":{"os":"linux"}}}]}`
	const scopedSummary = `{"Id":"sha256:a","RepoTags":["team/app:1"],"Labels":{"tier":"prod"},"Containers":-1,"Manifests":[{"Kind":"image","ImageData":{"Containers":[],"Platform":{"os":"linux"}}}]}`
	const inspect = `{"Id":"sha256:a","Manifests":[{"Kind":"image","ImageData":{"Containers":["hidden1"]}}]}`
	const scopedInspect = `{"Id":"sha256:a","Manifests":[{"Kind":"image","ImageData":{"Containers":[]}}]}`

	deps := scopeDeps(nil, nil)
	deps.inspectResource = func(_ context.Context, _ dockerresource.Kind, _ string) (map[string]string, bool, error) {
		return map[string]string{"tier": "prod"}, true, nil
	}

	policies := map[string]Options{
		"selector only": {VisibleResourceLabels: []string{"tier=prod"}},
		"image pattern": {ImagePatterns: []string{"team/**"}, VisibleResourceLabels: []string{"tier=prod"}},
		"networks only": {Networks: []string{"proxy"}},
	}
	for name, opts := range policies {
		for _, route := range []struct{ path, in, want string }{
			{"/images/json", "[" + summary + "]", "[" + scopedSummary + "]"},
			{"/libpod/images/json", "[" + summary + "]", "[" + scopedSummary + "]"},
			{"/images/team/app:1/json", inspect, scopedInspect},
			{"/v5.0.0/libpod/images/team/app:1/json", inspect, scopedInspect},
		} {
			t.Run(name+" "+route.path, func(t *testing.T) {
				t.Parallel()
				rec := serveScoped(t, opts, deps, http.MethodGet, route.path, route.in)
				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d; body %s", rec.Code, rec.Body.String())
				}
				var got, want any
				if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal([]byte(route.want), &want); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("body = %s, want %s", rec.Body.String(), route.want)
				}
			})
		}
	}

	t.Run("malformed image list fails closed", func(t *testing.T) {
		t.Parallel()
		rec := serveScoped(t, policies["selector only"], deps, http.MethodGet, "/images/json", `[{"Manifests":{}}]`)
		if rec.Code != http.StatusBadGateway {
			t.Errorf("status = %d, want 502", rec.Code)
		}
	})
	t.Run("HEAD list carries no upstream representation", func(t *testing.T) {
		t.Parallel()
		rec := serveScoped(t, policies["selector only"], deps, http.MethodHead, "/images/json", "[]")
		if rec.Header().Get("Etag") != "" {
			t.Errorf("Etag survived: %v", rec.Header())
		}
	})
}

func TestSystemDataUsageDropsDaemonWideReferenceCounts(t *testing.T) {
	t.Parallel()
	const legacy = `{"Images":[{"Id":"a","Labels":{"tier":"prod"},"Containers":3},{"Id":"b","Labels":{"tier":"dev"},"Containers":9}],
"Volumes":[{"Name":"v","Labels":{"tier":"prod"},"UsageData":{"Size":10,"RefCount":5}},{"Name":"w","Labels":{"tier":"prod"},"UsageData":null}]}`
	const modern = `{"ImageUsage":{"Items":[{"Id":"a","Labels":{"tier":"prod"},"Containers":3}]},
"VolumeUsage":{"Items":[{"Name":"v","Labels":{"tier":"prod"},"UsageData":{"Size":10,"RefCount":5}}]}}`
	opts := Options{VisibleResourceLabels: []string{"tier=prod"}}

	for name, body := range map[string]string{"legacy": legacy, "modern": modern} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rec := getSystemDFForTest(t, systemDFHandlerForTest(t, opts, body))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d; body %s", rec.Code, rec.Body.String())
			}
			out := rec.Body.String()
			compact := strings.ReplaceAll(out, " ", "")
			if !strings.Contains(compact, `"Containers":-1`) || !strings.Contains(compact, `"RefCount":-1`) {
				t.Errorf("counts not replaced with -1: %s", out)
			}
			for _, leaked := range []string{`"Containers":3`, `"Containers":9`, `"RefCount":5`} {
				if strings.Contains(compact, leaked) {
					t.Errorf("%s survived: %s", leaked, out)
				}
			}
			if !strings.Contains(compact, `"Size":10`) {
				t.Errorf("volume size dropped: %s", out)
			}
		})
	}
}
