package ownership

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

func serveOwnedBody(t *testing.T, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"upstream"`)
		_, _ = io.WriteString(w, body)
	})
	inspector := fakeInspector{resources: map[string]map[string]inspectResult{
		string(dockerresource.KindImage): {"team/app:1": {labels: map[string]string{DefaultLabelKey: "team-a"}, found: true}},
	}}
	handler := middlewareWithDeps(testLogger(), Options{Owner: "team-a"},
		inspector.inspectResource, inspector.inspectExec)(upstream)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

// TestImageReadsDropDaemonWideContainerFigures covers the owner-isolation side
// of the image metadata scoping: the figures that count every container on the
// host, owned or not, are replaced with the daemon's own "unavailable" value.
func TestImageReadsDropDaemonWideContainerFigures(t *testing.T) {
	t.Parallel()

	const summary = `{"Id":"sha256:a","Containers":7,"Manifests":[{"ImageData":{"Containers":["other1","other2"]}}]}`
	const scopedSummary = `{"Id":"sha256:a","Containers":-1,"Manifests":[{"ImageData":{"Containers":[]}}]}`
	const inspect = `{"Id":"sha256:a","Manifests":[{"ImageData":{"Containers":["other1"]}}]}`
	const scopedInspect = `{"Id":"sha256:a","Manifests":[{"ImageData":{"Containers":[]}}]}`

	for _, tc := range []struct{ name, path, in, want string }{
		{"compat list", "/v1.53/images/json", "[" + summary + "]", "[" + scopedSummary + "]"},
		{"libpod list", "/v5.0.0/libpod/images/json", "[" + summary + "]", "[" + scopedSummary + "]"},
		{"compat inspect", "/images/team/app:1/json", inspect, scopedInspect},
		{"libpod inspect", "/libpod/images/team/app:1/json", inspect, scopedInspect},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := serveOwnedBody(t, http.MethodGet, tc.path, tc.in)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d; body %s", rec.Code, rec.Body.String())
			}
			var got, want any
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("body = %s, want %s", rec.Body.String(), tc.want)
			}
			if strings.Contains(rec.Body.String(), "other") {
				t.Errorf("another owner's container ID survived: %s", rec.Body.String())
			}
		})
	}

	t.Run("malformed list fails closed", func(t *testing.T) {
		t.Parallel()
		rec := serveOwnedBody(t, http.MethodGet, "/images/json", `[{"Manifests":{}}]`)
		if rec.Code != http.StatusBadGateway {
			t.Errorf("status = %d, want 502; body %s", rec.Code, rec.Body.String())
		}
	})
}

// TestSystemDataUsageDropsDaemonWideReferenceCounts checks the same figures
// inside /system/df, where an owner-filtered inventory still carried the
// host-wide image container count and volume reference count.
func TestSystemDataUsageDropsDaemonWideReferenceCounts(t *testing.T) {
	t.Parallel()
	const body = `{"Images":[{"Id":"a","Labels":{"com.sockguard.owner":"team-a"},"Containers":3}],
"Volumes":[{"Name":"v","Labels":{"com.sockguard.owner":"team-a"},"UsageData":{"Size":10,"RefCount":5}}]}`
	rec := serveOwnedBody(t, http.MethodGet, "/v1.53/system/df", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; body %s", rec.Code, rec.Body.String())
	}
	compact := strings.ReplaceAll(rec.Body.String(), " ", "")
	if !strings.Contains(compact, `"Containers":-1`) || !strings.Contains(compact, `"RefCount":-1`) {
		t.Errorf("counts not replaced: %s", rec.Body.String())
	}
	if strings.Contains(compact, `"Containers":3`) || strings.Contains(compact, `"RefCount":5`) {
		t.Errorf("daemon-wide count survived: %s", rec.Body.String())
	}
}
