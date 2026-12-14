package ownership

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

// moby registers /volumes/{name:.*}, so a volume driver that accepts "/" in
// names makes "owned/x" addressable. Ownership has to check that whole name,
// not the first segment.
func TestVolumeOwnershipReadsTheFullGreedyName(t *testing.T) {
	t.Parallel()
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			fi := &recordingInspector{resources: map[string]map[string]inspectResult{
				string(dockerresource.KindVolume): {
					"owned":   ownerLabel("job-123"),
					"owned/x": ownerLabel("job-999"),
				},
			}}
			forwarded := false
			handler := middlewareWithDeps(testLogger(), Options{Owner: "job-123", LabelKey: embeddedTestLabel}, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				forwarded = true
				w.WriteHeader(http.StatusOK)
			}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(method, "/volumes/owned/x", strings.NewReader(`{}`)))
			if rec.Code != http.StatusForbidden || forwarded {
				t.Fatalf("%s /volumes/owned/x = %d forwarded=%v, want 403 and not forwarded", method, rec.Code, forwarded)
			}
			if len(fi.calls) == 0 || fi.calls[0].id != "owned/x" {
				t.Fatalf("inspect calls = %+v, want the full name owned/x", fi.calls)
			}
		})
	}
}
