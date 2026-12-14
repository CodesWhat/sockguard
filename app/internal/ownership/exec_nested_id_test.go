package ownership

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// moby registers the exec routes with {name:.*}, so /exec/a/b/start acts on the
// exec "a/b". Ownership has to resolve that whole ID to its container, not the
// first segment.
func TestNestedExecIDIsOwnerChecked(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/exec/a/b/start"},
		{http.MethodPost, "/exec/a/b/resize"},
		{http.MethodGet, "/exec/a/b/json"},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			t.Parallel()
			var asked []string
			fi := fakeInspector{
				resources: map[string]map[string]inspectResult{
					"containers": {"abc123": {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true}},
				},
			}
			handler := middlewareWithDeps(testLogger(), Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}, fi.inspectResource,
				func(_ context.Context, id string) (string, bool, error) {
					asked = append(asked, id)
					if id == "a/b" {
						return "abc123", true, nil
					}
					return "", false, nil
				})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("nested exec ID of another owner's container reached the daemon")
			}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`)))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
			}
			if len(asked) == 0 || asked[0] != "a/b" {
				t.Fatalf("exec lookups = %v, want the full ID a/b first", asked)
			}
		})
	}
}
