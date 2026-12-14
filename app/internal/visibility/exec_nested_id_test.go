package visibility

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

// moby registers GET /exec/{id:.*}/json, so /exec/a/b/json inspects the exec
// "a/b". The gate has to resolve that whole ID to its container, so an exec of
// a hidden container is hidden whatever slashes its ID has.
func TestHiddenExecWithSlashInIDIsHiddenOnInspect(t *testing.T) {
	t.Parallel()
	var asked []string
	deps := visibilityDeps{
		inspectExec: func(_ context.Context, id string) (string, bool, error) {
			asked = append(asked, id)
			return "hidden-container", id == "a/b", nil
		},
		inspectResource: func(_ context.Context, _ dockerresource.Kind, id string) (map[string]string, bool, error) {
			return map[string]string{"com.sockguard.visible": "false"}, id == "hidden-container", nil
		},
	}
	h := middlewareWithDeps(testVisibilityLogger(), Options{
		VisibleResourceLabels: []string{"com.sockguard.visible=true"},
	}, deps)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("exec of a hidden container reached the daemon")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1.53/exec/a/b/json", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /exec/a/b/json = %d, want 404", rec.Code)
	}
	if len(asked) != 1 || asked[0] != "a/b" {
		t.Fatalf("exec lookups = %v, want [a/b]", asked)
	}
}
