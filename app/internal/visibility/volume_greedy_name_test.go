package visibility

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

// A volume named a/b is addressable because moby registers the route greedy.
// The gate has to read the whole name, so a hidden a/b is hidden on GET even
// when "a" is visible.
func TestHiddenVolumeWithSlashInNameIsHiddenOnGet(t *testing.T) {
	t.Parallel()
	labels := map[string]map[string]string{
		"a":   {"com.sockguard.visible": "true"},
		"a/b": {"com.sockguard.visible": "false"},
	}
	deps := visibilityDeps{
		inspectResource: func(_ context.Context, _ dockerresource.Kind, id string) (map[string]string, bool, error) {
			l, ok := labels[id]
			return l, ok, nil
		},
	}
	h := middlewareWithDeps(testVisibilityLogger(), Options{
		VisibleResourceLabels: []string{"com.sockguard.visible=true"},
	}, deps)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("hidden volume a/b reached the daemon")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1.53/volumes/a/b", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /volumes/a/b = %d, want 404", rec.Code)
	}
}
