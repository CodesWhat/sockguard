package visibility

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

func TestExecInspectUsesEveryContainerVisibilityAxis(t *testing.T) {
	t.Parallel()
	for _, opts := range []Options{
		{NamePatterns: []string{"web-*"}},
		{ImagePatterns: []string{"nginx:*"}},
		{VisibleResourceLabels: []string{"visible=true"}, NamePatterns: []string{"web-*"}},
		{VisibleResourceLabels: []string{"visible=true"}, ImagePatterns: []string{"nginx:*"}},
	} {
		for _, path := range []string{"/exec/session/json", "/libpod/exec/session/json", "/v1.44/exec/session/json", "/v6.1.4/libpod/exec/session/json"} {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				for _, visible := range []bool{false, true} {
					meta := &resourceMeta{names: []string{"/db-1"}, image: "postgres:latest"}
					if visible {
						meta = &resourceMeta{names: []string{"/web-1"}, image: "nginx:latest"}
					}
					deps := visibilityDeps{
						inspectExec: func(context.Context, string) (string, bool, error) { return "parent", true, nil },
						inspectResource: func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error) {
							return map[string]string{"visible": "true"}, true, nil
						},
						inspectResourceMeta: func(context.Context, dockerresource.Kind, string) (*resourceMeta, bool, error) {
							return meta, true, nil
						},
						inspectResourceDetails: func(context.Context, dockerresource.Kind, string) (*resourceDetails, bool, error) {
							return &resourceDetails{labels: map[string]string{"visible": "true"}, meta: meta}, true, nil
						},
					}
					reached := false
					handler := middlewareWithDeps(testVisibilityLogger(), opts, deps)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reached = true; w.WriteHeader(http.StatusNoContent) }))
					rec := httptest.NewRecorder()
					handler.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
					want := http.StatusNotFound
					if visible {
						want = http.StatusNoContent
					}
					if rec.Code != want || reached != visible {
						t.Errorf("%s %s opts=%+v visible=%v: reached=%v status=%d want=%d", method, path, opts, visible, reached, rec.Code, want)
					}
				}
			}
		}
	}
}

// When the combined label-and-pattern lookup cannot reach the daemon, the
// request is refused and never forwarded. A failed lookup is not a missing
// resource, so it must not pass through the way a 404 does.
func TestVisibilityCombinedLookupFailureFailsClosed(t *testing.T) {
	t.Parallel()
	boom := errors.New("daemon unreachable")
	for _, tt := range []struct {
		name string
		opts Options
	}{
		{"name pattern", Options{VisibleResourceLabels: []string{"visible=true"}, NamePatterns: []string{"web-*"}}},
		{"image pattern", Options{VisibleResourceLabels: []string{"visible=true"}, ImagePatterns: []string{"nginx:*"}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			reached := false
			deps := visibilityDeps{
				inspectResource: func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error) {
					t.Error("the label-only inspect ran after the combined lookup failed")
					return map[string]string{"visible": "true"}, true, nil
				},
				inspectResourceDetails: func(context.Context, dockerresource.Kind, string) (*resourceDetails, bool, error) {
					calls++
					return nil, false, boom
				},
			}
			handler := middlewareWithDeps(testVisibilityLogger(), tt.opts, deps)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached = true
				w.WriteHeader(http.StatusNoContent)
			}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/containers/web-1/json", nil))
			if rec.Code != http.StatusBadGateway || strings.TrimSpace(rec.Body.String()) != `{"message":"visibility policy lookup failed"}` {
				t.Fatalf("status = %d body = %s, want 502 visibility policy lookup failed", rec.Code, rec.Body.String())
			}
			if calls != 1 {
				t.Fatalf("combined lookup ran %d times, want 1", calls)
			}
			if reached {
				t.Fatal("a request whose visibility lookup failed reached the upstream")
			}
		})
	}
}
