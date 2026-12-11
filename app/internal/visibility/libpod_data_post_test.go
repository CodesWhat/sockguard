package visibility

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

// POST /libpod/containers/{name}/checkpoint?export=1 and POST
// /libpod/containers/{name}/mount disclose a container's data, so a container
// the policy hides must 404 on them as it does on the GET export. Other writes
// stay with ownership and are forwarded.
func TestMiddlewareHidesLibpodContainerDataPosts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		method      string
		target      string
		labels      map[string]string
		wantInspect string
		wantVisible bool
	}{
		{"checkpoint export hidden", http.MethodPost, "/v5.8.1/libpod/containers/abc123/checkpoint?export=true", map[string]string{"visible": "false"}, "abc123", false},
		{"checkpoint export visible", http.MethodPost, "/libpod/containers/abc123/checkpoint?export=true", map[string]string{"visible": "true"}, "abc123", true},
		{"mount hidden", http.MethodPost, "/libpod/containers/abc123/mount", map[string]string{"visible": "false"}, "abc123", false},
		{"mount visible", http.MethodPost, "/libpod/containers/abc123/mount", map[string]string{"visible": "true"}, "abc123", true},
		{"other write is not a visibility check", http.MethodPost, "/libpod/containers/abc123/stop", map[string]string{"visible": "false"}, "", true},
		{"compat stop is not a visibility check", http.MethodPost, "/containers/abc123/stop", map[string]string{"visible": "false"}, "", true},
		{"unrelated mount suffix", http.MethodPost, "/libpod/volumes/abc123/mount", map[string]string{"visible": "false"}, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var inspected string
			nextCalled := false
			handler := middlewareWithDeps(slog.New(slog.NewTextHandler(io.Discard, nil)), Options{
				VisibleResourceLabels: []string{"visible=true"},
			}, visibilityDeps{
				inspectResource: func(_ context.Context, kind dockerresource.Kind, identifier string) (map[string]string, bool, error) {
					if kind != dockerresource.KindContainer {
						t.Errorf("inspect kind = %q, want %q", kind, dockerresource.KindContainer)
					}
					inspected = identifier
					return tc.labels, true, nil
				},
			})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				nextCalled = true
				w.WriteHeader(http.StatusOK)
			}))

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.target, nil))

			if inspected != tc.wantInspect {
				t.Fatalf("inspected %q, want %q", inspected, tc.wantInspect)
			}
			if nextCalled != tc.wantVisible {
				t.Fatalf("next called = %v, want %v (status %d)", nextCalled, tc.wantVisible, rec.Code)
			}
			if !tc.wantVisible && rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusNotFound)
			}
		})
	}
}

// POST /containers/{id}/attach and POST /libpod/containers/{id}/attach with
// logs=1 return a container's stored log output, so a hidden container must
// 404 on them like it does on GET logs and GET attach/ws.
func TestMiddlewareHidesContainerAttachPosts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		target      string
		labels      map[string]string
		wantInspect string
		wantVisible bool
	}{
		{"compat attach hidden", "/containers/abc123/attach?logs=1&stdout=1&stderr=1&stream=0", map[string]string{"visible": "false"}, "abc123", false},
		{"compat attach versioned hidden", "/v1.45/containers/abc123/attach?logs=1&stdout=1", map[string]string{"visible": "false"}, "abc123", false},
		{"compat attach visible", "/containers/abc123/attach?stream=1", map[string]string{"visible": "true"}, "abc123", true},
		{"libpod attach hidden", "/v5.0.0/libpod/containers/abc123/attach?logs=true&stdout=true", map[string]string{"visible": "false"}, "abc123", false},
		{"libpod attach visible", "/libpod/containers/abc123/attach?stream=true", map[string]string{"visible": "true"}, "abc123", true},
		{"attach with no query hidden", "/containers/abc123/attach", map[string]string{"visible": "false"}, "abc123", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var inspected string
			nextCalled := false
			handler := middlewareWithDeps(slog.New(slog.NewTextHandler(io.Discard, nil)), Options{
				VisibleResourceLabels: []string{"visible=true"},
			}, visibilityDeps{
				inspectResource: func(_ context.Context, kind dockerresource.Kind, identifier string) (map[string]string, bool, error) {
					if kind != dockerresource.KindContainer {
						t.Errorf("inspect kind = %q, want %q", kind, dockerresource.KindContainer)
					}
					inspected = identifier
					return tc.labels, true, nil
				},
			})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				nextCalled = true
				w.WriteHeader(http.StatusOK)
			}))

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tc.target, nil))

			if inspected != tc.wantInspect {
				t.Fatalf("inspected %q, want %q", inspected, tc.wantInspect)
			}
			if nextCalled != tc.wantVisible {
				t.Fatalf("next called = %v, want %v (status %d)", nextCalled, tc.wantVisible, rec.Code)
			}
			if !tc.wantVisible && rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusNotFound)
			}
		})
	}
}
