package visibility

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNetworkAxisHeadRelaysStatusOnly(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		path       string
		upstream   int
		wantStatus int
	}{
		{"list relays upstream status", "/v1.53/networks", http.StatusOK, http.StatusOK},
		{"list with 304 is refused", "/v1.53/networks", http.StatusNotModified, http.StatusBadGateway},
		{"inspect relays upstream status", "/v1.53/networks/net-1", http.StatusOK, http.StatusOK},
		{"inspect with 304 is refused", "/v1.53/networks/net-1", http.StatusNotModified, http.StatusBadGateway},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("ETag", `"upstream"`)
				w.WriteHeader(tt.upstream)
				_, _ = w.Write([]byte(`[{"Name":"hidden"}]`))
			})
			handler := middlewareWithDeps(testVisibilityLogger(),
				Options{Networks: []string{"allowed"}}, visibilityDeps{})(upstream)

			req := httptest.NewRequest(http.MethodHead, tt.path, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if tt.wantStatus == http.StatusOK && rec.Body.Len() != 0 {
				t.Fatalf("body = %q, want nothing relayed on a HEAD", rec.Body.String())
			}
			if got := rec.Header().Get("ETag"); got != "" {
				t.Errorf("ETag = %q, want upstream representation metadata cleared", got)
			}
		})
	}
}
