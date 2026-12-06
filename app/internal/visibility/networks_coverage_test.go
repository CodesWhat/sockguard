package visibility

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

func TestLibpodNetworkInspectNarrowsAndFailsClosed(t *testing.T) {
	t.Parallel()
	deps := visibilityDeps{
		inspectResource: func(_ context.Context, kind dockerresource.Kind, id string) (map[string]string, bool, error) {
			if id == "boom" {
				return nil, false, errors.New("daemon unavailable")
			}
			if id == "c-web" || kind == dockerresource.KindLibpodNetwork {
				return map[string]string{"v": "1"}, true, nil
			}
			return map[string]string{"v": "0"}, true, nil
		},
	}
	opts := Options{VisibleResourceLabels: []string{"v=1"}}
	const target = "/libpod/networks/net1/json"

	tests := []struct {
		name     string
		body     string
		wantCode int
		want     string
		deny     string
	}{
		{"empty body passes", ``, http.StatusOK, "", ""},
		{"object narrowed", `{"containers":{"c-web":{},"c-hidden":{}}}`, http.StatusOK, "c-web", "c-hidden"},
		{"array narrowed", `[{"Containers":{"c-web":{},"c-hidden":{}}}]`, http.StatusOK, "c-web", "c-hidden"},
		{"array bad json", `[5]`, http.StatusBadGateway, "", ""},
		{"object bad json", `{`, http.StatusBadGateway, "", ""},
		{"array lookup error", `[{"Containers":{"boom":{}}}]`, http.StatusBadGateway, "", "boom"},
		{"object lookup error", `{"Containers":{"boom":{}}}`, http.StatusBadGateway, "", "boom"},
		{"object members not a map", `{"Containers":[1]}`, http.StatusBadGateway, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := serveNetworkRead(t, opts, deps, http.StatusOK, tt.body, http.MethodGet, target, nil)
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d body = %s, want %d", rec.Code, rec.Body.String(), tt.wantCode)
			}
			if tt.want != "" && !strings.Contains(rec.Body.String(), tt.want) {
				t.Errorf("body = %s, want %q kept", rec.Body.String(), tt.want)
			}
			if tt.deny != "" && strings.Contains(rec.Body.String(), tt.deny) {
				t.Errorf("body = %s, must not name %q", rec.Body.String(), tt.deny)
			}
		})
	}

	t.Run("head drops upstream representation", func(t *testing.T) {
		t.Parallel()
		rec := serveNetworkRead(t, opts, deps, http.StatusOK, "", http.MethodHead, target, nil)
		if rec.Code != http.StatusOK || rec.Header().Get("Etag") != "" {
			t.Fatalf("HEAD status = %d headers = %v", rec.Code, rec.Header())
		}
	})
}

func TestNetworkServiceLookupErrorFailsClosed(t *testing.T) {
	t.Parallel()
	deps := visibilityDeps{
		inspectResource: func(_ context.Context, kind dockerresource.Kind, id string) (map[string]string, bool, error) {
			if kind == dockerresource.KindService {
				return nil, false, errors.New("daemon unavailable")
			}
			return map[string]string{"v": "1"}, true, nil
		},
	}
	body := `{"Name":"n","Services":{"svc":{}}}`
	rec := serveNetworkRead(t, Options{VisibleResourceLabels: []string{"v=1"}}, deps, http.StatusOK, body, http.MethodGet, "/libpod/networks/n/json", nil)
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "svc") {
		t.Fatalf("status = %d body = %s, want 502 with no service names", rec.Code, rec.Body.String())
	}
}
