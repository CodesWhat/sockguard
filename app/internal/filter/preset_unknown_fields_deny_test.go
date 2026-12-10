package filter_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestPresetCreateBodiesPassUnknownFieldsDeny runs the create bodies the
// Watchtower and Woodpecker conformance tests pin through their presets with
// unknown_fields on deny. Both are real client bodies, so a field this build
// does not know about would show up here as a refusal.
func TestPresetCreateBodiesPassUnknownFieldsDeny(t *testing.T) {
	tests := []struct {
		name   string
		preset string
		path   string
		body   string
	}{
		{"watchtower", "watchtower.yaml", "/containers/create", watchtowerContainerCreateBody},
		{"woodpecker", "woodpecker.yaml", "/containers/create?name=wp_01abc", woodpeckerContainerCreateBody},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := config.Load(filepath.Join("..", "..", "configs", tt.preset))
			if err != nil {
				t.Fatalf("load preset %s: %v", tt.preset, err)
			}
			cfg.RequestBody.ContainerCreate.UnknownFields = config.UnknownFieldsDeny
			handler := drydockPresetHandlerFromConfig(t, cfg)

			req := httptest.NewRequest(http.MethodPost, tt.path, strings.NewReader(tt.body))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s create under deny: status = %d, body %s", tt.name, rec.Code, rec.Body.String())
			}

			bad := strings.Replace(tt.body, `"Image"`, `"ZetaRoot":1,"Image"`, 1)
			req = httptest.NewRequest(http.MethodPost, tt.path, strings.NewReader(bad))
			rec = httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "container_create_unknown_field") {
				t.Fatalf("%s create with an unknown key: status = %d, body %s; want a 403 with the unknown-field reason code", tt.name, rec.Code, rec.Body.String())
			}
		})
	}
}
