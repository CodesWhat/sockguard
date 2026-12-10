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
		{"jenkins", "jenkins.yaml", "/containers/create?name=agent-1", `{"Image":"docker.io/jenkins/inbound-agent:3396.ve02b_5cde31b_2-5-jdk21","Cmd":["-url","http://jenkins:8080","secret","agent-1"],"HostConfig":{"Privileged":false}}`},
		{"jenkins v-prefixed", "jenkins.yaml", "/v1.45/containers/create", `{"Image":"docker.io/jenkins/inbound-agent:3396.ve02b_5cde31b_2-5-jdk21"}`},
		{"dockge", "dockge.yaml", "/containers/create?name=web-app-1", `{"Image":"nginx"}`},
		{"dockge stack bind", "dockge.yaml", "/containers/create?name=web-app-1", `{"Image":"nginx","HostConfig":{"Binds":["/opt/stacks:/data"]}}`},
		{"dockge named volume", "dockge.yaml", "/containers/create?name=web-app-1", `{"Image":"nginx","HostConfig":{"Binds":["web_data:/data"]}}`},
		{"dockge v-prefixed", "dockge.yaml", "/v1.45/containers/create?name=web-app-1", `{"Image":"nginx"}`},
		{"arcane-with-management", "arcane-with-management.yaml", "/containers/create?name=app", `{"Image":"ghcr.io/example/app:1","HostConfig":{"RestartPolicy":{"Name":"unless-stopped"}}}`},
		{"arcane-with-management bind", "arcane-with-management.yaml", "/containers/create", `{"Image":"ghcr.io/example/app:1","HostConfig":{"Binds":["/opt/arcane/projects:/data"]}}`},
		{"arcane-with-management named volume", "arcane-with-management.yaml", "/containers/create", `{"Image":"ghcr.io/example/app:1","HostConfig":{"Binds":["appdata:/data"]}}`},
		{"arcane-with-management v-prefixed", "arcane-with-management.yaml", "/v1.45/containers/create", `{"Image":"ghcr.io/example/app:1"}`},
		{"komodo-with-deploy deployment", "komodo-with-deploy.yaml", "/containers/create?name=app", `{"Image":"ghcr.io/owner/app:1.0","HostConfig":{"NetworkMode":"app_net","PortBindings":{"80/tcp":[{"HostPort":"8080"}]},"RestartPolicy":{"Name":"unless-stopped"}}}`},
		{"komodo-with-deploy named volume", "komodo-with-deploy.yaml", "/containers/create?name=app", `{"Image":"nginx","HostConfig":{"Binds":["app_data:/data"]}}`},
		{"komodo-with-deploy komodo root bind", "komodo-with-deploy.yaml", "/containers/create?name=app", `{"Image":"nginx","HostConfig":{"Binds":["/etc/komodo:/data"]}}`},
		{"komodo-with-deploy v-prefixed", "komodo-with-deploy.yaml", "/v1.45/containers/create?name=app", `{"Image":"nginx"}`},
		{"drydock recreate runc", "drydock.yaml", "/containers/create", `{"Image":"x","HostConfig":{"Runtime":"runc"}}`},
		{"portwing-with-compose runc", "portwing-with-compose.yaml", "/containers/create", `{"Image":"x","HostConfig":{"Runtime":"runc"}}`},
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
