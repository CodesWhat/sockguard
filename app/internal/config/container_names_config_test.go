package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestContainerNamesLoad(t *testing.T) {
	want := []string{"web", "*_proj-web-*"}
	t.Run("yaml", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "sockguard.yaml")
		yaml := `request_body:
  container_names:
    allowed: [web, "*_proj-web-*"]
clients:
  profiles:
    - name: other
      request_body:
        container_names:
          allowed: [db]
      rules:
        - match: {method: GET, path: /_ping}
          action: allow
`
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if got := cfg.RequestBody.ToFilterOptions().ContainerNames.Allowed; !slices.Equal(got, want) {
			t.Fatalf("root = %v, want %v", got, want)
		}
		if len(cfg.Clients.Profiles) != 1 {
			t.Fatalf("profiles = %d, want 1", len(cfg.Clients.Profiles))
		}
		if got := cfg.Clients.Profiles[0].RequestBody.ToFilterOptions().ContainerNames.Allowed; !slices.Equal(got, []string{"db"}) {
			t.Fatalf("profile = %v, want [db]", got)
		}
	})
	t.Run("env", func(t *testing.T) {
		t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_NAMES_ALLOWED", strings.Join(want, ","))
		cfg, err := Load("/nonexistent-so-defaults-and-env-only.yaml")
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if got := cfg.RequestBody.ToFilterOptions().ContainerNames.Allowed; !slices.Equal(got, want) {
			t.Fatalf("env = %v, want %v", got, want)
		}
	})
	t.Run("default", func(t *testing.T) {
		defaults := Defaults()
		if got := defaults.RequestBody.ToFilterOptions().ContainerNames.Allowed; len(got) != 0 {
			t.Fatalf("default = %v, want empty", got)
		}
	})
}

func TestContainerNamesValidation(t *testing.T) {
	for _, bad := range []string{"", " web", "web ", "web.", ".web", "a..b", "a/b", "web:80", "a b", "{{.Node.Hostname}}", "w?b", "[ab]", "caf\u00e9"} {
		t.Run(bad, func(t *testing.T) {
			cfg := Defaults()
			cfg.RequestBody.ContainerNames.Allowed = []string{"web", bad}
			err := Validate(&cfg)
			if err == nil || !strings.Contains(err.Error(), "request_body.container_names.allowed[1]") {
				t.Fatalf("Validate() error = %v, want a complaint about container_names.allowed[1]", err)
			}
		})
	}
	cfg := Defaults()
	cfg.RequestBody.ContainerNames.Allowed = []string{"web", "*", "WEB-*", "*_proj-web-*", "svc.internal", "*.*"}
	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}
