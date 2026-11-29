package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateRequireNumericUser(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*RequestBodyConfig)
		wantErr string
	}{
		{"default", func(*RequestBodyConfig) {}, ""},
		{"container_create ok", func(rb *RequestBodyConfig) {
			rb.ContainerCreate.RequireNonRootUser, rb.ContainerCreate.RequireNumericUser = true, true
		}, ""},
		{"container_create without non-root rail", func(rb *RequestBodyConfig) {
			rb.ContainerCreate.RequireNumericUser = true
		}, "request_body.container_create.require_numeric_user requires require_non_root_user"},
		{"libpod_container_create ok", func(rb *RequestBodyConfig) {
			rb.LibpodContainerCreate.RequireNonRootUser, rb.LibpodContainerCreate.RequireNumericUser = true, true
		}, ""},
		{"libpod_container_create without non-root rail", func(rb *RequestBodyConfig) {
			rb.LibpodContainerCreate.RequireNumericUser = true
		}, "request_body.libpod_container_create.require_numeric_user requires require_non_root_user"},
		{"service ok", func(rb *RequestBodyConfig) {
			rb.Service.RequireNonRootUser, rb.Service.RequireNumericUser = true, true
		}, ""},
		{"service without non-root rail", func(rb *RequestBodyConfig) {
			rb.Service.RequireNumericUser = true
		}, "request_body.service.require_numeric_user requires require_non_root_user"},
		{"exec with root denied", func(rb *RequestBodyConfig) {
			rb.Exec.RequireNumericUser = true
		}, ""},
		{"exec with root allowed and no pin is inert", func(rb *RequestBodyConfig) {
			rb.Exec.AllowRootUser, rb.Exec.RequireNumericUser = true, true
		}, "request_body.exec.require_numeric_user has no effect"},
		{"exec pin numeric and unset", func(rb *RequestBodyConfig) {
			rb.Exec.AllowRootUser, rb.Exec.RequireNumericUser = true, true
			rb.Exec.AllowedUsers = []string{"", "1000", "1000:1000"}
		}, ""},
		{"exec pin with a name", func(rb *RequestBodyConfig) {
			rb.Exec.RequireNumericUser = true
			rb.Exec.AllowedUsers = []string{"1000", "app"}
		}, "request_body.exec.allowed_users entry 2 must be a numeric uid[:gid]"},
		{"exec pin names are fine without strict", func(rb *RequestBodyConfig) {
			rb.Exec.AllowedUsers = []string{"app"}
		}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			tt.mutate(&cfg.RequestBody)
			err := Validate(&cfg)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Validate() = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestRequireNumericUserFilterOptions(t *testing.T) {
	body := RequestBodyConfig{}
	body.ContainerCreate.RequireNumericUser = true
	body.LibpodContainerCreate.RequireNumericUser = true
	body.Service.RequireNumericUser = true
	body.Exec.RequireNumericUser = true
	opts := body.ToFilterOptions()
	if !opts.ContainerCreate.RequireNumericUser {
		t.Error("ContainerCreate.RequireNumericUser not wired")
	}
	if !opts.LibpodContainerCreate.RequireNumericUser {
		t.Error("LibpodContainerCreate.RequireNumericUser not wired")
	}
	if !opts.Service.RequireNumericUser {
		t.Error("Service.RequireNumericUser not wired")
	}
	if !opts.Exec.RequireNumericUser {
		t.Error("Exec.RequireNumericUser not wired")
	}
	if zero := (RequestBodyConfig{}).ToFilterOptions(); zero.ContainerCreate.RequireNumericUser || zero.LibpodContainerCreate.RequireNumericUser || zero.Service.RequireNumericUser || zero.Exec.RequireNumericUser {
		t.Error("require_numeric_user must default to false")
	}
}

func TestLoadHonorsRequireNumericUserEnvVars(t *testing.T) {
	for _, key := range []string{
		"SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_REQUIRE_NON_ROOT_USER",
		"SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_REQUIRE_NUMERIC_USER",
		"SOCKGUARD_REQUEST_BODY_LIBPOD_CONTAINER_CREATE_REQUIRE_NON_ROOT_USER",
		"SOCKGUARD_REQUEST_BODY_LIBPOD_CONTAINER_CREATE_REQUIRE_NUMERIC_USER",
		"SOCKGUARD_REQUEST_BODY_SERVICE_REQUIRE_NON_ROOT_USER",
		"SOCKGUARD_REQUEST_BODY_SERVICE_REQUIRE_NUMERIC_USER",
		"SOCKGUARD_REQUEST_BODY_EXEC_REQUIRE_NUMERIC_USER",
	} {
		t.Setenv(key, "true")
	}
	cfg, err := Load("/nonexistent-so-defaults-and-env-only.yaml")
	if err != nil {
		t.Fatalf("Load() = %v", err)
	}
	rb := cfg.RequestBody
	if !rb.ContainerCreate.RequireNumericUser || !rb.LibpodContainerCreate.RequireNumericUser || !rb.Service.RequireNumericUser || !rb.Exec.RequireNumericUser {
		t.Fatalf("require_numeric_user not loaded from env: %+v %+v %+v %+v", rb.ContainerCreate.RequireNumericUser, rb.LibpodContainerCreate.RequireNumericUser, rb.Service.RequireNumericUser, rb.Exec.RequireNumericUser)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate() = %v", err)
	}
}

func TestLoadRequireNumericUserYAMLAndProfile(t *testing.T) {
	yaml := `request_body:
  exec:
    require_numeric_user: true
clients:
  profiles:
    - name: ci
      rules:
        - match: { method: GET, path: "/_ping" }
          action: allow
      request_body:
        container_create:
          require_non_root_user: true
          require_numeric_user: true
`
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() = %v", err)
	}
	if !cfg.RequestBody.Exec.RequireNumericUser {
		t.Error("exec.require_numeric_user not loaded from YAML")
	}
	if len(cfg.Clients.Profiles) != 1 || !cfg.Clients.Profiles[0].RequestBody.ContainerCreate.RequireNumericUser {
		t.Fatalf("profile container_create.require_numeric_user not loaded: %+v", cfg.Clients.Profiles)
	}

	// The same key without its rail inside a profile is rejected under the
	// profile's own prefix.
	cfg.Clients.Profiles[0].RequestBody.ContainerCreate.RequireNonRootUser = false
	err = Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "clients.profiles[") || !strings.Contains(err.Error(), "require_numeric_user requires require_non_root_user") {
		t.Fatalf("Validate() = %v, want a profile-scoped require_numeric_user error", err)
	}
}
