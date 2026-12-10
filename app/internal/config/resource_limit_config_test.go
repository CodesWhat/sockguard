package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestResourceLimitConfigDefaultsAreDisabled(t *testing.T) {
	cfg := Defaults()
	cu := cfg.RequestBody.ContainerUpdate
	svc := cfg.RequestBody.Service

	if cu.RequireMemoryLimit || cu.RequireCPULimit || cu.RequireCPULimitHard || cu.RequirePidsLimit || svc.RequireCPULimit || svc.RequireCPULimitHard {
		t.Fatalf("resource-limit defaults are not all disabled: container_update=%+v service=%+v", cu, svc)
	}
}

func TestResourceLimitConfigEnvironmentOverridesAllSixFlags(t *testing.T) {
	for _, name := range []string{
		"SOCKGUARD_REQUEST_BODY_CONTAINER_UPDATE_REQUIRE_MEMORY_LIMIT",
		"SOCKGUARD_REQUEST_BODY_CONTAINER_UPDATE_REQUIRE_CPU_LIMIT",
		"SOCKGUARD_REQUEST_BODY_CONTAINER_UPDATE_REQUIRE_CPU_LIMIT_HARD",
		"SOCKGUARD_REQUEST_BODY_CONTAINER_UPDATE_REQUIRE_PIDS_LIMIT",
		"SOCKGUARD_REQUEST_BODY_SERVICE_REQUIRE_CPU_LIMIT",
		"SOCKGUARD_REQUEST_BODY_SERVICE_REQUIRE_CPU_LIMIT_HARD",
	} {
		t.Setenv(name, "true")
	}

	cfg, err := Load("/nonexistent-so-defaults-and-env-only.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	cu := cfg.RequestBody.ContainerUpdate
	svc := cfg.RequestBody.Service
	if !cu.RequireMemoryLimit || !cu.RequireCPULimit || !cu.RequireCPULimitHard || !cu.RequirePidsLimit || !svc.RequireCPULimit || !svc.RequireCPULimitHard {
		t.Fatalf("resource-limit env overrides were not all applied: container_update=%+v service=%+v", cu, svc)
	}
}

func TestResourceLimitConfigLoadsGlobalAndProfileMappings(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
request_body:
  container_update:
    allow_resource_updates: true
    require_memory_limit: true
    require_cpu_limit: true
    require_cpu_limit_hard: true
    require_pids_limit: true
  service:
    require_cpu_limit: true
    require_cpu_limit_hard: true
clients:
  profiles:
    - name: strict
      rules:
        - match: { method: POST, path: "/**" }
          action: allow
      request_body:
        container_update:
          allow_resource_updates: true
          require_memory_limit: true
          require_cpu_limit: true
          require_cpu_limit_hard: true
          require_pids_limit: true
        service:
          require_cpu_limit: true
          require_cpu_limit_hard: true
`))
	if err != nil {
		t.Fatalf("LoadBytes() error = %v", err)
	}

	assertAllResourceLimitFlagsEnabled(t, cfg.RequestBody)
	if len(cfg.Clients.Profiles) != 1 || cfg.Clients.Profiles[0].Name != "strict" {
		t.Fatalf("profiles = %#v, want strict profile", cfg.Clients.Profiles)
	}
	assertAllResourceLimitFlagsEnabled(t, cfg.Clients.Profiles[0].RequestBody)
}

func TestResourceLimitConfigMapsAllSixFlagsToFilterOptions(t *testing.T) {
	requestBody := RequestBodyConfig{
		ContainerUpdate: ContainerUpdateRequestBodyConfig{
			AllowResourceUpdates: true,
			RequireMemoryLimit:   true,
			RequireCPULimit:      true,
			RequireCPULimitHard:  true,
			RequirePidsLimit:     true,
		},
		Service: ServiceRequestBodyConfig{
			RequireCPULimit:     true,
			RequireCPULimitHard: true,
		},
	}

	got := requestBody.ToFilterOptions()
	cu := got.ContainerUpdate
	svc := got.Service
	if !cu.AllowResourceUpdates || !cu.RequireMemoryLimit || !cu.RequireCPULimit || !cu.RequireCPULimitHard || !cu.RequirePidsLimit || !svc.RequireCPULimit || !svc.RequireCPULimitHard {
		t.Fatalf("filter mapping incomplete: container_update=%+v service=%+v", cu, svc)
	}
}

func TestResourceLimitConfigSchemaCompleteness(t *testing.T) {
	tests := []struct {
		typ  reflect.Type
		want []string
	}{
		{
			typ:  reflect.TypeOf(ContainerUpdateRequestBodyConfig{}),
			want: []string{"require_memory_limit", "require_memory_swap_limit", "require_cpu_limit", "require_cpu_limit_hard", "require_pids_limit"},
		},
		{
			typ:  reflect.TypeOf(ServiceRequestBodyConfig{}),
			want: []string{"require_cpu_limit", "require_cpu_limit_hard"},
		},
	}

	for _, tt := range tests {
		for _, tag := range tt.want {
			found := false
			for i := 0; i < tt.typ.NumField(); i++ {
				if tt.typ.Field(i).Tag.Get("mapstructure") == tag {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s missing mapstructure field %q", tt.typ, tag)
			}
		}
	}
}

func assertAllResourceLimitFlagsEnabled(t *testing.T, requestBody RequestBodyConfig) {
	t.Helper()
	cu := requestBody.ContainerUpdate
	svc := requestBody.Service
	if !cu.AllowResourceUpdates || !cu.RequireMemoryLimit || !cu.RequireCPULimit || !cu.RequireCPULimitHard || !cu.RequirePidsLimit || !svc.RequireCPULimit || !svc.RequireCPULimitHard {
		t.Fatalf("resource-limit flags incomplete: container_update=%+v service=%+v", cu, svc)
	}
}

func TestRequireMemorySwapLimitDefaultsOffAndLoads(t *testing.T) {
	cfg := Defaults()
	if cfg.RequestBody.ContainerCreate.RequireMemorySwapLimit || cfg.RequestBody.LibpodContainerCreate.RequireMemorySwapLimit || cfg.RequestBody.ContainerUpdate.RequireMemorySwapLimit {
		t.Fatal("require_memory_swap_limit must default to false")
	}

	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_UPDATE_REQUIRE_MEMORY_SWAP_LIMIT", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_UPDATE_REQUIRE_MEMORY_LIMIT", "true")
	loaded, err := Load("/nonexistent-so-defaults-and-env-only.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !loaded.RequestBody.ContainerUpdate.RequireMemorySwapLimit {
		t.Fatal("env override for container_update.require_memory_swap_limit was not applied")
	}
	if !loaded.RequestBody.ContainerUpdate.ToFilterOptions().RequireMemorySwapLimit {
		t.Fatal("container_update filter mapping dropped require_memory_swap_limit")
	}

	yamlCfg, err := LoadBytes([]byte(`
request_body:
  container_create:
    require_memory_limit: true
    require_memory_swap_limit: true
  libpod_container_create:
    require_memory_limit: true
    require_memory_swap_limit: true
`))
	if err != nil {
		t.Fatalf("LoadBytes() error = %v", err)
	}
	if !yamlCfg.RequestBody.ContainerCreate.ToFilterOptions().RequireMemorySwapLimit {
		t.Fatal("container_create filter mapping dropped require_memory_swap_limit")
	}
	if !yamlCfg.RequestBody.LibpodContainerCreate.ToFilterOptions().RequireMemorySwapLimit {
		t.Fatal("libpod_container_create filter mapping dropped require_memory_swap_limit")
	}
}

func TestValidateRequireMemorySwapLimitNeedsMemoryLimit(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(rb *RequestBodyConfig)
		wantErr string
	}{
		{name: "container_create without memory limit", mutate: func(rb *RequestBodyConfig) { rb.ContainerCreate.RequireMemorySwapLimit = true }, wantErr: "container_create.require_memory_swap_limit requires require_memory_limit"},
		{name: "libpod_container_create without memory limit", mutate: func(rb *RequestBodyConfig) { rb.LibpodContainerCreate.RequireMemorySwapLimit = true }, wantErr: "libpod_container_create.require_memory_swap_limit requires require_memory_limit"},
		{name: "container_update without memory limit", mutate: func(rb *RequestBodyConfig) { rb.ContainerUpdate.RequireMemorySwapLimit = true }, wantErr: "container_update.require_memory_swap_limit requires require_memory_limit"},
		{name: "container_create with memory limit", mutate: func(rb *RequestBodyConfig) {
			rb.ContainerCreate.RequireMemorySwapLimit = true
			rb.ContainerCreate.RequireMemoryLimit = true
		}},
		{name: "container_update with memory limit", mutate: func(rb *RequestBodyConfig) {
			rb.ContainerUpdate.RequireMemorySwapLimit = true
			rb.ContainerUpdate.RequireMemoryLimit = true
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := validateRequestBodyConfig("request_body", func() RequestBodyConfig {
				rb := Defaults().RequestBody
				tt.mutate(&rb)
				return rb
			}())
			joined := strings.Join(errs, "\n")
			if tt.wantErr == "" {
				if strings.Contains(joined, "require_memory_swap_limit") {
					t.Fatalf("unexpected swap validation error: %v", errs)
				}
				return
			}
			if !strings.Contains(joined, tt.wantErr) {
				t.Fatalf("errors = %v, want one containing %q", errs, tt.wantErr)
			}
		})
	}
}
