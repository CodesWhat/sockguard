package cmd

import (
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

func TestYAMLNamedProfilesDoNotInheritRootResourceCeilings(t *testing.T) {
	t.Parallel()

	cfg, err := config.LoadBytes([]byte(`
request_body:
  container_create:
    max_memory_bytes: 1048576
    max_pids: 32
  libpod_container_create:
    max_memory_swap_bytes: 2097152
  container_update:
    allow_resource_updates: true
    max_nano_cpus: 500000000
  service:
    max_log_buffer_bytes: 1048576
clients:
  default_profile: omitted
  profiles:
    - name: omitted
      rules:
        - match: { method: GET, path: /version }
          action: allow
    - name: partial
      request_body:
        container_create:
          max_pids: 16
      rules:
        - match: { method: GET, path: /version }
          action: allow
`))
	if err != nil {
		t.Fatalf("LoadBytes() = %v", err)
	}
	if err := config.ValidateStructural(cfg); err != nil {
		t.Fatalf("ValidateStructural() = %v", err)
	}
	profiles, err := compileClientProfiles(cfg)
	if err != nil {
		t.Fatalf("compileClientProfiles() = %v", err)
	}

	type ceilings struct {
		createMemory   int64
		createPIDs     int64
		libpodSwap     int64
		updateNanoCPUs int64
		serviceBuffer  int64
	}
	check := func(t *testing.T, policy filter.PolicyConfig, want ceilings) {
		t.Helper()
		got := ceilings{
			createMemory:   policy.ContainerCreate.MaxMemoryBytes,
			createPIDs:     policy.ContainerCreate.MaxPids,
			libpodSwap:     policy.LibpodContainerCreate.MaxMemorySwapBytes,
			updateNanoCPUs: policy.ContainerUpdate.MaxNanoCPUs,
			serviceBuffer:  policy.Service.MaxLogBufferBytes,
		}
		if got != want {
			t.Errorf("compiled ceilings = %+v, want %+v", got, want)
		}
	}

	t.Run("root", func(t *testing.T) {
		check(t, compileRequestBodyPolicy(cfg, cfg.RequestBody), ceilings{
			createMemory: 1048576, createPIDs: 32, libpodSwap: 2097152,
			updateNanoCPUs: 500000000, serviceBuffer: 1048576,
		})
	})

	for name, want := range map[string]ceilings{
		"omitted": {},
		"partial": {createPIDs: 16},
	} {
		t.Run(name, func(t *testing.T) {
			policy, ok := profiles[name]
			if !ok {
				t.Fatalf("compileClientProfiles() missing %q profile", name)
			}
			check(t, policy.PolicyConfig, want)
		})
	}
}
