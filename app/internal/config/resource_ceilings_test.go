package config

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

func TestResourceCeilingsLoadAndMap(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
request_body: &limits
  container_create:
    max_memory_bytes: 4294967296
    max_memory_swap_bytes: 8589934592
    max_pids: 71
    max_nano_cpus: 2000000000
    max_log_buffer_bytes: 8388608
  libpod_container_create:
    max_memory_bytes: 4294967297
    max_memory_swap_bytes: 8589934593
    max_pids: 72
    max_nano_cpus: 2000000001
    max_log_buffer_bytes: 8388609
  container_update:
    allow_resource_updates: true
    max_memory_bytes: 4294967298
    max_memory_swap_bytes: 8589934594
    max_pids: 73
    max_nano_cpus: 2000000002
  service:
    max_memory_bytes: 4294967299
    max_pids: 74
    max_nano_cpus: 2000000003
    max_log_buffer_bytes: 8388610
clients:
  profiles:
    - name: guarded
      request_body: *limits
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, rb := range []RequestBodyConfig{cfg.RequestBody, cfg.Clients.Profiles[0].RequestBody} {
		assertResourceCeilings(t, rb.ToFilterOptions(), []int64{
			4294967296, 8589934592, 71, 2000000000, 8388608,
			4294967297, 8589934593, 72, 2000000001, 8388609,
			4294967298, 8589934594, 73, 2000000002,
			4294967299, 74, 2000000003, 8388610,
		})
	}
	assertResourceCeilings(t, Defaults().RequestBody.ToFilterOptions(), make([]int64, 18))
}

func TestResourceCeilingsEnvPrecedence(t *testing.T) {
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_MAX_MEMORY_BYTES", "4294967296")
	t.Setenv("SOCKGUARD_REQUEST_BODY_LIBPOD_CONTAINER_CREATE_MAX_MEMORY_SWAP_BYTES", "4294967297")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_UPDATE_MAX_PIDS", "7")
	t.Setenv("SOCKGUARD_REQUEST_BODY_SERVICE_MAX_LOG_BUFFER_BYTES", "8")
	file := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(file, []byte("request_body: {container_create: {max_memory_bytes: 1}}"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	opts := cfg.RequestBody.ToFilterOptions()
	if opts.ContainerCreate.MaxMemoryBytes != 4294967296 ||
		opts.LibpodContainerCreate.MaxMemorySwapBytes != 4294967297 ||
		opts.ContainerUpdate.MaxPids != 7 ||
		opts.Service.MaxLogBufferBytes != 8 {
		t.Fatalf("environment overrides not applied: %+v", opts)
	}
	t.Setenv("SOCKGUARD_REQUEST_BODY_SERVICE_MAX_LOG_BUFFER_BYTES", "0.5")
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "max_log_buffer_bytes") {
		t.Fatalf("Load() error = %v, want an error naming the invalid environment value", err)
	}
}

func TestResourceCeilingsRejectInvalidValues(t *testing.T) {
	for _, tc := range []struct {
		path, source, reason string
	}{
		{"container_create.max_memory_bytes", "request_body: {container_create: {max_memory_bytes: -1}}", "must be >= 0"},
		{"libpod_container_create.max_memory_swap_bytes", "request_body: {libpod_container_create: {max_memory_swap_bytes: -1}}", "must be >= 0"},
		{"container_update.max_pids", "clients: {profiles: [{name: guarded, request_body: {container_update: {max_pids: -1}}}]}", "must be >= 0"},
		{"service.max_nano_cpus", "request_body: {service: {max_nano_cpus: -1}}", "must be >= 0"},
		{"max_memory_bytes", "request_body: {container_create: {max_memory_bytes: false}}", "must be a signed 64-bit integer"},
		{"max_nano_cpus", "clients: {profiles: [{name: guarded, request_body: {service: {max_nano_cpus: 0.5}}}]}", "must be a signed 64-bit integer"},
		{"max_log_buffer_bytes", "request_body: {service: {max_log_buffer_bytes: 9223372036854775808}}", "must be a signed 64-bit integer"},
		{"max_pids", "request_body: {container_update: {max_pids: [7]}}", "must be a signed 64-bit integer"},
	} {
		t.Run(fmt.Sprintf("%s/%s", tc.path, tc.reason), func(t *testing.T) {
			cfg, err := LoadBytes([]byte(tc.source))
			if err == nil {
				err = ValidateStructural(cfg)
			}
			if err == nil || !strings.Contains(err.Error(), tc.path) || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("error = %v, want %q and %q", err, tc.path, tc.reason)
			}
		})
	}
}

func assertResourceCeilings(t *testing.T, opts filter.PolicyConfig, want []int64) {
	t.Helper()

	cc, lc, cu, svc := opts.ContainerCreate, opts.LibpodContainerCreate, opts.ContainerUpdate, opts.Service
	got := []int64{
		cc.MaxMemoryBytes, cc.MaxMemorySwapBytes, cc.MaxPids, cc.MaxNanoCPUs, cc.MaxLogBufferBytes,
		lc.MaxMemoryBytes, lc.MaxMemorySwapBytes, lc.MaxPids, lc.MaxNanoCPUs, lc.MaxLogBufferBytes,
		cu.MaxMemoryBytes, cu.MaxMemorySwapBytes, cu.MaxPids, cu.MaxNanoCPUs,
		svc.MaxMemoryBytes, svc.MaxPids, svc.MaxNanoCPUs, svc.MaxLogBufferBytes,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("resource ceilings = %v, want %v", got, want)
	}
}
