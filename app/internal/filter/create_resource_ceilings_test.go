package filter

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCreateResourceCeilings(t *testing.T) {
	const (
		docker = "/containers/create"
		podman = "/libpod/containers/create"
	)
	compat := newContainerCreatePolicy(ContainerCreateOptions{
		MaxMemoryBytes: 1 << 30, MaxMemorySwapBytes: 2 << 30,
		MaxPids: 32, MaxNanoCPUs: 500_000_000, MaxLogBufferBytes: 999_999,
	})
	native := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{
		MaxMemoryBytes: 1 << 30, MaxMemorySwapBytes: 2 << 30,
		MaxPids: 32, MaxNanoCPUs: 500_000_000, MaxLogBufferBytes: 999_999,
		AllowUnifiedCgroupSettings: true,
	})
	for _, tc := range []struct {
		name, path, body, denial string
	}{
		{"missing body needs a limit", docker, "", "max_memory_bytes"},
		{"Docker exact limits and swap default", docker, `{"HostConfig":{"Memory":1073741824,"NanoCpus":500000000,"PidsLimit":32}}`, ""},
		{"Docker quota with default period", docker, `{"HostConfig":{"Memory":1073741824,"CpuQuota":50000,"PidsLimit":32}}`, ""},
		{"Docker relative CPU weight", docker, `{"HostConfig":{"Memory":1073741824,"CpuShares":512,"PidsLimit":32}}`, "max_nano_cpus"},
		{"Docker quota with explicit period", docker, `{"HostConfig":{"Memory":1073741824,"CpuQuota":50000,"CpuPeriod":90000,"PidsLimit":32}}`, "max_nano_cpus"},
		{"Docker oversized pids", docker, `{"HostConfig":{"Memory":1073741824,"NanoCpus":500000000,"PidsLimit":33}}`, "max_pids"},
		{"Docker unlimited swap", docker, `{"HostConfig":{"Memory":1073741824,"MemorySwap":-1,"NanoCpus":500000000,"PidsLimit":32}}`, "max_memory_swap_bytes"},
		{"Docker legacy root resources", docker, `{"Memory":1073741824,"NanoCpus":500000000,"PidsLimit":32}`, "top level"},
		{"Docker explicit log bound", docker, `{"HostConfig":{"Memory":1073741824,"NanoCpus":500000000,"PidsLimit":32,"LogConfig":{"Config":{"mode":"non-blocking","max-buffer-size":"500k"}}}}`, ""},
		{"Docker default non-blocking log bound", docker, `{"HostConfig":{"Memory":1073741824,"NanoCpus":500000000,"PidsLimit":32,"LogConfig":{"Config":{"mode":"non-blocking"}}}}`, "max_log_buffer_bytes"},
		{"Podman typed limits", podman, `{"systemd":"false","resource_limits":{"memory":{"limit":1073741824,"swap":2147483648},"cpu":{"quota":50000},"pids":{"limit":32}}}`, ""},
		{"Podman swap requires an explicit bound", podman, `{"systemd":"false","resource_limits":{"memory":{"limit":1073741824},"cpu":{"quota":50000},"pids":{"limit":32}}}`, "max_memory_swap_bytes"},
		{"Podman unified limits", podman, `{"systemd":"false","resource_limits":{"unified":{"memory.max":"1073741824","memory.swap.max":"0","cpu.max":"50000 100000","pids.max":"32"}}}`, ""},
		{"Podman unified pids override", podman, `{"systemd":"false","resource_limits":{"memory":{"limit":1073741824,"swap":2147483648},"cpu":{"quota":50000},"pids":{"limit":32},"unified":{"pids.max":"max"}}}`, "max_pids"},
		{"Podman unified cpu override", podman, `{"systemd":"false","resource_limits":{"memory":{"limit":1073741824,"swap":2147483648},"cpu":{"quota":50000},"pids":{"limit":32},"unified":{"cpu.max":"50001 100000"}}}`, "max_nano_cpus"},
		{"Podman effective memory plus typed swap", podman, `{"systemd":"false","resource_limits":{"memory":{"limit":536870912,"swap":2147483648},"cpu":{"quota":50000},"pids":{"limit":32},"unified":{"memory.max":"1073741824"}}}`, "max_memory_swap_bytes"},
		{"Podman combined swap overflow", podman, `{"systemd":"false","resource_limits":{"unified":{"memory.max":"1073741824","memory.swap.max":"9223372036854775807","cpu.max":"50000 100000","pids.max":"32"}}}`, "max_memory_swap_bytes"},
		{"Podman top-level override cannot empty the limit", podman, `{"systemd":"false","resource_limits":{"memory":{"limit":1073741824,"swap":2147483648},"cpu":{"quota":50000},"pids":{"limit":32}},"unified":{"memory.max":"max"}}`, "max_memory_bytes"},
		{"Podman ignored root limits do not satisfy a ceiling", podman, `{"systemd":"false","unified":{"memory.max":"1073741824","memory.swap.max":"0","cpu.max":"50000 100000","pids.max":"32"}}`, "max_memory_bytes"},
		{"Podman cgroups disabled", podman, `{"systemd":"false","cgroups_mode":"disabled","resource_limits":{"memory":{"limit":1073741824,"swap":2147483648},"cpu":{"quota":50000},"pids":{"limit":32}}}`, "cgroups_mode"},
		{"Podman oversized log buffer", podman, `{"systemd":"false","resource_limits":{"memory":{"limit":1073741824,"swap":2147483648},"cpu":{"quota":50000},"pids":{"limit":32}},"log_configuration":{"options":{"max-buffer-size":"1m"}}}`, "max_log_buffer_bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			inspect := compat.inspect
			if tc.path == podman {
				inspect = native.inspect
			}
			reason, err := inspect(testLogger(), request, tc.path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.denial == "" && reason != "" || tc.denial != "" && !strings.Contains(reason, tc.denial) {
				t.Fatalf("denial = %q, want %q", reason, tc.denial)
			}
		})
	}
}

func TestCreateResourceCeilingsUseSelectedProfile(t *testing.T) {
	for _, tc := range []struct{ path, body string }{
		{"/containers/create", `{"HostConfig":{"PidsLimit":32}}`},
		{"/libpod/containers/create", `{"systemd":"false","resource_limits":{"pids":{"limit":32}}}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			rules := compileRulesForTest(t, []Rule{{Methods: []string{http.MethodPost}, Pattern: tc.path, Action: ActionAllow}})
			handler := MiddlewareWithOptions(rules, testLogger(), Options{
				Profiles: map[string]Policy{"restricted": {
					Rules: rules,
					PolicyConfig: PolicyConfig{
						ContainerCreate:       ContainerCreateOptions{MaxPids: 16},
						LibpodContainerCreate: LibpodContainerCreateOptions{MaxPids: 16},
					},
				}},
				ResolveProfile: func(r *http.Request) (string, bool) {
					profile := r.Header.Get("X-Test-Profile")
					return profile, profile != ""
				},
			})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusCreated)
			}))

			for profile, want := range map[string]int{"": http.StatusCreated, "restricted": http.StatusForbidden} {
				request := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
				request.Header.Set("X-Test-Profile", profile)
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				if response.Code != want {
					t.Fatalf("profile %q returned %d, want %d: %s", profile, response.Code, want, response.Body)
				}
			}
		})
	}
}
