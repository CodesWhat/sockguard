package filter

import (
	"context"
	"math"
	"net/http"
	"testing"
)

func TestResourceCeilingsArithmetic(t *testing.T) {
	for _, tc := range []struct {
		name string
		host containerCreateHostConfig
		max  int64
		want bool
	}{
		{"one core", containerCreateHostConfig{NanoCpus: 1_000_000_000}, 1_000_000_000, true},
		{"quota default period", containerCreateHostConfig{CpuQuota: 50000}, 500_000_000, true},
		{"fraction over", containerCreateHostConfig{CpuQuota: 1000, CpuPeriod: 3000}, 333_333_333, false},
		{"shares only", containerCreateHostConfig{CpuShares: 1024}, 1_000_000_000, false},
		{"unlimited", containerCreateHostConfig{CpuQuota: -1}, 1_000_000_000, false},
		{"both checked", containerCreateHostConfig{NanoCpus: 1, CpuQuota: 200000}, 1_000_000_000, false},
		{"huge equal", containerCreateHostConfig{CpuQuota: math.MaxInt64, CpuPeriod: math.MaxInt64}, 1_000_000_000, true},
		{"huge above", containerCreateHostConfig{CpuQuota: math.MaxInt64, CpuPeriod: math.MaxInt64 - 1}, 1_000_000_000, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := withinCPUCeiling(tc.host, tc.max); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		mem, swap, max int64
		want           bool
	}{
		{1, 0, 2, true}, {2, 0, 3, false}, {math.MaxInt64, 0, math.MaxInt64, false},
		{1, -1, 2, false}, {0, 1, 1, false}, {3, 2, 3, false}, {2, 2, 2, true}, {2, 4, 3, false},
	} {
		if got := withinMemorySwapCeiling(tc.mem, tc.swap, tc.max); got != tc.want {
			t.Errorf("swap %+v: got %v", tc, got)
		}
	}
}

func TestResourceLogBufferCeiling(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want int64
	}{
		{"1k", 1024}, {"2MB", 2 << 20}, {" 3 MiB ", 3 << 20}, {"1g", 1 << 30}, {"32b", 32}, {"512", 512},
		{"0", 0}, {"", 0}, {"-2", 0}, {"1.2m", 0}, {"1mbb", 0}, {"1x", 0}, {"9999999999999999999999999", 0}, {"8192p", 0},
	} {
		if got := logBufferBytes(tc.raw); got != tc.want {
			t.Errorf("%q: got %d, want %d", tc.raw, got, tc.want)
		}
	}
	for _, tc := range []struct {
		options map[string]string
		max     int64
		allow   bool
	}{
		{nil, 1, true}, {map[string]string{"mode": "non-blocking"}, 999999, false},
		{map[string]string{"mode": "non-blocking"}, 1000000, true},
		{map[string]string{"max-buffer-size": "1m"}, 1 << 20, true},
		{map[string]string{"max-buffer-size": "1m"}, 1000000, false},
		{map[string]string{"max-buffer-size": "invalid"}, 1000000, false},
		{map[string]string{"max-buffer-size": "invalid"}, 0, true},
	} {
		c := resourceCeilings{logBufferBytes: tc.max}
		reason, _ := c.denyLogBuffer(tc.options, "test")
		if (reason == "") != tc.allow {
			t.Errorf("%+v: %q", tc, reason)
		}
	}
}

func TestResourceCeilingsOnEffectiveUpdates(t *testing.T) {
	const docker = "/v1.52/containers/legacy/update"
	const podman = "/v5.0.0/libpod/containers/legacy/update"
	for _, tc := range []struct {
		name, path, body, violation string
	}{
		{"unchanged", docker, `{}`, ""},
		{"memory", docker, `{"Memory":1025}`, "memory"},
		{"swap", docker, `{"MemorySwap":2049}`, "memory_swap"},
		{"pids", docker, `{"PidsLimit":33}`, "pids"},
		{"clear pids", docker, `{"PidsLimit":0}`, "pids"},
		{"nano", docker, `{"NanoCpus":500000001}`, "hard_cpu"},
		{"period only", docker, `{"CpuPeriod":99999}`, "hard_cpu"},
		{"quota only", docker, `{"CpuQuota":50001}`, "hard_cpu"},
		{"native boundary", podman, `{"memory":{"limit":1024,"swap":2048},"pids":{"limit":32},"cpu":{"quota":50000}}`, ""},
		{"native clear swap", podman, `{"memory":{"swap":0}}`, "memory_swap"},
		{"native memory", podman, `{"memory":{"limit":1025}}`, "memory"},
		{"native pids", podman, `{"pids":{"limit":33}}`, "pids"},
		{"native quota", podman, `{"cpu":{"quota":50001}}`, "hard_cpu"},
		{"native swap override", podman, `{"unified":{"memory.swap.max":"1025"}}`, "memory_swap"},
		{"native larger memory retains typed swap allowance", podman, `{"memory":{"limit":512,"swap":2048},"unified":{"memory.max":"1024"}}`, "memory_swap"},
		{"native invalid CPU period", podman, `{"unified":{"cpu.max":"50000 0"}}`, "hard_cpu"},
		{"native quota override", podman, `{"unified":{"cpu.max":"50001 100000"}}`, "hard_cpu"},
		{"native unified boundary", podman, `{"unified":{"pids.max":"32"}}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := ResourceLimitGuardOptions{
				PolicyConfig: PolicyConfig{ContainerUpdate: ContainerUpdateOptions{
					AllowResourceUpdates: true, MaxMemoryBytes: 1024, MaxMemorySwapBytes: 2048, MaxPids: 32, MaxNanoCPUs: 500_000_000,
				}},
				InspectContainer: func(context.Context, string) (ContainerUpdateInspectResult, bool, error) {
					return ContainerUpdateInspectResult{Memory: 1024, MemorySwap: 2048, PidsLimit: int64Ptr(32), CpuQuota: 50000, CpuPeriod: 100000}, true, nil
				},
			}
			out := runResourceGuardRequest(t, opts, http.MethodPost, tc.path, tc.body, "")
			if tc.violation == "" {
				if out.status != guardedRequestAllowedStatus || out.forwardedBody != tc.body {
					t.Fatalf("expected unchanged update: %+v", out)
				}
			} else if out.status != http.StatusForbidden || out.forwarded != 0 || out.meta.ResourcePolicy == nil || out.meta.ResourcePolicy.Violation != tc.violation {
				t.Fatalf("expected denial for %s: %+v", tc.violation, out)
			}
		})
	}
}

func TestResourceCeilingsFollowUpdateProfile(t *testing.T) {
	policy := func(maxPids int64) PolicyConfig {
		return PolicyConfig{ContainerUpdate: ContainerUpdateOptions{AllowResourceUpdates: true, MaxPids: maxPids}}
	}
	for _, tc := range []struct {
		name, profile, body string
		status              int
	}{
		{"default permits stored limit", "", `{}`, guardedRequestAllowedStatus},
		{"strict refuses stored limit", "strict", `{}`, http.StatusForbidden},
		{"strict repairs stored limit", "strict", `{"unified":{"pids.max":"16"}}`, guardedRequestAllowedStatus},
		{"explicit zero disables ceiling", "uncapped", `{}`, guardedRequestAllowedStatus},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := ResourceLimitGuardOptions{
				PolicyConfig:   policy(64),
				Profiles:       map[string]Policy{"strict": {PolicyConfig: policy(16)}, "uncapped": {PolicyConfig: policy(0)}},
				ResolveProfile: func(*http.Request) (string, bool) { return tc.profile, tc.profile != "" },
				InspectContainer: func(context.Context, string) (ContainerUpdateInspectResult, bool, error) {
					return ContainerUpdateInspectResult{PidsLimit: int64Ptr(8)}, true, nil
				},
				InspectLibpodCgroupConf: func(context.Context, string) (map[string]string, error) {
					return map[string]string{"pids.max": "32"}, nil
				},
			}
			out := runResourceGuardRequest(t, opts, http.MethodPost, "/v5.0.0/libpod/containers/legacy/update", tc.body, "")
			if out.status != tc.status {
				t.Fatalf("got %d, want %d: %s", out.status, tc.status, out.body)
			}
			if tc.profile == "uncapped" && out.meta.ResourcePolicy != nil {
				t.Fatal("inactive ceiling triggered inspection")
			}
		})
	}
}

func TestPodmanUpdateCeilingsAcrossAPIs(t *testing.T) {
	for _, path := range []string{"/v1.52/containers/legacy/update", "/v5.0.0/libpod/containers/legacy/update"} {
		for _, tc := range []struct {
			name   string
			stored map[string]string
			want   int
		}{
			{"stored PID cap", map[string]string{"pids.max": "32"}, guardedRequestAllowedStatus},
			{"stored PID excess", map[string]string{"pids.max": "33"}, http.StatusForbidden},
			{"stored CPU quota without period", map[string]string{"cpu.max": "50000"}, http.StatusForbidden},
			{"explicit CPU period", map[string]string{"cpu.max": "50000 100000"}, guardedRequestAllowedStatus},
			{"stored CPU excess", map[string]string{"cpu.max": "50000 50000"}, http.StatusForbidden},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				opts := ResourceLimitGuardOptions{
					PodmanUpstream: true,
					PolicyConfig:   PolicyConfig{ContainerUpdate: ContainerUpdateOptions{AllowResourceUpdates: true, MaxPids: 32, MaxNanoCPUs: 500_000_000}},
					InspectContainer: func(context.Context, string) (ContainerUpdateInspectResult, bool, error) {
						return ContainerUpdateInspectResult{PidsLimit: int64Ptr(16), CpuPeriod: 100000, CpuQuota: 50000}, true, nil
					},
					InspectLibpodCgroupConf: func(_ context.Context, id string) (map[string]string, error) {
						if id != testContainerID {
							t.Fatalf("unexpected inspect target %q", id)
						}
						return tc.stored, nil
					},
				}
				out := runResourceGuardRequest(t, opts, http.MethodPost, path, "{}", "")
				if out.status != tc.want {
					t.Fatalf("status = %d, want %d: %s", out.status, tc.want, out.body)
				}
			})
		}
	}
}
