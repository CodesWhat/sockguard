package filter

import (
	"context"
	"net/http"
	"testing"
)

// TestResourceLimitGuardLibpodPersistedUnifiedOtherKeys covers the other
// stored keys that ride the same map, plus the empty-string and null requests.
//
// An empty value for a key replaces the stored one, and the guard reads it as
// clearing the limit, so it denies rather than crediting the stored bound. A
// request with "unified": null (or {}) leaves the stored map as it is: Podman's
// handler decodes it into a nil map, the nil map is dropped when the request is
// re-marshaled for the merge because LinuxResources.Unified is
// `json:"unified,omitempty"` (runtime-spec specs-go/config.go:473 and
// libpod/container_internal.go:2845-2849 at v5.8.11), and the merge only ever
// adds or overwrites keys.
func TestResourceLimitGuardLibpodPersistedUnifiedOtherKeys(t *testing.T) {
	const path = "/v5.0.0/libpod/containers/legacy/update"
	swap := ContainerUpdateOptions{AllowResourceUpdates: true, RequireMemoryLimit: true, RequireMemorySwapLimit: true}
	cpu := ContainerUpdateOptions{AllowResourceUpdates: true, RequireCPULimit: true}
	hardCPU := ContainerUpdateOptions{AllowResourceUpdates: true, RequireCPULimitHard: true}
	pids := ContainerUpdateOptions{AllowResourceUpdates: true, RequirePidsLimit: true}
	memory := ContainerUpdateOptions{AllowResourceUpdates: true, RequireMemoryLimit: true}
	hundred := int64(100)
	currentMemory := ContainerUpdateInspectResult{Memory: swapTestMemory}
	currentCPU := ContainerUpdateInspectResult{CpuQuota: 100000}
	currentPids := ContainerUpdateInspectResult{PidsLimit: &hundred}
	tests := []struct {
		name          string
		options       ContainerUpdateOptions
		current       ContainerUpdateInspectResult
		persisted     map[string]string
		body          string
		wantStatus    int
		wantViolation string
	}{
		{name: "stored cpu.max max, unrelated update, cpu required", options: cpu, current: currentCPU, persisted: map[string]string{"cpu.max": "max"}, body: `{"memory":{"reservation":1048576}}`, wantStatus: http.StatusForbidden, wantViolation: "cpu"},
		{name: "stored cpu.max max, unrelated update, hard cpu required", options: hardCPU, current: currentCPU, persisted: map[string]string{"cpu.max": "max"}, body: `{"memory":{"reservation":1048576}}`, wantStatus: http.StatusForbidden, wantViolation: "hard_cpu"},
		{name: "stored cpu.max bounded, unrelated update, cpu required", options: cpu, current: currentCPU, persisted: map[string]string{"cpu.max": "50000 100000"}, body: `{"memory":{"reservation":1048576}}`, wantStatus: guardedRequestAllowedStatus},
		{name: "stored cpu.max bounded, unrelated update, hard cpu required", options: hardCPU, current: currentCPU, persisted: map[string]string{"cpu.max": "50000 100000"}, body: `{"memory":{"reservation":1048576}}`, wantStatus: guardedRequestAllowedStatus},
		{name: "stored pids.max max, unrelated update", options: pids, current: currentPids, persisted: map[string]string{"pids.max": "max"}, body: `{"cpu":{"shares":512}}`, wantStatus: http.StatusForbidden, wantViolation: "pids"},
		{name: "stored pids.max bounded, unrelated update", options: pids, current: currentPids, persisted: map[string]string{"pids.max": "50"}, body: `{"cpu":{"shares":512}}`, wantStatus: guardedRequestAllowedStatus},

		{name: "empty swap value over stored bounded is denied", options: swap, current: currentMemory, persisted: map[string]string{"memory.swap.max": "268435456"}, body: `{"unified":{"memory.swap.max":""}}`, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
		{name: "empty cpu.max value over stored bounded is denied", options: hardCPU, current: currentCPU, persisted: map[string]string{"cpu.max": "50000 100000"}, body: `{"unified":{"cpu.max":""}}`, wantStatus: http.StatusForbidden, wantViolation: "hard_cpu"},
		{name: "empty pids.max value over stored bounded is denied", options: pids, current: currentPids, persisted: map[string]string{"pids.max": "50"}, body: `{"unified":{"pids.max":""}}`, wantStatus: http.StatusForbidden, wantViolation: "pids"},
		{name: "empty memory.max value over stored bounded is denied", options: memory, current: currentMemory, persisted: map[string]string{"memory.max": "536870912"}, body: `{"unified":{"memory.max":""}}`, wantStatus: http.StatusForbidden, wantViolation: "memory"},

		{name: "null unified keeps stored max", options: swap, current: currentMemory, persisted: map[string]string{"memory.swap.max": "max"}, body: `{"unified":null,"cpu":{"shares":512}}`, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
		{name: "null unified keeps stored bounded", options: swap, current: currentMemory, persisted: map[string]string{"memory.swap.max": "268435456"}, body: `{"unified":null,"cpu":{"shares":512}}`, wantStatus: guardedRequestAllowedStatus},
		{name: "empty unified keeps stored max", options: swap, current: currentMemory, persisted: map[string]string{"memory.swap.max": "max"}, body: `{"unified":{},"cpu":{"shares":512}}`, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := runResourceGuardRequest(t, ResourceLimitGuardOptions{
				PolicyConfig: PolicyConfig{ContainerUpdate: tt.options},
				InspectContainer: func(context.Context, string) (ContainerUpdateInspectResult, bool, error) {
					return tt.current, true, nil
				},
				InspectLibpodCgroupConf: func(context.Context, string) (map[string]string, error) {
					return tt.persisted, nil
				},
			}, http.MethodPost, path, tt.body, "")
			if out.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", out.status, tt.wantStatus, out.body)
			}
			if tt.wantStatus == http.StatusForbidden {
				if out.meta.ResourcePolicy == nil || out.meta.ResourcePolicy.Violation != tt.wantViolation {
					t.Fatalf("violation = %+v, want %q", out.meta.ResourcePolicy, tt.wantViolation)
				}
				if out.forwarded != 0 {
					t.Fatalf("denied update was forwarded %d times", out.forwarded)
				}
			}
		})
	}
}
