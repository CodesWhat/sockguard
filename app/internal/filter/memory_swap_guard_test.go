package filter

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const swapTestMemory = 512 << 20

const swapDenyFragment = "unlimited swap is not allowed"

func TestResourceLimitGuardMemorySwapContainerUpdate(t *testing.T) {
	on := ContainerUpdateOptions{AllowResourceUpdates: true, RequireMemoryLimit: true, RequireMemorySwapLimit: true}
	off := ContainerUpdateOptions{AllowResourceUpdates: true, RequireMemoryLimit: true}
	const dockerPath = "/v1.52/containers/legacy/update"
	const libpodPath = "/v5.0.0/libpod/containers/legacy/update"
	tests := []struct {
		name          string
		path          string
		body          string
		options       ContainerUpdateOptions
		current       ContainerUpdateInspectResult
		wantStatus    int
		wantViolation string
	}{
		{name: "docker patch -1 denied", path: dockerPath, body: `{"MemorySwap":-1}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
		{name: "docker patch -1 allowed when option off", path: dockerPath, body: `{"MemorySwap":-1}`, options: off, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: guardedRequestAllowedStatus},
		{name: "docker patch 0 is a daemon no-op", path: dockerPath, body: `{"MemorySwap":0}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: guardedRequestAllowedStatus},
		{name: "docker patch 0 does not clear a weak current -1", path: dockerPath, body: `{"MemorySwap":0}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory, MemorySwap: -1}, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
		{name: "docker patch positive allowed", path: dockerPath, body: `{"MemorySwap":805306368}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: guardedRequestAllowedStatus},
		{name: "docker current -1 denied on unrelated update", path: dockerPath, body: `{}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory, MemorySwap: -1}, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
		{name: "docker current -1 allowed when option off", path: dockerPath, body: `{}`, options: off, current: ContainerUpdateInspectResult{Memory: swapTestMemory, MemorySwap: -1}, wantStatus: guardedRequestAllowedStatus},
		{name: "docker patch remediates current -1", path: dockerPath, body: `{"MemorySwap":1073741824}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory, MemorySwap: -1}, wantStatus: guardedRequestAllowedStatus},
		{name: "docker current 0 allowed", path: dockerPath, body: `{}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: guardedRequestAllowedStatus},
		{name: "memory violation wins without a memory limit", path: dockerPath, body: `{"MemorySwap":-1}`, options: on, current: ContainerUpdateInspectResult{}, wantStatus: http.StatusForbidden, wantViolation: "memory"},
		{name: "libpod patch swap -1 denied", path: libpodPath, body: `{"memory":{"swap":-1}}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
		{name: "libpod patch swap -1 allowed when option off", path: libpodPath, body: `{"memory":{"swap":-1}}`, options: off, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: guardedRequestAllowedStatus},
		{name: "libpod patch swap positive allowed", path: libpodPath, body: `{"memory":{"swap":1073741824}}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: guardedRequestAllowedStatus},
		{name: "libpod unified memory.swap.max max denied", path: libpodPath, body: `{"unified":{"memory.swap.max":"max"}}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
		{name: "libpod unified memory.swap.max number allowed", path: libpodPath, body: `{"unified":{"memory.swap.max":"268435456"}}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: guardedRequestAllowedStatus},
		{name: "libpod unified memory.swap.max value 0 allowed", path: libpodPath, body: `{"unified":{"memory.swap.max":"0"}}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: guardedRequestAllowedStatus},
		{name: "libpod unified memory.swap.max value 1073741824 allowed", path: libpodPath, body: `{"unified":{"memory.swap.max":"1073741824"}}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: guardedRequestAllowedStatus},
		{name: "libpod unified memory.swap.max value max denied", path: libpodPath, body: `{"unified":{"memory.swap.max":"max"}}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
		{name: "libpod unified memory.swap.max value -1 denied", path: libpodPath, body: `{"unified":{"memory.swap.max":"-1"}}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
		{name: "libpod unified memory.swap.max value abc denied", path: libpodPath, body: `{"unified":{"memory.swap.max":"abc"}}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
		{name: "libpod unified memory.swap.max empty denied", path: libpodPath, body: `{"unified":{"memory.swap.max":""}}`, options: on, current: ContainerUpdateInspectResult{Memory: swapTestMemory}, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := runResourceGuardRequest(t, ResourceLimitGuardOptions{
				PolicyConfig: PolicyConfig{ContainerUpdate: tt.options},
				InspectContainer: func(_ context.Context, _ string) (ContainerUpdateInspectResult, bool, error) {
					return tt.current, true, nil
				},
			}, http.MethodPost, tt.path, tt.body, "")
			if out.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", out.status, tt.wantStatus, out.body)
			}
			if out.meta.ResourcePolicy == nil {
				t.Fatal("ResourcePolicy metadata is nil")
			}
			if got := out.meta.ResourcePolicy.Violation; got != tt.wantViolation {
				t.Fatalf("violation = %q, want %q", got, tt.wantViolation)
			}
		})
	}
}

func TestContainerCreateMemorySwapLimit(t *testing.T) {
	on := ContainerCreateOptions{RequireMemoryLimit: true, RequireMemorySwapLimit: true, AllowAllCapabilities: true}
	off := ContainerCreateOptions{RequireMemoryLimit: true, AllowAllCapabilities: true}
	tests := []struct {
		name string
		opts ContainerCreateOptions
		body string
		want string
	}{
		{name: "-1 denied", opts: on, body: `{"HostConfig":{"Memory":536870912,"MemorySwap":-1}}`, want: swapDenyFragment},
		{name: "-1 allowed when option off", opts: off, body: `{"HostConfig":{"Memory":536870912,"MemorySwap":-1}}`},
		{name: "0 allowed, daemon defaults to 2x memory", opts: on, body: `{"HostConfig":{"Memory":536870912,"MemorySwap":0}}`},
		{name: "omitted allowed", opts: on, body: `{"HostConfig":{"Memory":536870912}}`},
		{name: "positive above memory allowed", opts: on, body: `{"HostConfig":{"Memory":536870912,"MemorySwap":1073741824}}`},
		{name: "equal to memory allowed", opts: on, body: `{"HostConfig":{"Memory":536870912,"MemorySwap":536870912}}`},
		{name: "memory check reported first", opts: on, body: `{"HostConfig":{"MemorySwap":-1}}`, want: "a memory limit is required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewBufferString(tt.body))
			reason, err := newContainerCreatePolicy(tt.opts).inspect(nil, req, "/containers/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if tt.want == "" {
				if reason != "" {
					t.Fatalf("reason = %q, want allow", reason)
				}
				return
			}
			if !strings.Contains(reason, tt.want) {
				t.Fatalf("reason = %q, want it to contain %q", reason, tt.want)
			}
		})
	}
}

func TestLibpodContainerCreateMemorySwapLimit(t *testing.T) {
	on := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RequireMemoryLimit: true, RequireMemorySwapLimit: true})
	off := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{RequireMemoryLimit: true})
	limits := func(swap int64) libpodResourceLimits {
		return libpodResourceLimits{Memory: libpodMemoryResourceLimit{Limit: swapTestMemory, Swap: swap}}
	}
	tests := []struct {
		name   string
		policy libpodContainerCreatePolicy
		limits libpodResourceLimits
		deny   bool
	}{
		{name: "-1 denied", policy: on, limits: limits(-1), deny: true},
		{name: "-1 allowed when option off", policy: off, limits: limits(-1)},
		{name: "0 allowed", policy: on, limits: limits(0)},
		{name: "positive allowed", policy: on, limits: limits(1 << 30)},
		{name: "unified memory.swap.max max denied", policy: on, limits: overlayLibpodCreateUnified(limits(0), map[string]string{"memory.swap.max": "max"}), deny: true},
		{name: "unified memory.swap.max number allowed", policy: on, limits: overlayLibpodCreateUnified(limits(0), map[string]string{"memory.swap.max": "1048576"})},
		{name: "unified memory.swap.max value 0 allowed", policy: on, limits: overlayLibpodCreateUnified(limits(0), map[string]string{"memory.swap.max": "0"})},
		{name: "unified memory.swap.max value 1073741824 allowed", policy: on, limits: overlayLibpodCreateUnified(limits(0), map[string]string{"memory.swap.max": "1073741824"})},
		{name: "unified memory.swap.max value max denied", policy: on, limits: overlayLibpodCreateUnified(limits(0), map[string]string{"memory.swap.max": "max"}), deny: true},
		{name: "unified memory.swap.max value -1 denied", policy: on, limits: overlayLibpodCreateUnified(limits(0), map[string]string{"memory.swap.max": "-1"}), deny: true},
		{name: "unified memory.swap.max value abc denied", policy: on, limits: overlayLibpodCreateUnified(limits(0), map[string]string{"memory.swap.max": "abc"}), deny: true},
		{name: "unified memory.swap.max empty denied", policy: on, limits: overlayLibpodCreateUnified(limits(0), map[string]string{"memory.swap.max": ""}), deny: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reason := tt.policy.denyResourceLimitReason(tt.limits)
			if tt.deny {
				if !strings.Contains(reason, swapDenyFragment) {
					t.Fatalf("reason = %q, want swap denial", reason)
				}
				return
			}
			if reason != "" {
				t.Fatalf("reason = %q, want allow", reason)
			}
		})
	}
}
