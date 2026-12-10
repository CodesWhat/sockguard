package cmd

import (
	"net/http"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestServeChainLibpodUpdateSeesPersistedUnifiedSwap sends libpod updates for a
// container whose stored cgroup v2 map already holds a memory.swap.max, with
// require_memory_swap_limit on. Podman reapplies that map on every update and
// writes it after the typed values, so an update that never mentions swap
// still leaves the container with whatever swap bound the stored map says.
func TestServeChainLibpodUpdateSeesPersistedUnifiedSwap(t *testing.T) {
	const limit = 268435456
	tests := []struct {
		name        string
		persisted   map[string]string
		failInspect bool
		body        string
		wantStatus  int
		wantCalls   int
	}{
		{name: "persisted max, unrelated update", persisted: map[string]string{"memory.swap.max": "max"}, body: `{"cpu":{"shares":512}}`, wantStatus: http.StatusForbidden},
		{name: "persisted max, typed bounded swap does not win", persisted: map[string]string{"memory.swap.max": "max"}, body: `{"memory":{"swap":536870912}}`, wantStatus: http.StatusForbidden},
		{name: "persisted max, request unified bounds it", persisted: map[string]string{"memory.swap.max": "max"}, body: `{"unified":{"memory.swap.max":"134217728"}}`, wantStatus: http.StatusOK, wantCalls: 1},
		{name: "persisted bounded, unrelated update", persisted: map[string]string{"memory.swap.max": "134217728"}, body: `{"cpu":{"shares":512}}`, wantStatus: http.StatusOK, wantCalls: 1},
		{name: "persisted swap disabled, unrelated update", persisted: map[string]string{"memory.swap.max": "0"}, body: `{"cpu":{"shares":512}}`, wantStatus: http.StatusOK, wantCalls: 1},
		{name: "no persisted overrides, unrelated update", body: `{"cpu":{"shares":512}}`, wantStatus: http.StatusOK, wantCalls: 1},
		{name: "native inspect failure fails closed", persisted: map[string]string{"memory.swap.max": "134217728"}, failInspect: true, body: `{"cpu":{"shares":512}}`, wantStatus: http.StatusBadGateway},
	}
	rules := []config.RuleConfig{
		{Match: config.MatchConfig{Method: http.MethodPost, Path: "/libpod/containers/*/update"}, Action: "allow"},
		{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			daemon := &libpodUpdateCgroupDaemon{memory: limit, unified: tt.persisted, failInspect: tt.failInspect}
			addr := newEngineChainWithLogger(t, "libpod-persisted-swap", daemon, newDiscardLogger(), func(cfg *config.Config) {
				cfg.Rules = rules
				cfg.RequestBody.ContainerUpdate.AllowResourceUpdates = true
				cfg.RequestBody.ContainerUpdate.RequireMemoryLimit = true
				cfg.RequestBody.ContainerUpdate.RequireMemorySwapLimit = true
			})
			status, answer := sendNamespaceChainRequest(t, "http://"+addr+"/v1.45/libpod/containers/c/update", tt.body)
			if status != tt.wantStatus {
				t.Errorf("status = %d, want %d; body: %s", status, tt.wantStatus, answer)
			}
			if _, calls := daemon.state(); calls != tt.wantCalls {
				t.Errorf("forwarded updates = %d, want %d", calls, tt.wantCalls)
			}
		})
	}
}
