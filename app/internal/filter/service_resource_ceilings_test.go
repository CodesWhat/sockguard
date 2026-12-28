package filter

import (
	"net/http"
	"testing"
)

func TestServiceResourceCeilings(t *testing.T) {
	const create = "/services/create"
	const update = "/services/svc/update?version=7"
	tests := []struct {
		name, path, body, rollout string
		options                   ServiceOptions
		wantStatus                int
		requirement, violation    string
	}{
		{
			name: "memory equality on create", path: create,
			body:    `{"TaskTemplate":{"Resources":{"Limits":{"MemoryBytes":134217728}}}}`,
			options: ServiceOptions{MaxMemoryBytes: 128 << 20}, wantStatus: guardedRequestAllowedStatus,
			requirement: "max_memory_bytes",
		},
		{
			name: "reservations cannot satisfy the memory ceiling", path: create,
			body:    `{"TaskTemplate":{"Resources":{"Reservations":{"MemoryBytes":134217728}}}}`,
			options: ServiceOptions{MaxMemoryBytes: 128 << 20}, wantStatus: http.StatusForbidden,
			requirement: "max_memory_bytes", violation: "memory",
		},
		{
			name: "memory excess on update", path: update,
			body:    `{"TaskTemplate":{"Resources":{"Limits":{"MemoryBytes":134217729}}}}`,
			options: ServiceOptions{MaxMemoryBytes: 128 << 20}, wantStatus: http.StatusForbidden,
			requirement: "max_memory_bytes", violation: "memory",
		},
		{
			name: "PIDs equality on Docker API 1.41", path: "/v1.41" + create,
			body:    `{"TaskTemplate":{"Resources":{"Limits":{"Pids":32}}}}`,
			options: ServiceOptions{MaxPids: 32}, wantStatus: guardedRequestAllowedStatus,
			requirement: "max_pids",
		},
		{
			name: "older Docker API cannot apply the PIDs limit on update", path: "/v1.40" + update,
			body:    `{"TaskTemplate":{"Resources":{"Limits":{"Pids":32}}}}`,
			options: ServiceOptions{MaxPids: 32}, wantStatus: http.StatusForbidden,
			requirement: "max_pids", violation: "pids",
		},
		{
			name: "unlimited PIDs are denied", path: create,
			body:    `{"TaskTemplate":{"Resources":{"Limits":{"Pids":-1}}}}`,
			options: ServiceOptions{MaxPids: 32}, wantStatus: http.StatusForbidden,
			requirement: "max_pids", violation: "pids",
		},
		{
			name: "CPU equality on update", path: update,
			body:    `{"TaskTemplate":{"Resources":{"Limits":{"NanoCPUs":500000000}}}}`,
			options: ServiceOptions{MaxNanoCPUs: 500_000_000}, wantStatus: guardedRequestAllowedStatus,
			requirement: "max_nano_cpus",
		},
		{
			name: "CPU excess is recorded in audit", path: create, rollout: "audit",
			body:    `{"TaskTemplate":{"Resources":{"Limits":{"NanoCPUs":500000001}}}}`,
			options: ServiceOptions{MaxNanoCPUs: 500_000_000}, wantStatus: guardedRequestAllowedStatus,
			requirement: "max_nano_cpus", violation: "hard_cpu",
		},
		{
			name: "log buffer equality", path: create,
			body:    `{"TaskTemplate":{"LogDriver":{"Name":"json-file","Options":{"mode":"non-blocking","max-buffer-size":"32k"}}}}`,
			options: ServiceOptions{MaxLogBufferBytes: 32 << 10}, wantStatus: guardedRequestAllowedStatus,
			requirement: "max_log_buffer_bytes",
		},
		{
			name: "default non-blocking log buffer exceeds ceiling", path: update,
			body:    `{"TaskTemplate":{"LogDriver":{"Name":"json-file","Options":{"mode":"non-blocking"}}}}`,
			options: ServiceOptions{MaxLogBufferBytes: 999_999}, wantStatus: http.StatusForbidden,
			requirement: "max_log_buffer_bytes", violation: "log_buffer",
		},
		{
			name: "disabled ceilings do not restrict a service", path: create,
			body: `{}`, wantStatus: guardedRequestAllowedStatus,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := runResourceGuardRequest(t, ResourceLimitGuardOptions{
				Profiles: map[string]Policy{
					"tenant": {PolicyConfig: PolicyConfig{Service: tt.options}},
				},
				ResolveProfile: func(*http.Request) (string, bool) { return "tenant", true },
			}, http.MethodPost, tt.path, tt.body, tt.rollout)
			if out.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d: %s", out.status, tt.wantStatus, out.body)
			}
			meta := out.meta.ResourcePolicy
			if tt.requirement == "" {
				if meta != nil {
					t.Fatalf("unexpected resource metadata: %+v", meta)
				}
				return
			}
			if meta == nil || meta.Kind != "service" || meta.Requirements != tt.requirement || meta.Violation != tt.violation {
				t.Fatalf("resource metadata = %+v, want requirement %q and violation %q", meta, tt.requirement, tt.violation)
			}
			if tt.rollout == "audit" && (meta.Result != "would_deny" || out.forwardedBody != tt.body) {
				t.Fatalf("audit result = %q, forwarded body = %q", meta.Result, out.forwardedBody)
			}
		})
	}
}

func TestServiceResourceCeilingsRollback(t *testing.T) {
	const manual = "/services/svc/update?version=7&rollback=previous"
	const automatic = "/services/svc/update?version=7"
	const safe = `{"Resources":{"Limits":{"NanoCPUs":1000000000,"MemoryBytes":134217728,"Pids":32}},"LogDriver":{"Options":{"max-buffer-size":"32k"}}}`
	const highMemory = `{"Resources":{"Limits":{"NanoCPUs":1000000000,"MemoryBytes":134217729,"Pids":32}}}`
	const highPids = `{"Resources":{"Limits":{"NanoCPUs":1000000000,"MemoryBytes":134217728,"Pids":33}}}`
	const highLog = `{"Resources":{"Limits":{"NanoCPUs":1000000000,"MemoryBytes":134217728,"Pids":32}},"LogDriver":{"Options":{"max-buffer-size":"64k"}}}`
	const body = `{"TaskTemplate":` + safe + `,"UpdateConfig":{"FailureAction":"rollback"}}`

	tests := []struct {
		name, path, body, current, previous, rollout string
		wantStatus                                   int
		source, violation                            string
	}{
		{"manual checks previous memory", manual, body, safe, highMemory, "", http.StatusForbidden, "previous_spec", "memory"},
		{"manual checks previous log options", manual, body, safe, highLog, "", http.StatusForbidden, "previous_spec", "log_buffer"},
		{"manual ignores submitted limits and current spec", manual, `{}`, highPids, safe, "", guardedRequestAllowedStatus, "previous_spec", ""},
		{"manual needs a previous spec with limits", manual, body, safe, "", "", http.StatusForbidden, "previous_spec", "memory"},
		{"automatic checks current PIDs", automatic, body, highPids, safe, "", http.StatusForbidden, "current_spec", "pids"},
		{"automatic checks current log options", automatic, body, highLog, safe, "", http.StatusForbidden, "current_spec", "log_buffer"},
		{"automatic denies an unsafe proposal even if current is safe", automatic, `{"TaskTemplate":` + highMemory + `,"UpdateConfig":{"FailureAction":"rollback"}}`, safe, safe, "", http.StatusForbidden, "request", "memory"},
		{"automatic allows a safe current spec", automatic, body, safe, highPids, "", guardedRequestAllowedStatus, "current_spec", ""},
		{"automatic records rollback violations in audit", automatic, body, highPids, safe, "audit", guardedRequestAllowedStatus, "current_spec", "pids"},
		{"stale rollback version is rejected in audit", "/services/svc/update?version=6&rollback=previous", body, safe, safe, "audit", http.StatusConflict, "previous_spec", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state := `{"Version":{"Index":7},"Spec":{"TaskTemplate":` + tt.current + `}`
			if tt.previous != "" {
				state += `,"PreviousSpec":{"TaskTemplate":` + tt.previous + `}`
			}
			state += `}`
			inspectCalls := 0
			inspector := NewDockerServiceInspectorWithRoundTripper(roundTripFunc(func(*http.Request) (*http.Response, error) {
				inspectCalls++
				return dockerInspectResponse(http.StatusOK, state), nil
			}))
			out := runResourceGuardRequest(t, ResourceLimitGuardOptions{
				PolicyConfig: PolicyConfig{Service: ServiceOptions{
					MaxMemoryBytes: 128 << 20, MaxPids: 32, MaxNanoCPUs: 1_000_000_000, MaxLogBufferBytes: 32 << 10,
				}},
				InspectService: inspector,
			}, http.MethodPost, tt.path, tt.body, tt.rollout)
			if out.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d: %s", out.status, tt.wantStatus, out.body)
			}
			meta := out.meta.ResourcePolicy
			wantLookup := tt.source != "request"
			if meta == nil || meta.StateSource != tt.source || meta.Violation != tt.violation ||
				meta.StateLookup != wantLookup || (inspectCalls == 1) != wantLookup {
				t.Fatalf("resource metadata = %+v, lookups = %d, want source %q and violation %q", meta, inspectCalls, tt.source, tt.violation)
			}
			if tt.rollout == "audit" && tt.violation != "" && (meta.Result != "would_deny" || out.forwardedBody != tt.body) {
				t.Fatalf("audit result = %q, forwarded body = %q", meta.Result, out.forwardedBody)
			}
		})
	}
}
