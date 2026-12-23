package filter

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestContainerCreatePolicyEnforcesHardeningRails(t *testing.T) {
	tests := []struct {
		name       string
		opts       ContainerCreateOptions
		body       string
		wantReason string
	}{
		{
			name:       "no-new-privileges missing",
			opts:       ContainerCreateOptions{RequireNoNewPrivileges: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{}}`,
			wantReason: "container create denied: no-new-privileges is required (set HostConfig.SecurityOpt to include \"no-new-privileges:true\")",
		},
		{
			name:       "no-new-privileges set wrong value",
			opts:       ContainerCreateOptions{RequireNoNewPrivileges: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"SecurityOpt":["no-new-privileges:false"]}}`,
			wantReason: "container create denied: no-new-privileges is required (set HostConfig.SecurityOpt to include \"no-new-privileges:true\")",
		},
		{
			name:       "no-new-privileges true then false in the same list",
			opts:       ContainerCreateOptions{RequireNoNewPrivileges: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"SecurityOpt":["no-new-privileges:true","no-new-privileges:false"]}}`,
			wantReason: "container create denied: no-new-privileges is required (set HostConfig.SecurityOpt to include \"no-new-privileges:true\")",
		},
		{
			name:       "no-new-privileges false then true in the same list",
			opts:       ContainerCreateOptions{RequireNoNewPrivileges: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"SecurityOpt":["no-new-privileges=false","no-new-privileges=true"]}}`,
			wantReason: "container create denied: no-new-privileges is required (set HostConfig.SecurityOpt to include \"no-new-privileges:true\")",
		},
		{
			name: "no-new-privileges satisfied colon form",
			opts: ContainerCreateOptions{RequireNoNewPrivileges: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{"SecurityOpt":["no-new-privileges:true"]}}`,
		},
		{
			name: "no-new-privileges satisfied equals form",
			opts: ContainerCreateOptions{RequireNoNewPrivileges: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{"SecurityOpt":["no-new-privileges=true"]}}`,
		},
		{
			name: "no-new-privileges satisfied bare token",
			opts: ContainerCreateOptions{RequireNoNewPrivileges: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{"SecurityOpt":["no-new-privileges"]}}`,
		},
		{
			name:       "non-root user missing",
			opts:       ContainerCreateOptions{RequireNonRootUser: true, AllowAllCapabilities: true},
			body:       `{}`,
			wantReason: "container create denied: non-root user is required (set Config.User to a non-zero UID or non-root username)",
		},
		{
			name:       "non-root user explicitly root",
			opts:       ContainerCreateOptions{RequireNonRootUser: true, AllowAllCapabilities: true},
			body:       `{"User":"root"}`,
			wantReason: "container create denied: non-root user is required (set Config.User to a non-zero UID or non-root username)",
		},
		{
			name:       "non-root user uid zero",
			opts:       ContainerCreateOptions{RequireNonRootUser: true, AllowAllCapabilities: true},
			body:       `{"User":"0:0"}`,
			wantReason: "container create denied: non-root user is required (set Config.User to a non-zero UID or non-root username)",
		},
		{
			name: "non-root user uid",
			opts: ContainerCreateOptions{RequireNonRootUser: true, AllowAllCapabilities: true},
			body: `{"User":"1000:1000"}`,
		},
		{
			name: "non-root user name",
			opts: ContainerCreateOptions{RequireNonRootUser: true, AllowAllCapabilities: true},
			body: `{"User":"app"}`,
		},
		{
			name:       "readonly rootfs required",
			opts:       ContainerCreateOptions{RequireReadonlyRootfs: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"ReadonlyRootfs":false}}`,
			wantReason: "container create denied: read-only root filesystem is required (set HostConfig.ReadonlyRootfs to true)",
		},
		{
			name: "readonly rootfs satisfied",
			opts: ContainerCreateOptions{RequireReadonlyRootfs: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{"ReadonlyRootfs":true}}`,
		},
		{
			name:       "user namespace host denied by default",
			opts:       ContainerCreateOptions{AllowAllCapabilities: true},
			body:       `{"HostConfig":{"UsernsMode":"host"}}`,
			wantReason: "container create denied: host user namespace mode is not allowed",
		},
		{
			name: "user namespace host allowed when opted in",
			opts: ContainerCreateOptions{AllowAllCapabilities: true, AllowHostUserNS: true},
			body: `{"HostConfig":{"UsernsMode":"host"}}`,
		},
		{
			name:       "non-default runtime denied by default",
			opts:       ContainerCreateOptions{AllowAllCapabilities: true},
			body:       `{"HostConfig":{"Runtime":"kata-runtime"}}`,
			wantReason: `container create denied: runtime "kata-runtime" is not allowlisted`,
		},
		{
			name: "empty runtime is the default and allowed",
			opts: ContainerCreateOptions{AllowAllCapabilities: true},
			body: `{"HostConfig":{"Runtime":""}}`,
		},
		{
			name: "allowlisted runtime permitted",
			opts: ContainerCreateOptions{AllowAllCapabilities: true, AllowedRuntimes: []string{"runsc"}},
			body: `{"HostConfig":{"Runtime":"runsc"}}`,
		},
		{
			name:       "runtime not in allowlist denied",
			opts:       ContainerCreateOptions{AllowAllCapabilities: true, AllowedRuntimes: []string{"runsc"}},
			body:       `{"HostConfig":{"Runtime":"nvidia"}}`,
			wantReason: `container create denied: runtime "nvidia" is not allowlisted`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewBufferString(tt.body))
			reason, err := newContainerCreatePolicy(tt.opts).inspect(nil, req, "/containers/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("inspect() reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

func TestContainerCreatePolicyEnforcesCapabilityAllowlist(t *testing.T) {
	tests := []struct {
		name       string
		opts       ContainerCreateOptions
		body       string
		wantReason string
	}{
		{
			name:       "CapAdd denied by default",
			opts:       ContainerCreateOptions{},
			body:       `{"HostConfig":{"CapAdd":["NET_ADMIN"]}}`,
			wantReason: `container create denied: capability "NET_ADMIN" is not in the allowed list`,
		},
		{
			name: "CapAdd allowlist matches with CAP_ prefix",
			opts: ContainerCreateOptions{AllowedCapabilities: []string{"NET_ADMIN"}},
			body: `{"HostConfig":{"CapAdd":["CAP_NET_ADMIN","cap_net_admin"]}}`,
		},
		{
			name: "CapAdd permitted when AllowAllCapabilities",
			opts: ContainerCreateOptions{AllowAllCapabilities: true},
			body: `{"HostConfig":{"CapAdd":["SYS_ADMIN"]}}`,
		},
		{
			name:       "CapAdd allowlist rejects unlisted",
			opts:       ContainerCreateOptions{AllowedCapabilities: []string{"NET_ADMIN"}},
			body:       `{"HostConfig":{"CapAdd":["SYS_ADMIN"]}}`,
			wantReason: `container create denied: capability "SYS_ADMIN" is not in the allowed list`,
		},
		{
			name:       "CapDrop ALL required",
			opts:       ContainerCreateOptions{RequireDropAllCapabilities: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{}}`,
			wantReason: `container create denied: HostConfig.CapDrop must include "ALL"`,
		},
		{
			name: "CapDrop ALL satisfied case-insensitive",
			opts: ContainerCreateOptions{RequireDropAllCapabilities: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{"CapDrop":["all"]}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewBufferString(tt.body))
			reason, err := newContainerCreatePolicy(tt.opts).inspect(nil, req, "/containers/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("inspect() reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

func TestContainerCreatePolicyEnforcesResourceLimits(t *testing.T) {
	tests := []struct {
		name       string
		opts       ContainerCreateOptions
		body       string
		wantReason string
	}{
		{
			name:       "memory limit required missing",
			opts:       ContainerCreateOptions{RequireMemoryLimit: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{}}`,
			wantReason: "container create denied: a memory limit is required (set HostConfig.Memory)",
		},
		{
			name: "memory limit satisfied",
			opts: ContainerCreateOptions{RequireMemoryLimit: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{"Memory":536870912}}`,
		},
		{
			name:       "cpu limit required missing",
			opts:       ContainerCreateOptions{RequireCPULimit: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{}}`,
			wantReason: "container create denied: a CPU limit is required (set HostConfig.NanoCpus, CpuQuota, CpuPeriod, or CpuShares)",
		},
		{
			name: "cpu limit satisfied with NanoCpus",
			opts: ContainerCreateOptions{RequireCPULimit: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{"NanoCpus":500000000}}`,
		},
		{
			name: "cpu limit satisfied with CpuShares",
			opts: ContainerCreateOptions{RequireCPULimit: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{"CpuShares":512}}`,
		},
		{
			name:       "hard cpu cap required missing",
			opts:       ContainerCreateOptions{RequireCPULimitHard: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{}}`,
			wantReason: "container create denied: a hard CPU cap is required (set HostConfig.NanoCpus or CpuQuota; CpuShares is a relative priority weight, not a cap, and does not satisfy this check)",
		},
		{
			name:       "hard cpu cap not satisfied by CpuShares alone",
			opts:       ContainerCreateOptions{RequireCPULimitHard: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"CpuShares":512}}`,
			wantReason: "container create denied: a hard CPU cap is required (set HostConfig.NanoCpus or CpuQuota; CpuShares is a relative priority weight, not a cap, and does not satisfy this check)",
		},
		{
			name: "hard cpu cap satisfied by NanoCpus",
			opts: ContainerCreateOptions{RequireCPULimitHard: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{"NanoCpus":500000000}}`,
		},
		{
			// CpuQuota alone (no CpuPeriod) must satisfy the check — Docker
			// defaults CpuPeriod to 100000us when omitted, so CpuQuota alone
			// is still a genuine CPU-time cap. See hasHardCPULimit.
			name: "hard cpu cap satisfied by CpuQuota alone",
			opts: ContainerCreateOptions{RequireCPULimitHard: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{"CpuQuota":50000}}`,
		},
		{
			// Unlike hasCPULimit, hasHardCPULimit does not treat a lone
			// CpuPeriod as evidence of a cap — it is only the denominator for
			// CpuQuota and enforces nothing by itself.
			name:       "hard cpu cap not satisfied by CpuPeriod alone",
			opts:       ContainerCreateOptions{RequireCPULimitHard: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"CpuPeriod":100000}}`,
			wantReason: "container create denied: a hard CPU cap is required (set HostConfig.NanoCpus or CpuQuota; CpuShares is a relative priority weight, not a cap, and does not satisfy this check)",
		},
		{
			// When both knobs are enabled and only CpuShares is set, the soft
			// check (requireCPULimit) passes but the stricter, independent
			// hard check still denies — its more specific message wins.
			name:       "both require_cpu_limit and require_cpu_limit_hard enabled, CpuShares only, hard message wins",
			opts:       ContainerCreateOptions{RequireCPULimit: true, RequireCPULimitHard: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"CpuShares":512}}`,
			wantReason: "container create denied: a hard CPU cap is required (set HostConfig.NanoCpus or CpuQuota; CpuShares is a relative priority weight, not a cap, and does not satisfy this check)",
		},
		{
			name:       "pids limit required missing",
			opts:       ContainerCreateOptions{RequirePidsLimit: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{}}`,
			wantReason: "container create denied: a PIDs limit is required (set HostConfig.PidsLimit to a positive value)",
		},
		{
			name:       "pids limit zero denied",
			opts:       ContainerCreateOptions{RequirePidsLimit: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"PidsLimit":0}}`,
			wantReason: "container create denied: a PIDs limit is required (set HostConfig.PidsLimit to a positive value)",
		},
		{
			name: "pids limit satisfied",
			opts: ContainerCreateOptions{RequirePidsLimit: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{"PidsLimit":100}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewBufferString(tt.body))
			reason, err := newContainerCreatePolicy(tt.opts).inspect(nil, req, "/containers/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("inspect() reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

func TestContainerCreatePolicyEnforcesSecurityProfiles(t *testing.T) {
	tests := []struct {
		name       string
		opts       ContainerCreateOptions
		body       string
		wantReason string
	}{
		{
			name:       "seccomp unconfined denied when configured",
			opts:       ContainerCreateOptions{DenyUnconfinedSeccomp: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"SecurityOpt":["seccomp=unconfined"]}}`,
			wantReason: "container create denied: unconfined seccomp profile is not allowed",
		},
		{
			name: "seccomp unconfined allowed by default",
			opts: ContainerCreateOptions{AllowAllCapabilities: true},
			body: `{"HostConfig":{"SecurityOpt":["seccomp=unconfined"]}}`,
		},
		{
			name:       "seccomp profile not in allowlist",
			opts:       ContainerCreateOptions{AllowedSeccompProfiles: []string{"runtime/default", "custom.json"}, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"SecurityOpt":["seccomp=other.json"]}}`,
			wantReason: `container create denied: seccomp profile "other.json" is not in the allowed list`,
		},
		{
			name: "seccomp profile in allowlist",
			opts: ContainerCreateOptions{AllowedSeccompProfiles: []string{"runtime/default"}, AllowAllCapabilities: true},
			body: `{"HostConfig":{"SecurityOpt":["seccomp=runtime/default"]}}`,
		},
		{
			// The deny-unconfined flag must win even when an allowlist is
			// configured that (mis)includes "unconfined".
			name:       "seccomp deny-unconfined wins over allowlist",
			opts:       ContainerCreateOptions{DenyUnconfinedSeccomp: true, AllowedSeccompProfiles: []string{"unconfined", "runtime/default"}, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"SecurityOpt":["seccomp=unconfined"]}}`,
			wantReason: "container create denied: unconfined seccomp profile is not allowed",
		},
		{
			name:       "apparmor deny-unconfined wins over allowlist",
			opts:       ContainerCreateOptions{DenyUnconfinedAppArmor: true, AllowedAppArmorProfiles: []string{"unconfined", "my-profile"}, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"SecurityOpt":["apparmor=unconfined"]}}`,
			wantReason: "container create denied: unconfined apparmor profile is not allowed",
		},
		{
			name:       "seccomp profile missing entirely when allowlist set",
			opts:       ContainerCreateOptions{AllowedSeccompProfiles: []string{"runtime/default"}, AllowAllCapabilities: true},
			body:       `{"HostConfig":{}}`,
			wantReason: "container create denied: a seccomp profile is required (set HostConfig.SecurityOpt to include seccomp=<profile>)",
		},
		{
			name: "seccomp missing profile allowed when 'default' allowlisted",
			opts: ContainerCreateOptions{AllowedSeccompProfiles: []string{"default"}, AllowAllCapabilities: true},
			body: `{"HostConfig":{}}`,
		},
		{
			name:       "apparmor unconfined denied when configured",
			opts:       ContainerCreateOptions{DenyUnconfinedAppArmor: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"SecurityOpt":["apparmor=unconfined"]}}`,
			wantReason: "container create denied: unconfined apparmor profile is not allowed",
		},
		{
			name:       "apparmor profile missing when allowlist set",
			opts:       ContainerCreateOptions{AllowedAppArmorProfiles: []string{"my-profile"}, AllowAllCapabilities: true},
			body:       `{"HostConfig":{}}`,
			wantReason: "container create denied: an apparmor profile is required (set HostConfig.SecurityOpt to include apparmor=<profile>)",
		},
		{
			name: "apparmor missing allowed when docker-default allowlisted",
			opts: ContainerCreateOptions{AllowedAppArmorProfiles: []string{"docker-default"}, AllowAllCapabilities: true},
			body: `{"HostConfig":{}}`,
		},
		{
			name: "apparmor profile in allowlist",
			opts: ContainerCreateOptions{AllowedAppArmorProfiles: []string{"my-profile"}, AllowAllCapabilities: true},
			body: `{"HostConfig":{"SecurityOpt":["apparmor=my-profile"]}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewBufferString(tt.body))
			reason, err := newContainerCreatePolicy(tt.opts).inspect(nil, req, "/containers/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("inspect() reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

func TestContainerCreatePolicyEnforcesRequiredLabels(t *testing.T) {
	tests := []struct {
		name       string
		opts       ContainerCreateOptions
		body       string
		wantReason string
	}{
		{
			name:       "label missing",
			opts:       ContainerCreateOptions{RequiredLabels: []string{"com.example.owner"}, AllowAllCapabilities: true},
			body:       `{"Labels":{"com.other.tag":"v1"}}`,
			wantReason: `container create denied: required label "com.example.owner" is missing or empty`,
		},
		{
			name:       "label empty value",
			opts:       ContainerCreateOptions{RequiredLabels: []string{"com.example.owner"}, AllowAllCapabilities: true},
			body:       `{"Labels":{"com.example.owner":""}}`,
			wantReason: `container create denied: required label "com.example.owner" is missing or empty`,
		},
		{
			name: "label satisfied",
			opts: ContainerCreateOptions{RequiredLabels: []string{"com.example.owner"}, AllowAllCapabilities: true},
			body: `{"Labels":{"com.example.owner":"team-platform"}}`,
		},
		{
			name:       "first missing label wins",
			opts:       ContainerCreateOptions{RequiredLabels: []string{"a", "b"}, AllowAllCapabilities: true},
			body:       `{"Labels":{"b":"v"}}`,
			wantReason: `container create denied: required label "a" is missing or empty`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewBufferString(tt.body))
			reason, err := newContainerCreatePolicy(tt.opts).inspect(nil, req, "/containers/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("inspect() reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

func TestContainerCreatePolicyHardeningSkipsNonCreateRequests(t *testing.T) {
	policy := newContainerCreatePolicy(ContainerCreateOptions{
		RequireNoNewPrivileges:     true,
		RequireNonRootUser:         true,
		RequireReadonlyRootfs:      true,
		RequireDropAllCapabilities: true,
		RequireMemoryLimit:         true,
		RequireCPULimit:            true,
		RequireCPULimitHard:        true,
		RequirePidsLimit:           true,
		DenyUnconfinedSeccomp:      true,
		DenyUnconfinedAppArmor:     true,
		AllowAllCapabilities:       true,
		RequiredLabels:             []string{"owner"},
	})
	// A request to a different path must not be inspected even though every
	// hardening rail is enabled. The policy only governs /containers/create.
	req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewBufferString(`{}`))
	reason, err := policy.inspect(nil, req, "/containers/json")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("inspect() reason = %q, want empty", reason)
	}
}

func TestNormalizeCapabilityStripsPrefix(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{in: "NET_ADMIN", want: "NET_ADMIN"},
		{in: "cap_net_admin", want: "NET_ADMIN"},
		{in: "  cap_sys_admin  ", want: "SYS_ADMIN"},
		{in: "", want: ""},
	}
	for _, tt := range tests {
		got := normalizeCapability(tt.in)
		if got != tt.want {
			t.Fatalf("normalizeCapability(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// TestContainerCreatePolicyBoundaryMutationCoverage closes the surviving-
// mutant cluster VISION.md flags around container_create.go's boundary and
// negation checks. Each case is built to differ between original code and a
// specific named mutation, so the suite acts as a regression gate against
// any future drift in the inspector.
func TestContainerCreatePolicyBoundaryMutationCoverage(t *testing.T) {
	tests := []struct {
		name       string
		opts       ContainerCreateOptions
		body       string
		wantReason string
	}{
		// denyRequiredLabelsReason: `!ok || strings.TrimSpace(value) == ""` —
		// a mutation that drops TrimSpace would let a whitespace-only label
		// satisfy the requirement. The existing "label empty value" test
		// passes both original and mutated because TrimSpace("") == "" too.
		// Whitespace-only differentiates them.
		{
			name:       "required label whitespace-only value treated as empty",
			opts:       ContainerCreateOptions{RequiredLabels: []string{"com.example.owner"}, AllowAllCapabilities: true},
			body:       `{"Labels":{"com.example.owner":"   "}}`,
			wantReason: `container create denied: required label "com.example.owner" is missing or empty`,
		},
		// denyResourceLimitReason: `hostConfig.Memory <= 0` — explicitly set
		// to 0 (not via the "missing" default) ensures the boundary check
		// triggers on the documented zero value, not just on absent fields.
		{
			name:       "memory limit zero rejected explicitly",
			opts:       ContainerCreateOptions{RequireMemoryLimit: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"Memory":0}}`,
			wantReason: "container create denied: a memory limit is required (set HostConfig.Memory)",
		},
		// `hostConfig.Memory <= 0` — mutation `<= 0` → `< 0` would accept
		// Memory=0; mutation `< 0` → `<= 0` would reject Memory<0 which is
		// fine. The strict-on-boundary case is Memory=1 (must pass).
		{
			name: "memory limit one accepted (boundary above <=0)",
			opts: ContainerCreateOptions{RequireMemoryLimit: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{"Memory":1}}`,
		},
		// hasHardCPULimit: `h.NanoCpus > 0` — mutation `> 0` → `>= 0` would
		// accept NanoCpus=0; the strict-on-boundary case is NanoCpus=1 (must
		// pass).
		{
			name: "hard cpu cap NanoCpus one accepted (boundary above >0)",
			opts: ContainerCreateOptions{RequireCPULimitHard: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{"NanoCpus":1}}`,
		},
		// hasHardCPULimit: `h.CpuQuota > 0` — explicitly set to 0 (not via the
		// "missing" default) kills a `> 0` → `>= 0` mutation on the other
		// operand.
		{
			name:       "hard cpu cap CpuQuota zero rejected explicitly",
			opts:       ContainerCreateOptions{RequireCPULimitHard: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"CpuQuota":0}}`,
			wantReason: "container create denied: a hard CPU cap is required (set HostConfig.NanoCpus or CpuQuota; CpuShares is a relative priority weight, not a cap, and does not satisfy this check)",
		},
		// denyHardeningReason: `requireNoNewPrivileges && !hasNoNewPrivileges`
		// — explicitly check the satisfied path. SecurityOpt with
		// "no-new-privileges:true" should clear the deny, even when other
		// hardening rails are also enabled.
		{
			name: "no-new-privileges satisfied with all rails enabled",
			opts: ContainerCreateOptions{
				RequireNoNewPrivileges:     true,
				RequireDropAllCapabilities: true,
				AllowAllCapabilities:       true,
			},
			body: `{"HostConfig":{"SecurityOpt":["no-new-privileges:true"],"CapDrop":["ALL"]}}`,
		},
		// `!isNonRootUser(req.User)` — explicit non-root User "1000" must
		// pass; the satisfied case differentiates the negation flip.
		{
			name: "non-root user numeric uid accepted",
			opts: ContainerCreateOptions{RequireNonRootUser: true, AllowAllCapabilities: true},
			body: `{"User":"1000","HostConfig":{}}`,
		},
		// "0" (numeric root) must reject so the original/mutation isolation
		// is bidirectional.
		{
			name:       "non-root user numeric zero rejected",
			opts:       ContainerCreateOptions{RequireNonRootUser: true, AllowAllCapabilities: true},
			body:       `{"User":"0","HostConfig":{}}`,
			wantReason: "container create denied: non-root user is required (set Config.User to a non-zero UID or non-root username)",
		},
		// denySecurityOptReason: the three apparmor "default-class" names —
		// "default", "docker-default", "runtime/default" — should each
		// independently clear the missing-profile check. The existing tests
		// only cover "docker-default"; mutations that drop either of the
		// other two slices.Contains() short-circuits would survive without
		// the additional cases below.
		{
			name: "apparmor missing allowed when default allowlisted",
			opts: ContainerCreateOptions{AllowedAppArmorProfiles: []string{"default"}, AllowAllCapabilities: true},
			body: `{"HostConfig":{}}`,
		},
		{
			name: "apparmor missing allowed when runtime/default allowlisted",
			opts: ContainerCreateOptions{AllowedAppArmorProfiles: []string{"runtime/default"}, AllowAllCapabilities: true},
			body: `{"HostConfig":{}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewBufferString(tt.body))
			reason, err := newContainerCreatePolicy(tt.opts).inspect(nil, req, "/containers/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("inspect() reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

// TestBindPathAllowedBoundaryMutationCoverage extends TestBindPathAllowed
// with the cases that differentiate the strict-prefix semantics from a
// careless contains-check. A mutation that drops the trailing slash in
// `strings.HasPrefix(source, allowed+"/")` would let "/srv/database" pass
// when "/srv/data" is allowlisted — already covered by the existing
// "sibling prefix rejected" case. The cases below close the parallel gaps:
//   - empty source string with allowlist (must reject; bindPathAllowed
//     should not match anything when source is "")
//   - multiple allowlist entries (any-match semantics)
//   - root-only source against subdir allowlist (must reject)
func TestBindPathAllowedBoundaryMutationCoverage(t *testing.T) {
	tests := []struct {
		name    string
		source  string
		allowed []string
		want    bool
	}{
		{name: "empty source with explicit allowlist rejected", source: "", allowed: []string{"/srv"}, want: false},
		{name: "empty source with root allowlist accepted", source: "", allowed: []string{"/"}, want: true},
		{name: "multi-entry allowlist matches second", source: "/var/lib/app", allowed: []string{"/srv", "/var/lib/app"}, want: true},
		{name: "multi-entry allowlist no match", source: "/var/log", allowed: []string{"/srv", "/var/lib/app"}, want: false},
		{name: "root source against subdir allowlist rejected", source: "/", allowed: []string{"/srv/data"}, want: false},
		// The trailing-slash variation: "/srv/data/" vs allowlist ["/srv/data"]
		// — exact match doesn't apply because the source has a trailing slash,
		// HasPrefix("srv/data/", "srv/data/") fires only if the allowlist
		// entry doesn't carry the trailing slash. Boundary case for the
		// allowed+"/" construction.
		{name: "source with trailing slash exactly matches allowlist", source: "/srv/data/", allowed: []string{"/srv/data"}, want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := bindPathAllowed(tt.source, tt.allowed); got != tt.want {
				t.Fatalf("bindPathAllowed(%q, %v) = %v, want %v", tt.source, tt.allowed, got, tt.want)
			}
		})
	}
}

func TestNewContainerCreatePolicyDeduplicatesCapabilityList(t *testing.T) {
	policy := newContainerCreatePolicy(ContainerCreateOptions{
		AllowedCapabilities: []string{"NET_ADMIN", "cap_net_admin", "CAP_SYS_PTRACE", " "},
	})
	want := []string{"NET_ADMIN", "SYS_PTRACE"}
	if len(policy.allowedCapabilities) != len(want) {
		t.Fatalf("len = %d, want %d (%v)", len(policy.allowedCapabilities), len(want), policy.allowedCapabilities)
	}
	for i, w := range want {
		if policy.allowedCapabilities[i] != w {
			t.Fatalf("[%d] = %q, want %q", i, policy.allowedCapabilities[i], w)
		}
	}
}

func TestContainerCreatePolicyEnforcesSelinuxAndSystemPathsPolicy(t *testing.T) {
	tests := []struct {
		name       string
		opts       ContainerCreateOptions
		body       string
		wantReason string
	}{
		// ── label=disable ──
		{
			name:       "label=disable denied when configured",
			opts:       ContainerCreateOptions{DenySelinuxDisable: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"SecurityOpt":["label=disable"]}}`,
			wantReason: "container create denied: label=disable (SELinux disable) is not allowed",
		},
		{
			name: "label=disable allowed by default (backward compat)",
			opts: ContainerCreateOptions{AllowAllCapabilities: true},
			body: `{"HostConfig":{"SecurityOpt":["label=disable"]}}`,
		},
		{
			name:       "legacy colon form label:disable denied when configured",
			opts:       ContainerCreateOptions{DenySelinuxDisable: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"SecurityOpt":["label:disable"]}}`,
			wantReason: "container create denied: label=disable (SELinux disable) is not allowed",
		},
		{
			name:       "label=disable case-insensitive match",
			opts:       ContainerCreateOptions{DenySelinuxDisable: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"SecurityOpt":["label=DISABLE"]}}`,
			wantReason: "container create denied: label=disable (SELinux disable) is not allowed",
		},
		// ── label=user:/role:/type:/level: overrides ──
		{
			name: "label=user allowed when DenySelinuxLabelOverride false (default)",
			opts: ContainerCreateOptions{AllowAllCapabilities: true},
			body: `{"HostConfig":{"SecurityOpt":["label=user:system_u"]}}`,
		},
		{
			name:       "label=user denied when DenySelinuxLabelOverride true",
			opts:       ContainerCreateOptions{DenySelinuxLabelOverride: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"SecurityOpt":["label=user:system_u"]}}`,
			wantReason: `container create denied: selinux label override "user:system_u" is not allowed (set deny_selinux_label_override: false to permit)`,
		},
		{
			name:       "label=type denied when DenySelinuxLabelOverride true",
			opts:       ContainerCreateOptions{DenySelinuxLabelOverride: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"SecurityOpt":["label=type:svirt_lxc_net_t:s0"]}}`,
			wantReason: `container create denied: selinux label override "type:svirt_lxc_net_t:s0" is not allowed (set deny_selinux_label_override: false to permit)`,
		},
		{
			name: "label=level allowed when DenySelinuxLabelOverride false (default)",
			opts: ContainerCreateOptions{AllowAllCapabilities: true},
			body: `{"HostConfig":{"SecurityOpt":["label=level:s0:c100,c200"]}}`,
		},
		{
			// All-defaults: zero-value opts must not deny label= overrides.
			// Proves zero behavior change for existing deployments.
			name: "all-defaults policy passes label=user override (zero behavior change)",
			opts: ContainerCreateOptions{AllowAllCapabilities: true},
			body: `{"HostConfig":{"SecurityOpt":["label=user:system_u"]}}`,
		},
		// ── systempaths=unconfined SecurityOpt ──
		{
			name:       "systempaths=unconfined in SecurityOpt denied when configured",
			opts:       ContainerCreateOptions{DenyUnconfinedSystemPaths: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"SecurityOpt":["systempaths=unconfined"]}}`,
			wantReason: "container create denied: systempaths=unconfined is not allowed",
		},
		{
			name: "systempaths=unconfined allowed by default (backward compat)",
			opts: ContainerCreateOptions{AllowAllCapabilities: true},
			body: `{"HostConfig":{"SecurityOpt":["systempaths=unconfined"]}}`,
		},
		{
			name: "systempaths=unknown value passes through (not unconfined)",
			opts: ContainerCreateOptions{DenyUnconfinedSystemPaths: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{"SecurityOpt":["systempaths=other"]}}`,
		},
		{
			// Note: the Docker CLI only translates --security-opt systempaths=unconfined
			// (the = form) to MaskedPaths=[]. The colon form is caught here via
			// SecurityOpt parsing but does NOT trigger the MaskedPaths/ReadonlyPaths path.
			name:       "colon form systempaths:unconfined also denied when configured",
			opts:       ContainerCreateOptions{DenyUnconfinedSystemPaths: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"SecurityOpt":["systempaths:unconfined"]}}`,
			wantReason: "container create denied: systempaths=unconfined is not allowed",
		},
		// ── direct-API MaskedPaths/ReadonlyPaths bypass ──
		{
			name:       "empty MaskedPaths denied when DenyUnconfinedSystemPaths configured",
			opts:       ContainerCreateOptions{DenyUnconfinedSystemPaths: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"MaskedPaths":[]}}`,
			wantReason: "container create denied: MaskedPaths is missing the default path /proc/asound (systempaths=unconfined equivalent)",
		},
		{
			name: "empty MaskedPaths allowed by default (backward compat)",
			opts: ContainerCreateOptions{AllowAllCapabilities: true},
			body: `{"HostConfig":{"MaskedPaths":[]}}`,
		},
		{
			name:       "empty ReadonlyPaths denied when DenyUnconfinedSystemPaths configured",
			opts:       ContainerCreateOptions{DenyUnconfinedSystemPaths: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"ReadonlyPaths":[]}}`,
			wantReason: "container create denied: ReadonlyPaths is missing the default path /proc/bus (systempaths=unconfined equivalent)",
		},
		{
			name: "absent MaskedPaths (null/omitted) allowed even when DenyUnconfinedSystemPaths",
			opts: ContainerCreateOptions{DenyUnconfinedSystemPaths: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{}}`,
		},
		{
			name:       "MaskedPaths without the defaults denied (a replacement list unmasks the rest)",
			opts:       ContainerCreateOptions{DenyUnconfinedSystemPaths: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"MaskedPaths":["/x"]}}`,
			wantReason: "container create denied: MaskedPaths is missing the default path /proc/asound (systempaths=unconfined equivalent)",
		},
		{
			name:       "ReadonlyPaths without the defaults denied",
			opts:       ContainerCreateOptions{DenyUnconfinedSystemPaths: true, AllowAllCapabilities: true},
			body:       `{"HostConfig":{"ReadonlyPaths":["/x"]}}`,
			wantReason: "container create denied: ReadonlyPaths is missing the default path /proc/bus (systempaths=unconfined equivalent)",
		},
		{
			name: "non-empty MaskedPaths allowed when the knob is off",
			opts: ContainerCreateOptions{AllowAllCapabilities: true},
			body: `{"HostConfig":{"MaskedPaths":["/x"],"ReadonlyPaths":["/y"]}}`,
		},
		{
			name: "null MaskedPaths and ReadonlyPaths allowed with the knob on",
			opts: ContainerCreateOptions{DenyUnconfinedSystemPaths: true, AllowAllCapabilities: true},
			body: `{"HostConfig":{"MaskedPaths":null,"ReadonlyPaths":null}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewBufferString(tt.body))
			reason, err := newContainerCreatePolicy(tt.opts).inspect(nil, req, "/containers/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("inspect() reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

// The arrays Docker 29.9.1 and 20.10.0 return from inspect for a default
// container, as a recreate replays them. Exported for the preset tests.
const (
	Docker29MaskedPathsJSON = `["/proc/acpi","/proc/asound","/proc/interrupts","/proc/kcore","/proc/keys","/proc/latency_stats",` +
		`"/proc/sched_debug","/proc/scsi","/proc/timer_list","/proc/timer_stats","/sys/devices/virtual/powercap",` +
		`"/sys/firmware","/sys/devices/system/cpu/cpu0/thermal_throttle"]`
	Docker29ReadonlyPathsJSON = `["/proc/bus","/proc/fs","/proc/irq","/proc/sys","/proc/sysrq-trigger"]`

	docker2010MaskedPathsJSON = `["/proc/asound","/proc/acpi","/proc/kcore","/proc/keys","/proc/latency_stats",` +
		`"/proc/timer_list","/proc/timer_stats","/proc/sched_debug","/proc/scsi","/sys/firmware"]`
	docker2010ReadonlyPathsJSON = `["/proc/bus","/proc/fs","/proc/irq","/proc/sys","/proc/sysrq-trigger"]`
)

func TestContainerCreateSystemPathsKeepsDefaults(t *testing.T) {
	missing := func(field, path string) string {
		return "container create denied: " + field + " is missing the default path " + path + " (systempaths=unconfined equivalent)"
	}
	body := func(masked, readonly string) string {
		return `{"HostConfig":{"MaskedPaths":` + masked + `,"ReadonlyPaths":` + readonly + `}}`
	}
	unknown := func(path string) string {
		return fmt.Sprintf("container create denied: MaskedPaths has an entry that isn't a Docker default: %q (systempaths=unconfined equivalent)", path)
	}
	// withFirst puts entries ahead of the default masked paths.
	withFirst := func(entries string) string {
		return strings.Replace(docker2010MaskedPathsJSON, `[`, `[`+entries+`,`, 1)
	}
	without := func(list, path string) string {
		out := strings.Replace(list, `"`+path+`",`, "", 1)
		if out == list {
			out = strings.Replace(list, `,"`+path+`"`, "", 1)
		}
		if out == list {
			t.Fatalf("%q is not in %s", path, list)
		}
		return out
	}

	type testCase struct {
		name string
		body string
		want string
	}
	tests := []testCase{
		{"Docker 29 arrays", body(Docker29MaskedPathsJSON, Docker29ReadonlyPathsJSON), ""},
		{"Docker 20.10.0 arrays, without powercap", body(docker2010MaskedPathsJSON, docker2010ReadonlyPathsJSON), ""},
		{
			"order does not matter",
			body(
				`["/sys/firmware","/proc/scsi","/proc/sched_debug","/proc/timer_stats",`+
					`"/proc/timer_list","/proc/latency_stats","/proc/keys","/proc/kcore","/proc/acpi","/proc/asound"]`,
				`["/proc/sysrq-trigger","/proc/sys","/proc/irq","/proc/fs","/proc/bus"]`,
			),
			"",
		},
		{
			"reordered and repeated read-only defaults",
			body("null", `["/proc/sys","/proc/sysrq-trigger","/proc/irq","/proc/sys","/proc/fs","/proc/bus","/proc/bus"]`),
			"",
		},
		{"cpu0 thermal_throttle", body(withFirst(`"/sys/devices/system/cpu/cpu0/thermal_throttle"`), "null"), ""},
		{"cpu15 thermal_throttle", body(withFirst(`"/sys/devices/system/cpu/cpu15/thermal_throttle"`), "null"), ""},
		{"duplicated defaults", body(withFirst(`"/proc/kcore","/proc/asound","/proc/kcore"`), "null"), ""},
		{"/dev first", body(withFirst(`"/dev"`), "null"), unknown("/dev")},
		{"/dev last", body(strings.Replace(docker2010MaskedPathsJSON, `]`, `,"/dev"]`, 1), "null"), unknown("/dev")},
		{"dot-dot path first", body(withFirst(`"/x/../proc/kcore"`), "null"), unknown("/x/../proc/kcore")},
		{"symlink-style path", body(withFirst(`"/proc/self/root/proc/kcore"`), "null"), unknown("/proc/self/root/proc/kcore")},
		{"prefix variant", body(withFirst(`"/proc/kcore2"`), "null"), unknown("/proc/kcore2")},
		{"trailing slash", body(withFirst(`"/proc/interrupts/"`), "null"), unknown("/proc/interrupts/")},
		{"empty string", body(withFirst(`""`), "null"), unknown("")},
		{"null entry", body(withFirst(`null`), "null"), unknown("")},
		{
			"thermal_throttle without digits",
			body(withFirst(`"/sys/devices/system/cpu/cpu/thermal_throttle"`), "null"),
			unknown("/sys/devices/system/cpu/cpu/thermal_throttle"),
		},
		{
			"dot-dot under cpu0",
			body(withFirst(`"/sys/devices/system/cpu/cpu0/../x"`), "null"),
			unknown("/sys/devices/system/cpu/cpu0/../x"),
		},
		{
			"non-ASCII cpu digit",
			body(withFirst("\"/sys/devices/system/cpu/cpu\u0663/thermal_throttle\""), "null"),
			unknown("/sys/devices/system/cpu/cpu\u0663/thermal_throttle"),
		},
		{
			"long entry is cut",
			body(withFirst(`"/`+strings.Repeat("a", 4096)+`"`), "null"),
			unknown(echoRefusedKey("/" + strings.Repeat("a", 4096))),
		},
		{
			"unknown masked entry is named before a short read-only list",
			body(withFirst(`"/dev"`), "[]"),
			unknown("/dev"),
		},
		{"null arrays", body("null", "null"), ""},
		{"masked defaults alone", `{"HostConfig":{"MaskedPaths":` + Docker29MaskedPathsJSON + `}}`, ""},
		{"readonly defaults alone", `{"HostConfig":{"ReadonlyPaths":` + Docker29ReadonlyPathsJSON + `}}`, ""},
		{"both empty", body("[]", "[]"), missing("MaskedPaths", "/proc/asound")},
		{"good masked, empty readonly", body(Docker29MaskedPathsJSON, "[]"), missing("ReadonlyPaths", "/proc/bus")},
		{"empty masked, good readonly", body("[]", Docker29ReadonlyPathsJSON), missing("MaskedPaths", "/proc/asound")},
		{"null masked, empty readonly", body("null", "[]"), missing("ReadonlyPaths", "/proc/bus")},
		{"empty masked, null readonly", body("[]", "null"), missing("MaskedPaths", "/proc/asound")},
		{
			"match is exact",
			body(strings.Replace(docker2010MaskedPathsJSON, `"/proc/kcore"`, `"/proc/kcore/"`, 1), "null"),
			missing("MaskedPaths", "/proc/kcore"),
		},
		{
			"case-variant key alone is read like the field",
			`{"hostconfig":{"maskedpaths":[]}}`,
			missing("MaskedPaths", "/proc/asound"),
		},
		{
			"top-level HostConfig field",
			`{"MaskedPaths":[]}`,
			`container create denied: HostConfig field "MaskedPaths" at the top level of the body is not allowed (nest it under HostConfig)`,
		},
	}
	for _, path := range []string{
		"/proc/asound", "/proc/acpi", "/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/timer_list",
		"/proc/timer_stats", "/proc/sched_debug", "/proc/scsi", "/sys/firmware",
	} {
		tests = append(tests, testCase{
			"masked without " + path,
			body(without(docker2010MaskedPathsJSON, path), docker2010ReadonlyPathsJSON),
			missing("MaskedPaths", path),
		})
	}
	for _, path := range []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"} {
		tests = append(tests, testCase{
			"readonly without " + path,
			body(docker2010MaskedPathsJSON, without(docker2010ReadonlyPathsJSON, path)),
			missing("ReadonlyPaths", path),
		})
	}

	for _, extra := range []string{"/", "/proc/self/root", "/..", "/proc/sys/", "", "/data", "/dev"} {
		want := fmt.Sprintf("container create denied: ReadonlyPaths has an entry that isn't a Docker default: %q (systempaths=unconfined equivalent)", extra)
		tests = append(tests,
			testCase{
				"extra read-only " + strconv.Quote(extra) + " first",
				body(docker2010MaskedPathsJSON, strings.Replace(docker2010ReadonlyPathsJSON, `[`, `[`+strconv.Quote(extra)+`,`, 1)),
				want,
			},
			testCase{
				"extra read-only " + strconv.Quote(extra) + " last",
				body(docker2010MaskedPathsJSON, strings.Replace(docker2010ReadonlyPathsJSON, `]`, `,`+strconv.Quote(extra)+`]`, 1)),
				want,
			},
		)
	}
	tests = append(tests, testCase{
		"null read-only entry",
		body("null", strings.Replace(docker2010ReadonlyPathsJSON, `[`, `[null,`, 1)),
		`container create denied: ReadonlyPaths has an entry that isn't a Docker default: "" (systempaths=unconfined equivalent)`,
	})

	on := newContainerCreatePolicy(ContainerCreateOptions{DenyUnconfinedSystemPaths: true, AllowAllCapabilities: true})
	off := newContainerCreatePolicy(ContainerCreateOptions{AllowAllCapabilities: true})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inspect := func(policy containerCreatePolicy) string {
				req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body))
				reason, err := policy.inspect(nil, req, "/containers/create")
				if err != nil {
					t.Fatalf("inspect() error = %v", err)
				}
				return reason
			}
			if got := inspect(on); got != tt.want {
				t.Errorf("reason = %q, want %q", got, tt.want)
			}
			// The top-level form is refused whatever the knob says.
			if got := inspect(off); got != "" && !strings.Contains(got, "at the top level") {
				t.Errorf("with the gate off, reason = %q, want allow", got)
			}
		})
	}
}

// A key given twice, exactly or in another letter case, never reaches the
// struct decode, so a good list can't stand in front of an empty one.
func TestContainerCreateSystemPathsRepeatedKeys(t *testing.T) {
	policy := newContainerCreatePolicy(ContainerCreateOptions{DenyUnconfinedSystemPaths: true})
	for name, body := range map[string]string{
		"duplicate":    `{"HostConfig":{"MaskedPaths":[],"MaskedPaths":` + Docker29MaskedPathsJSON + `}}`,
		"case variant": `{"HostConfig":{"ReadonlyPaths":` + Docker29ReadonlyPathsJSON + `,"readonlypaths":[]}}`,
		"null after":   `{"HostConfig":{"MaskedPaths":[],"MaskedPaths":null}}`,
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))
			reason, err := policy.inspect(nil, req, "/containers/create")
			if err == nil {
				t.Fatalf("inspect() = %q with no error, want the ambiguous body refused", reason)
			}
			if !strings.Contains(err.Error(), "request body denied") {
				t.Fatalf("inspect() error = %v, want the ambiguous body refusal", err)
			}
		})
	}
}
