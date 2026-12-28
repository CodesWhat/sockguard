package config

import (
	"reflect"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// overLimitReadyConfig has one rule with over_limit on each create route, over
// a request_body that sets every limit the block can widen.
func overLimitReadyConfig() Config {
	cfg := approvalsReadyConfig()
	compat := &cfg.RequestBody.ContainerCreate
	compat.AllowedImages = []string{"ghcr.io/acme/app:1"}
	compat.MaxMemoryBytes, compat.MaxMemorySwapBytes, compat.MaxPids, compat.MaxNanoCPUs = 100, 200, 10, 1000
	libpod := &cfg.RequestBody.LibpodContainerCreate
	libpod.AllowedImages = []string{"ghcr.io/acme/app:1"}
	libpod.MaxMemoryBytes, libpod.MaxMemorySwapBytes, libpod.MaxPids, libpod.MaxNanoCPUs = 100, 200, 10, 1000
	over := func() *OverLimitConfig {
		return &OverLimitConfig{
			AllowedCapabilities: []string{"NET_ADMIN"}, AllowedImages: []string{"ghcr.io/acme/debug:1"},
			MaxMemoryBytes: ptr(int64(101)), MaxMemorySwapBytes: ptr(int64(201)), MaxPids: ptr(int64(11)), MaxNanoCPUs: ptr(int64(1001)),
		}
	}
	cfg.Rules = []RuleConfig{
		{Match: MatchConfig{Method: "POST", Path: "/containers/create"}, Action: "allow", OverLimit: over()},
		{Match: MatchConfig{Method: "POST", Path: "/libpod/containers/create"}, Action: RuleActionHold, OverLimit: over()},
		{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
	}
	return cfg
}

func TestValidateOverLimit(t *testing.T) {
	compat := func(c *Config) *OverLimitConfig { return c.Rules[0].OverLimit }
	tests := []struct {
		name   string
		mutate func(*Config)
		want   string // substring; empty means valid
	}{
		{"allow and hold rules", func(*Config) {}, ""},
		{"one key", func(c *Config) { c.Rules[0].OverLimit = &OverLimitConfig{MaxPids: ptr(int64(11))} }, ""},
		{"approvals off", func(c *Config) {
			c.Approvals.Enabled = false
			c.Rules[1].Action = "allow"
		}, "rule 1: over_limit requires approvals.enabled: true"},
		{"deny rule", func(c *Config) { c.Rules[0].Action = "deny" }, `rule 1: over_limit is only supported on an allow or hold rule, got action "deny"`},
		{"other method", func(c *Config) { c.Rules[0].Match.Method = "PUT" }, "rule 1: over_limit is only supported on a rule with match.method: POST"},
		{"two methods", func(c *Config) { c.Rules[0].Match.Method = "POST,PUT" }, "rule 1: over_limit is only supported"},
		{"any method", func(c *Config) { c.Rules[0].Match.Method = "*" }, "rule 1: over_limit is only supported"},
		{"glob path", func(c *Config) { c.Rules[0].Match.Path = "/containers/**" }, "rule 1: over_limit is only supported"},
		{"other path", func(c *Config) { c.Rules[0].Match.Path = "/containers/*/update" }, "rule 1: over_limit is only supported"},
		{"empty block", func(c *Config) { c.Rules[0].OverLimit = &OverLimitConfig{AllowedImages: []string{}} }, "rule 1: over_limit is empty"},
		{"memory not above", func(c *Config) { compat(c).MaxMemoryBytes = ptr(int64(100)) }, "rule 1: over_limit.max_memory_bytes must be above request_body.container_create.max_memory_bytes (100), got 100"},
		{"swap below", func(c *Config) { compat(c).MaxMemorySwapBytes = ptr(int64(1)) }, "rule 1: over_limit.max_memory_swap_bytes must be above"},
		{"pids zero", func(c *Config) { compat(c).MaxPids = ptr(int64(0)) }, "rule 1: over_limit.max_pids must be above"},
		{"cpus negative", func(c *Config) { compat(c).MaxNanoCPUs = ptr(int64(-1)) }, "rule 1: over_limit.max_nano_cpus must be above"},
		{"no memory ceiling", func(c *Config) { c.RequestBody.ContainerCreate.MaxMemoryBytes = 0 }, "rule 1: over_limit.max_memory_bytes has nothing to raise"},
		{"no swap ceiling", func(c *Config) { c.RequestBody.ContainerCreate.MaxMemorySwapBytes = 0 }, "rule 1: over_limit.max_memory_swap_bytes has nothing to raise"},
		{"no pids ceiling", func(c *Config) { c.RequestBody.ContainerCreate.MaxPids = 0 }, "rule 1: over_limit.max_pids has nothing to raise"},
		{"no cpu ceiling", func(c *Config) { c.RequestBody.ContainerCreate.MaxNanoCPUs = 0 }, "rule 1: over_limit.max_nano_cpus has nothing to raise"},
		{"libpod rule reads the libpod block", func(c *Config) { c.RequestBody.LibpodContainerCreate.MaxPids = 0 }, "rule 2: over_limit.max_pids has nothing to raise: request_body.libpod_container_create.max_pids"},
		{"any image already allowed", func(c *Config) { c.RequestBody.ContainerCreate.AllowedImages = nil }, "rule 1: over_limit.allowed_images has nothing to add"},
		{"short image name", func(c *Config) { compat(c).AllowedImages = []string{"debug"} }, "rule 1: over_limit.allowed_images[0] must be a fully qualified image reference"},
		{"every capability already allowed", func(c *Config) { c.RequestBody.ContainerCreate.AllowAllCapabilities = true }, "rule 1: over_limit.allowed_capabilities has nothing to add"},
		{"ALL", func(c *Config) { compat(c).AllowedCapabilities = []string{"cap_all"} }, "rule 1: over_limit.allowed_capabilities[0] must not be ALL"},
		{"blank capability", func(c *Config) { compat(c).AllowedCapabilities = []string{" "} }, "rule 1: over_limit.allowed_capabilities[0] must not be blank"},
		{"memory held down by the profile's swap", func(c *Config) {
			compat(c).MaxMemoryBytes = ptr(int64(150))
			compat(c).MaxMemorySwapBytes = nil
			c.RequestBody.ContainerCreate.MaxMemorySwapBytes = 100
		}, "rule 1: over_limit.max_memory_bytes can never apply: memory plus swap stays at 100"},
		{"memory held down by the block's swap", func(c *Config) {
			c.RequestBody.ContainerCreate.MaxMemorySwapBytes = 80
			compat(c).MaxMemorySwapBytes = ptr(int64(100))
		}, "rule 1: over_limit.max_memory_bytes can never apply: memory plus swap stays at 100"},
		{"memory raised with the swap over it", func(c *Config) {
			c.RequestBody.ContainerCreate.MaxMemorySwapBytes = 100
			compat(c).MaxMemorySwapBytes = ptr(int64(101))
		}, ""},
		{"memory raised with no swap ceiling", func(c *Config) {
			c.RequestBody.ContainerCreate.MaxMemorySwapBytes = 0
			compat(c).MaxMemorySwapBytes = nil
		}, ""},
		{"capability already allowed", func(c *Config) {
			c.RequestBody.ContainerCreate.AllowedCapabilities = []string{"CAP_NET_ADMIN"}
			compat(c).AllowedCapabilities = []string{"SYS_TIME", " net_admin"}
		}, "rule 1: over_limit.allowed_capabilities[1] has nothing to add: request_body.container_create.allowed_capabilities already allows NET_ADMIN"},
		{"image already allowed", func(c *Config) {
			compat(c).AllowedImages = []string{"ghcr.io/acme/debug:1", "ghcr.io/acme/app:1"}
		}, `rule 1: over_limit.allowed_images[1] has nothing to add: request_body.container_create.allowed_images already allows "ghcr.io/acme/app:1"`},
		{"profile values count", func(c *Config) {
			profile := ClientProfileConfig{Name: "ci", RequestBody: c.RequestBody, Rules: c.Rules}
			c.Rules = []RuleConfig{{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"}}
			c.RequestBody = Defaults().RequestBody
			c.Clients.Profiles = []ClientProfileConfig{profile}
		}, ""},
		{"profile does not inherit the top-level ceiling", func(c *Config) {
			profile := ClientProfileConfig{Name: "ci", RequestBody: Defaults().RequestBody, Rules: []RuleConfig{
				{Match: MatchConfig{Method: "POST", Path: "/containers/create"}, Action: "allow", OverLimit: &OverLimitConfig{MaxPids: ptr(int64(11))}},
				{Match: MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
			}}
			c.Clients.Profiles = []ClientProfileConfig{profile}
		}, "clients.profiles[0].rules[0].over_limit.max_pids has nothing to raise: clients.profiles[0].request_body.container_create.max_pids"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := overLimitReadyConfig()
			tt.mutate(&cfg)
			err := Validate(&cfg)
			switch {
			case tt.want == "" && err != nil:
				t.Fatalf("Validate() = %v, want valid", err)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Fatalf("Validate() = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestOverLimitLoad(t *testing.T) {
	yaml := func(block string) []byte {
		return []byte(`
rules:
  - match: { method: POST, path: /containers/create }
    action: allow
    over_limit: ` + block + `
  - match: { method: "*", path: "/**" }
    action: deny
`)
	}
	load := func(t *testing.T, block string) (*OverLimitConfig, error) {
		t.Helper()
		cfg, err := LoadBytes(yaml(block))
		if err != nil {
			return nil, err
		}
		return cfg.Rules[0].OverLimit, nil
	}

	got, err := load(t, `{ allowed_capabilities: [NET_ADMIN], allowed_images: ["ghcr.io/acme/debug:1"], max_memory_bytes: 1, max_memory_swap_bytes: 2, max_pids: 3, max_nano_cpus: 4 }`)
	if err != nil {
		t.Fatal(err)
	}
	want := &filter.OverLimit{
		AllowedCapabilities: []string{"NET_ADMIN"}, AllowedImages: []string{"ghcr.io/acme/debug:1"},
		MaxMemoryBytes: 1, MaxMemorySwapBytes: 2, MaxPids: 3, MaxNanoCPUs: 4,
	}
	if !reflect.DeepEqual(got.ToFilter(), want) {
		t.Fatalf("ToFilter() = %+v, want %+v", got.ToFilter(), want)
	}

	// An empty block is present and refused by validation; a null one is unset.
	if got, err := load(t, `{}`); err != nil || got == nil {
		t.Fatalf("over_limit: {} = %+v, %v, want a present block", got, err)
	}
	if got, err := load(t, `null`); err != nil || got != nil || got.ToFilter() != nil {
		t.Fatalf("over_limit: null = %+v, %v, want unset", got, err)
	}
	for _, block := range []string{`{ max_pids: 1.5 }`, `{ max_pids: 10.0 }`, `{ max_pids: true }`, `{ max_pids: "" }`} {
		if _, err := load(t, block); err == nil {
			t.Errorf("over_limit: %s loaded", block)
		}
	}
	unknown, err := UnknownKeysBytes(yaml(`{ max_pids: 3, privileged: true }`))
	if err != nil || !reflect.DeepEqual(unknown, []string{"rules[0].over_limit.privileged"}) {
		t.Fatalf("UnknownKeysBytes() = %v, %v", unknown, err)
	}
}

func TestPolicyChangesReportOverLimit(t *testing.T) {
	before, after := overLimitReadyConfig(), overLimitReadyConfig()
	after.Rules[0].OverLimit.MaxPids = ptr(int64(99))
	after.Rules[1].OverLimit = nil

	var paths []string
	for _, change := range PolicyChanges(&before, &after) {
		paths = append(paths, change.Path)
	}
	joined := strings.Join(paths, "\n")
	for _, want := range []string{"rules[0].over_limit.max_pids", "rules[1].over_limit"} {
		if !strings.Contains(joined, want) {
			t.Errorf("changes %q are missing %s", paths, want)
		}
	}
}
