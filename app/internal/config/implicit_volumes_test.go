package config

import (
	"strings"
	"testing"
)

func TestImplicitVolumesDefaultsToDeny(t *testing.T) {
	cfg := Defaults()
	if got := cfg.EffectiveOwnership(nil).ImplicitVolumes; got != OwnershipImplicitVolumesDeny {
		t.Fatalf("default effective implicit_volumes = %q, want %q", got, OwnershipImplicitVolumesDeny)
	}
}

func TestLoadBytesDecodesImplicitVolumes(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
ownership:
  owner: root
  label_key: com.sockguard.owner
  implicit_volumes: create
clients:
  profiles:
    - name: a
      rules: [{match: {method: GET, path: /_ping}, action: allow}]
      ownership:
        implicit_volumes: deny
    - name: b
      rules: [{match: {method: GET, path: /_ping}, action: allow}]
    - name: c
      rules: [{match: {method: GET, path: /_ping}, action: allow}]
      ownership:
        owner: app-c
`))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if got := cfg.EffectiveOwnership(nil).ImplicitVolumes; got != OwnershipImplicitVolumesCreate {
		t.Errorf("root implicit_volumes = %q, want create", got)
	}
	if got := cfg.EffectiveOwnership(&cfg.Clients.Profiles[0]).ImplicitVolumes; got != OwnershipImplicitVolumesDeny {
		t.Errorf("profile a overrides to %q, want deny", got)
	}
	if got := cfg.EffectiveOwnership(&cfg.Clients.Profiles[1]).ImplicitVolumes; got != OwnershipImplicitVolumesCreate {
		t.Errorf("profile b inherits %q, want create", got)
	}
	if got := cfg.EffectiveOwnership(&cfg.Clients.Profiles[2]).ImplicitVolumes; got != OwnershipImplicitVolumesCreate {
		t.Errorf("profile c with its own owner inherits %q, want create", got)
	}
}

func TestValidateImplicitVolumes(t *testing.T) {
	tests := []struct {
		name    string
		tweak   func(cfg *Config)
		wantErr string // empty means valid
	}{
		{"unset", func(cfg *Config) {}, ""},
		{"deny", func(cfg *Config) { cfg.Ownership.ImplicitVolumes = "deny" }, ""},
		{"create", func(cfg *Config) { cfg.Ownership.ImplicitVolumes = "create" }, ""},
		{"unknown root value", func(cfg *Config) { cfg.Ownership.ImplicitVolumes = "allow" },
			`ownership.implicit_volumes must be "deny" or "create", got "allow"`},
		{"case matters", func(cfg *Config) { cfg.Ownership.ImplicitVolumes = "Create" },
			`ownership.implicit_volumes must be "deny" or "create", got "Create"`},
		{"profile create", func(cfg *Config) {
			cfg.Clients.Profiles = ownerScopesProfiles(t)
			cfg.Clients.Profiles[0].Ownership.ImplicitVolumes = ptr("create")
		}, ""},
		{"unknown profile value", func(cfg *Config) {
			cfg.Clients.Profiles = ownerScopesProfiles(t)
			cfg.Clients.Profiles[1].Ownership.ImplicitVolumes = ptr("yes")
		}, `clients.profiles[1].ownership.implicit_volumes must be "deny" or "create", got "yes"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			cfg.Ownership.Owner = "ci"
			tt.tweak(&cfg)
			err := Validate(&cfg)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("Validate() = %v, want nil", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("Validate() = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}
