package config

import (
	"slices"
	"strings"
	"testing"
)

func TestImplicitVolumeNamesDefaultsToUnset(t *testing.T) {
	cfg := Defaults()
	if got := cfg.EffectiveOwnership(nil).ImplicitVolumeNames; len(got) != 0 {
		t.Fatalf("default implicit_volume_names = %v, want empty", got)
	}
}

func TestLoadBytesDecodesImplicitVolumeNames(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
ownership:
  owner: root
  label_key: com.sockguard.owner
  implicit_volumes: create
  implicit_volume_names: [runner-*, cache]
clients:
  profiles:
    - name: a
      rules: [{match: {method: GET, path: /_ping}, action: allow}]
      ownership:
        implicit_volume_names: ["data-*"]
    - name: b
      rules: [{match: {method: GET, path: /_ping}, action: allow}]
    - name: c
      rules: [{match: {method: GET, path: /_ping}, action: allow}]
      ownership:
        implicit_volume_names: []
`))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if got := cfg.EffectiveOwnership(nil).ImplicitVolumeNames; !slices.Equal(got, []string{"runner-*", "cache"}) {
		t.Errorf("root = %v", got)
	}
	if got := cfg.EffectiveOwnership(&cfg.Clients.Profiles[0]).ImplicitVolumeNames; !slices.Equal(got, []string{"data-*"}) {
		t.Errorf("profile a override = %v, want [data-*]", got)
	}
	if got := cfg.EffectiveOwnership(&cfg.Clients.Profiles[1]).ImplicitVolumeNames; !slices.Equal(got, []string{"runner-*", "cache"}) {
		t.Errorf("profile b inherits %v", got)
	}
	if got := cfg.EffectiveOwnership(&cfg.Clients.Profiles[2]).ImplicitVolumeNames; len(got) != 0 {
		t.Errorf("profile c explicit empty list = %v, want it to lift the restriction", got)
	}
}

func TestValidateImplicitVolumeNames(t *testing.T) {
	tests := []struct {
		name    string
		tweak   func(cfg *Config)
		wantErr string
	}{
		{"unset", func(cfg *Config) {}, ""},
		{"valid with create", func(cfg *Config) {
			cfg.Ownership.ImplicitVolumes = "create"
			cfg.Ownership.ImplicitVolumeNames = []string{"runner-*", "a.b_c-d", "*"}
		}, ""},
		{"list with implicit_volumes unset", func(cfg *Config) {
			cfg.Ownership.ImplicitVolumeNames = []string{"runner-*"}
		}, `ownership.implicit_volume_names requires the effective implicit_volumes to be "create", got "deny"`},
		{"list with deny", func(cfg *Config) {
			cfg.Ownership.ImplicitVolumes = "deny"
			cfg.Ownership.ImplicitVolumeNames = []string{"runner-*"}
		}, `requires the effective implicit_volumes`},
		{"empty entry", func(cfg *Config) {
			cfg.Ownership.ImplicitVolumes = "create"
			cfg.Ownership.ImplicitVolumeNames = []string{""}
		}, `ownership.implicit_volume_names[0] must be a volume name glob`},
		{"padded entry", func(cfg *Config) {
			cfg.Ownership.ImplicitVolumes = "create"
			cfg.Ownership.ImplicitVolumeNames = []string{"ok", " runner-*"}
		}, `ownership.implicit_volume_names[1] must be a volume name glob`},
		{"path entry", func(cfg *Config) {
			cfg.Ownership.ImplicitVolumes = "create"
			cfg.Ownership.ImplicitVolumeNames = []string{"/host/**"}
		}, `must be a volume name glob`},
		{"profile list needs create", func(cfg *Config) {
			cfg.Clients.Profiles = ownerScopesProfiles(t)
			cfg.Clients.Profiles[0].Ownership.ImplicitVolumeNames = []string{"x-*"}
		}, `clients.profiles[0].ownership.implicit_volume_names requires the effective implicit_volumes`},
		{"profile list with profile create", func(cfg *Config) {
			cfg.Clients.Profiles = ownerScopesProfiles(t)
			cfg.Clients.Profiles[0].Ownership.ImplicitVolumes = ptr("create")
			cfg.Clients.Profiles[0].Ownership.ImplicitVolumeNames = []string{"x-*"}
		}, ""},
		{"profile bad entry", func(cfg *Config) {
			cfg.Ownership.ImplicitVolumes = "create"
			cfg.Clients.Profiles = ownerScopesProfiles(t)
			cfg.Clients.Profiles[1].Ownership.ImplicitVolumeNames = []string{"a b"}
		}, `clients.profiles[1].ownership.implicit_volume_names[0] must be a volume name glob`},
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
