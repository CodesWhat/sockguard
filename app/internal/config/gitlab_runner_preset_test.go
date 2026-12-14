package config

import (
	"os"
	"testing"
)

// The GitLab runner preset runs under an owner and has the proxy create the
// named volumes a job's mounts reference. The compose example copy has to say
// the same.
func TestGitLabRunnerPresetEnablesOwnership(t *testing.T) {
	for _, path := range []string{
		"../../configs/gitlab-runner.yaml",
		"../../../examples/compose/gitlab-runner/sockguard.yaml",
	} {
		t.Run(path, func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadBytes(data)
			if err != nil {
				t.Fatalf("LoadBytes: %v", err)
			}
			if err := Validate(cfg); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			eff := cfg.EffectiveOwnership(nil)
			if eff.Owner == "" {
				t.Error("preset sets no ownership.owner")
			}
			if eff.ImplicitVolumes != OwnershipImplicitVolumesCreate {
				t.Errorf("implicit_volumes = %q, want create", eff.ImplicitVolumes)
			}
			if len(eff.ImplicitVolumeNames) != 1 || eff.ImplicitVolumeNames[0] != "runner-*" {
				t.Errorf("implicit_volume_names = %v, want [runner-*]", eff.ImplicitVolumeNames)
			}
			if cfg.Ownership.LabelKey == "" {
				t.Error("label_key is empty")
			}
		})
	}
}
