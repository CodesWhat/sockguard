package config

import (
	"strings"
	"testing"
)

func TestCreateFieldGatesDefaultToTodaysBehavior(t *testing.T) {
	loaded, err := Load("/nonexistent-so-defaults-only.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	cc := loaded.RequestBody.ContainerCreate
	if cc.AllowStorageOpts == nil || !*cc.AllowStorageOpts {
		t.Fatalf("allow_storage_opts default = %v, want true so Docker-compat traffic is unchanged", cc.AllowStorageOpts)
	}
	opts := loaded.RequestBody.ToFilterOptions()
	if opts.ContainerCreate.DenyNegativeOomScoreAdj || opts.ContainerCreate.DenyStorageOpts || len(opts.ContainerCreate.AllowedVolumeDrivers) != 0 {
		t.Fatalf("container_create gates on by default: %+v", opts.ContainerCreate)
	}
	if opts.LibpodContainerCreate.DenyNegativeOomScoreAdj {
		t.Fatal("libpod deny_negative_oom_score_adj on by default")
	}
	if len(opts.Service.AllowedVolumeDrivers) != 0 {
		t.Fatal("service volume drivers set by default")
	}
}

func TestCreateFieldGatesLoadFromYAML(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
request_body:
  container_create:
    deny_negative_oom_score_adj: true
    allow_storage_opts: false
    allowed_volume_drivers: [local, nfs-vol]
  libpod_container_create:
    deny_negative_oom_score_adj: true
`))
	if err != nil {
		t.Fatalf("LoadBytes() error = %v", err)
	}
	opts := cfg.RequestBody.ToFilterOptions()
	if !opts.ContainerCreate.DenyNegativeOomScoreAdj {
		t.Fatal("container_create.deny_negative_oom_score_adj dropped")
	}
	if !opts.ContainerCreate.DenyStorageOpts {
		t.Fatal("container_create.allow_storage_opts: false did not map to DenyStorageOpts")
	}
	if got := strings.Join(opts.ContainerCreate.AllowedVolumeDrivers, ","); got != "local,nfs-vol" {
		t.Fatalf("container_create.allowed_volume_drivers = %q", got)
	}
	if got := strings.Join(opts.Service.AllowedVolumeDrivers, ","); got != "local,nfs-vol" {
		t.Fatalf("service volume drivers = %q, want the container_create list cross-wired", got)
	}
	if !opts.LibpodContainerCreate.DenyNegativeOomScoreAdj {
		t.Fatal("libpod_container_create.deny_negative_oom_score_adj dropped")
	}

	explicitTrue, err := LoadBytes([]byte("request_body:\n  container_create:\n    allow_storage_opts: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if explicitTrue.RequestBody.ToFilterOptions().ContainerCreate.DenyStorageOpts {
		t.Fatal("allow_storage_opts: true must not deny")
	}
}

func TestCreateFieldGatesLoadFromEnvironment(t *testing.T) {
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_DENY_NEGATIVE_OOM_SCORE_ADJ", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_ALLOW_STORAGE_OPTS", "false")
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_ALLOWED_VOLUME_DRIVERS", "local")
	t.Setenv("SOCKGUARD_REQUEST_BODY_LIBPOD_CONTAINER_CREATE_DENY_NEGATIVE_OOM_SCORE_ADJ", "true")
	cfg, err := Load("/nonexistent-so-defaults-and-env-only.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	opts := cfg.RequestBody.ToFilterOptions()
	if !opts.ContainerCreate.DenyNegativeOomScoreAdj || !opts.ContainerCreate.DenyStorageOpts ||
		strings.Join(opts.ContainerCreate.AllowedVolumeDrivers, ",") != "local" || !opts.LibpodContainerCreate.DenyNegativeOomScoreAdj {
		t.Fatalf("env overrides not applied: %+v / %+v", opts.ContainerCreate, opts.LibpodContainerCreate)
	}
}

func TestClientProfileWithoutStorageOptsKeyAllows(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
clients:
  profiles:
    - name: ci
      rules:
        - match: { method: POST, path: "/**" }
          action: allow
      request_body:
        container_create:
          deny_negative_oom_score_adj: true
`))
	if err != nil {
		t.Fatalf("LoadBytes() error = %v", err)
	}
	opts := cfg.Clients.Profiles[0].RequestBody.ToFilterOptions().ContainerCreate
	if opts.DenyStorageOpts {
		t.Fatal("a profile that never sets allow_storage_opts must allow StorageOpt")
	}
	if !opts.DenyNegativeOomScoreAdj {
		t.Fatal("profile deny_negative_oom_score_adj dropped")
	}
}

func TestValidateAllowedVolumeDrivers(t *testing.T) {
	tests := []struct {
		name    string
		drivers []string
		wantErr bool
	}{
		{"unset", nil, false},
		{"valid names", []string{"local", "nfs-vol", "rexray/ebs"}, false},
		{"empty entry", []string{"local", ""}, true},
		{"whitespace-only entry", []string{" "}, true},
		{"padded entry", []string{"local "}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rb := Defaults().RequestBody
			rb.ContainerCreate.AllowedVolumeDrivers = tt.drivers
			errs := strings.Join(validateRequestBodyConfig("request_body", rb), "\n")
			got := strings.Contains(errs, "allowed_volume_drivers")
			if got != tt.wantErr {
				t.Fatalf("errors = %q, want allowed_volume_drivers error = %v", errs, tt.wantErr)
			}
		})
	}
}
