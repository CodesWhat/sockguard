package config

import (
	"strings"
	"testing"
)

func TestLibpodCreateHardeningDefaultsOff(t *testing.T) {
	loaded, err := Load("/nonexistent-so-defaults-only.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	lp := loaded.RequestBody.ToFilterOptions().LibpodContainerCreate
	if lp.RequireNoNewPrivileges || lp.RequireDropAllCapabilities || lp.DenySelinuxLabelOverride || len(lp.RequiredLabels) != 0 {
		t.Fatalf("libpod hardening gates on by default: %+v", lp)
	}
}

func TestLibpodCreateHardeningLoadsFromYAML(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
request_body:
  libpod_container_create:
    require_no_new_privileges: true
    require_drop_all_capabilities: true
    deny_selinux_label_override: true
    required_labels: [owner, team]
`))
	if err != nil {
		t.Fatalf("LoadBytes() error = %v", err)
	}
	opts := cfg.RequestBody.ToFilterOptions()
	lp := opts.LibpodContainerCreate
	if !lp.RequireNoNewPrivileges || !lp.RequireDropAllCapabilities || !lp.DenySelinuxLabelOverride {
		t.Fatalf("libpod hardening gates dropped: %+v", lp)
	}
	if got := strings.Join(lp.RequiredLabels, ","); got != "owner,team" {
		t.Fatalf("required_labels = %q", got)
	}
	// The libpod keys are separate from container_create's: setting them
	// leaves the Docker-compat section alone.
	cc := opts.ContainerCreate
	if cc.RequireNoNewPrivileges || cc.RequireDropAllCapabilities || cc.DenySelinuxLabelOverride || len(cc.RequiredLabels) != 0 {
		t.Fatalf("libpod keys leaked into container_create: %+v", cc)
	}
}

func TestLibpodCreateHardeningLoadsFromEnvironment(t *testing.T) {
	t.Setenv("SOCKGUARD_REQUEST_BODY_LIBPOD_CONTAINER_CREATE_REQUIRE_NO_NEW_PRIVILEGES", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_LIBPOD_CONTAINER_CREATE_REQUIRE_DROP_ALL_CAPABILITIES", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_LIBPOD_CONTAINER_CREATE_DENY_SELINUX_LABEL_OVERRIDE", "true")
	t.Setenv("SOCKGUARD_REQUEST_BODY_LIBPOD_CONTAINER_CREATE_REQUIRED_LABELS", "owner")
	cfg, err := Load("/nonexistent-so-defaults-and-env-only.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	lp := cfg.RequestBody.ToFilterOptions().LibpodContainerCreate
	if !lp.RequireNoNewPrivileges || !lp.RequireDropAllCapabilities || !lp.DenySelinuxLabelOverride || strings.Join(lp.RequiredLabels, ",") != "owner" {
		t.Fatalf("env overrides not applied: %+v", lp)
	}
}

func TestLibpodCreateDenyNamespacePathModeLoads(t *testing.T) {
	loaded, err := Load("/nonexistent-so-defaults-only.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if loaded.RequestBody.ToFilterOptions().LibpodContainerCreate.DenyNamespacePathMode {
		t.Fatal("deny_namespace_path_mode is on by default")
	}
	cfg, err := LoadBytes([]byte(`
request_body:
  libpod_container_create:
    deny_namespace_path_mode: true
`))
	if err != nil {
		t.Fatalf("LoadBytes() error = %v", err)
	}
	opts := cfg.RequestBody.ToFilterOptions()
	if !opts.LibpodContainerCreate.DenyNamespacePathMode {
		t.Fatal("libpod deny_namespace_path_mode dropped")
	}
	if opts.ContainerCreate.DenyNamespacePathMode {
		t.Fatal("libpod key leaked into container_create")
	}
}
