package config

import (
	"strings"
	"testing"
)

func TestLibpodUnknownFieldsDefaultsToAllow(t *testing.T) {
	cfg, err := LoadBytes([]byte("{}\n"))
	if err != nil {
		t.Fatalf("LoadBytes() error = %v", err)
	}
	if got := cfg.RequestBody.LibpodContainerCreate.UnknownFields; got != UnknownFieldsAllow {
		t.Fatalf("default libpod unknown_fields = %q, want %q", got, UnknownFieldsAllow)
	}
	if opts := cfg.RequestBody.ToFilterOptions().LibpodContainerCreate; opts.WarnUnknownFields || opts.DenyUnknownFields {
		t.Fatal("libpod unknown_fields allow must not turn the walk on")
	}
}

func TestLibpodUnknownFieldsReachesFilterOptions(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
request_body:
  libpod_container_create:
    unknown_fields: warn
clients:
  profiles:
    - name: strict
      rules:
        - match: { method: POST, path: "/**" }
          action: allow
      request_body:
        libpod_container_create:
          unknown_fields: deny
    - name: loose
      rules:
        - match: { method: POST, path: "/**" }
          action: allow
`))
	if err := loadAndValidate(cfg, err); err != nil {
		t.Fatalf("libpod unknown_fields rejected: %v", err)
	}
	global := cfg.RequestBody.ToFilterOptions().LibpodContainerCreate
	if !global.WarnUnknownFields || global.DenyUnknownFields {
		t.Fatalf("global warn = %+v, want WarnUnknownFields only", global)
	}
	if opts := cfg.Clients.Profiles[0].RequestBody.ToFilterOptions().LibpodContainerCreate; !opts.DenyUnknownFields || opts.WarnUnknownFields {
		t.Fatalf("profile deny = %+v, want DenyUnknownFields only", opts)
	}
	if opts := cfg.Clients.Profiles[1].RequestBody.ToFilterOptions().LibpodContainerCreate; opts.WarnUnknownFields || opts.DenyUnknownFields {
		t.Fatal("a profile that never sets libpod unknown_fields must stay on allow")
	}
	if cfg.RequestBody.ToFilterOptions().ContainerCreate.WarnUnknownFields {
		t.Fatal("libpod unknown_fields must not turn on the Docker-compat walk")
	}
}

func TestLibpodUnknownFieldsRejectsOtherValues(t *testing.T) {
	for _, value := range []string{"bogus", "Warn", "deny "} {
		err := loadAndValidate(LoadBytes([]byte("request_body:\n  libpod_container_create:\n    unknown_fields: \"" + value + "\"\n")))
		if err == nil || !strings.Contains(err.Error(), "request_body.libpod_container_create.unknown_fields") || !strings.Contains(err.Error(), "must be allow, warn, or deny") {
			t.Fatalf("value %q: error = %v, want a libpod unknown_fields enum error", value, err)
		}
	}
	err := loadAndValidate(LoadBytes([]byte(`
clients:
  profiles:
    - name: ci
      rules:
        - match: { method: POST, path: "/**" }
          action: allow
      request_body:
        libpod_container_create:
          unknown_fields: bogus
`)))
	if err == nil || !strings.Contains(err.Error(), "libpod_container_create.unknown_fields") {
		t.Fatalf("profile error = %v, want a libpod unknown_fields error", err)
	}
}

func TestLibpodUnknownFieldsLoadsFromEnvironment(t *testing.T) {
	t.Setenv("SOCKGUARD_REQUEST_BODY_LIBPOD_CONTAINER_CREATE_UNKNOWN_FIELDS", "deny")
	cfg, err := Load("/nonexistent-so-defaults-and-env-only.yaml")
	if err := loadAndValidate(cfg, err); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.RequestBody.ToFilterOptions().LibpodContainerCreate.DenyUnknownFields {
		t.Fatalf("env override not applied: unknown_fields = %q", cfg.RequestBody.LibpodContainerCreate.UnknownFields)
	}

	t.Setenv("SOCKGUARD_REQUEST_BODY_LIBPOD_CONTAINER_CREATE_UNKNOWN_FIELDS", "bogus")
	if err := loadAndValidate(Load("/nonexistent-so-defaults-and-env-only.yaml")); err == nil || !strings.Contains(err.Error(), "libpod_container_create.unknown_fields") {
		t.Fatalf("Load() error = %v, want a libpod unknown_fields enum error", err)
	}
}
