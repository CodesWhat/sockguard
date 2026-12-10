package config

import (
	"strings"
	"testing"
)

func TestUnknownFieldsDefaultsToAllow(t *testing.T) {
	cfg, err := LoadBytes([]byte("{}\n"))
	if err != nil {
		t.Fatalf("LoadBytes() error = %v", err)
	}
	if got := cfg.RequestBody.ContainerCreate.UnknownFields; got != UnknownFieldsAllow {
		t.Fatalf("default unknown_fields = %q, want %q", got, UnknownFieldsAllow)
	}
	if opts := cfg.RequestBody.ToFilterOptions().ContainerCreate; opts.WarnUnknownFields || opts.DenyUnknownFields {
		t.Fatal("unknown_fields allow must not turn the walk on")
	}
}

func TestUnknownFieldsWarnReachesFilterOptions(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
request_body:
  container_create:
    unknown_fields: warn
clients:
  profiles:
    - name: ci
      rules:
        - match: { method: POST, path: "/**" }
          action: allow
      request_body:
        container_create:
          unknown_fields: warn
    - name: quiet
      rules:
        - match: { method: POST, path: "/**" }
          action: allow
`))
	if err != nil {
		t.Fatalf("LoadBytes() error = %v", err)
	}
	if !cfg.RequestBody.ToFilterOptions().ContainerCreate.WarnUnknownFields {
		t.Fatal("global unknown_fields: warn dropped")
	}
	if !cfg.Clients.Profiles[0].RequestBody.ToFilterOptions().ContainerCreate.WarnUnknownFields {
		t.Fatal("profile unknown_fields: warn dropped")
	}
	if cfg.Clients.Profiles[1].RequestBody.ToFilterOptions().ContainerCreate.WarnUnknownFields {
		t.Fatal("a profile that never sets unknown_fields must stay on allow")
	}
}

// loadAndValidate loads the way the CLI does: Load or LoadBytes decodes,
// Validate checks.
func loadAndValidate(cfg *Config, err error) error {
	if err != nil {
		return err
	}
	return Validate(cfg)
}

func TestUnknownFieldsRejectsOtherValues(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{"unknown word", "bogus", "must be allow, warn, or deny"},
		{"wrong case", "Warn", "must be allow, warn, or deny"},
		{"padded", "warn ", "must be allow, warn, or deny"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := loadAndValidate(LoadBytes([]byte("request_body:\n  container_create:\n    unknown_fields: \"" + tt.value + "\"\n")))
			if err == nil || !strings.Contains(err.Error(), "request_body.container_create.unknown_fields") || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("LoadBytes() error = %v, want unknown_fields error containing %q", err, tt.want)
			}
		})
	}
}

func TestUnknownFieldsRejectedInClientProfile(t *testing.T) {
	err := loadAndValidate(LoadBytes([]byte(`
clients:
  profiles:
    - name: ci
      rules:
        - match: { method: POST, path: "/**" }
          action: allow
      request_body:
        container_create:
          unknown_fields: bogus
`)))
	if err == nil || !strings.Contains(err.Error(), "container_create.unknown_fields") {
		t.Fatalf("LoadBytes() error = %v, want a profile unknown_fields error", err)
	}
}

func TestUnknownFieldsLoadsFromEnvironment(t *testing.T) {
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_UNKNOWN_FIELDS", "warn")
	cfg, err := Load("/nonexistent-so-defaults-and-env-only.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.RequestBody.ToFilterOptions().ContainerCreate.WarnUnknownFields {
		t.Fatalf("env override not applied: unknown_fields = %q", cfg.RequestBody.ContainerCreate.UnknownFields)
	}
}

func TestUnknownFieldsEnvironmentValueIsValidated(t *testing.T) {
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_UNKNOWN_FIELDS", "bogus")
	err := loadAndValidate(Load("/nonexistent-so-defaults-and-env-only.yaml"))
	if err == nil || !strings.Contains(err.Error(), "unknown_fields") {
		t.Fatalf("Load() error = %v, want an unknown_fields enum error", err)
	}
}

func TestUnknownFieldsDenyIsAcceptedAndReachesFilterOptions(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
request_body:
  container_create:
    unknown_fields: deny
clients:
  profiles:
    - name: ci
      rules:
        - match: { method: POST, path: "/**" }
          action: allow
      request_body:
        container_create:
          unknown_fields: deny
    - name: loose
      rules:
        - match: { method: POST, path: "/**" }
          action: allow
`))
	if err := loadAndValidate(cfg, err); err != nil {
		t.Fatalf("unknown_fields: deny rejected: %v", err)
	}
	global := cfg.RequestBody.ToFilterOptions().ContainerCreate
	if !global.DenyUnknownFields || global.WarnUnknownFields {
		t.Fatalf("global deny = %+v, want DenyUnknownFields only", global)
	}
	if !cfg.Clients.Profiles[0].RequestBody.ToFilterOptions().ContainerCreate.DenyUnknownFields {
		t.Fatal("profile unknown_fields: deny dropped")
	}
	if cfg.Clients.Profiles[1].RequestBody.ToFilterOptions().ContainerCreate.DenyUnknownFields {
		t.Fatal("a profile that never sets unknown_fields must stay on allow")
	}
}

func TestUnknownFieldsDenyLoadsFromEnvironment(t *testing.T) {
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_UNKNOWN_FIELDS", "deny")
	cfg, err := Load("/nonexistent-so-defaults-and-env-only.yaml")
	if err := loadAndValidate(cfg, err); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.RequestBody.ToFilterOptions().ContainerCreate.DenyUnknownFields {
		t.Fatalf("env override not applied: unknown_fields = %q", cfg.RequestBody.ContainerCreate.UnknownFields)
	}
}
