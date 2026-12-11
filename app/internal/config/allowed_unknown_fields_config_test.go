package config

import (
	"slices"
	"strings"
	"testing"
)

func TestAllowedUnknownFieldsValidation(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string // empty means the config must load and validate
	}{
		{"empty list", "request_body:\n  container_create:\n    allowed_unknown_fields: []\n", ""},
		{"valid container_create paths", "request_body:\n  container_create:\n    allowed_unknown_fields:\n      - HostConfig.NewFutureField\n      - HostConfig.Mounts[].BindOptions.Foo\n      - NetworkingConfig.EndpointsConfig.*.Foo\n", ""},
		{"valid libpod paths", "request_body:\n  libpod_container_create:\n    allowed_unknown_fields:\n      - mystery\n      - mounts[].future\n", ""},
		{"known field", "request_body:\n  container_create:\n    allowed_unknown_fields:\n      - HostConfig.Privileged\n", "request_body.container_create.allowed_unknown_fields[0] names a field that is already known; remove it"},
		{"known libpod field", "request_body:\n  libpod_container_create:\n    allowed_unknown_fields:\n      - privileged\n", "request_body.libpod_container_create.allowed_unknown_fields[0] names a field that is already known; remove it"},
		{"malformed path", "request_body:\n  container_create:\n    allowed_unknown_fields:\n      - HostConfig..Foo\n", "allowed_unknown_fields[0] has an empty path segment"},
		{"parent the walker does not walk", "request_body:\n  container_create:\n    allowed_unknown_fields:\n      - HostConfig.Nope.Foo\n", "not an object this build walks"},
		{"duplicate", "request_body:\n  container_create:\n    allowed_unknown_fields:\n      - HostConfig.Foo\n      - HostConfig.Foo\n", "allowed_unknown_fields[1] must be unique"},
		{"duplicate in another case", "request_body:\n  libpod_container_create:\n    allowed_unknown_fields:\n      - mystery\n      - MYSTERY\n", "allowed_unknown_fields[1] must be unique"},
		{"client profile", "clients:\n  profiles:\n    - name: ci\n      rules:\n        - match: { method: POST, path: \"/**\" }\n          action: allow\n      request_body:\n        container_create:\n          allowed_unknown_fields: [HostConfig.Privileged]\n", "container_create.allowed_unknown_fields[0] names a field that is already known"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := loadAndValidate(LoadBytes([]byte(tt.yaml)))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestAllowedUnknownFieldsThreadIntoFilterOptions(t *testing.T) {
	cfg, err := LoadBytes([]byte("request_body:\n  container_create:\n    allowed_unknown_fields: [HostConfig.Foo]\n  libpod_container_create:\n    allowed_unknown_fields: [mystery]\n"))
	if err != nil {
		t.Fatalf("LoadBytes() error = %v", err)
	}
	opts := cfg.RequestBody.ToFilterOptions()
	if !slices.Equal(opts.ContainerCreate.AllowedUnknownFields, []string{"HostConfig.Foo"}) {
		t.Fatalf("container create options = %v", opts.ContainerCreate.AllowedUnknownFields)
	}
	if !slices.Equal(opts.LibpodContainerCreate.AllowedUnknownFields, []string{"mystery"}) {
		t.Fatalf("libpod options = %v", opts.LibpodContainerCreate.AllowedUnknownFields)
	}
}

func TestAllowedUnknownFieldsLoadFromEnvironment(t *testing.T) {
	t.Setenv("SOCKGUARD_REQUEST_BODY_CONTAINER_CREATE_ALLOWED_UNKNOWN_FIELDS", "HostConfig.Foo,HostConfig.Bar")
	t.Setenv("SOCKGUARD_REQUEST_BODY_LIBPOD_CONTAINER_CREATE_ALLOWED_UNKNOWN_FIELDS", "mystery")
	cfg, err := Load("/nonexistent-so-defaults-and-env-only.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	opts := cfg.RequestBody.ToFilterOptions()
	if !slices.Equal(opts.ContainerCreate.AllowedUnknownFields, []string{"HostConfig.Foo", "HostConfig.Bar"}) ||
		!slices.Equal(opts.LibpodContainerCreate.AllowedUnknownFields, []string{"mystery"}) {
		t.Fatalf("env overrides not applied: %v / %v", opts.ContainerCreate.AllowedUnknownFields, opts.LibpodContainerCreate.AllowedUnknownFields)
	}
}
