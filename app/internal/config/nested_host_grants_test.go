package config

import (
	"strings"
	"testing"
)

func nestedGrantProfile(name string, mutate func(*RequestBodyConfig)) ClientProfileConfig {
	profile := ClientProfileConfig{
		Name:  name,
		Rules: []RuleConfig{{Match: MatchConfig{Method: "GET", Path: "/_ping"}, Action: "allow"}},
	}
	if mutate != nil {
		mutate(&profile.RequestBody)
	}
	return profile
}

func TestValidateNestedHostMountGrants(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*Config)
		wantErr   []string // substrings that must all appear; empty means valid
	}{
		{
			name: "nested within one list",
			configure: func(c *Config) {
				c.RequestBody.ContainerCreate.AllowedBindMounts = []string{"/srv/app", "/srv/app/data"}
			},
			wantErr: []string{
				`request_body.container_create.allowed_bind_mounts grants "/srv/app"`,
				`ancestor of "/srv/app/data" granted by request_body.container_create.allowed_bind_mounts`,
				"symlink",
				"grant sibling paths",
			},
		},
		{
			name: "nested across container_create and service",
			configure: func(c *Config) {
				c.RequestBody.ContainerCreate.AllowedBindMounts = []string{"/srv/app"}
				c.RequestBody.Service.AllowedBindMounts = []string{"/srv/app/data"}
			},
			wantErr: []string{
				`request_body.container_create.allowed_bind_mounts grants "/srv/app"`,
				`"/srv/app/data" granted by request_body.service.allowed_bind_mounts`,
			},
		},
		{
			name: "nested across libpod and plugin",
			configure: func(c *Config) {
				c.RequestBody.LibpodContainerCreate.AllowedBindMounts = []string{"/srv/app/data"}
				c.RequestBody.Plugin.AllowedBindMounts = []string{"/srv/app"}
			},
			wantErr: []string{
				`request_body.plugin.allowed_bind_mounts grants "/srv/app"`,
				`"/srv/app/data" granted by request_body.libpod_container_create.allowed_bind_mounts`,
			},
		},
		{
			name: "nested across global and profile",
			configure: func(c *Config) {
				c.RequestBody.ContainerCreate.AllowedBindMounts = []string{"/srv/app"}
				c.Clients.Profiles = []ClientProfileConfig{nestedGrantProfile("foo", func(rb *RequestBodyConfig) {
					rb.ContainerCreate.AllowedBindMounts = []string{"/srv/app/data"}
				})}
			},
			wantErr: []string{
				`request_body.container_create.allowed_bind_mounts grants "/srv/app"`,
				`"/srv/app/data" granted by clients.profiles[foo].request_body.container_create.allowed_bind_mounts`,
			},
		},
		{
			name: "nested across two profiles",
			configure: func(c *Config) {
				c.Clients.Profiles = []ClientProfileConfig{
					nestedGrantProfile("writer", func(rb *RequestBodyConfig) {
						rb.ContainerCreate.AllowedBindMounts = []string{"/srv/app"}
					}),
					nestedGrantProfile("reader", func(rb *RequestBodyConfig) {
						rb.Service.AllowedBindMounts = []string{"/srv/app/data"}
					}),
				}
			},
			wantErr: []string{
				`clients.profiles[writer].request_body.container_create.allowed_bind_mounts grants "/srv/app"`,
				`"/srv/app/data" granted by clients.profiles[reader].request_body.service.allowed_bind_mounts`,
			},
		},
		{
			name: "root grant with any other grant",
			configure: func(c *Config) {
				c.RequestBody.ContainerCreate.AllowedBindMounts = []string{"/"}
				c.RequestBody.Service.AllowedBindMounts = []string{"/srv/data"}
			},
			wantErr: []string{`grants "/", which is an ancestor of "/srv/data"`},
		},
		{
			name: "chain reports each descendant against its nearest ancestor",
			configure: func(c *Config) {
				c.RequestBody.ContainerCreate.AllowedBindMounts = []string{"/a", "/a/b", "/a/b/c"}
			},
			wantErr: []string{`grants "/a", which is an ancestor of "/a/b"`, `grants "/a/b", which is an ancestor of "/a/b/c"`},
		},
		{
			name: "component boundary is not nesting",
			configure: func(c *Config) {
				c.RequestBody.ContainerCreate.AllowedBindMounts = []string{"/srv/app"}
				c.RequestBody.Service.AllowedBindMounts = []string{"/srv/application", "/srv/app-data"}
			},
		},
		{
			name: "root grant alone",
			configure: func(c *Config) {
				c.RequestBody.ContainerCreate.AllowedBindMounts = []string{"/"}
			},
		},
		{
			name: "same path in several lists and profiles",
			configure: func(c *Config) {
				c.RequestBody.ContainerCreate.AllowedBindMounts = []string{"/srv/app", "/srv/app"}
				c.RequestBody.Service.AllowedBindMounts = []string{"/srv/app"}
				c.RequestBody.LibpodContainerCreate.AllowedBindMounts = []string{"/srv/app"}
				c.RequestBody.Plugin.AllowedBindMounts = []string{"/srv/app"}
				c.Clients.Profiles = []ClientProfileConfig{nestedGrantProfile("foo", func(rb *RequestBodyConfig) {
					rb.ContainerCreate.AllowedBindMounts = []string{"/srv/app"}
				})}
			},
		},
		{
			name: "sibling paths",
			configure: func(c *Config) {
				c.RequestBody.ContainerCreate.AllowedBindMounts = []string{"/srv/app", "/srv/data"}
				c.RequestBody.Service.AllowedBindMounts = []string{"/srv/app-2"}
			},
		},
		{
			name: "allowed_devices nesting is out of scope",
			configure: func(c *Config) {
				c.RequestBody.ContainerCreate.AllowedBindMounts = []string{"/dev/shm"}
				c.RequestBody.ContainerCreate.AllowedDevices = []string{"/dev", "/dev/kvm"}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Defaults()
			tt.configure(&cfg)
			err := Validate(&cfg)
			if len(tt.wantErr) == 0 {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatal("Validate() = nil, want a nested-grant error")
			}
			for _, want := range tt.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q missing %q", err.Error(), want)
				}
			}
		})
	}
}

func TestValidateNestedHostMountGrantsStructuralModeAlsoRefuses(t *testing.T) {
	cfg := Defaults()
	cfg.RequestBody.ContainerCreate.AllowedBindMounts = []string{"/srv/app", "/srv/app/data"}
	if err := ValidateStructural(&cfg); err == nil || !strings.Contains(err.Error(), "grant sibling paths") {
		t.Fatalf("ValidateStructural() = %v, want nested-grant error", err)
	}
}

func TestLoadedConfigWithNestedHostMountGrantsFailsValidation(t *testing.T) {
	cfg, err := LoadBytes([]byte(`
request_body:
  container_create:
    allowed_bind_mounts:
      - /srv/app
clients:
  profiles:
    - name: foo
      rules:
        - match: { method: GET, path: "/_ping" }
          action: allow
      request_body:
        service:
          allowed_bind_mounts:
            - /srv/app/data
`))
	if err != nil {
		t.Fatalf("LoadBytes() = %v", err)
	}
	err = Validate(cfg)
	if err == nil {
		t.Fatal("Validate() = nil, want nested-grant error")
	}
	for _, want := range []string{
		`request_body.container_create.allowed_bind_mounts grants "/srv/app"`,
		`clients.profiles[foo].request_body.service.allowed_bind_mounts`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err.Error(), want)
		}
	}
}
