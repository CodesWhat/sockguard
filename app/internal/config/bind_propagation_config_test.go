package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// bindPropagationSurfaces are the blocks that carry allowed_bind_propagation:
// how to read the list off a loaded config and off the filter options built
// from one.
var bindPropagationSurfaces = []struct {
	block   string
	envStem string
	config  func(*RequestBodyConfig) *[]string
	filter  func(*filter.PolicyConfig) []string
}{
	{
		"container_create", "CONTAINER_CREATE",
		func(c *RequestBodyConfig) *[]string { return &c.ContainerCreate.AllowedBindPropagation },
		func(p *filter.PolicyConfig) []string { return p.ContainerCreate.AllowedBindPropagation },
	},
	{
		"libpod_container_create", "LIBPOD_CONTAINER_CREATE",
		func(c *RequestBodyConfig) *[]string { return &c.LibpodContainerCreate.AllowedBindPropagation },
		func(p *filter.PolicyConfig) []string { return p.LibpodContainerCreate.AllowedBindPropagation },
	},
	{
		"service", "SERVICE",
		func(c *RequestBodyConfig) *[]string { return &c.Service.AllowedBindPropagation },
		func(p *filter.PolicyConfig) []string { return p.Service.AllowedBindPropagation },
	},
}

func writeBindPropagationConfig(t *testing.T, yaml string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	return cfg
}

func TestBindPropagationAllowlistDefaultOff(t *testing.T) {
	loaded, err := Load("/nonexistent-so-defaults-only.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	options := loaded.RequestBody.ToFilterOptions()
	for _, s := range bindPropagationSurfaces {
		if got := *s.config(&loaded.RequestBody); len(got) != 0 {
			t.Errorf("request_body.%s.allowed_bind_propagation = %v by default", s.block, got)
		}
		if got := s.filter(&options); len(got) != 0 {
			t.Errorf("filter options for %s carry allowed_bind_propagation %v by default", s.block, got)
		}
	}
}

// TestBindPropagationAllowlistMapsOneToOne sets each surface alone from YAML
// and from its environment variable, and checks that it reaches its own filter
// option and no other surface's.
func TestBindPropagationAllowlistMapsOneToOne(t *testing.T) {
	want := []string{"rprivate", "rslave"}
	for _, s := range bindPropagationSurfaces {
		sources := map[string]func(t *testing.T) *Config{
			"yaml": func(t *testing.T) *Config {
				return writeBindPropagationConfig(t, "request_body:\n  "+s.block+":\n    allowed_bind_propagation: [rprivate, rslave]\n")
			},
			"env": func(t *testing.T) *Config {
				t.Setenv("SOCKGUARD_REQUEST_BODY_"+s.envStem+"_ALLOWED_BIND_PROPAGATION", "rprivate,rslave")
				cfg, err := Load("/nonexistent-so-defaults-and-env-only.yaml")
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				return cfg
			},
		}
		for source, load := range sources {
			t.Run(s.block+"/"+source, func(t *testing.T) {
				cfg := load(t)
				if err := Validate(cfg); err != nil {
					t.Fatalf("Validate() error = %v", err)
				}
				options := cfg.RequestBody.ToFilterOptions()
				for _, other := range bindPropagationSurfaces {
					for name, got := range map[string][]string{
						"config": *other.config(&cfg.RequestBody),
						"filter": other.filter(&options),
					} {
						if other.block == s.block {
							if !slices.Equal(got, want) {
								t.Errorf("%s %s = %v, want %v", name, other.block, got, want)
							}
						} else if len(got) != 0 {
							t.Errorf("%s %s = %v, want empty", name, other.block, got)
						}
					}
				}
			})
		}
	}
}

// TestBindPropagationAllowlistPerProfile pins that a client profile carries
// its own list, independent of the global one in both directions.
func TestBindPropagationAllowlistPerProfile(t *testing.T) {
	cfg := writeBindPropagationConfig(t, `request_body:
  container_create:
    allowed_bind_propagation: [rprivate]
clients:
  profiles:
    - name: strict
      rules: [{match: {method: GET, path: /_ping}, action: allow}]
      request_body:
        container_create:
          allowed_bind_propagation: [rslave]
        service:
          allowed_bind_propagation: [rslave]
    - name: open
      rules: [{match: {method: GET, path: /_ping}, action: allow}]
      request_body: {}
`)
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if got := cfg.RequestBody.ToFilterOptions().ContainerCreate.AllowedBindPropagation; !slices.Equal(got, []string{"rprivate"}) {
		t.Fatalf("global container_create = %v, want [rprivate]", got)
	}
	profiles := map[string]filter.PolicyConfig{}
	for _, profile := range cfg.Clients.Profiles {
		profiles[profile.Name] = profile.RequestBody.ToFilterOptions()
	}
	if got := profiles["strict"].ContainerCreate.AllowedBindPropagation; !slices.Equal(got, []string{"rslave"}) {
		t.Errorf("strict container_create = %v, want [rslave]", got)
	}
	if got := profiles["strict"].Service.AllowedBindPropagation; !slices.Equal(got, []string{"rslave"}) {
		t.Errorf("strict service = %v, want [rslave]", got)
	}
	if got := profiles["open"].ContainerCreate.AllowedBindPropagation; len(got) != 0 {
		t.Errorf("open container_create = %v, want empty", got)
	}
}

func TestBindPropagationAllowlistValidation(t *testing.T) {
	for _, s := range bindPropagationSurfaces {
		for _, bad := range []string{"", "RSHARED", " rslave", "rslave ", "unbindable", "bind-propagation=rslave"} {
			t.Run(s.block+"/"+bad, func(t *testing.T) {
				cfg := Defaults()
				*s.config(&cfg.RequestBody) = []string{"rprivate", bad}
				err := Validate(&cfg)
				want := s.block + ".allowed_bind_propagation entry " + `"` + bad + `" is not a propagation mode; valid entries: private, rprivate, shared, rshared, slave, rslave`
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("Validate() error = %v, want it to contain %q", err, want)
				}
			})
		}
		t.Run(s.block+"/every mode", func(t *testing.T) {
			cfg := Defaults()
			*s.config(&cfg.RequestBody) = filter.BindPropagationModes()
			if err := Validate(&cfg); err != nil {
				t.Fatalf("Validate() error = %v", err)
			}
		})
	}
	t.Run("profile", func(t *testing.T) {
		cfg := Defaults()
		body := cfg.RequestBody
		body.ContainerCreate.AllowedBindPropagation = []string{"bogus"}
		cfg.Clients.Profiles = []ClientProfileConfig{{Name: "p", RequestBody: body}}
		err := Validate(&cfg)
		if err == nil || !strings.Contains(err.Error(), `container_create.allowed_bind_propagation entry "bogus"`) {
			t.Fatalf("Validate() error = %v, want a complaint about the profile's entry", err)
		}
	})
}
