package config

import (
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// requireInternalSurfaces are the two blocks that carry require_internal_networks.
var requireInternalSurfaces = []struct {
	block   string
	envStem string
	config  func(*RequestBodyConfig) bool
	filter  func(*filter.PolicyConfig) bool
}{
	{
		"container_create", "CONTAINER_CREATE",
		func(c *RequestBodyConfig) bool { return c.ContainerCreate.RequireInternalNetworks },
		func(p *filter.PolicyConfig) bool { return p.ContainerCreate.NetworkExposure.RequireInternalNetworks },
	},
	{
		"network", "NETWORK",
		func(c *RequestBodyConfig) bool { return c.Network.RequireInternalNetworks },
		func(p *filter.PolicyConfig) bool { return p.Network.RequireInternalNetworks },
	},
}

func TestRequireInternalNetworksDefaultOff(t *testing.T) {
	loaded, err := Load("/nonexistent-so-defaults-only.yaml")
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	options := loaded.RequestBody.ToFilterOptions()
	for _, s := range requireInternalSurfaces {
		if s.config(&loaded.RequestBody) {
			t.Errorf("request_body.%s.require_internal_networks is on by default", s.block)
		}
		if s.filter(&options) {
			t.Errorf("filter options for %s require internal networks by default", s.block)
		}
	}
}

// TestRequireInternalNetworksMapsOneToOne sets each surface alone from YAML and
// from its environment variable and checks it reaches its own filter option
// and no other surface's.
func TestRequireInternalNetworksMapsOneToOne(t *testing.T) {
	for _, s := range requireInternalSurfaces {
		sources := map[string]func(t *testing.T) *Config{
			"yaml": func(t *testing.T) *Config {
				return writeBindPropagationConfig(t, "request_body:\n  "+s.block+":\n    require_internal_networks: true\n")
			},
			"env": func(t *testing.T) *Config {
				t.Setenv("SOCKGUARD_REQUEST_BODY_"+s.envStem+"_REQUIRE_INTERNAL_NETWORKS", "true")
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
				for _, other := range requireInternalSurfaces {
					want := other.block == s.block
					if got := other.config(&cfg.RequestBody); got != want {
						t.Errorf("config %s = %v, want %v", other.block, got, want)
					}
					if got := other.filter(&options); got != want {
						t.Errorf("filter %s = %v, want %v", other.block, got, want)
					}
				}
			})
		}
	}
}

// TestRequireInternalNetworksPerProfile pins that a client profile carries its
// own setting, independent of the global one in both directions.
func TestRequireInternalNetworksPerProfile(t *testing.T) {
	cfg := writeBindPropagationConfig(t, `clients:
  profiles:
    - name: agent
      rules: [{match: {method: GET, path: /_ping}, action: allow}]
      request_body:
        container_create:
          require_internal_networks: true
        network:
          require_internal_networks: true
    - name: open
      rules: [{match: {method: GET, path: /_ping}, action: allow}]
      request_body: {}
`)
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if got := cfg.RequestBody.ToFilterOptions(); got.ContainerCreate.NetworkExposure.RequireInternalNetworks || got.Network.RequireInternalNetworks {
		t.Fatalf("global request_body requires internal networks: %+v", got)
	}
	profiles := map[string]filter.PolicyConfig{}
	for _, profile := range cfg.Clients.Profiles {
		profiles[profile.Name] = profile.RequestBody.ToFilterOptions()
	}
	agent := profiles["agent"]
	if !agent.ContainerCreate.NetworkExposure.RequireInternalNetworks || !agent.Network.RequireInternalNetworks {
		t.Errorf("agent profile = %+v, want both set", agent)
	}
	open := profiles["open"]
	if open.ContainerCreate.NetworkExposure.RequireInternalNetworks || open.Network.RequireInternalNetworks {
		t.Errorf("open profile = %+v, want neither set", open)
	}
}

// TestRequireInternalNetworksRefusedOnLibpodNetwork pins that the shared
// network block type doesn't quietly accept a setting that does nothing there.
func TestRequireInternalNetworksRefusedOnLibpodNetwork(t *testing.T) {
	t.Run("global", func(t *testing.T) {
		cfg := Defaults()
		cfg.RequestBody.LibpodNetwork.RequireInternalNetworks = true
		err := Validate(&cfg)
		if err == nil || !strings.Contains(err.Error(), "libpod_network.require_internal_networks is not supported") {
			t.Fatalf("Validate() error = %v, want a libpod_network.require_internal_networks complaint", err)
		}
	})
	t.Run("profile", func(t *testing.T) {
		cfg := Defaults()
		cfg.Clients.Profiles = []ClientProfileConfig{{Name: "p"}}
		cfg.Clients.Profiles[0].RequestBody.LibpodNetwork.RequireInternalNetworks = true
		err := Validate(&cfg)
		if err == nil || !strings.Contains(err.Error(), "libpod_network.require_internal_networks is not supported") {
			t.Fatalf("Validate() error = %v, want a libpod_network.require_internal_networks complaint", err)
		}
	})
}
