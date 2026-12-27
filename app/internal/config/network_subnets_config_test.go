package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestAllowedSubnetsLoad(t *testing.T) {
	want := []string{"10.20.0.0/16", "fd00:20::/64"}
	for _, block := range []string{"network", "libpod_network"} {
		t.Run(block+"/yaml", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sockguard.yaml")
			yaml := "request_body:\n  " + block + ":\n    allowed_subnets: [10.20.0.0/16, \"fd00:20::/64\"]\n"
			if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg, err := Load(path)
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			checkAllowedSubnets(t, cfg, block, want)
		})
		t.Run(block+"/env", func(t *testing.T) {
			t.Setenv("SOCKGUARD_REQUEST_BODY_"+strings.ToUpper(block)+"_ALLOWED_SUBNETS", strings.Join(want, ","))
			cfg, err := Load("/nonexistent-so-defaults-and-env-only.yaml")
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			checkAllowedSubnets(t, cfg, block, want)
		})
	}
}

func checkAllowedSubnets(t *testing.T, cfg *Config, block string, want []string) {
	t.Helper()
	options := cfg.RequestBody.ToFilterOptions()
	network, libpod := options.Network.AllowedSubnets, options.LibpodNetwork.AllowedSubnets
	if block == "libpod_network" {
		network, libpod = libpod, network
	}
	if !slices.Equal(network, want) || len(libpod) != 0 {
		t.Fatalf("%s = %v, other = %v, want %v and empty", block, network, libpod, want)
	}
}

func TestAllowedSubnetsValidation(t *testing.T) {
	for _, block := range []string{"network", "libpod_network"} {
		for _, bad := range []string{"", "10.0.0.0", "10.0.0.1/24", "fd00::1/64", " 10.0.0.0/24", "10.0.0.0/33", "::ffff:10.0.0.0/120", "fd00::%eth0/64", "nope"} {
			t.Run(block+"/"+bad, func(t *testing.T) {
				cfg := Defaults()
				group := &cfg.RequestBody.Network
				if block == "libpod_network" {
					group = &cfg.RequestBody.LibpodNetwork
				}
				group.AllowedSubnets = []string{bad}
				err := Validate(&cfg)
				if err == nil || !strings.Contains(err.Error(), block+".allowed_subnets[0]") {
					t.Fatalf("Validate() error = %v, want a complaint about %s.allowed_subnets[0]", err, block)
				}
			})
		}
	}
	cfg := Defaults()
	cfg.RequestBody.Network.AllowedSubnets = []string{"10.0.0.0/24", "0.0.0.0/0", "fd00::/8"}
	if err := Validate(&cfg); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
}
