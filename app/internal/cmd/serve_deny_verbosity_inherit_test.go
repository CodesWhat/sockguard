package cmd

import (
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// A client profile's policy carries the root deny verbosity. Left unset it
// reads as minimal, so a verbose root never reached a profiled client's filter
// refusals.
func TestCompileClientProfilesInheritsDenyVerbosity(t *testing.T) {
	for _, root := range []string{"minimal", "verbose"} {
		cfg := config.Defaults()
		cfg.Response.DenyVerbosity = root
		cfg.Clients.Profiles = []config.ClientProfileConfig{{
			Name:  "alpha",
			Rules: []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/_ping"}, Action: "allow"}},
		}}
		profiles, err := compileClientProfiles(&cfg)
		if err != nil {
			t.Fatalf("compileClientProfiles: %v", err)
		}
		if got := profiles["alpha"].DenyResponseVerbosity; got != filter.DenyResponseVerbosity(root) {
			t.Errorf("root %q: profile verbosity = %q", root, got)
		}
	}
}
