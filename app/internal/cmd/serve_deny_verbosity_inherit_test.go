package cmd

import (
	"strings"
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

func TestProfileDenyVerbosityConfig(t *testing.T) {
	for _, tt := range []struct {
		value   string
		wantErr string
	}{
		{value: ""},
		{value: "minimal"},
		{value: "code"},
		{value: "verbose"},
		{value: "Code", wantErr: `clients.profiles[0].response.deny_verbosity must be minimal, code, or verbose, got "Code"`},
	} {
		cfg := config.Defaults()
		cfg.Clients.Profiles = []config.ClientProfileConfig{{
			Name:     "alpha",
			Response: config.ClientProfileResponseConfig{DenyVerbosity: tt.value},
			Rules:    []config.RuleConfig{{Match: config.MatchConfig{Method: "GET", Path: "/_ping"}, Action: "allow"}},
		}}
		cfg.Clients.DefaultProfile = "alpha"
		err := config.Validate(&cfg)
		if tt.wantErr == "" && err != nil {
			t.Errorf("%q: %v", tt.value, err)
		}
		if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
			t.Errorf("%q: err = %v, want %s", tt.value, err, tt.wantErr)
		}
	}

	loaded, err := config.LoadBytes([]byte("clients:\n  profiles:\n    - name: alpha\n      response:\n        deny_verbosity: code\n"))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if got := loaded.Clients.Profiles[0].Response.DenyVerbosity; got != "code" {
		t.Errorf("loaded deny_verbosity = %q, want code", got)
	}
}

// --deny-verbosity and its environment variable set the root value only.
func TestProfileDenyVerbosityBeatsRootOverride(t *testing.T) {
	cfg := config.Defaults()
	cfg.Response.DenyVerbosity = "verbose"
	for value, want := range map[string]string{"": "verbose", "minimal": "minimal", "code": "code"} {
		profile := config.ClientProfileConfig{Response: config.ClientProfileResponseConfig{DenyVerbosity: value}}
		if got := denyVerbosityFor(&cfg, profile); got != want {
			t.Errorf("profile %q: %q, want %q", value, got, want)
		}
	}
}
