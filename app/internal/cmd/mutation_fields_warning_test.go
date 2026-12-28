package cmd

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

func TestSetContainerFieldsLibpodWarning(t *testing.T) {
	user := "1000"
	rule := func(id, mode string) config.MutationRuleConfig {
		return config.MutationRuleConfig{ID: id, Mode: mode, Surfaces: []string{"container_create"}, SetContainerFields: &config.ContainerFieldsMutationConfig{User: &user}}
	}
	libpod := allowRule(http.MethodPost, "/libpod/containers/create")
	compat := allowRule(http.MethodPost, "/containers/create")
	denyAll := config.RuleConfig{Action: "deny", Match: config.MatchConfig{Method: "*", Path: "/**"}}

	listeners := func(allowed ...[]string) []config.ListenerConfig {
		out := make([]config.ListenerConfig, len(allowed))
		for i, names := range allowed {
			out[i] = config.ListenerConfig{AllowedProfiles: names}
		}
		return out
	}
	ci := []config.ClientProfileConfig{{Name: "ci", Rules: []config.RuleConfig{libpod}}, {Name: "ro", Rules: []config.RuleConfig{denyAll}}}
	wildcard, onlyRO, onlyCI := []string{"*"}, []string{"ro"}, []string{"ci"}

	tests := []struct {
		listeners []config.ListenerConfig
		name      string
		mode      string
		rules     []config.RuleConfig
		profiles  []config.ClientProfileConfig
		fallback  string
		assigned  string
		warns     bool
	}{
		{name: "allowed", mode: "enforce", rules: []config.RuleConfig{libpod}, warns: true},
		{name: "default mode", rules: []config.RuleConfig{libpod}, warns: true},
		{name: "allowed by a glob", mode: "enforce", rules: []config.RuleConfig{allowRule("*", "/**")}, warns: true},
		{name: "hold rule", mode: "enforce", rules: []config.RuleConfig{{Action: config.RuleActionHold, Match: libpod.Match}}, warns: true},
		{name: "compat create only", mode: "enforce", rules: []config.RuleConfig{compat, denyAll}},
		{name: "denied first", mode: "enforce", rules: []config.RuleConfig{denyAll, libpod}},
		{name: "warn rule", mode: "warn", rules: []config.RuleConfig{libpod}},
		{name: "audit rule", mode: "audit", rules: []config.RuleConfig{libpod}},
		{name: "profile", mode: "enforce", rules: []config.RuleConfig{denyAll}, profiles: []config.ClientProfileConfig{{Name: "ci", Rules: []config.RuleConfig{libpod}}}, assigned: "ci", warns: true},
		{name: "unassigned profile", mode: "enforce", rules: []config.RuleConfig{denyAll}, profiles: []config.ClientProfileConfig{{Name: "ci", Rules: []config.RuleConfig{libpod}}}},
		{name: "warn profile", mode: "enforce", rules: []config.RuleConfig{denyAll}, profiles: []config.ClientProfileConfig{{Name: "ci", Mode: "warn", Rules: []config.RuleConfig{denyAll}}}, assigned: "ci", warns: true},
		{name: "audit default profile", mode: "enforce", rules: []config.RuleConfig{denyAll}, profiles: []config.ClientProfileConfig{{Name: "ci", Mode: "audit", Rules: []config.RuleConfig{denyAll}}}, fallback: "ci", warns: true},
		{name: "unassigned warn profile", mode: "enforce", rules: []config.RuleConfig{denyAll}, profiles: []config.ClientProfileConfig{{Name: "ci", Mode: "warn"}}},
		{name: "top level unreachable", mode: "enforce", rules: []config.RuleConfig{libpod}, profiles: []config.ClientProfileConfig{{Name: "ro", Rules: []config.RuleConfig{denyAll}}}, fallback: "ro"},
		{name: "profile no listener admits", mode: "enforce", rules: []config.RuleConfig{denyAll}, profiles: ci, assigned: "ci", listeners: listeners(onlyRO)},
		{name: "warn profile no listener admits", mode: "enforce", rules: []config.RuleConfig{denyAll}, profiles: []config.ClientProfileConfig{{Name: "ci", Mode: "warn"}}, assigned: "ci", listeners: listeners(onlyRO)},
		{name: "profile a second listener admits", mode: "enforce", rules: []config.RuleConfig{denyAll}, profiles: ci, assigned: "ci", listeners: listeners(onlyRO, onlyCI), warns: true},
		{name: "profile behind a wildcard listener", mode: "enforce", rules: []config.RuleConfig{denyAll}, profiles: ci, assigned: "ci", listeners: listeners(onlyRO, wildcard), warns: true},
		{name: "top level without an unprofiled listener", mode: "enforce", rules: []config.RuleConfig{libpod}, profiles: ci, listeners: listeners(onlyCI, onlyRO)},
		{name: "top level behind a wildcard listener", mode: "enforce", rules: []config.RuleConfig{libpod}, profiles: ci, listeners: listeners(onlyRO, wildcard), warns: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{Rules: tc.rules, Listeners: tc.listeners}
			cfg.Clients.Profiles = tc.profiles
			cfg.Clients.DefaultProfile = tc.fallback
			if tc.assigned != "" {
				cfg.Clients.SourceIPProfiles = []config.ClientSourceIPProfileAssignmentConfig{{Profile: tc.assigned, CIDRs: []string{"10.0.0.0/8"}}}
			}
			cfg.Mutations.Rules = []config.MutationRuleConfig{rule("agents", tc.mode)}
			var out bytes.Buffer
			warnIfSetContainerFieldsSkipsLibpod(cfg, slog.New(slog.NewTextHandler(&out, nil)))
			got := out.String()
			if !tc.warns {
				if got != "" {
					t.Fatalf("unexpected warning: %s", got)
				}
				return
			}
			if !strings.Contains(got, "level=WARN") || !strings.Contains(got, "mutation_rules=agents") {
				t.Fatalf("warning = %q", got)
			}
		})
	}

	covered := rule("agents", "enforce")
	covered.Surfaces = []string{"container_create", "libpod_container_create"}
	var quiet bytes.Buffer
	cfg := &config.Config{Rules: []config.RuleConfig{libpod}}
	cfg.Mutations.Rules = []config.MutationRuleConfig{covered}
	warnIfSetContainerFieldsSkipsLibpod(cfg, slog.New(slog.NewTextHandler(&quiet, nil)))
	if quiet.Len() != 0 {
		t.Fatalf("warned for a rule that covers libpod: %s", quiet.String())
	}

	// Only the settings no libpod enforce rule forces are named.
	network, parent := "agents", "/agents"
	compatOnly := rule("compat", "enforce")
	compatOnly.SetContainerFields = &config.ContainerFieldsMutationConfig{User: &user, NetworkMode: &network, SecurityOpt: []string{}}
	native := rule("native", "enforce")
	native.Surfaces = []string{"libpod_container_create"}
	for _, tc := range []struct {
		name   string
		mode   string
		native config.ContainerFieldsMutationConfig
		want   string
	}{
		{"all covered", "enforce", config.ContainerFieldsMutationConfig{User: &user, NetworkMode: &network, SecurityOpt: []string{"no-new-privileges"}}, ""},
		{"partly covered", "enforce", config.ContainerFieldsMutationConfig{User: &user, CgroupParent: &parent}, `fields="network_mode, security_opt"`},
		{"warn mode covers nothing", "warn", config.ContainerFieldsMutationConfig{User: &user}, `fields="network_mode, security_opt, user"`},
	} {
		native.Mode, native.SetContainerFields = tc.mode, &tc.native
		var got bytes.Buffer
		cfg := &config.Config{Rules: []config.RuleConfig{libpod}}
		cfg.Mutations.Rules = []config.MutationRuleConfig{compatOnly, native}
		warnIfSetContainerFieldsSkipsLibpod(cfg, slog.New(slog.NewTextHandler(&got, nil)))
		if tc.want == "" {
			if got.Len() != 0 {
				t.Fatalf("%s: unexpected warning: %s", tc.name, got.String())
			}
			continue
		}
		if !strings.Contains(got.String(), tc.want) || !strings.Contains(got.String(), "mutation_rules=compat") {
			t.Fatalf("%s: warning = %q", tc.name, got.String())
		}
	}

	var out bytes.Buffer
	warnIfSetContainerFieldsSkipsLibpod(&config.Config{Rules: []config.RuleConfig{libpod}}, slog.New(slog.NewTextHandler(&out, nil)))
	if out.Len() != 0 {
		t.Fatalf("warned with no mutation rule: %s", out.String())
	}
}
