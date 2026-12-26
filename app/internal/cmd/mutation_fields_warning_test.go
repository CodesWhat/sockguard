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

	tests := []struct {
		name     string
		mode     string
		rules    []config.RuleConfig
		profiles []config.ClientProfileConfig
		fallback string
		assigned string
		warns    bool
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
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{Rules: tc.rules}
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

	var out bytes.Buffer
	warnIfSetContainerFieldsSkipsLibpod(&config.Config{Rules: []config.RuleConfig{libpod}}, slog.New(slog.NewTextHandler(&out, nil)))
	if out.Len() != 0 {
		t.Fatalf("warned with no mutation rule: %s", out.String())
	}
}
