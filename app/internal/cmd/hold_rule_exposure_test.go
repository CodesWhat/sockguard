package cmd

import (
	"reflect"
	"slices"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// A hold rule is something an operator can approve into a forward, so every
// static exposure check must read it exactly as it reads the same rule with
// the allow action. Otherwise a body-blind write, a read exfiltration route or
// the BuildKit tunnel would be reachable behind a hold with no acknowledgment.
func TestHoldRuleReadsAsAllowInStaticExposureChecks(t *testing.T) {
	tests := []struct {
		name string
		rule config.RuleConfig
		want string // an endpoint the audit must report
		run  func(cfg *config.Config, compiled []*filter.CompiledRule) []string
	}{
		{
			name: "body-blind write",
			rule: config.RuleConfig{Match: config.MatchConfig{Method: "POST", Path: "/exec/*/start"}},
			want: "POST /exec/",
			run: func(cfg *config.Config, compiled []*filter.CompiledRule) []string {
				return allowedBodySensitiveWriteEndpoints(cfg.RequestBody, cfg.Rules, compiled)
			},
		},
		{
			name: "read exfiltration",
			rule: config.RuleConfig{Match: config.MatchConfig{Method: "GET", Path: "/containers/*/archive"}},
			want: "GET /containers/",
			run: func(cfg *config.Config, compiled []*filter.CompiledRule) []string {
				return allowedSensitiveExfilEndpoints(cfg.Rules, compiled)
			},
		},
		{
			name: "buildkit tunnel",
			rule: config.RuleConfig{Match: config.MatchConfig{Method: "POST", Path: "/session"}},
			want: "POST /session",
			run: func(_ *config.Config, compiled []*filter.CompiledRule) []string {
				return allowedBuildkitTunnelEndpoints(compiled)
			},
		},
	}
	deny := config.RuleConfig{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			audit := func(action string) []string {
				rule := tt.rule
				rule.Action = action
				cfg := config.Defaults()
				cfg.Rules = []config.RuleConfig{rule, deny}
				compiled, err := compileConfiguredRules(cfg.Rules)
				if err != nil {
					t.Fatalf("compileConfiguredRules(%s): %v", action, err)
				}
				return tt.run(&cfg, compiled)
			}

			asAllow := audit("allow")
			asHold := audit(config.RuleActionHold)
			asDeny := audit("deny")

			if len(asAllow) == 0 {
				t.Fatal("the allow rule exposed nothing, so this case proves nothing")
			}
			found := false
			for _, e := range asHold {
				if len(e) >= len(tt.want) && e[:len(tt.want)] == tt.want {
					found = true
				}
			}
			if !found {
				t.Fatalf("hold audit = %v, want an entry starting %q", asHold, tt.want)
			}
			if !reflect.DeepEqual(asHold, asAllow) {
				t.Fatalf("hold audit = %v, allow audit = %v, want them equal", asHold, asAllow)
			}
			if len(asDeny) != 0 {
				t.Fatalf("deny audit = %v, want nothing", asDeny)
			}
		})
	}
}

func TestHoldProjectedRulesDoesNotMutateItsInputs(t *testing.T) {
	configured := []config.RuleConfig{{Match: config.MatchConfig{Method: "POST", Path: "/build"}, Action: config.RuleActionHold}}
	compiled, err := compileConfiguredRules(configured)
	if err != nil {
		t.Fatal(err)
	}
	gotConfigured, gotCompiled := holdProjectedRules(configured, compiled)
	if gotConfigured[0].Action != "allow" || gotCompiled[0].Action != filter.ActionAllow || gotCompiled[0].Hold {
		t.Fatalf("projection = %q / %q hold=%v, want allow", gotConfigured[0].Action, gotCompiled[0].Action, gotCompiled[0].Hold)
	}
	if configured[0].Action != config.RuleActionHold || compiled[0].Action != filter.ActionDeny || !compiled[0].Hold {
		t.Fatal("holdProjectedRules mutated its inputs")
	}
}

func TestCompileConfiguredRulesMarksHold(t *testing.T) {
	compiled, err := compileConfiguredRules([]config.RuleConfig{
		{Match: config.MatchConfig{Method: "POST", Path: "/containers/create"}, Action: config.RuleActionHold},
		{Match: config.MatchConfig{Method: "GET", Path: "/_ping"}, Action: "allow"},
		{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := []bool{compiled[0].Hold, compiled[1].Hold, compiled[2].Hold}
	if !slices.Equal(got, []bool{true, false, false}) {
		t.Fatalf("Hold flags = %v, want [true false false]", got)
	}
	if compiled[0].Action != filter.ActionDeny {
		t.Fatalf("hold rule action = %q, want deny", compiled[0].Action)
	}
}
