package cmd

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/testhelp"
)

// TestServeChainMutationRolloutRuleDeniedWrite sends container and service
// creates the profile's rules deny (an explicit deny, and no matching rule)
// through the production chain. Warn and audit forward such a request, and an
// enforce-mode admission rewrite is mandatory in every rollout mode, so the
// daemon must receive the rewritten body and never the client's original.
func TestServeChainMutationRolloutRuleDeniedWrite(t *testing.T) {
	const injected = "com.example.team"
	denyRules := map[string][]config.RuleConfig{
		"explicit deny": {
			{Match: config.MatchConfig{Method: http.MethodPost, Path: "/containers/create"}, Action: "deny"},
			{Match: config.MatchConfig{Method: http.MethodPost, Path: "/services/create"}, Action: "deny"},
			{Match: config.MatchConfig{Method: http.MethodGet, Path: "/_ping"}, Action: "allow"},
		},
		"no matching rule": {
			{Match: config.MatchConfig{Method: http.MethodGet, Path: "/_ping"}, Action: "allow"},
		},
	}
	targets := []struct {
		name string
		path string
		body string
	}{
		{"container create", "/v1.45/containers/create", `{"Image":"alpine"}`},
		{"service create", "/v1.45/services/create", `{"Name":"web","TaskTemplate":{"ContainerSpec":{"Image":"alpine"}}}`},
	}
	for ruleName, rules := range denyRules {
		for _, target := range targets {
			for _, mode := range []string{"warn", "audit"} {
				t.Run(ruleName+"/"+target.name+"/"+mode, func(t *testing.T) {
					daemon := &keyRolloutChainDaemon{}
					collector := &testhelp.CollectingHandler{}
					logger := testhelp.NewTeeLogger(slog.NewTextHandler(io.Discard, nil), collector)
					addr := newEngineChainWithLogger(t, "mut-denied", daemon, logger, func(cfg *config.Config) {
						cfg.Log.AccessLog = true
						cfg.Rules = rules
						cfg.Mutations.Rules = []config.MutationRuleConfig{{
							ID:           "team-label",
							Mode:         "enforce",
							Surfaces:     []string{"container_create", "service_create"},
							InjectLabels: &config.InjectLabelsMutationConfig{Labels: map[string]string{injected: "platform"}},
						}}
						cfg.Clients.Profiles = []config.ClientProfileConfig{{Name: "rollout", Mode: mode, Rules: rules}}
						cfg.Clients.DefaultProfile = "rollout"
					})

					status, answer := sendNamespaceChainRequest(t, "http://"+addr+target.path, target.body)
					record := keyRolloutChainRecord(t, collector)
					if status != http.StatusCreated {
						t.Fatalf("status = %d, want %d; body: %s", status, http.StatusCreated, answer)
					}
					got := daemon.received()
					if len(got) != 1 || !strings.Contains(got[0], injected) {
						t.Fatalf("daemon received %q, want one body carrying the enforced label %q", got, injected)
					}
					if record.Message != "request_would_deny" || record.Attrs["rollout_mode"] != mode {
						t.Errorf("access log = %s with rollout_mode %v, want request_would_deny in %s", record.Message, record.Attrs["rollout_mode"], mode)
					}
				})
			}
		}
	}
}

// A rule-denied write whose enforce-mode rewrite cannot be applied is refused
// in every rollout mode: the unreadable body can't be rewritten, so forwarding
// it would send the client's bytes with the mandatory rewrite skipped.
func TestServeChainMutationRolloutRuleDeniedWriteFailedRewriteIsHard(t *testing.T) {
	const body = "{\"Image\":\"alpine\",\"Labels\":{\"İstanbul\":\"1\"}}"
	rules := []config.RuleConfig{
		{Match: config.MatchConfig{Method: http.MethodPost, Path: "/containers/create"}, Action: "deny"},
		{Match: config.MatchConfig{Method: http.MethodGet, Path: "/_ping"}, Action: "allow"},
	}
	for _, mode := range []string{"enforce", "warn", "audit"} {
		t.Run(mode, func(t *testing.T) {
			daemon := &keyRolloutChainDaemon{}
			addr := newEngineChainWithLogger(t, "mut-denied-fail", daemon, slog.New(slog.NewTextHandler(io.Discard, nil)), func(cfg *config.Config) {
				cfg.Log.AccessLog = true
				cfg.Rules = rules
				cfg.Mutations.Rules = []config.MutationRuleConfig{{
					ID:           "team-label",
					Mode:         "enforce",
					Surfaces:     []string{"container_create"},
					InjectLabels: &config.InjectLabelsMutationConfig{Labels: map[string]string{"com.example.team": "platform"}},
				}}
				cfg.Clients.Profiles = []config.ClientProfileConfig{{Name: "rollout", Mode: mode, Rules: rules}}
				cfg.Clients.DefaultProfile = "rollout"
			})
			status, answer := sendNamespaceChainRequest(t, "http://"+addr+"/v1.45/containers/create", body)
			if status < 400 || len(daemon.received()) != 0 {
				t.Fatalf("status %d, daemon %q, want a refusal with nothing forwarded; body: %s", status, daemon.received(), answer)
			}
		})
	}
}

// Warn-mode mutation rules are not mandatory, so a rule-denied write on a
// surface with only those is forwarded untouched under a rollout profile.
func TestServeChainMutationRolloutRuleDeniedWriteWarnRuleForwardsUntouched(t *testing.T) {
	const body = `{"Image":"alpine"}`
	rules := []config.RuleConfig{
		{Match: config.MatchConfig{Method: http.MethodPost, Path: "/containers/create"}, Action: "deny"},
		{Match: config.MatchConfig{Method: http.MethodGet, Path: "/_ping"}, Action: "allow"},
	}
	daemon := &keyRolloutChainDaemon{}
	addr := newEngineChainWithLogger(t, "mut-denied-warn", daemon, slog.New(slog.NewTextHandler(io.Discard, nil)), func(cfg *config.Config) {
		cfg.Log.AccessLog = true
		cfg.Rules = rules
		cfg.Mutations.Rules = []config.MutationRuleConfig{{
			ID:           "team-label",
			Mode:         "warn",
			Surfaces:     []string{"container_create"},
			InjectLabels: &config.InjectLabelsMutationConfig{Labels: map[string]string{"com.example.team": "platform"}},
		}}
		cfg.Clients.Profiles = []config.ClientProfileConfig{{Name: "rollout", Mode: "warn", Rules: rules}}
		cfg.Clients.DefaultProfile = "rollout"
	})
	status, answer := sendNamespaceChainRequest(t, "http://"+addr+"/v1.45/containers/create", body)
	if status != http.StatusCreated {
		t.Fatalf("status = %d, want %d; body: %s", status, http.StatusCreated, answer)
	}
	if got := daemon.received(); len(got) != 1 || got[0] != body {
		t.Fatalf("daemon received %q, want the client's bytes %q", got, body)
	}
}
