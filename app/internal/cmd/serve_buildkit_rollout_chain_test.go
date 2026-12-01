package cmd

import (
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// TestServeChainBuildkitOpaqueTunnelRollout sends both opaque tunnel routes
// through the production chain under a warn or audit profile whose rules
// allow neither. Rollout forwards a request its rules denied, but the
// unmediated tunnel is gated at its dispatch point on the global opt-in, so
// with no mediation policy and the opt-in off the daemon must see nothing.
func TestServeChainBuildkitOpaqueTunnelRollout(t *testing.T) {
	rules := []config.RuleConfig{
		{Match: config.MatchConfig{Method: http.MethodGet, Path: "/_ping"}, Action: "allow"},
	}
	for _, acknowledged := range []bool{false, true} {
		for _, mode := range []string{"warn", "audit"} {
			for _, path := range []string{"/v1.45/session", "/v1.45/grpc"} {
				name := mode + " " + path
				if acknowledged {
					name += " acknowledged"
				}
				t.Run(name, func(t *testing.T) {
					daemon := &keyRolloutChainDaemon{}
					addr := newEngineChainWithLogger(t, "bk-rollout", daemon, slog.New(slog.NewTextHandler(io.Discard, nil)), func(cfg *config.Config) {
						cfg.Log.AccessLog = true
						cfg.Rules = rules
						//nolint:staticcheck // SA1019: exercising the deprecated acknowledgment
						cfg.InsecureAcceptOpaqueBuildkitTunnels = acknowledged
						cfg.Clients.Profiles = []config.ClientProfileConfig{{Name: "rollout", Mode: mode, Rules: rules}}
						cfg.Clients.DefaultProfile = "rollout"
					})

					status, answer := sendNamespaceChainRequest(t, "http://"+addr+path, "stream")
					if acknowledged {
						if status != http.StatusCreated || len(daemon.received()) != 1 {
							t.Fatalf("acknowledged tunnel: status %d, daemon %q, want forwarded; body: %s", status, daemon.received(), answer)
						}
						return
					}
					if status != http.StatusForbidden || len(daemon.received()) != 0 {
						t.Fatalf("status %d, daemon %q, want 403 and nothing forwarded; body: %s", status, daemon.received(), answer)
					}
				})
			}
		}
	}
}
