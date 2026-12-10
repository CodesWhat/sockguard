package cmd

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
)

// TestBuildkitMediatorRefusesOpaqueTunnelUnderRequireInternalNetworks pins the
// tunnel behavior of require_internal_networks: the opaque-tunnel
// acknowledgment admits POST /session and POST /grpc with no inspection, so it
// can't hold a build to no network, and the tunnel is refused for a scope that
// sets the option from either block. A scope without it keeps the old
// behavior.
func TestBuildkitMediatorRefusesOpaqueTunnelUnderRequireInternalNetworks(t *testing.T) {
	for _, tt := range []struct {
		name  string
		apply func(*config.RequestBodyConfig)
	}{
		{"container_create option", func(b *config.RequestBodyConfig) { b.ContainerCreate.RequireInternalNetworks = true }},
		{"network option", func(b *config.RequestBodyConfig) { b.Network.RequireInternalNetworks = true }},
	} {
		t.Run("profile/"+tt.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Upstream.Socket = shortSocketPath(t, "buildkit-internal-profile")
			//nolint:staticcheck // SA1019: the acknowledgment is what the option has to override
			cfg.InsecureAcceptOpaqueBuildkitTunnels = true
			profile := config.ClientProfileConfig{Name: "sandboxed"}
			tt.apply(&profile.RequestBody)
			cfg.Clients.Profiles = []config.ClientProfileConfig{profile}
			cfg.Clients.SourceIPProfiles = []config.ClientSourceIPProfileAssignmentConfig{
				{Profile: "sandboxed", CIDRs: []string{"192.0.2.0/24"}},
			}
			resolver := upstream.NewSingleSocket(cfg.Upstream.Socket)
			var nextCalls atomic.Int32
			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				nextCalls.Add(1)
				w.WriteHeader(http.StatusNoContent)
			})
			handler := withClientACL(&cfg, resolver, newDiscardLogger())(
				withBuildkitMediator(&cfg, resolver, newDiscardLogger(), "docker")(next),
			)

			for _, path := range []string{"/grpc", "/session"} {
				assigned := httptest.NewRequest(http.MethodPost, path, nil)
				assigned.RemoteAddr = "192.0.2.10:4000"
				meta := &logging.RequestMeta{}
				assigned = assigned.WithContext(logging.WithMeta(assigned.Context(), meta))
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, assigned)
				if rec.Code != http.StatusForbidden {
					t.Fatalf("%s: assigned status = %d, want 403; body: %s", path, rec.Code, rec.Body.String())
				}
				if meta.Decision != logging.DecisionDeny || meta.ReasonCode != reasonCodeBuildkitTunnelUnmediated || meta.Reason != buildkitTunnelInternalReason {
					t.Fatalf("%s: meta = %+v, want deny with %s and the require_internal_networks reason", path, meta, reasonCodeBuildkitTunnelUnmediated)
				}
				if nextCalls.Load() != 0 {
					t.Fatalf("%s: inner handler ran for a refused tunnel", path)
				}

				unassigned := httptest.NewRequest(http.MethodPost, path, nil)
				unassigned.RemoteAddr = "198.51.100.10:4000"
				unassignedRec := httptest.NewRecorder()
				handler.ServeHTTP(unassignedRec, unassigned)
				if unassignedRec.Code != http.StatusNoContent {
					t.Fatalf("%s: unassigned status = %d, want the acknowledged fallthrough; body: %s", path, unassignedRec.Code, unassignedRec.Body.String())
				}
				nextCalls.Store(0)
			}
		})

		t.Run("top level/"+tt.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Upstream.Socket = shortSocketPath(t, "buildkit-internal-top")
			//nolint:staticcheck // SA1019: the acknowledgment is what the option has to override
			cfg.InsecureAcceptOpaqueBuildkitTunnels = true
			tt.apply(&cfg.RequestBody)
			resolver := upstream.NewSingleSocket(cfg.Upstream.Socket)
			var nextCalls atomic.Int32
			handler := withBuildkitMediator(&cfg, resolver, newDiscardLogger(), "docker")(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { nextCalls.Add(1) }))

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/session", nil))
			if rec.Code != http.StatusForbidden || nextCalls.Load() != 0 {
				t.Fatalf("status = %d, next calls = %d, want a 403 and no fallthrough; body: %s", rec.Code, nextCalls.Load(), rec.Body.String())
			}
		})
	}
}
