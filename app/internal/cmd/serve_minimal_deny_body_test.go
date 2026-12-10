package cmd

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/testhelp"
	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
)

// adminChainDenyConfig is a dedicated-admin-listener config with the access log
// on, so buildAdminHandlerChain wraps the denial in the real stamp, ACL and
// access-log layers.
func adminChainDenyConfig(verbosity string) config.Config {
	cfg := config.Defaults()
	cfg.Admin.Enabled = true
	cfg.Admin.Listen.Address = "127.0.0.1:0"
	cfg.Log.AccessLog = true
	cfg.Response.DenyVerbosity = verbosity
	return cfg
}

// minimalDenySite is one denial site. serve builds the handler under the given
// deny_response_verbosity and returns the requests to fire at it in order; the
// last one is the denial under test.
type minimalDenySite struct {
	name  string
	serve func(t *testing.T, verbosity string, logger *slog.Logger) (http.Handler, []*http.Request)
}

func minimalDenySites() []minimalDenySite {
	chainConfig := func(t *testing.T, verbosity string) config.Config {
		cfg := config.Defaults()
		cfg.Upstream.Socket = shortSocketPath(t, "minimal-deny-upstream")
		_ = os.Remove(cfg.Upstream.Socket)
		startUnixHTTPUpstream(t, cfg.Upstream.Socket, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		cfg.Health.Enabled = false
		cfg.Log.AccessLog = true
		cfg.Response.DenyVerbosity = verbosity
		cfg.Rules = []config.RuleConfig{
			{Match: config.MatchConfig{Method: http.MethodGet, Path: "/version"}, Action: "allow"},
		}
		return cfg
	}
	// wrapped runs a single middleware under the same stamp and access log the
	// real chain puts around it.
	wrapped := func(cfg *config.Config, logger *slog.Logger, inner http.Handler) http.Handler {
		return withDenyBodyVerbosity(cfg)(logging.AccessLogMiddleware(logger)(inner))
	}

	return []minimalDenySite{
		{name: "filter default deny", serve: func(t *testing.T, v string, logger *slog.Logger) (http.Handler, []*http.Request) {
			cfg := chainConfig(t, v)
			rules, err := compileRuleConfigsForTest(cfg.Rules)
			if err != nil {
				t.Fatalf("compile rules: %v", err)
			}
			h := buildServeHandler(t, &cfg, logger, nil, rules, newServeTestDeps())
			return h, []*http.Request{httptest.NewRequest(http.MethodGet, "/containers/json", nil)}
		}},
		{name: "rate limit", serve: func(t *testing.T, v string, logger *slog.Logger) (http.Handler, []*http.Request) {
			cfg := chainConfig(t, v)
			cfg.Clients.Profiles = []config.ClientProfileConfig{{
				Name: "limited",
				Rules: []config.RuleConfig{
					{Match: config.MatchConfig{Method: http.MethodGet, Path: "/version"}, Action: "allow"},
				},
				Limits: config.LimitsConfig{Rate: &config.RateLimitConfig{TokensPerSecond: 0.001, Burst: 1}},
			}}
			cfg.Clients.SourceIPProfiles = []config.ClientSourceIPProfileAssignmentConfig{
				{Profile: "limited", CIDRs: []string{"192.0.2.0/24"}},
			}
			rules, err := compileRuleConfigsForTest(cfg.Rules)
			if err != nil {
				t.Fatalf("compile rules: %v", err)
			}
			h := buildServeHandler(t, &cfg, logger, nil, rules, newServeTestDeps())
			var reqs []*http.Request
			for range 2 {
				req := httptest.NewRequest(http.MethodGet, "/version", nil)
				req.RemoteAddr = "192.0.2.10:4000"
				reqs = append(reqs, req)
			}
			return h, reqs
		}},
		{name: "request target guard", serve: func(_ *testing.T, v string, logger *slog.Logger) (http.Handler, []*http.Request) {
			cfg := config.Defaults()
			cfg.Response.DenyVerbosity = v
			h := wrapped(&cfg, logger, withRequestTargetGuard()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))
			req := httptest.NewRequest(http.MethodOptions, "/", nil)
			req.URL.Path = "*"
			return h, []*http.Request{req}
		}},
		{name: "listener admission", serve: func(_ *testing.T, v string, logger *slog.Logger) (http.Handler, []*http.Request) {
			cfg := admissionTestConfig()
			cfg.Response.DenyVerbosity = v
			h := wrapped(&cfg, logger, profiledAdmissionHandler(&cfg, "ci", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})))
			req := httptest.NewRequest(http.MethodGet, "/_ping", nil)
			req = req.WithContext(inbound.WithIdentity(req.Context(), inbound.Identity{Name: "ops", Role: inbound.RoleMain, Network: inbound.NetworkUnix}))
			return h, []*http.Request{req}
		}},
		{name: "admin unknown path", serve: func(_ *testing.T, v string, logger *slog.Logger) (http.Handler, []*http.Request) {
			cfg := adminChainDenyConfig(v)
			h := buildAdminHandlerChain(&cfg, logger, nil, nil, nil)
			req := httptest.NewRequest(http.MethodGet, "/nowhere", nil)
			req.RemoteAddr = "127.0.0.1:1234"
			return h, []*http.Request{req}
		}},
		{name: "admin client ACL denial", serve: func(_ *testing.T, v string, logger *slog.Logger) (http.Handler, []*http.Request) {
			cfg := adminChainDenyConfig(v)
			cfg.Clients.AllowedCIDRs = []string{"10.0.0.0/8"}
			h := buildAdminHandlerChain(&cfg, logger, nil, nil, nil)
			req := httptest.NewRequest(http.MethodGet, "/nowhere", nil)
			req.RemoteAddr = "192.0.2.10:4000"
			return h, []*http.Request{req}
		}},
		{name: "buildkit tunnel refusal", serve: func(t *testing.T, v string, logger *slog.Logger) (http.Handler, []*http.Request) {
			cfg := config.Defaults()
			cfg.Upstream.Socket = shortSocketPath(t, "minimal-deny-buildkit")
			cfg.Response.DenyVerbosity = v
			resolver := upstream.NewSingleSocket(cfg.Upstream.Socket)
			h := wrapped(&cfg, logger, withBuildkitMediator(&cfg, resolver, newDiscardLogger(), "docker")(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })))
			return h, []*http.Request{httptest.NewRequest(http.MethodPost, "/session", nil)}
		}},
	}
}

// TestMinimalDenyVerbosityStripsReasonCodeFromEveryDenialBody covers the
// denial sites end to end. Under minimal no body carries reason_code; under
// verbose the body carries the code the access log records; the access log
// carries it in both modes.
func TestMinimalDenyVerbosityStripsReasonCodeFromEveryDenialBody(t *testing.T) {
	for _, site := range minimalDenySites() {
		for _, verbosity := range []string{"minimal", "verbose"} {
			t.Run(site.name+"/"+verbosity, func(t *testing.T) {
				collector := &testhelp.CollectingHandler{}
				logger := testhelp.NewTeeLogger(slog.NewTextHandler(io.Discard, nil), collector)
				handler, reqs := site.serve(t, verbosity, logger)

				var rec *httptest.ResponseRecorder
				for _, req := range reqs {
					rec = httptest.NewRecorder()
					handler.ServeHTTP(rec, req)
				}
				if rec.Code < 400 {
					t.Fatalf("status = %d, want a denial; body: %s", rec.Code, rec.Body.String())
				}

				var body map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatalf("decode body %q: %v", rec.Body.String(), err)
				}
				if body["message"] == nil {
					t.Fatalf("body lost its message field: %s", rec.Body.String())
				}

				denials := collector.FindMessage("request_denied")
				if len(denials) == 0 {
					t.Fatal("no request_denied access log record")
				}
				logged, _ := denials[len(denials)-1].Attrs["reason_code"].(string)
				if logged == "" {
					t.Fatalf("access log lost reason_code: %v", denials[len(denials)-1].Attrs)
				}

				got, has := body["reason_code"]
				if verbosity == "minimal" {
					if has {
						t.Fatalf("minimal body carries reason_code %v: %s", got, rec.Body.String())
					}
					return
				}
				if got != logged {
					t.Fatalf("verbose body reason_code = %v, want the logged %q: %s", got, logged, rec.Body.String())
				}
			})
		}
	}
}
