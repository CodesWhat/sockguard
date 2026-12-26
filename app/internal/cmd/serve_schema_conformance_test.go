package cmd

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/health"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
	"github.com/codeswhat/sockguard/v3/app/internal/schematest"
	"github.com/codeswhat/sockguard/v3/app/internal/testhelp"
)

var schemaLevels = []string{"minimal", "code", "verbose"}

func publishedSchema(t *testing.T, name string) map[string]any {
	t.Helper()
	schema, err := schematest.Load(filepath.Join("..", "..", "..", "website", "public", "schema", name+".schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

// checkBody fails unless rec has the status, a body holding want, and no
// schema problem.
func checkBody(t *testing.T, schema map[string]any, rec *httptest.ResponseRecorder, status int, want string) {
	t.Helper()
	body := rec.Body.String()
	if rec.Code != status || !strings.Contains(body, want) {
		t.Fatalf("got %d %s, want %d with %q", rec.Code, body, status, want)
	}
	for _, problem := range schematest.Check(schema, rec.Body.Bytes()) {
		t.Errorf("%s: %s", strings.TrimSpace(body), problem)
	}
}

func serveOnce(handler http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

// Every case of the verbosity matrix: filter rule, body inspection, resource
// limit, ownership, visibility, hidden-resource 404, rate limit, approval hold,
// BuildKit tunnel and credential 401.
func TestRefusalSchemaDenyDetailCases(t *testing.T) {
	schema := publishedSchema(t, "refusal")
	upstream := startDenyDetailUpstream(t)
	for _, level := range schemaLevels {
		for _, tc := range denyDetailCases() {
			t.Run(level+"/"+tc.name, func(t *testing.T) {
				cfg := denyDetailConfig(upstream, level, "", "", tc.tunnel)
				handler := denyDetailChain(t, &cfg)
				send := func() *httptest.ResponseRecorder {
					req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
					req.RemoteAddr = denyDetailAlphaAddr
					return serveOnce(handler, req)
				}
				for range tc.repeat {
					send()
				}
				checkBody(t, schema, send(), tc.status, `"message"`)
			})
		}
		t.Run(level+"/credential", func(t *testing.T) {
			cfg := denyDetailConfig(upstream, level, "", "", false)
			handler := denyDetailChain(t, &cfg)
			send := func() *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodGet, "/_ping", nil)
				req.RemoteAddr = denyDetailAlphaAddr
				req.Header.Set("X-Sockguard-Credential", "nope")
				return serveOnce(handler, req)
			}
			checkBody(t, schema, send(), http.StatusUnauthorized, "client credential rejected")
			// The same 429 once the source has spent its failure budget.
			rec := send()
			for i := 0; i < 1000 && rec.Code == http.StatusUnauthorized; i++ {
				rec = send()
			}
			checkBody(t, schema, rec, http.StatusTooManyRequests, `"message"`)
		})
	}
}

// Request target, admission, admin and unmediated tunnel refusals.
func TestRefusalSchemaDenialSites(t *testing.T) {
	schema := publishedSchema(t, "refusal")
	for _, level := range schemaLevels {
		for _, site := range minimalDenySites() {
			t.Run(level+"/"+site.name, func(t *testing.T) {
				logger := testhelp.NewTeeLogger(slog.NewTextHandler(io.Discard, nil), &testhelp.CollectingHandler{})
				handler, reqs := site.serve(t, level, logger)
				var rec *httptest.ResponseRecorder
				for _, req := range reqs {
					rec = serveOnce(handler, req)
				}
				if rec.Code < 400 {
					t.Fatalf("status = %d, want a refusal", rec.Code)
				}
				checkBody(t, schema, rec, rec.Code, `"message"`)
			})
		}
		t.Run(level+"/admin method", func(t *testing.T) {
			cfg := adminChainDenyConfig(level)
			handler := buildAdminHandlerChain(&cfg, newDiscardLogger(), nil, nil, nil)
			req := httptest.NewRequest(http.MethodGet, cfg.Admin.Path, nil)
			req.RemoteAddr = "127.0.0.1:1234"
			checkBody(t, schema, serveOnce(handler, req), http.StatusMethodNotAllowed, "method not allowed")
		})
	}
}

// openUpstream parks every request except ping until the test ends.
func openUpstream(t *testing.T) (socket string, entered <-chan struct{}) {
	t.Helper()
	socket = shortSocketPath(t, "schema-open")
	release := make(chan struct{})
	seen := make(chan struct{}, 8)
	startUnixHTTPUpstream(t, socket, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		seen <- struct{}{}
		<-release
	}))
	// Registered after the server's cleanup, so it runs first.
	t.Cleanup(func() { close(release) })
	return socket, seen
}

func TestRefusalSchemaCapacityThrottles(t *testing.T) {
	schema := publishedSchema(t, "refusal")
	one := int64(1)
	for _, tc := range []struct {
		name, path, reason string
		limits             config.LimitsConfig
		global             int64
	}{
		{name: "concurrency cap", path: "/version", reason: "concurrency_cap",
			limits: config.LimitsConfig{Concurrency: &config.ConcurrencyConfig{MaxInflight: 1}}},
		{name: "stream cap", path: "/events", reason: "stream_cap",
			limits: config.LimitsConfig{Concurrency: &config.ConcurrencyConfig{MaxInflight: 8, MaxStreams: &one}}},
		{name: "priority floor", path: "/version", reason: "priority_floor", global: 2},
	} {
		for _, level := range schemaLevels {
			t.Run(tc.name+"/"+level, func(t *testing.T) {
				socket, entered := openUpstream(t)
				cfg := config.Defaults()
				cfg.Upstream.Socket = socket
				cfg.Log.AccessLog = false
				cfg.Health.Enabled = false
				cfg.Response.DenyVerbosity = level
				allow := []config.RuleConfig{{Match: config.MatchConfig{Method: http.MethodGet, Path: tc.path}, Action: "allow"}}
				cfg.Rules = allow
				cfg.Clients.Profiles = []config.ClientProfileConfig{{Name: "capped", Rules: allow, Limits: tc.limits}}
				cfg.Clients.DefaultProfile = "capped"
				if tc.global > 0 {
					cfg.Clients.GlobalConcurrency = &config.GlobalConcurrencyConfig{MaxInflight: tc.global}
				}
				rules, err := compileRuleConfigsForTest(cfg.Rules)
				if err != nil {
					t.Fatalf("compile rules: %v", err)
				}
				handler := buildServeHandler(t, &cfg, newDiscardLogger(), nil, rules, newServeTestDeps())

				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() {
					defer close(done)
					serveOnce(handler, httptest.NewRequest(http.MethodGet, tc.path, nil).WithContext(ctx))
				}()
				t.Cleanup(func() { cancel(); <-done })
				select {
				case <-entered:
				case <-time.After(10 * time.Second):
					t.Fatal("the first request never reached the upstream")
				}
				checkBody(t, schema, serveOnce(handler, httptest.NewRequest(http.MethodGet, tc.path, nil)),
					http.StatusTooManyRequests, `"reason":"`+tc.reason+`"`)
			})
		}
	}
}

// Upstream unreachable through the reverse proxy and the hijack path, and the
// mediated BuildKit upgrade refusals.
func TestRefusalSchemaUpstreamAndUpgradeErrors(t *testing.T) {
	schema := publishedSchema(t, "refusal")
	for _, level := range schemaLevels {
		t.Run(level, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Upstream.Socket = shortSocketPath(t, "schema-gone")
			_ = os.Remove(cfg.Upstream.Socket)
			cfg.Log.AccessLog = false
			cfg.Health.Enabled = false
			cfg.Response.DenyVerbosity = level
			cfg.InsecureAllowReadExfiltration = true
			cfg.RequestBody.Buildkit.Control.AllowInfo = true
			cfg.Rules = []config.RuleConfig{{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "allow"}}
			rules, err := compileRuleConfigsForTest(cfg.Rules)
			if err != nil {
				t.Fatalf("compile rules: %v", err)
			}
			handler := buildServeHandler(t, &cfg, newDiscardLogger(), nil, rules, newServeTestDeps())

			checkBody(t, schema, serveOnce(handler, httptest.NewRequest(http.MethodGet, "/version", nil)),
				http.StatusBadGateway, "upstream Docker socket unreachable")

			attach := httptest.NewRequest(http.MethodPost, "/containers/abc/attach?stream=1&stdout=1", nil)
			attach.Header.Set("Connection", "Upgrade")
			attach.Header.Set("Upgrade", "tcp")
			rec := serveOnce(handler, attach)
			checkBody(t, schema, rec, http.StatusBadGateway, "upstream Docker socket unreachable")
			if strings.Contains(rec.Body.String(), "reason_code") {
				t.Errorf("hijack error carries reason_code, update the docs: %s", rec.Body.String())
			}

			checkBody(t, schema, serveOnce(handler, httptest.NewRequest(http.MethodPost, "/grpc", nil)),
				http.StatusBadRequest, "invalid BuildKit tunnel upgrade request")
			h2c := func(path string) *http.Request {
				req := httptest.NewRequest(http.MethodPost, path, nil)
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", "h2c")
				return req
			}
			checkBody(t, schema, serveOnce(handler, h2c("/session")),
				http.StatusBadRequest, "invalid BuildKit session identifier")
			checkBody(t, schema, serveOnce(handler, h2c("/grpc")),
				http.StatusBadGateway, "upstream BuildKit daemon unreachable")
		})
	}
}

func TestHealthSchemaConformance(t *testing.T) {
	schema := publishedSchema(t, "health")
	up := shortSocketPath(t, "schema-health")
	startUnixDockerStub(t, up)
	gone := shortSocketPath(t, "schema-health-gone")
	_ = os.Remove(gone)

	for _, tc := range []struct {
		name, socket, listener, upstream string
		status                           int
	}{
		{name: "healthy", socket: up, listener: health.ListenerStateServing, status: http.StatusOK},
		{name: "upstream unreachable", socket: gone, listener: health.ListenerStateServing, status: http.StatusServiceUnavailable},
		{name: "listener failed", socket: up, listener: health.ListenerStateFailed, status: http.StatusServiceUnavailable},
		{name: "no listeners", socket: up, status: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Upstream.Socket = tc.socket
			cfg.Log.AccessLog = false
			cfg.Health.Readiness.Enabled = true
			deps := newServeTestDeps()
			runtime, err := newServeRuntime(&cfg, newDiscardLogger(), deps)
			if err != nil {
				t.Fatalf("newServeRuntime: %v", err)
			}
			if tc.listener != "" {
				board := newListenerStatusBoard()
				board.register(inbound.Identity{Name: "default", Role: inbound.RoleMain, Network: inbound.NetworkUnix}, tc.listener)
				runtime.health.ListenersFunc = board.snapshot
				runtime.readiness.ListenersFunc = board.snapshot
			}
			handler, teardown, _ := buildServeHandlerChainWithRuntime(serveHandlerBuild{
				Cfg: &cfg, Logger: newDiscardLogger(), Deps: deps, Runtime: runtime,
			})
			t.Cleanup(teardown)

			for _, path := range []string{cfg.Health.Path, cfg.Health.Readiness.Path} {
				rec := serveOnce(handler, httptest.NewRequest(http.MethodGet, path, nil))
				checkBody(t, schema, rec, tc.status, `"listeners":[`)
				var body health.HealthResponse
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if (tc.listener != "") != (len(body.Listeners) == 1) {
					t.Errorf("%s listeners = %v", path, body.Listeners)
				}
			}
		})
	}
}

func TestPublishedSchemasRejectWrongBodies(t *testing.T) {
	const healthy = `"upstream":"connected","version":"1","uptime_seconds":1,"listeners":[]`
	for _, tc := range []struct {
		name, schema, body, want string
	}{
		{"missing required", "refusal", `{"reason_code":"x"}`, "message: required"},
		{"wrong type", "refusal", `{"message":"m","retry_after_seconds":"1"}`, "retry_after_seconds: got string"},
		{"unknown reason", "refusal", `{"message":"m","reason":"later"}`, "reason: value later"},
		{"unknown state", "refusal", `{"message":"m","approval":{"id":"a","state":"later"}}`, "approval.state: value later"},
		{"unknown field", "refusal", `{"message":"m","extra":1}`, "extra: unknown key"},
		{"health missing required", "health", `{` + healthy + `}`, "status: required"},
		{"health wrong type", "health", `{"status":"healthy","upstream":"connected","version":"1","uptime_seconds":"1","listeners":[]}`, "uptime_seconds: got string"},
		{"health unknown status", "health", `{"status":"meh",` + healthy + `}`, "status: value meh"},
		{"health unknown field", "health", `{"status":"healthy","extra":1,` + healthy + `}`, "extra: unknown key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(schematest.Check(publishedSchema(t, tc.schema), []byte(tc.body)), "\n")
			if !strings.Contains(got, tc.want) {
				t.Errorf("problems = %q, want %q", got, tc.want)
			}
		})
	}
}
