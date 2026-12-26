package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

const (
	denyDetailOwnerKey   = "com.sockguard.owner"
	denyDetailAlphaAddr  = "10.0.0.1:40000"
	denyDetailBetaAddr   = "10.0.0.2:40000"
	denyDetailNobodyAddr = "10.0.0.9:40000"

	denyDetailGeneric = "request denied by sockguard policy"
)

// denyDetailCase is one refusal from one layer of the chain.
type denyDetailCase struct {
	name   string
	method string
	path   string
	body   string
	header http.Header
	// tunnel builds the chain with the profiles in warn mode, so the BuildKit
	// dispatch point is what refuses.
	tunnel bool
	// repeat sends the request this many times before the asserted one.
	repeat int
	status int
	want   func(level string) string
}

func denyDetailPlain(message string) func(string) string {
	return func(string) string { return `{"message":"` + message + `"}` + "\n" }
}

// denyDetailCoded is a writer whose verbose body adds only reason_code.
func denyDetailCoded(message, code string) func(string) string {
	return func(level string) string {
		if level == "minimal" {
			return `{"message":"` + message + `"}` + "\n"
		}
		return `{"message":"` + message + `","reason_code":"` + code + `"}` + "\n"
	}
}

// denyDetailFilter is a filter denial body, whose verbose form also names the
// method, path and reason.
func denyDetailFilter(method, path, reason, code string) func(string) string {
	return func(level string) string {
		switch level {
		case "minimal":
			return `{"message":"` + denyDetailGeneric + `"}` + "\n"
		case "code":
			return `{"message":"` + denyDetailGeneric + `","reason_code":"` + code + `"}` + "\n"
		default:
			return `{"message":"` + denyDetailGeneric + `","method":"` + method + `","path":"` + path +
				`","reason":"` + reason + `","reason_code":"` + code + `"}` + "\n"
		}
	}
}

func denyDetailCases() []denyDetailCase {
	return []denyDetailCase{
		{
			name: "filter rule", method: http.MethodDelete, path: "/images/x", status: http.StatusForbidden,
			want: denyDetailFilter("DELETE", "/images/x", "not allowed here", "matched_deny_rule"),
		},
		{
			name: "body inspection", method: http.MethodPost, path: "/containers/create",
			body: `{"Image":"busybox","HostConfig":{"Privileged":true}}`, status: http.StatusForbidden,
			want: denyDetailFilter("POST", "/containers/create",
				"container create denied: privileged containers are not allowed", "request_body_policy_denied"),
		},
		{
			name: "resource limit", method: http.MethodPost, path: "/containers/mine/update", status: http.StatusBadRequest,
			// Ownership pins the request to the inspected ID.
			want: denyDetailFilter("POST", "/containers/"+strings.Repeat("a", 64)+"/update",
				"container update denied: a request body is required to verify resource requirements", "resource_limit_request_invalid"),
		},
		{
			name: "ownership", method: http.MethodGet, path: "/containers/theirs/json", status: http.StatusForbidden,
			want: denyDetailCoded("owner policy denied access to container", "owner_policy_denied_access"),
		},
		{
			name: "visibility", method: http.MethodGet, path: "/images/get?names=busybox", status: http.StatusForbidden,
			want: denyDetailCoded("Docker-compatible image export denied: selected platform effects cannot be fully authorized",
				"visibility_image_export_unscopeable"),
		},
		{
			name: "hidden resource", method: http.MethodGet, path: "/containers/hidden/json", status: http.StatusNotFound,
			want: denyDetailPlain("resource not found"),
		},
		{
			name: "rate limit", method: http.MethodGet, path: "/version", repeat: 30, status: http.StatusTooManyRequests,
			want: func(level string) string {
				if level == "minimal" {
					return `{"message":"sockguard: rate limit exceeded","reason":"rate_limit_exceeded","retry_after_seconds":N}` + "\n"
				}
				return `{"message":"sockguard: rate limit exceeded","reason":"rate_limit_exceeded","reason_code":"rate_limit_exceeded","retry_after_seconds":N}` + "\n"
			},
		},
		{
			name: "approval hold", method: http.MethodPost, path: "/containers/mine/restart", status: http.StatusForbidden,
			want: func(level string) string {
				code := `,"reason_code":"approval_pending"`
				if level == "minimal" {
					code = ""
				}
				return `{"message":"HOLD","reason":"approval_pending"` + code + `,"approval":{"id":"ID","state":"pending","expires":"T"}}` + "\n"
			},
		},
		{
			name: "buildkit", method: http.MethodPost, path: "/session", tunnel: true, status: http.StatusForbidden,
			want: denyDetailCoded(denyDetailGeneric, "buildkit_tunnel_unmediated"),
		},
	}
}

func startDenyDetailUpstream(t *testing.T) string {
	t.Helper()
	socket := shortSocketPath(t, "deny-detail")
	mux := http.NewServeMux()
	container := func(labels string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"Id":"`+strings.Repeat("a", 64)+`","Name":"/c","Config":{"Labels":{`+labels+`}}}`)
		}
	}
	mux.HandleFunc("/containers/mine/json", container(`"vis":"yes","`+denyDetailOwnerKey+`":"me"`))
	mux.HandleFunc("/containers/theirs/json", container(`"vis":"yes","`+denyDetailOwnerKey+`":"them"`))
	mux.HandleFunc("/containers/hidden/json", container(`"`+denyDetailOwnerKey+`":"me"`))
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	})
	serveOnUnixSocket(t, socket, mux)
	return socket
}

func denyDetailRuleConfigs() []config.RuleConfig {
	rule := func(method, path, action string) config.RuleConfig {
		return config.RuleConfig{Match: config.MatchConfig{Method: method, Path: path}, Action: action}
	}
	denied := rule(http.MethodDelete, "/images/**", "deny")
	denied.Reason = "not allowed here"
	return []config.RuleConfig{
		denied,
		rule(http.MethodPost, "/containers/*/restart", config.RuleActionHold),
		rule(http.MethodPost, "/containers/create", "allow"),
		rule(http.MethodPost, "/containers/*/update", "allow"),
		rule(http.MethodGet, "/**", "allow"),
		rule("*", "/**", "deny"),
	}
}

// denyDetailConfig is a two-profile config. An empty profile value leaves that
// profile inheriting root.
func denyDetailConfig(upstreamSocket, root, alpha, beta string, tunnel bool) config.Config {
	cfg := config.Defaults()
	cfg.Upstream.Socket = upstreamSocket
	cfg.Log.AccessLog = false
	cfg.Approvals.Enabled = true
	cfg.Approvals.Wait = "0s"
	// The broad GET allow would otherwise need narrowing to compile a profile.
	cfg.InsecureAllowReadExfiltration = true
	cfg.Response.DenyVerbosity = root
	cfg.Response.VisibleResourceLabels = []string{"vis=yes"}
	cfg.Ownership.Owner = "me"
	cfg.Ownership.LabelKey = denyDetailOwnerKey
	cfg.Rules = denyDetailRuleConfigs()
	cfg.RequestBody.ContainerUpdate.AllowResourceUpdates = true
	cfg.RequestBody.ContainerUpdate.RequireMemoryLimit = true

	profile := func(name, verbosity string) config.ClientProfileConfig {
		p := config.ClientProfileConfig{
			Name:        name,
			Rules:       denyDetailRuleConfigs(),
			RequestBody: cfg.RequestBody,
			Limits:      config.LimitsConfig{Rate: &config.RateLimitConfig{TokensPerSecond: 0.001, Burst: 20}},
		}
		p.Response.DenyVerbosity = verbosity
		if tunnel {
			p.Mode = "warn"
		}
		return p
	}
	cfg.Clients.Profiles = []config.ClientProfileConfig{profile("alpha", alpha), profile("beta", beta)}
	cfg.Clients.SourceIPProfiles = []config.ClientSourceIPProfileAssignmentConfig{
		{Profile: "alpha", CIDRs: []string{"10.0.0.1/32"}},
		{Profile: "beta", CIDRs: []string{"10.0.0.2/32"}},
	}
	cfg.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{{
		Profile:     "alpha",
		Credentials: []config.ClientHeaderCredentialConfig{{ID: "ci", SHA256: strings.Repeat("a", 64)}},
	}}
	return cfg
}

func denyDetailChain(t *testing.T, cfg *config.Config) http.Handler {
	t.Helper()
	rules, err := compileConfiguredRules(cfg.Rules)
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	deps := newServeTestDeps()
	runtime, err := newServeRuntime(cfg, newDiscardLogger(), deps)
	if err != nil {
		t.Fatalf("newServeRuntime: %v", err)
	}
	t.Cleanup(runtime.closeApprovals)
	handler, teardown, _ := buildServeHandlerChainWithRuntime(serveHandlerBuild{
		Cfg: cfg, Logger: newDiscardLogger(), Rules: rules, Deps: deps, Runtime: runtime,
	})
	t.Cleanup(teardown)
	return handler
}

var denyDetailVolatile = []struct {
	pattern *regexp.Regexp
	with    string
}{
	{regexp.MustCompile(`"retry_after_seconds":\d+`), `"retry_after_seconds":N`},
	{regexp.MustCompile(`"message":"sockguard: [^"]*held[^"]*"`), `"message":"HOLD"`},
	{regexp.MustCompile(`"id":"[^"]*"`), `"id":"ID"`},
	{regexp.MustCompile(`"expires":"[^"]*"`), `"expires":"T"`},
}

func denyDetailSend(handler http.Handler, addr string, tc denyDetailCase) (int, string) {
	req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
	req.RemoteAddr = addr
	for name, values := range tc.header {
		req.Header[name] = values
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	body := rec.Body.String()
	for _, v := range denyDetailVolatile {
		body = v.pattern.ReplaceAllString(body, v.with)
	}
	return rec.Code, body
}

func denyDetailEffective(root, profile string) string {
	if profile == "" {
		return root
	}
	return profile
}

func TestServeProfileDenyVerbosity(t *testing.T) {
	upstream := startDenyDetailUpstream(t)
	levels := []string{"minimal", "code", "verbose"}

	for _, root := range levels {
		for i, alpha := range append([]string{""}, levels...) {
			// beta always differs from alpha, so a value that bleeds from one
			// profile to the other changes a body.
			beta := []string{"verbose", "code", "", "minimal"}[i]
			t.Run("root="+root+"/alpha="+alpha+"/beta="+beta, func(t *testing.T) {
				for _, tc := range denyDetailCases() {
					t.Run(tc.name, func(t *testing.T) {
						cfg := denyDetailConfig(upstream, root, alpha, beta, tc.tunnel)
						handler := denyDetailChain(t, &cfg)
						for _, client := range []struct{ addr, level string }{
							{denyDetailAlphaAddr, denyDetailEffective(root, alpha)},
							{denyDetailBetaAddr, denyDetailEffective(root, beta)},
							{denyDetailNobodyAddr, root},
						} {
							// A request with no profile has no rate limit and
							// is not in warn mode.
							if client.addr == denyDetailNobodyAddr && (tc.repeat > 0 || tc.tunnel) {
								continue
							}
							for range tc.repeat {
								denyDetailSend(handler, client.addr, tc)
							}
							status, body := denyDetailSend(handler, client.addr, tc)
							if want := tc.want(client.level); status != tc.status || body != want {
								t.Errorf("%s at %s:\n got %d %s want %d %s", client.addr, client.level, status, body, tc.status, want)
							}
						}
					})
				}

				t.Run("credential failure", func(t *testing.T) {
					cfg := denyDetailConfig(upstream, root, alpha, beta, false)
					handler := denyDetailChain(t, &cfg)
					status, body := denyDetailSend(handler, denyDetailAlphaAddr, denyDetailCase{
						method: http.MethodGet, path: "/_ping",
						header: http.Header{"X-Sockguard-Credential": {"nope"}},
					})
					if want := denyDetailPlain("client credential rejected")(root); status != http.StatusUnauthorized || body != want {
						t.Errorf("got %d %s want 401 %s", status, body, want)
					}
				})
			})
		}
	}
}

func TestServeProfileDenyVerbosityConcurrent(t *testing.T) {
	cfg := denyDetailConfig(startDenyDetailUpstream(t), "code", "verbose", "minimal", false)
	handler := denyDetailChain(t, &cfg)
	tc := denyDetailCases()[0]

	var wg sync.WaitGroup
	for i := range 90 {
		wg.Go(func() {
			addr, level := denyDetailAlphaAddr, "verbose"
			switch i % 3 {
			case 1:
				addr, level = denyDetailBetaAddr, "minimal"
			case 2:
				addr, level = denyDetailNobodyAddr, "code"
			}
			// The rate limit on the two profiles allows 20 requests each.
			status, body := denyDetailSend(handler, addr, tc)
			if status == http.StatusTooManyRequests {
				return
			}
			if want := tc.want(level); body != want {
				t.Errorf("%s: got %d %s want %s", addr, status, body, want)
			}
		})
	}
	wg.Wait()
}

func TestServeReloadChangesProfileDenyVerbosity(t *testing.T) {
	initial := denyDetailConfig(startDenyDetailUpstream(t), "minimal", "code", "", false)
	initial.Approvals.Enabled = false
	initial.Rules = initial.Rules[2:]
	for i := range initial.Clients.Profiles {
		initial.Clients.Profiles[i].Rules = initial.Rules
	}
	f := newReloadCoordinatorFixture(t, &initial)
	tc := denyDetailCase{method: http.MethodDelete, path: "/volumes/x"}
	want := denyDetailFilter("DELETE", "/volumes/x", "", "matched_deny_rule")

	for _, level := range []string{"code", "minimal", "code", ""} {
		next := initial
		next.Clients.Profiles = append([]config.ClientProfileConfig(nil), initial.Clients.Profiles...)
		next.Clients.Profiles[0].Response.DenyVerbosity = level
		f.loadCfg = &next
		f.coordinator.reload()

		_, body := denyDetailSend(f.swappable, denyDetailAlphaAddr, tc)
		if expect := want(denyDetailEffective("minimal", level)); body != expect {
			t.Errorf("after reload to %q: got %s want %s\n%s", level, body, expect, f.logBuf)
		}
	}
}
