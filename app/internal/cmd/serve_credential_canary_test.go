package cmd

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/admin"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// The canary test carries the stripping guarantee: a client credential, valid
// or not, is gone before any other layer runs, so it never reaches the daemon
// (on the plain proxy, hijack and BuildKit tunnel paths), the access, audit
// and application logs, OTLP exports, /metrics, or any response, including
// requests denied by layers ahead of the identity stage.

// canarySecret is valid hex (c, a, 1, b, e) so the credential parses, and
// distinctive enough that no log field or digest collides with it by chance.
var canarySecret = strings.Repeat("ca11ab1e", 8)

// canaryContainerID is the full-length container ID exec-target inspection insists on.
const canaryContainerID = "abababababababababababababababababababababababababababababababab"

const canaryMalformed = "CANARY-not-a-credential-7f3a9"

func canaryCredential() headercredential.Credential {
	return headercredential.Credential{ID: "canary", Secret: canarySecret}
}

// canaryNeedles are the byte strings that must appear nowhere. The id alone is
// public and is allowed in logs, so it is not a needle.
func canaryNeedles() []string {
	cred := canaryCredential()
	return []string{cred.Wire(), canarySecret, cred.DigestHex(), canaryMalformed, strings.ToUpper(canarySecret)}
}

type canaryBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (c *canaryBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.Write(p)
}

func (c *canaryBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.String()
}

// canaryUpstream is a raw fake daemon. It records every byte it receives, on
// every connection, and answers upgrade routes with a 101 before closing.
type canaryUpstream struct {
	canaryBuffer
	hitsMu sync.Mutex
	hits   map[string]int
}

func (u *canaryUpstream) hit(target string) {
	u.hitsMu.Lock()
	defer u.hitsMu.Unlock()
	u.hits[target]++
}

func (u *canaryUpstream) hitCount(target string) int {
	u.hitsMu.Lock()
	defer u.hitsMu.Unlock()
	return u.hits[target]
}

func startCanaryUpstream(t *testing.T, socketPath string) *canaryUpstream {
	t.Helper()
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	up := &canaryUpstream{hits: map[string]int{}}
	t.Cleanup(func() { _ = ln.Close(); _ = os.Remove(socketPath) })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				br := bufio.NewReader(io.TeeReader(conn, &up.canaryBuffer))
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, req.Body)
					path := req.URL.Path
					up.hit(req.Method + " " + path)
					upgrade := "tcp"
					switch {
					case strings.HasSuffix(path, "/session"), strings.HasSuffix(path, "/grpc"):
						upgrade = "h2c"
						fallthrough
					case strings.HasSuffix(path, "/attach"), strings.HasSuffix(path, "/start"):
						_, _ = fmt.Fprintf(conn, "HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", upgrade)
						return
					}
					body := "[]"
					switch {
					case strings.Contains(path, "/exec/") && strings.HasSuffix(path, "/json"):
						body = `{"ID":"def","ContainerID":"` + canaryContainerID + `","Running":false,"ProcessConfig":{"entrypoint":"sh","arguments":["-c","true"],"user":"app"}}`
					case strings.HasSuffix(path, "/json") && strings.Contains(path, "/containers/"):
						body = `{"Id":"` + canaryContainerID + `","Config":{"Labels":{}},"HostConfig":{}}`
					}
					_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
				}
			}()
		}
	}()
	return up
}

// canaryCarrierLines are the ways a client can present the credential header.
func canaryCarrierLines() map[string]string {
	wire := canaryCredential().Wire()
	return map[string]string{
		"valid":     headercredential.HeaderName + ": " + wire + "\r\n",
		"malformed": headercredential.HeaderName + ": " + canaryMalformed + "\r\n",
		"lowercase": "x-sockguard-credential: " + wire + "\r\n",
		"repeated":  headercredential.HeaderName + ": " + wire + "\r\n" + headercredential.HeaderName + ": " + canaryMalformed + "\r\n",
	}
}

type canaryRequest struct {
	name    string
	method  string
	target  string
	upgrade string // "", "tcp" or "h2c"
	extra   string
	// wantStatus and wantBody, when set, pin the response, so a request that is
	// meant to be refused ahead of the identity stage is shown to be refused
	// there and not answered by something else.
	wantStatus int
	wantBody   string
}

func (r canaryRequest) raw(carrier string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: sockguard.test\r\n", r.method, r.target)
	b.WriteString(carrier)
	if r.upgrade != "" {
		fmt.Fprintf(&b, "Connection: Upgrade\r\nUpgrade: %s\r\n", r.upgrade)
	} else {
		b.WriteString("Connection: close\r\n")
	}
	b.WriteString(r.extra)
	b.WriteString("Content-Length: 0\r\n\r\n")
	return b.String()
}

func canaryExchange(t *testing.T, addr, raw string) string {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatalf("write request: %v", err)
	}
	out, _ := io.ReadAll(conn)
	return string(out)
}

func assertCanaryAbsent(t *testing.T, sink, content string) {
	t.Helper()
	for _, needle := range canaryNeedles() {
		if strings.Contains(content, needle) {
			t.Errorf("%s contains the credential canary %q", sink, needle)
		}
	}
}

func newCanaryLogger(buf *canaryBuffer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// TestCanaryCaptureSeesTheHeaderWhenNothingStripsIt proves the fake daemon
// would record the canary, so an absent result in the other tests is a result.
func TestCanaryCaptureSeesTheHeaderWhenNothingStripsIt(t *testing.T) {
	socketPath := shortSocketPath(t, "canary-sanity")
	up := startCanaryUpstream(t, socketPath)
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	req := canaryRequest{method: http.MethodGet, target: "/containers/json"}.raw(canaryCarrierLines()["valid"])
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(conn)
	got := up.String()
	if !strings.Contains(got, canarySecret) || !strings.Contains(strings.ToLower(got), strings.ToLower(headercredential.HeaderName)) {
		t.Fatalf("capture missed an unstripped credential header: %q", got)
	}
}

func TestCredentialCanaryMainChain(t *testing.T) {
	modes := []struct {
		name     string
		tweak    func(*config.Config)
		requests []canaryRequest
		// reached are upstream requests that must have arrived, so the
		// absence of the canary is not a result of nothing being forwarded.
		reached []string
	}{
		{
			name: "plain proxy, hijack and opaque tunnels",
			tweak: func(cfg *config.Config) {
				//nolint:staticcheck // SA1019: exercising the deprecated acknowledgment
				cfg.InsecureAcceptOpaqueBuildkitTunnels = true
				cfg.RequestBody.Exec.AllowedCommands = [][]string{{"sh", "-c", "true"}}
			},
			requests: []canaryRequest{
				{name: "plain", method: http.MethodGet, target: "/v1.45/containers/json"},
				{name: "attach", method: http.MethodPost, target: "/v1.45/containers/abc/attach?stream=1", upgrade: "tcp"},
				{name: "exec start", method: http.MethodPost, target: "/v1.45/exec/def/start", upgrade: "tcp"},
				{name: "opaque session", method: http.MethodPost, target: "/v1.45/session", upgrade: "h2c", extra: "X-Docker-Expose-Session-Uuid: canary-session\r\n"},
				{name: "opaque grpc", method: http.MethodPost, target: "/v1.45/grpc", upgrade: "h2c"},
				{name: "denied by rule", method: http.MethodDelete, target: "/v1.45/containers/abc"},
				{name: "denied before identity", method: http.MethodGet, target: "*", wantStatus: http.StatusBadRequest, wantBody: requestTargetNotRootedDenyMessage},
				{name: "metrics", method: http.MethodGet, target: "/metrics"},
			},
			reached: []string{
				"GET /v1.45/containers/json",
				"POST /v1.45/containers/abc/attach",
				"POST /v1.45/exec/def/start",
				"POST /v1.45/session",
				"POST /v1.45/grpc",
			},
		},
		{
			name: "mediated buildkit tunnels",
			tweak: func(cfg *config.Config) {
				cfg.RequestBody.Buildkit.Control = config.BuildkitControlRequestBodyConfig{Solve: config.BuildkitSolveRequestBodyConfig{Allow: true}}
			},
			requests: []canaryRequest{
				{name: "mediated session", method: http.MethodPost, target: "/v1.45/session", upgrade: "h2c", extra: "X-Docker-Expose-Session-Uuid: canary-session\r\n"},
				{name: "mediated grpc", method: http.MethodPost, target: "/v1.45/grpc", upgrade: "h2c"},
			},
			reached: []string{"POST /v1.45/session", "POST /v1.45/grpc"},
		},
	}
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			socketPath := shortSocketPath(t, "canary-main")
			up := startCanaryUpstream(t, socketPath)
			collector, otlpGot := newOTLPTestCollector(t)

			cfg := config.Defaults()
			cfg.Upstream.Socket = socketPath
			cfg.Health.Enabled = false
			cfg.Log.AccessLog = true
			cfg.Log.Audit.Enabled = true
			cfg.Metrics.Enabled = true
			cfg.OTLP.Enabled = true
			cfg.OTLP.Endpoint = collector.URL + "/v1/traces"
			cfg.OTLP.FlushInterval = "10ms"
			cfg.OTLP.SampleRatio = 1
			cfg.Rules = []config.RuleConfig{
				{Match: config.MatchConfig{Method: http.MethodGet, Path: "/containers/json"}, Action: "allow"},
				{Match: config.MatchConfig{Method: http.MethodPost, Path: "/containers/*/attach"}, Action: "allow"},
				{Match: config.MatchConfig{Method: http.MethodPost, Path: "/exec/*/start"}, Action: "allow"},
				{Match: config.MatchConfig{Method: http.MethodPost, Path: "/session"}, Action: "allow"},
				{Match: config.MatchConfig{Method: http.MethodPost, Path: "/grpc"}, Action: "allow"},
				{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny", Reason: "canary deny"},
			}
			mode.tweak(&cfg)

			var appLog, auditOut canaryBuffer
			logger := newCanaryLogger(&appLog)
			auditLogger := logging.NewAuditLogger(&auditOut)
			rules, err := compileRuleConfigsForTest(cfg.Rules)
			if err != nil {
				t.Fatalf("compile rules: %v", err)
			}
			deps := newServeTestDeps()
			runtime, err := newServeRuntime(&cfg, logger, deps)
			if err != nil {
				t.Fatalf("newServeRuntime: %v", err)
			}
			handler, teardown, _ := buildServeHandlerChainWithRuntime(serveHandlerBuild{
				Cfg: &cfg, Logger: logger, AuditLogger: auditLogger, Rules: rules, Deps: deps, Runtime: runtime,
			})
			t.Cleanup(teardown)
			addr, _ := startProxyChainServer(t, handler)

			var responses strings.Builder
			for _, req := range mode.requests {
				for carrier, line := range canaryCarrierLines() {
					resp := canaryExchange(t, addr, req.raw(line))
					assertCanaryAbsent(t, fmt.Sprintf("response to %s (%s carrier)", req.name, carrier), resp)
					if req.wantStatus != 0 && !strings.HasPrefix(resp, fmt.Sprintf("HTTP/1.1 %d ", req.wantStatus)) {
						t.Errorf("%s (%s carrier): response = %q, want status %d", req.name, carrier, resp, req.wantStatus)
					}
					if req.wantBody != "" && !strings.Contains(resp, req.wantBody) {
						t.Errorf("%s (%s carrier): response = %q, want it to contain %q", req.name, carrier, resp, req.wantBody)
					}
					responses.WriteString(resp)
				}
			}

			for _, target := range mode.reached {
				if up.hitCount(target) == 0 {
					t.Errorf("upstream never received %q; the canary result for that path is vacuous (hits: %v)", target, up.hits)
				}
			}

			upstreamBytes := up.String()
			assertCanaryAbsent(t, "upstream bytes", upstreamBytes)
			if strings.Contains(strings.ToLower(upstreamBytes), strings.ToLower(headercredential.HeaderName)) {
				t.Errorf("upstream received the %s header name", headercredential.HeaderName)
			}

			// A fresh scrape of /metrics, with every request already counted.
			assertCanaryAbsent(t, "/metrics", canaryExchange(t, addr, canaryRequest{method: http.MethodGet, target: "/metrics"}.raw("")))

			closeAuditLoggerForTest(t, auditLogger)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := runtime.otlp.Close(ctx); err != nil {
				t.Fatalf("close exporter: %v", err)
			}
			assertCanaryAbsent(t, "application and access log", appLog.String())
			if mode.name == "plain proxy, hijack and opaque tunnels" && !strings.Contains(appLog.String()+auditOut.String(), reasonCodeRequestTargetNotRooted) {
				t.Errorf("no sink recorded the %s denial of the pre-identity request", reasonCodeRequestTargetNotRooted)
			}
			assertCanaryAbsent(t, "audit log", auditOut.String())
			assertCanaryAbsent(t, "OTLP export", otlpGot.all())
			if appLog.String() == "" || auditOut.String() == "" || otlpGot.all() == "" {
				t.Fatalf("a sink recorded nothing (app %d bytes, audit %d bytes, otlp %d bytes); the absence checks are vacuous",
					len(appLog.String()), len(auditOut.String()), len(otlpGot.all()))
			}
		})
	}
}

func TestCredentialCanaryAdminChain(t *testing.T) {
	collector, otlpGot := newOTLPTestCollector(t)
	cfg := config.Defaults()
	cfg.Upstream.Socket = shortSocketPath(t, "canary-admin")
	cfg.Log.AccessLog = true
	cfg.Log.Audit.Enabled = true
	cfg.Admin.Enabled = true
	cfg.Admin.Listen.Address = "127.0.0.1:0"
	cfg.Clients.AllowedCIDRs = []string{"127.0.0.0/8"}
	cfg.OTLP.Enabled = true
	cfg.OTLP.Endpoint = collector.URL + "/v1/traces"
	cfg.OTLP.FlushInterval = "10ms"
	cfg.OTLP.SampleRatio = 1

	var appLog, auditOut canaryBuffer
	logger := newCanaryLogger(&appLog)
	auditLogger := logging.NewAuditLogger(&auditOut)
	exporter, err := newOTLPExporter(cfg.OTLP)
	if err != nil {
		t.Fatalf("newOTLPExporter: %v", err)
	}
	versioner := admin.NewPolicyVersioner()
	versioner.Update(admin.PolicySnapshot{Rules: 1, Source: "startup"})
	handler := buildAdminHandlerChain(&cfg, logger, auditLogger, versioner, exporter)

	targets := []struct{ name, method, target, remote string }{
		{"unknown path", http.MethodGet, "/not-an-admin-path", "127.0.0.1:4000"},
		{"policy version", http.MethodGet, cfg.Admin.PolicyVersionPath, "127.0.0.1:4000"},
		{"denied by cidr", http.MethodGet, "/not-an-admin-path", "192.0.2.9:4000"},
	}
	for _, tc := range targets {
		for carrier, line := range canaryCarrierLines() {
			req := httptest.NewRequest(tc.method, tc.target, nil)
			req.RemoteAddr = tc.remote
			for _, hl := range strings.Split(strings.TrimSuffix(line, "\r\n"), "\r\n") {
				k, v, _ := strings.Cut(hl, ": ")
				req.Header.Add(k, v)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			assertCanaryAbsent(t, fmt.Sprintf("admin response to %s (%s carrier)", tc.name, carrier), rec.Header().Get("X-Request-Id")+rec.Body.String())
			for k, vs := range rec.Header() {
				assertCanaryAbsent(t, "admin response header "+k, strings.Join(vs, ","))
			}
			if req.Header.Get(headercredential.HeaderName) != "" {
				t.Errorf("%s (%s carrier): header left on the request", tc.name, carrier)
			}
		}
	}

	closeAuditLoggerForTest(t, auditLogger)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := exporter.Close(ctx); err != nil {
		t.Fatalf("close exporter: %v", err)
	}
	assertCanaryAbsent(t, "admin access log", appLog.String())
	assertCanaryAbsent(t, "admin audit log", auditOut.String())
	assertCanaryAbsent(t, "admin OTLP export", otlpGot.all())
	if appLog.String() == "" || auditOut.String() == "" || otlpGot.all() == "" {
		t.Fatalf("an admin sink recorded nothing (app %d, audit %d, otlp %d bytes); the absence checks are vacuous",
			len(appLog.String()), len(auditOut.String()), len(otlpGot.all()))
	}
}
