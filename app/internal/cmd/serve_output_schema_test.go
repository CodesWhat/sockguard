package cmd

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/inbound"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/schematest"
)

// Lines written by the real middleware chain have to fit the published access
// log and audit event schemas.

func loadOutputSchema(t *testing.T, name string) map[string]any {
	t.Helper()
	schema, err := schematest.Load(filepath.Join("..", "..", "..", "website", "public", "schema", name))
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

type outputSinks struct {
	access, audit canaryBuffer
	logger        *slog.Logger
	auditLogger   *logging.AuditLogger
}

func newOutputSinks() *outputSinks {
	s := &outputSinks{}
	s.logger = slog.New(slog.NewJSONHandler(&s.access, nil))
	s.auditLogger = logging.NewAuditLogger(&s.audit)
	return s
}

// lines decodes the access log lines and audit events written so far, checking
// each against its schema. It closes the audit logger to drain it.
func (s *outputSinks) lines(t *testing.T) (access, audit []map[string]any) {
	t.Helper()
	closeAuditLoggerForTest(t, s.auditLogger)
	decode := func(schema map[string]any, content string, wanted func(map[string]any) bool) []map[string]any {
		var out []map[string]any
		for line := range strings.SplitSeq(strings.TrimSpace(content), "\n") {
			if line == "" {
				continue
			}
			var value map[string]any
			if err := json.Unmarshal([]byte(line), &value); err != nil {
				t.Fatalf("line %q: %v", line, err)
			}
			if !wanted(value) {
				continue
			}
			if problems := schematest.Check(schema, []byte(line)); len(problems) > 0 {
				t.Errorf("%s\n%v", line, problems)
			}
			out = append(out, value)
		}
		return out
	}
	access = decode(loadOutputSchema(t, "access-log.schema.json"), s.access.String(), func(v map[string]any) bool {
		return v["msg"] == "request" || v["msg"] == "request_denied" || v["msg"] == "request_would_deny"
	})
	audit = decode(loadOutputSchema(t, "audit-event.schema.json"), s.audit.String(), func(map[string]any) bool { return true })
	return access, audit
}

// outputDaemon answers the routes the cases below reach, including an upgrade
// and a response that stops short of its Content-Length.
func outputDaemon(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/attach"):
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
	case strings.HasSuffix(r.URL.Path, "/archive"):
		w.Header().Set("Content-Length", "100")
		_, _ = io.WriteString(w, "short")
	case strings.HasSuffix(r.URL.Path, "/containers/json"):
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `[]`)
	default:
		// The owner check inspects a resource before letting a request at it.
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"Id":"`+strings.Repeat("a", 64)+`","Config":{"Labels":{"com.example.owner":"ci"}}}`)
	}
}

const outputConfig = `
log: { audit: { enabled: true } }
health: { enabled: true }
insecure_allow_read_exfiltration: true
ownership: { owner: ci, label_key: com.example.owner }
request_body:
  container_create:
    allowed_log_drivers: [json-file]
  container_update:
    allow_resource_updates: true
    require_memory_limit: true
mutations:
  rules:
    - id: forced-user
      surfaces: [container_create]
      set_container_fields: { user: "1000:1000" }
    - id: forced-cgroup
      mode: warn
      surfaces: [container_create]
      set_container_fields: { cgroup_parent: /agents }
rules:
  - match: { method: GET, path: /containers/json }
    action: allow
  - match: { method: GET, path: "/containers/*/archive" }
    action: allow
  - match: { method: POST, path: "/containers/*/attach" }
    action: allow
  - match: { method: POST, path: /containers/create }
    action: allow
  - match: { method: POST, path: "/containers/*/update" }
    action: allow
`

func TestOutputLinesFitSchemas(t *testing.T) {
	cred := newHeaderCredential(t, "tenant-a")
	sinks := newOutputSinks()

	// chain builds the whole serve chain from YAML in front of the fake daemon.
	chain := func(yaml string, edit func(*config.Config)) http.Handler {
		t.Helper()
		cfg, err := config.LoadBytes([]byte(yaml))
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		cfg.Upstream.Socket = shortSocketPath(t, "output-schema")
		startUnixHTTPUpstream(t, cfg.Upstream.Socket, http.HandlerFunc(outputDaemon))
		cfg.Log.AccessLog = true
		cfg.Log.Audit.Enabled = true
		if edit != nil {
			edit(cfg)
		}
		rules, err := compileRuleConfigsForTest(cfg.Rules)
		if err != nil {
			t.Fatalf("compile rules: %v", err)
		}
		profiles, err := buildServeClientProfiles(cfg, nil)
		if err != nil {
			t.Fatalf("compile profiles: %v", err)
		}
		deps := newServeTestDeps()
		runtime, err := newServeRuntime(cfg, newDiscardLogger(), deps)
		if err != nil {
			t.Fatalf("newServeRuntime: %v", err)
		}
		handler, teardown, _ := buildServeHandlerChainWithRuntime(serveHandlerBuild{
			Cfg: cfg, Logger: sinks.logger, AuditLogger: sinks.auditLogger, Rules: rules,
			ClientProfiles: profiles, Deps: deps, Runtime: runtime,
		})
		t.Cleanup(teardown)
		return handler
	}
	do := func(h http.Handler, method, path, body string, edit func(*http.Request) *http.Request) {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if edit != nil {
			req = edit(req)
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	plain := chain(outputConfig, nil)
	do(plain, http.MethodGet, "/v1.45/containers/json", "", func(r *http.Request) *http.Request {
		r.Header.Set("X-Request-Id", "client-id")
		r.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
		ctx := inbound.WithPeerCredentials(r.Context(), inbound.PeerCredentials{UID: 501, GID: 20, PID: 99})
		return r.WithContext(inbound.WithIdentity(ctx, inbound.Identity{Name: "main", Role: inbound.RoleMain, Network: inbound.NetworkUnix}))
	})
	do(plain, http.MethodDelete, "/containers/abc", "", nil)
	do(plain, http.MethodGet, "/health", "", nil)
	do(plain, http.MethodPost, "/containers/create", `{"Image":"alpine"}`, nil)
	do(plain, http.MethodPost, "/containers/abc/update", `{"CpuShares":512}`, nil)

	// The hijacked and interrupted responses need a real server.
	srv := httptest.NewServer(plain)
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "POST /containers/abc/attach?stream=1&stdout=1 HTTP/1.1\r\nHost: docker\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	status, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.Contains(status, " 101 ") {
		t.Fatalf("attach = %q, %v\n%s", status, err, sinks.access.String())
	}
	// Closing the client ends the tunnel, and then the line is written.
	_ = conn.Close()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/containers/abc/archive?path=/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}

	// Refused by client admission, before any rule is evaluated.
	do(chain(outputConfig, func(cfg *config.Config) { cfg.Clients.AllowedCIDRs = []string{"10.0.0.0/8"} }),
		http.MethodGet, "/containers/json", "", nil)

	profiled := chain(outputConfig+`
clients:
  default_profile: watch
  profiles:
    - name: watch
      mode: warn
      rules:
        - match: { method: GET, path: /containers/json }
          action: allow
    - name: limited
      limits: { rate: { tokens_per_second: 0.001, burst: 1 } }
      rules:
        - match: { method: GET, path: /containers/json }
          action: allow
  source_ip_profiles:
    - { profile: limited, cidrs: [198.51.100.0/24] }
`, nil)
	do(profiled, http.MethodDelete, "/containers/abc", "", nil)
	for range 2 {
		do(profiled, http.MethodGet, "/containers/json", "", func(r *http.Request) *http.Request {
			r.RemoteAddr = "198.51.100.7:4000"
			return r
		})
	}

	certified := chain(outputConfig, func(cfg *config.Config) {
		cfg.Clients.Profiles = []config.ClientProfileConfig{{Name: "app-a", Rules: cfg.Rules}}
		cfg.Clients.HeaderCredentialProfiles = []config.ClientHeaderCredentialProfileConfig{headerCredentialAssignments("app-a", cred)}
	})
	do(certified, http.MethodGet, "/containers/json", "", func(r *http.Request) *http.Request {
		r.Header.Set("X-Sockguard-Credential", cred.Wire())
		leaf := &x509.Certificate{Raw: []byte("leaf")}
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		return r
	})

	// The archive and attach lines are written after the client has its answer.
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(sinks.access.String(), `"response_interrupted":true`) || !strings.Contains(sinks.access.String(), `"status":101`) {
		if time.Now().After(deadline) {
			t.Fatalf("no hijacked or interrupted line:\n%s", sinks.access.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	access, audit := sinks.lines(t)

	// Every case has to have happened, or the schema was never tried on it.
	has := func(lines []map[string]any, name string, want map[string]any) {
		t.Helper()
	next:
		for _, line := range lines {
			for k, v := range want {
				got, ok := line[k]
				if !ok || (v != nil && got != v) {
					continue next
				}
			}
			return
		}
		t.Errorf("%s: no line has %v", name, want)
	}
	has(access, "allow with peer and trace", map[string]any{"msg": "request", "decision": "allow", "rule": 0.0, "peer_pid": 99.0, "trace_parent_id": nil, "client_request_id": "client-id"})
	has(access, "no match", map[string]any{"msg": "request_denied", "rule": -1.0, "reason_code": "no_matching_allow_rule"})
	has(access, "health", map[string]any{"msg": "request", "decision": "", "rule": -1.0, "normalized_path": ""})
	has(access, "mutated", map[string]any{"mutation_changed": true, "mutation_rule_ids": "forced-user,forced-cgroup"})
	has(access, "resource policy", map[string]any{"resource_policy_result": "deny", "resource_policy_kind": "container", "resource_policy_violation": "memory"})
	has(access, "hijacked", map[string]any{"status": 101.0})
	has(access, "interrupted", map[string]any{"response_interrupted": true})
	has(access, "refused before rules", map[string]any{"msg": "request_denied", "rule": -1.0, "reason_code": "client_ip_not_allowed"})
	has(access, "would deny", map[string]any{"msg": "request_would_deny", "rollout_mode": "warn", "profile": "watch"})
	has(access, "throttled", map[string]any{"status": 429.0, "reason_code": "rate_limit_exceeded"})
	has(access, "credential", map[string]any{"client_credential_id": "tenant-a"})

	has(audit, "allow with peer", map[string]any{"decision": "allow", "actor_peer_pid": 99.0, "listener_name": "main"})
	has(audit, "no match", map[string]any{"matched_rule": -1.0, "decision": "deny"})
	has(audit, "refused before rules", map[string]any{"matched_rule": -1.0, "reason_code": "client_ip_not_allowed"})
	has(audit, "mutated", map[string]any{"mutation": nil})
	has(audit, "resource policy", map[string]any{"resource_policy": nil})
	has(audit, "hijacked", map[string]any{"status": 101.0})
	has(audit, "interrupted", map[string]any{"response_interrupted": true})
	has(audit, "would deny", map[string]any{"decision": "would_deny", "rollout_mode": "warn"})
	has(audit, "throttled", map[string]any{"status": 429.0})
	has(audit, "client certificate", map[string]any{"actor_client_cert_sha256": nil, "actor_credential_id": "tenant-a"})

	accessSchema := loadOutputSchema(t, "access-log.schema.json")
	auditSchema := loadOutputSchema(t, "audit-event.schema.json")
	for name, tc := range map[string]struct {
		schema map[string]any
		from   map[string]any
		edit   func(map[string]any)
	}{
		"access unknown key":      {accessSchema, access[0], func(v map[string]any) { v["other"] = true }},
		"access missing rule":     {accessSchema, access[0], func(v map[string]any) { delete(v, "rule") }},
		"access unknown decision": {accessSchema, access[0], func(v map[string]any) { v["decision"] = "hold" }},
		"access other message":    {accessSchema, access[0], func(v map[string]any) { v["msg"] = "listening" }},
		"audit unknown key":       {auditSchema, audit[0], func(v map[string]any) { v["other"] = true }},
		"audit missing status":    {auditSchema, audit[0], func(v map[string]any) { delete(v, "status") }},
		"audit unknown type":      {auditSchema, audit[0], func(v map[string]any) { v["event_type"] = "other" }},
		"approval without detail": {auditSchema, audit[0], func(v map[string]any) { v["event_type"] = "approval" }},
	} {
		bad := map[string]any{}
		for k, v := range tc.from {
			bad[k] = v
		}
		tc.edit(bad)
		body, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if len(schematest.Check(tc.schema, body)) == 0 {
			t.Errorf("%s: %s was accepted", name, body)
		}
	}
}

// Approval steps are their own events, with most request fields empty.
func TestApprovalOutputLinesFitSchemas(t *testing.T) {
	env := newApprovalsAdminEnv(t)
	sinks := newOutputSinks()
	env.cfg.Log.AccessLog = true
	env.auditLogger = sinks.auditLogger
	env.runtime.approvalAudit.bind(sinks.auditLogger, env.versioner)
	main, teardown, _ := buildServeHandlerChainWithRuntime(serveHandlerBuild{
		Cfg: &env.cfg, Logger: sinks.logger, AuditLogger: sinks.auditLogger, Rules: approvalsTestRules(t),
		Deps: newServeTestDeps(), Runtime: env.runtime, Versioner: env.versioner,
	})
	t.Cleanup(teardown)
	// The admin chain suggests a rule only when its config holds the hold rule.
	env.cfg.Rules = []config.RuleConfig{
		{Match: config.MatchConfig{Method: "POST", Path: "/containers/create"}, Action: "hold", Reason: "needs sign-off"},
		{Match: config.MatchConfig{Method: "GET", Path: "/**"}, Action: "allow"},
		{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
	}
	env.main, env.admin = main, env.buildAdmin()

	decide := func(id, decision string, remember bool) {
		t.Helper()
		var shown struct {
			RenderSHA256 string `json:"render_sha256"`
		}
		_ = json.Unmarshal(adminDo(env.admin, http.MethodGet, "/admin/approvals/"+id, "").Body.Bytes(), &shown)
		body, _ := json.Marshal(map[string]any{"decision": decision, "seen": shown.RenderSHA256, "note": "n", "remember": remember})
		if rec := adminDo(env.admin, http.MethodPost, "/admin/approvals/"+id, string(body)); rec.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", decision, rec.Code, rec.Body.String())
		}
	}
	_, id := env.hold(t)
	decide(id, "approve", true)
	if status, _ := env.hold(t); status != http.StatusOK {
		t.Fatalf("retry = %d, want it forwarded", status)
	}
	_, id = env.hold(t)
	decide(id, "deny", false)

	access, audit := sinks.lines(t)
	steps := map[any]bool{}
	for _, event := range audit {
		if detail, ok := event["approval"].(map[string]any); ok {
			steps[detail["step"]] = true
		}
	}
	for _, step := range []string{"requested", "viewed", "approve_attempted", "approved", "rule_suggested", "consumed", "denied"} {
		if !steps[step] {
			t.Errorf("no %s event; got %v", step, steps)
		}
	}
	codes := map[any]bool{}
	for _, line := range access {
		if line["approval_id"] != nil {
			codes[line["reason_code"]] = true
		}
	}
	for _, code := range []string{"approval_pending", "approved_by_operator"} {
		if !codes[code] {
			t.Errorf("no access line with %s; got %v", code, codes)
		}
	}
}
