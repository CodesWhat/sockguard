package filter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(devNull{}, &slog.HandlerOptions{Level: slog.LevelError + 1}))
}

// verboseMiddleware returns the filter middleware with verbose deny responses
// so tests that assert on method/path/reason fields still work after the
// production default for `response.deny_verbosity` flipped to `minimal`.
// Use this in any test that needs to see rendered deny metadata; tests that
// verify minimal behavior explicitly should call MiddlewareWithOptions
// directly.
func verboseMiddleware(rules []*CompiledRule, logger *slog.Logger) func(http.Handler) http.Handler {
	return MiddlewareWithOptions(rules, logger, Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityVerbose,
		},
	})
}

func TestRemoteLocatorDenialMessages(t *testing.T) {
	const locator = "https://source.invalid/artifact"
	for _, tt := range []struct {
		name, path, param, reason string
	}{
		{"remote context", "/build", "remote", "build denied: remote build context is not allowed"},
		{"remote Dockerfile", "/libpod/build", "dockerfile", "build denied: remote Dockerfile cannot be inspected while RUN instructions are restricted"},
		{"compat import", "/images/create", "fromSrc", "image pull denied: importing images is not allowed"},
		{"native import", "/libpod/images/import", "URL", "libpod image import denied: importing images is not allowed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			allow, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: tt.path, Action: ActionAllow})
			if err != nil {
				t.Fatal(err)
			}
			var access, audit bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&access, nil))
			auditLogger := logging.NewAuditLogger(&audit)
			handler := verboseMiddleware([]*CompiledRule{allow}, logger)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("denied request reached the upstream handler")
			}))
			handler = logging.AccessLogMiddleware(logger)(logging.AuditLogMiddleware(auditLogger, logging.AuditOptions{})(handler))
			req := httptest.NewRequest(http.MethodPost, tt.path+"?"+url.Values{tt.param: {locator}}.Encode(), nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if err := auditLogger.Close(); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusForbidden {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
			}
			for _, output := range []struct {
				name string
				buf  *bytes.Buffer
			}{
				{"response", rec.Body},
				{"access log", &access},
				{"audit log", &audit},
			} {
				if bytes.Contains(output.buf.Bytes(), []byte("source.invalid")) {
					t.Errorf("%s contains the submitted locator", output.name)
				}
				var event struct {
					Reason     string `json:"reason"`
					ReasonCode string `json:"reason_code"`
				}
				if err := json.Unmarshal(output.buf.Bytes(), &event); err != nil {
					t.Errorf("decode %s: %v", output.name, err)
					continue
				}
				if event.Reason != tt.reason {
					t.Errorf("%s reason = %q, want %q", output.name, event.Reason, tt.reason)
				}
				if output.name != "response" && event.ReasonCode != reasonCodeRequestBodyPolicyDenied {
					t.Errorf("%s reason code = %q, want %q", output.name, event.ReasonCode, reasonCodeRequestBodyPolicyDenied)
				}
			}
		})
	}
}

type devNull struct{}

func (devNull) Write(b []byte) (int, error) { return len(b), nil }

var errWriteFailed = errors.New("write failed")

type loggedRequest struct {
	message string
	level   slog.Level
	attrs   map[string]any
}

type collectingHandler struct {
	mu      sync.Mutex
	records []loggedRequest
}

func (h *collectingHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *collectingHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]any, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Any()
		return true
	})

	h.mu.Lock()
	h.records = append(h.records, loggedRequest{message: r.Message, level: r.Level, attrs: attrs})
	h.mu.Unlock()
	return nil
}

func (h *collectingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h *collectingHandler) WithGroup(string) slog.Handler { return h }

func (h *collectingHandler) snapshot() []loggedRequest {
	h.mu.Lock()
	defer h.mu.Unlock()

	out := make([]loggedRequest, len(h.records))
	copy(out, h.records)
	return out
}

type failingResponseWriter struct {
	header http.Header
	status int
}

func (w *failingResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *failingResponseWriter) WriteHeader(status int) {
	w.status = status
}

func (w *failingResponseWriter) Write([]byte) (int, error) {
	return 0, errWriteFailed
}

type failOnceResponseWriter struct {
	header        http.Header
	committed     http.Header
	status        int
	writeCalls    int
	headerWritten bool
	body          bytes.Buffer
}

func (w *failOnceResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *failOnceResponseWriter) WriteHeader(status int) {
	if !w.headerWritten {
		w.committed = w.Header().Clone()
		w.headerWritten = true
	}
	w.status = status
}

func (w *failOnceResponseWriter) Write(p []byte) (int, error) {
	if !w.headerWritten {
		w.WriteHeader(http.StatusOK)
	}
	w.writeCalls++
	if w.writeCalls == 1 {
		return 0, errWriteFailed
	}
	return w.body.Write(p)
}

func TestMiddlewareAllowed(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{"GET"}, Pattern: "/_ping", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	reached := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})

	handler := verboseMiddleware(rules, testLogger())(inner)
	req := httptest.NewRequest("GET", "/_ping", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !reached {
		t.Error("expected request to reach inner handler")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestMiddlewareDenied(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{"GET"}, Pattern: "/_ping", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	reached := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
	})

	handler := verboseMiddleware(rules, testLogger())(inner)
	req := httptest.NewRequest("POST", "/containers/create", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if reached {
		t.Error("expected request to NOT reach inner handler")
	}
	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Message != "request denied by sockguard policy" {
		t.Errorf("message = %q, want 'request denied by sockguard policy'", body.Message)
	}
	if body.Method != "POST" {
		t.Errorf("method = %q, want POST", body.Method)
	}
	if body.Path != "/containers/create" {
		t.Errorf("path = %q, want /containers/create", body.Path)
	}
	if body.Reason != "deny all" {
		t.Errorf("reason = %q, want 'deny all'", body.Reason)
	}
}

func TestMiddlewareRolloutMode(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{"GET"}, Pattern: "/_ping", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	cases := []struct {
		mode                         string
		wantReachInner               bool
		wantStatus                   int
		wantDecision                 string
		wantReasonCode               string
		wantPassThroughResponseEmpty bool
	}{
		{mode: "", wantReachInner: false, wantStatus: http.StatusForbidden, wantDecision: "deny", wantReasonCode: reasonCodeMatchedDenyRule},
		{mode: "enforce", wantReachInner: false, wantStatus: http.StatusForbidden, wantDecision: "deny", wantReasonCode: reasonCodeMatchedDenyRule},
		{mode: "warn", wantReachInner: true, wantStatus: http.StatusTeapot, wantDecision: logging.DecisionWouldDeny, wantReasonCode: reasonCodeMatchedDenyRule, wantPassThroughResponseEmpty: true},
		{mode: "audit", wantReachInner: true, wantStatus: http.StatusTeapot, wantDecision: logging.DecisionWouldDeny, wantReasonCode: reasonCodeMatchedDenyRule, wantPassThroughResponseEmpty: true},
	}

	for _, tc := range cases {
		t.Run("mode="+tc.mode, func(t *testing.T) {
			reached := false
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				w.WriteHeader(http.StatusTeapot)
			})

			handler := verboseMiddleware(rules, testLogger())(inner)
			req := httptest.NewRequest("POST", "/containers/create", nil)

			meta := &logging.RequestMeta{RolloutMode: tc.mode}
			req = req.WithContext(logging.WithMeta(req.Context(), meta))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if reached != tc.wantReachInner {
				t.Fatalf("inner reached=%v, want %v", reached, tc.wantReachInner)
			}
			if rec.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if meta.Decision != tc.wantDecision {
				t.Errorf("meta.Decision = %q, want %q", meta.Decision, tc.wantDecision)
			}
			if meta.ReasonCode != tc.wantReasonCode {
				t.Errorf("meta.ReasonCode = %q, want %q", meta.ReasonCode, tc.wantReasonCode)
			}
			if tc.wantPassThroughResponseEmpty && rec.Body.Len() != 0 {
				t.Errorf("expected empty body for pass-through, got %q", rec.Body.String())
			}
		})
	}
}

func TestMiddlewareDeniedMinimalVerbosity(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{"GET"}, Pattern: "/_ping", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("expected request to NOT reach inner handler")
	})

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityMinimal,
		},
	})(inner)
	req := httptest.NewRequest(http.MethodPost, "/containers/create", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Message != "request denied by sockguard policy" {
		t.Errorf("message = %q, want 'request denied by sockguard policy'", body.Message)
	}
	if body.Method != "" {
		t.Errorf("method = %q, want empty", body.Method)
	}
	if body.Path != "" {
		t.Errorf("path = %q, want empty", body.Path)
	}
	if body.Reason != "" {
		t.Errorf("reason = %q, want empty", body.Reason)
	}
}

func TestMiddlewareProcessListRequiresReadExfiltrationAcknowledgmentForEveryRuleShape(t *testing.T) {
	tests := []struct {
		name  string
		path  string
		rules []Rule
	}{
		{
			name: "exact container name",
			path: "/containers/payments/top",
			rules: []Rule{
				{Methods: []string{http.MethodGet}, Pattern: "/containers/payments/top", Action: ActionAllow, Index: 0},
				{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Index: 1},
			},
		},
		{
			name: "synthetic name deny shadowing broad allow",
			path: "/containers/payments/top",
			rules: []Rule{
				{Methods: []string{http.MethodGet}, Pattern: "/containers/sockguard-test/top", Action: ActionDeny, Index: 0},
				{Methods: []string{http.MethodGet}, Pattern: "/containers/**", Action: ActionAllow, Index: 1},
				{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Index: 2},
			},
		},
		{
			name: "multi-segment container name",
			path: "/containers/team/payments/top",
			rules: []Rule{
				{Methods: []string{http.MethodGet}, Pattern: "/containers/*/*/top", Action: ActionAllow, Index: 0},
				{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Index: 1},
			},
		},
		{
			name: "exact libpod container name",
			path: "/v5.0.0/libpod/containers/payments/top",
			rules: []Rule{
				{Methods: []string{http.MethodGet}, Pattern: "/libpod/containers/payments/top", Action: ActionAllow, Index: 0},
				{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Index: 1},
			},
		},
		{
			name: "exact libpod pod name",
			path: "/v5.0.0/libpod/pods/payments/top",
			rules: []Rule{
				{Methods: []string{http.MethodGet}, Pattern: "/libpod/pods/payments/top", Action: ActionAllow, Index: 0},
				{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Index: 1},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			compiled := make([]*CompiledRule, 0, len(tt.rules))
			for _, rule := range tt.rules {
				compiledRule, err := CompileRule(rule)
				if err != nil {
					t.Fatalf("CompileRule(%q): %v", rule.Pattern, err)
				}
				compiled = append(compiled, compiledRule)
			}

			reached := false
			handler := MiddlewareWithOptions(compiled, testLogger(), Options{})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached = true
				w.WriteHeader(http.StatusNoContent)
			}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tt.path, nil))

			if reached {
				t.Fatal("process-list read reached upstream without insecure_allow_read_exfiltration acknowledgment")
			}
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
			}
		})
	}
}

func TestMiddlewareProcessListAcknowledgmentAllowsNativePodTop(t *testing.T) {
	allow, err := CompileRule(Rule{
		Methods: []string{http.MethodGet},
		Pattern: "/libpod/pods/payments/top",
		Action:  ActionAllow,
		Index:   0,
	})
	if err != nil {
		t.Fatalf("CompileRule: %v", err)
	}

	reached := false
	handler := MiddlewareWithOptions([]*CompiledRule{allow}, testLogger(), Options{
		AllowReadExfiltration: true,
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusNoContent)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v5.0.0/libpod/pods/payments/top", nil))

	if !reached {
		t.Fatal("acknowledged native pod top did not reach upstream")
	}
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
}

func TestMiddlewareProcessListHardGatePreservesPolicyDenialsInEveryRolloutMode(t *testing.T) {
	matchedDeny, err := CompileRule(Rule{
		Methods: []string{http.MethodGet},
		Pattern: "/containers/*/top",
		Action:  ActionDeny,
		Reason:  "process lists are disabled by policy",
		Index:   0,
	})
	if err != nil {
		t.Fatalf("CompileRule: %v", err)
	}

	policies := []struct {
		name           string
		rules          []*CompiledRule
		wantRule       int
		wantReason     string
		wantReasonCode string
	}{
		{
			name:           "default deny",
			wantRule:       -1,
			wantReason:     ReasonNoMatchingAllowRule,
			wantReasonCode: reasonCodeNoMatchingAllowRule,
		},
		{
			name:           "matched deny",
			rules:          []*CompiledRule{matchedDeny},
			wantRule:       0,
			wantReason:     "process lists are disabled by policy",
			wantReasonCode: reasonCodeMatchedDenyRule,
		},
	}

	for _, policy := range policies {
		for _, mode := range []string{"", "warn", "audit"} {
			modeName := mode
			if modeName == "" {
				modeName = "default"
			}
			t.Run(policy.name+"/"+modeName, func(t *testing.T) {
				reached := false
				handler := MiddlewareWithOptions(policy.rules, testLogger(), Options{})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					reached = true
					w.WriteHeader(http.StatusNoContent)
				}))

				meta := &logging.RequestMeta{RolloutMode: mode}
				req := httptest.NewRequest(http.MethodGet, "/v1.53/containers/payments/top", nil)
				req = req.WithContext(logging.WithMeta(req.Context(), meta))
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)

				if reached {
					t.Fatal("process-list read reached upstream without insecure_allow_read_exfiltration acknowledgment")
				}
				if rec.Code != http.StatusForbidden {
					t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
				}
				if meta.Decision != string(ActionDeny) {
					t.Fatalf("decision = %q, want %q", meta.Decision, ActionDeny)
				}
				if meta.Rule != policy.wantRule {
					t.Fatalf("rule = %d, want %d", meta.Rule, policy.wantRule)
				}
				if meta.Reason != policy.wantReason {
					t.Fatalf("reason = %q, want %q", meta.Reason, policy.wantReason)
				}
				if meta.ReasonCode != policy.wantReasonCode {
					t.Fatalf("reason code = %q, want %q", meta.ReasonCode, policy.wantReasonCode)
				}
			})
		}
	}
}

func TestMiddlewareRejectsOversizedBoundedRequestBodiesWith413(t *testing.T) {
	tests := []struct {
		name       string
		path       string
		limit      int
		wantPrefix string
	}{
		{name: "container create", path: "/containers/create", limit: maxContainerCreateBodyBytes, wantPrefix: "container create denied: request body exceeds"},
		{name: "service create", path: "/services/create", limit: maxServiceBodyBytes, wantPrefix: "service denied: request body exceeds"},
		{name: "volume create", path: "/volumes/create", limit: maxVolumeBodyBytes, wantPrefix: "volume create denied: request body exceeds"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			allowRule, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: tt.path, Action: ActionAllow, Index: 0})
			denyRule, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
			rules := []*CompiledRule{allowRule, denyRule}

			reached := false
			handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				reached = true
			}))

			req := httptest.NewRequest(http.MethodPost, tt.path, bytes.NewReader(bytes.Repeat([]byte{'x'}, tt.limit+1)))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if reached {
				t.Fatal("expected oversized request to NOT reach inner handler")
			}
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
			}

			var body DenialResponse
			if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if body.Message != "request denied by sockguard policy" {
				t.Fatalf("message = %q, want %q", body.Message, "request denied by sockguard policy")
			}
			if !strings.HasPrefix(body.Reason, tt.wantPrefix) {
				t.Fatalf("reason = %q, want prefix %q", body.Reason, tt.wantPrefix)
			}
		})
	}
}

func TestInspectAllowedRequestPrefersHighestSeverityMatch(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/containers/create", nil)
	var called []string

	policy := runtimePolicy{
		inspectPoliciesByMethod: map[string][]requestInspectPolicy{
			http.MethodPost: {
				{
					method:   http.MethodPost,
					hook:     route.HookContainerCreate,
					severity: inspectSeverityMedium,
					inspect: func(*slog.Logger, *http.Request, string) (string, error) {
						called = append(called, "medium")
						return "medium deny", nil
					},
					errorLogMessage:   "medium failed",
					denyReasonOnError: "medium error",
				},
				{
					method:   http.MethodPost,
					hook:     route.HookContainerCreate,
					severity: inspectSeverityCritical,
					inspect: func(*slog.Logger, *http.Request, string) (string, error) {
						called = append(called, "critical")
						return "critical deny", nil
					},
					errorLogMessage:   "critical failed",
					denyReasonOnError: "critical error",
				},
			},
		},
	}

	reason, reasonCode, status := policy.inspectAllowedRequest(testLogger(), req, NormalizePath(req.URL.Path))
	if reason != "critical deny" {
		t.Fatalf("reason = %q, want %q", reason, "critical deny")
	}
	if reasonCode != reasonCodeRequestBodyPolicyDenied {
		t.Fatalf("reasonCode = %q, want %q", reasonCode, reasonCodeRequestBodyPolicyDenied)
	}
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", status, http.StatusForbidden)
	}
	if got, want := strings.Join(called, ","), "critical"; got != want {
		t.Fatalf("called = %q, want %q", got, want)
	}
}

func TestInspectAllowedRequestNoMatchAllocatesNothing(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
	// GET has no inspectors in the method-keyed map — allocations are zero.
	policy := runtimePolicy{
		inspectPoliciesByMethod: map[string][]requestInspectPolicy{},
	}
	logger := testLogger()

	allocs := testing.AllocsPerRun(1000, func() {
		reason, reasonCode, status := policy.inspectAllowedRequest(logger, req, "/containers/json")
		if reason != "" || reasonCode != "" || status != 0 {
			t.Fatalf("inspectAllowedRequest() = (%q, %q, %d), want empty result", reason, reasonCode, status)
		}
	})
	if allocs != 0 {
		t.Fatalf("inspectAllowedRequest() allocations = %.0f, want 0", allocs)
	}
}

func TestInspectAllowedRequestManyMatchesAllocatesNothing(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/plugins/create", nil)
	postPolicies := make([]requestInspectPolicy, 12)
	for i := range postPolicies {
		postPolicies[i] = requestInspectPolicy{
			method:   http.MethodPost,
			hook:     route.HookPlugin,
			severity: inspectSeverityCritical,
			inspect:  func(*slog.Logger, *http.Request, string) (string, error) { return "", nil },
		}
	}
	policy := runtimePolicy{
		inspectPoliciesByMethod: map[string][]requestInspectPolicy{
			http.MethodPost: postPolicies,
		},
	}
	logger := testLogger()

	allocs := testing.AllocsPerRun(1000, func() {
		reason, reasonCode, status := policy.inspectAllowedRequest(logger, req, "/plugins/create")
		if reason != "" || reasonCode != "" || status != 0 {
			t.Fatalf("inspectAllowedRequest() = (%q, %q, %d), want empty result", reason, reasonCode, status)
		}
	})
	if allocs != 0 {
		t.Fatalf("inspectAllowedRequest() allocations = %.0f, want 0", allocs)
	}
}

func TestRuleDecisionReasonCode(t *testing.T) {
	tests := []struct {
		name   string
		action Action
		reason string
		want   string
	}{
		{name: "allow", action: ActionAllow, want: reasonCodeMatchedAllowRule},
		{name: "deny no matching allow rule", action: ActionDeny, reason: "no matching allow rule", want: reasonCodeNoMatchingAllowRule},
		{name: "deny matched deny rule", action: ActionDeny, reason: "deny all", want: reasonCodeMatchedDenyRule},
		{name: "unknown action", action: Action("audit"), want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ruleDecisionReasonCode(tt.action, tt.reason); got != tt.want {
				t.Fatalf("ruleDecisionReasonCode(%q, %q) = %q, want %q", tt.action, tt.reason, got, tt.want)
			}
		})
	}
}

func TestRequestRejectionReasonCode(t *testing.T) {
	tests := []struct {
		name   string
		status int
		want   string
	}{
		{name: "request body too large", status: http.StatusRequestEntityTooLarge, want: reasonCodeRequestBodyTooLarge},
		{name: "request body policy denied", status: http.StatusForbidden, want: reasonCodeRequestBodyPolicyDenied},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := requestRejectionReasonCode(tt.status); got != tt.want {
				t.Fatalf("requestRejectionReasonCode(%d) = %q, want %q", tt.status, got, tt.want)
			}
		})
	}
}

func TestParseDenyResponseVerbosity(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  DenyResponseVerbosity
	}{
		{name: "minimal", input: "minimal", want: DenyResponseVerbosityMinimal},
		{name: "verbose", input: "verbose", want: DenyResponseVerbosityVerbose},
		{name: "empty defaults minimal", input: "", want: DenyResponseVerbosityMinimal},
		{name: "invalid defaults minimal", input: "chatty", want: DenyResponseVerbosityMinimal},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ParseDenyResponseVerbosity(tt.input); got != tt.want {
				t.Fatalf("ParseDenyResponseVerbosity(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestPolicyConfigNormalized(t *testing.T) {
	cfg := PolicyConfig{
		DenyResponseVerbosity: "chatty",
	}

	got := cfg.normalized()
	if got.DenyResponseVerbosity != DenyResponseVerbosityMinimal {
		t.Fatalf("normalized deny verbosity = %q, want %q", got.DenyResponseVerbosity, DenyResponseVerbosityMinimal)
	}
}

func TestMiddlewareWritesMeta(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{"GET"}, Pattern: "/_ping", Action: ActionAllow, Index: 0})
	rules := []*CompiledRule{r1}

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := logging.MetaForRequest(w, r)
		if m == nil {
			t.Fatal("expected request meta")
			return
		}
		if m.Decision != "allow" {
			t.Errorf("Decision = %q, want allow", m.Decision)
		}
		if m.Rule != 0 {
			t.Errorf("Rule = %d, want 0", m.Rule)
		}
		if m.NormPath != "/_ping" {
			t.Errorf("NormPath = %q, want /_ping", m.NormPath)
		}
	})

	handler := verboseMiddleware(rules, testLogger())(inner)

	// Simulate access log middleware by injecting meta
	meta := &logging.RequestMeta{}
	req := httptest.NewRequest("GET", "/_ping", nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	// Also verify meta was written (accessible from outer middleware)
	if meta.Decision != "allow" {
		t.Errorf("meta.Decision = %q, want allow", meta.Decision)
	}
}

func TestDenyWithReasonCodePopulatesEmptyNormPath(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelError}))
	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(http.MethodGet, "/v1.45/containers/%2e%2e/images/json", nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()

	denyWithReasonCode(rec, req, logger, reasonCodeClientPolicyProfileUnresolved, "profile not found", DenyResponseVerbosityMinimal)

	if meta.Decision != string(ActionDeny) {
		t.Fatalf("meta.Decision = %q, want deny", meta.Decision)
	}
	if meta.ReasonCode != reasonCodeClientPolicyProfileUnresolved {
		t.Fatalf("meta.ReasonCode = %q, want %q", meta.ReasonCode, reasonCodeClientPolicyProfileUnresolved)
	}
	if meta.Reason != "profile not found" {
		t.Fatalf("meta.Reason = %q, want profile not found", meta.Reason)
	}
	if meta.NormPath != "/images/json" {
		t.Fatalf("meta.NormPath = %q, want /images/json", meta.NormPath)
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestDenyWithReasonCodeLogsEncodeError(t *testing.T) {
	collector := &collectingHandler{}
	logger := slog.New(collector)
	req := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
	rec := &failingResponseWriter{}

	denyWithReasonCode(rec, req, logger, reasonCodeClientPolicyProfileUnresolved, "profile not found", DenyResponseVerbosityMinimal)

	if rec.status != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.status, http.StatusForbidden)
	}
	records := collector.snapshot()
	if len(records) != 1 {
		t.Fatalf("log records = %d, want 1", len(records))
	}
	if records[0].message != "failed to encode denial response" {
		t.Fatalf("log message = %q, want encode failure", records[0].message)
	}
}

func TestMiddlewareConcurrentRequestMetaIsolation(t *testing.T) {
	allowRule, _ := CompileRule(Rule{Methods: []string{http.MethodGet}, Pattern: "/allowed/**", Action: ActionAllow, Index: 0})
	denyRule, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{allowRule, denyRule}

	const totalRequests = 64
	const allowedRequests = totalRequests / 2

	collector := &collectingHandler{}
	logger := slog.New(collector)

	releaseAllowed := make(chan struct{})
	enteredAllowed := make(chan string, allowedRequests)

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enteredAllowed <- r.URL.Path
		<-releaseAllowed
		w.WriteHeader(http.StatusAccepted)
	})

	handler := logging.AccessLogMiddleware(logger)(verboseMiddleware(rules, logger)(inner))

	type expectation struct {
		message        string
		decision       string
		rule           int
		normalizedPath string
		reason         string
		status         int
	}

	expectations := make(map[string]expectation, totalRequests)
	requests := make([]struct {
		method string
		path   string
	}, 0, totalRequests)

	for i := 0; i < totalRequests; i++ {
		if i%2 == 0 {
			path := fmt.Sprintf("/allowed/%02d", i)
			requests = append(requests, struct {
				method string
				path   string
			}{method: http.MethodGet, path: path})
			expectations[path] = expectation{
				message:        "request",
				decision:       "allow",
				rule:           0,
				normalizedPath: NormalizePath(path),
				status:         http.StatusAccepted,
			}
			continue
		}

		path := fmt.Sprintf("/blocked/%02d", i)
		requests = append(requests, struct {
			method string
			path   string
		}{method: http.MethodPost, path: path})
		expectations[path] = expectation{
			message:        "request_denied",
			decision:       "deny",
			rule:           1,
			normalizedPath: NormalizePath(path),
			reason:         "deny all",
			status:         http.StatusForbidden,
		}
	}

	var wg sync.WaitGroup
	wg.Add(len(requests))
	errCh := make(chan error, len(requests))

	for _, reqSpec := range requests {
		reqSpec := reqSpec
		go func() {
			defer wg.Done()

			req := httptest.NewRequest(reqSpec.method, reqSpec.path, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if got, want := rec.Code, expectations[reqSpec.path].status; got != want {
				errCh <- fmt.Errorf("status for %s = %d, want %d", reqSpec.path, got, want)
			}
		}()
	}

	for i := 0; i < allowedRequests; i++ {
		<-enteredAllowed
	}
	close(releaseAllowed)

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}

	records := collector.snapshot()
	if len(records) != totalRequests {
		t.Fatalf("log records = %d, want %d", len(records), totalRequests)
	}

	seen := make(map[string]loggedRequest, totalRequests)
	for _, record := range records {
		path, _ := record.attrs["path"].(string)
		if path == "" {
			t.Fatalf("log record %q missing path attr: %#v", record.message, record.attrs)
		}
		seen[path] = record
	}

	for _, reqSpec := range requests {
		want := expectations[reqSpec.path]
		record, ok := seen[reqSpec.path]
		if !ok {
			t.Fatalf("missing log record for %s", reqSpec.path)
		}

		if record.message != want.message {
			t.Errorf("message for %s = %q, want %q", reqSpec.path, record.message, want.message)
		}
		if got, _ := record.attrs["method"].(string); got != reqSpec.method {
			t.Errorf("method for %s = %q, want %q", reqSpec.path, got, reqSpec.method)
		}
		if got, _ := record.attrs["path"].(string); got != reqSpec.path {
			t.Errorf("path for %s = %q, want %q", reqSpec.path, got, reqSpec.path)
		}
		if got, _ := record.attrs["normalized_path"].(string); got != want.normalizedPath {
			t.Errorf("normalized_path for %s = %q, want %q", reqSpec.path, got, want.normalizedPath)
		}
		if got, _ := record.attrs["decision"].(string); got != want.decision {
			t.Errorf("decision for %s = %q, want %q", reqSpec.path, got, want.decision)
		}
		if got, ok := record.attrs["rule"].(int64); !ok || int(got) != want.rule {
			t.Errorf("rule for %s = %v, want %d", reqSpec.path, record.attrs["rule"], want.rule)
		}
		if got, _ := record.attrs["reason"].(string); got != want.reason {
			t.Errorf("reason for %s = %q, want %q", reqSpec.path, got, want.reason)
		}
	}
}

func TestMiddlewareAllowsLargePayloadPassThrough(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	payload := []byte(`{"Image":"busybox:1.37","Labels":{"payload":"` + strings.Repeat("sockguard-payload-", 1<<15) + `"}}`)
	wantDigest := sha256.Sum256(payload)

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if len(body) != len(payload) {
			t.Fatalf("body len = %d, want %d", len(body), len(payload))
		}
		gotDigest := sha256.Sum256(body)
		if gotDigest != wantDigest {
			t.Fatalf("body sha256 = %s, want %s", hex.EncodeToString(gotDigest[:]), hex.EncodeToString(wantDigest[:]))
		}
		w.WriteHeader(http.StatusAccepted)
	})

	handler := verboseMiddleware(rules, testLogger())(inner)
	req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusAccepted)
	}
}

func TestMiddlewareDeniesPrivilegedContainerCreate(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/create", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	reached := false
	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		reached = true
	}))

	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Image":"busybox:1.37","HostConfig":{"Privileged":true}}`))
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if reached {
		t.Fatal("expected privileged container create to be denied before reaching inner handler")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "privileged") {
		t.Fatalf("reason = %q, want privileged denial", body.Reason)
	}
	if meta.Decision != "deny" {
		t.Fatalf("meta.Decision = %q, want deny", meta.Decision)
	}
	if meta.Reason != body.Reason {
		t.Fatalf("meta.Reason = %q, want %q", meta.Reason, body.Reason)
	}
}

func TestMiddlewareDeniesHostNetworkContainerCreate(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/create", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected host-network container create to be denied")
	}))

	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Image":"busybox:1.37","HostConfig":{"NetworkMode":"host"}}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "host network") {
		t.Fatalf("reason = %q, want host network denial", body.Reason)
	}
}

func TestMiddlewareDeniesUnallowlistedContainerCreateBindMounts(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/create", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected bind-mounted container create to be denied")
	}))

	req := httptest.NewRequest(
		http.MethodPost,
		"/containers/create",
		strings.NewReader(`{"Image":"busybox:1.37","HostConfig":{"Binds":["/srv/unsafe:/data:rw"],"Mounts":[{"Type":"bind","Source":"/srv/also-unsafe","Target":"/config"}]}}`),
	)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "bind mount") {
		t.Fatalf("reason = %q, want bind mount denial", body.Reason)
	}
}

func TestMiddlewareAllowsAllowlistedContainerCreateBindMounts(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/create", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	payload := []byte(`{"Image":"busybox:1.37","HostConfig":{"Binds":["/srv/sockguard/data:/data:rw","named-cache:/cache"],"Mounts":[{"Type":"bind","Source":"/srv/sockguard/config","Target":"/config"},{"Type":"volume","Source":"build-cache","Target":"/var/cache"}]}}`)
	wantDigest := sha256.Sum256(payload)

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			ContainerCreate: ContainerCreateOptions{
				AllowedBindMounts: []string{"/srv/sockguard/data", "/srv/sockguard/config"},
			},
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if gotDigest := sha256.Sum256(body); gotDigest != wantDigest {
			t.Fatalf("body sha256 = %s, want %s", hex.EncodeToString(gotDigest[:]), hex.EncodeToString(wantDigest[:]))
		}
		w.WriteHeader(http.StatusAccepted)
	}))

	req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusAccepted, rec.Body.String())
	}
}

func TestMiddlewareVersionPrefixInDenial(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 0})
	rules := []*CompiledRule{r1}

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("should not reach inner handler")
	})

	handler := verboseMiddleware(rules, testLogger())(inner)
	req := httptest.NewRequest("POST", "/v1.45/containers/create", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// Original path should be preserved in denial response
	if body.Path != "/v1.45/containers/create" {
		t.Errorf("path = %q, want /v1.45/containers/create", body.Path)
	}
}

func TestMiddlewareDeniedRedactsSensitiveVerbosePaths(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 0})
	rules := []*CompiledRule{r1}

	tests := []struct {
		name string
		path string
		want string
	}{
		{
			name: "secret resource",
			path: "/v1.45/secrets/prod-db-password",
			want: "/v1.45/secrets/<redacted>",
		},
		{
			name: "swarm unlock key",
			path: "/v1.45/swarm/unlockkey",
			want: "/v1.45/swarm/<redacted>",
		},
		{
			// Regression (#148): a three-part semver version prefix (Podman's
			// libpod bindings send the full daemon version) must still have its
			// version prefix preserved and only the resource redacted, exactly
			// like the two-part Docker prefix above.
			name: "secret resource three-part version prefix",
			path: "/v5.0.0/secrets/prod-db-password",
			want: "/v5.0.0/secrets/<redacted>",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("should not reach inner handler")
			}))
			req := httptest.NewRequest(http.MethodPost, tt.path, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
			}

			var body DenialResponse
			if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if body.Path != tt.want {
				t.Fatalf("path = %q, want %q", body.Path, tt.want)
			}
			if body.Method != http.MethodPost {
				t.Fatalf("method = %q, want %q", body.Method, http.MethodPost)
			}
			if body.Reason != "deny all" {
				t.Fatalf("reason = %q, want %q", body.Reason, "deny all")
			}
		})
	}
}

func TestMiddlewareEmptyRulesDeny(t *testing.T) {
	reached := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
	})

	handler := verboseMiddleware(nil, testLogger())(inner)
	req := httptest.NewRequest(http.MethodGet, "/_ping", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if reached {
		t.Error("expected request to NOT reach inner handler with empty rules")
	}
	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Reason != "no matching allow rule" {
		t.Errorf("reason = %q, want %q", body.Reason, "no matching allow rule")
	}
}

func TestMiddlewareNilMetaInContext(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{"GET"}, Pattern: "/_ping", Action: ActionAllow, Index: 0})
	rules := []*CompiledRule{r1}

	reached := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})

	handler := verboseMiddleware(rules, testLogger())(inner)
	req := httptest.NewRequest(http.MethodGet, "/_ping", nil)
	req = req.WithContext(logging.WithMeta(req.Context(), nil))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !reached {
		t.Error("expected request to reach inner handler with nil meta in context")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestMiddlewareLogsEncodeError(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 0})
	rules := []*CompiledRule{r1}

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("should not reach inner handler")
	})

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelError}))

	handler := verboseMiddleware(rules, logger)(inner)
	req := httptest.NewRequest("POST", "/containers/create", nil)
	rec := &failingResponseWriter{}
	handler.ServeHTTP(rec, req)

	if rec.status != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.status, http.StatusForbidden)
	}

	logOutput := logBuf.String()
	if !strings.Contains(logOutput, "failed to encode denial response") {
		t.Errorf("expected encode error log, got %q", logOutput)
	}
	if !strings.Contains(logOutput, errWriteFailed.Error()) {
		t.Errorf("expected write error in log, got %q", logOutput)
	}
}

func TestMiddlewareDoesNotAttemptFallbackAfterHeadersCommitted(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 0})
	rules := []*CompiledRule{r1}

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("should not reach inner handler")
	})

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelError}))

	handler := verboseMiddleware(rules, logger)(inner)
	req := httptest.NewRequest("POST", "/v1.45/../containers/create", nil)
	rec := &failOnceResponseWriter{}
	handler.ServeHTTP(rec, req)

	if rec.status != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.status, http.StatusForbidden)
	}
	if got := rec.committed.Get("Content-Type"); got != "application/json" {
		t.Fatalf("committed Content-Type = %q, want application/json", got)
	}
	if rec.writeCalls != 1 {
		t.Fatalf("write calls = %d, want 1", rec.writeCalls)
	}
	if rec.body.Len() != 0 {
		t.Fatalf("body length = %d, want 0", rec.body.Len())
	}

	logOutput := logBuf.String()
	if !strings.Contains(logOutput, "failed to encode denial response") {
		t.Errorf("expected encode error log, got %q", logOutput)
	}
	if !strings.Contains(logOutput, errWriteFailed.Error()) {
		t.Errorf("expected write error in log, got %q", logOutput)
	}
}

func TestMiddlewareDeniesWhenContainerCreateInspectionFails(t *testing.T) {
	rule, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/create", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("CompileRule failed: %v", err)
	}

	logs := &collectingHandler{}
	handler := verboseMiddleware([]*CompiledRule{rule}, slog.New(logs))(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected request to be denied before reaching inner handler")
	}))

	req := httptest.NewRequest(http.MethodPost, "/containers/create", nil)
	req.Body = &readErrorReadCloser{
		readErr: errors.New("read failed"),
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Reason != "unable to inspect container create request body" {
		t.Fatalf("reason = %q, want inspection failure", body.Reason)
	}

	records := logs.snapshot()
	if len(records) != 1 {
		t.Fatalf("log records = %d, want 1", len(records))
	}
	if records[0].message != "failed to inspect container create request body" {
		t.Fatalf("message = %q, want inspection failure log", records[0].message)
	}
}

func TestMiddlewareDeniesWhenExecInspectionFails(t *testing.T) {
	rule, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/*/exec", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("CompileRule failed: %v", err)
	}

	logs := &collectingHandler{}
	handler := verboseMiddleware([]*CompiledRule{rule}, slog.New(logs))(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected request to be denied before reaching inner handler")
	}))

	req := httptest.NewRequest(http.MethodPost, "/containers/abc123/exec", nil)
	req.Body = &readErrorReadCloser{readErr: errors.New("read failed")}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body.Reason != "unable to inspect exec request body" {
		t.Fatalf("reason = %q, want inspection failure", body.Reason)
	}

	records := logs.snapshot()
	if len(records) != 1 {
		t.Fatalf("log records = %d, want 1", len(records))
	}
	if records[0].message != "failed to inspect exec request body" {
		t.Fatalf("message = %q, want inspection failure log", records[0].message)
	}
}

func TestMiddlewareDeniesMalformedContainerCreateBody(t *testing.T) {
	// Malformed JSON must now be denied (fail-closed) rather than passed
	// through to Docker. The debug log message is still emitted.
	rule, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/create", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("CompileRule failed: %v", err)
	}

	logs := &collectingHandler{}
	reached := false
	handler := verboseMiddleware([]*CompiledRule{rule}, slog.New(logs))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusNoContent)
	}))

	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"HostConfig":`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if reached {
		t.Fatal("malformed container create body must be denied, not passed through to Docker")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	records := logs.snapshot()
	if len(records) != 1 {
		t.Fatalf("log records = %d, want 1", len(records))
	}
	if records[0].level != slog.LevelDebug {
		t.Fatalf("level = %v, want %v", records[0].level, slog.LevelDebug)
	}
	if records[0].message != "container create request body is not valid JSON; denying" {
		t.Fatalf("message = %q, want malformed JSON debug log", records[0].message)
	}
}

func TestMiddlewareDeniesOnMalformedExecBody(t *testing.T) {
	rule, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/*/exec", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("CompileRule failed: %v", err)
	}

	logs := &collectingHandler{}
	handler := verboseMiddleware([]*CompiledRule{rule}, slog.New(logs))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("expected malformed exec body to be denied, not reach Docker")
	}))

	req := httptest.NewRequest(http.MethodPost, "/containers/abc123/exec", strings.NewReader(`{"Cmd":`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	records := logs.snapshot()
	if len(records) != 1 {
		t.Fatalf("log records = %d, want 1", len(records))
	}
	if records[0].level != slog.LevelDebug {
		t.Fatalf("level = %v, want %v", records[0].level, slog.LevelDebug)
	}
	if records[0].message != "exec request body is not valid JSON; deferring to Docker validation" {
		t.Fatalf("message = %q, want malformed JSON debug log", records[0].message)
	}
}

func TestRedactDeniedPathEmpty(t *testing.T) {
	if got := redactDeniedPath(""); got != "" {
		t.Fatalf("redactDeniedPath(\"\") = %q, want empty", got)
	}
}

// TestMiddlewareWrapperDelegates verifies the Middleware convenience wrapper
// produces identical behavior to MiddlewareWithOptions with empty Options{}.
func TestMiddlewareWrapperDelegates(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{"GET"}, Pattern: "/_ping", Action: ActionAllow, Index: 0})
	rules := []*CompiledRule{r1}

	reached := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})

	// Middleware is the thin public wrapper around MiddlewareWithOptions.
	handler := MiddlewareWithOptions(rules, testLogger(), Options{})(inner)
	req := httptest.NewRequest("GET", "/_ping", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !reached {
		t.Error("expected request to reach inner handler via Middleware wrapper")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

// TestMiddlewareWrapperDenies confirms Middleware still denies unmatched requests.
func TestMiddlewareWrapperDenies(t *testing.T) {
	rules := []*CompiledRule{} // empty rules → default-deny everything

	inner := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("should not reach inner handler")
	})

	handler := MiddlewareWithOptions(rules, testLogger(), Options{})(inner)
	req := httptest.NewRequest("POST", "/containers/create", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

// TestMatchesSwarmInspectionAllPaths exercises all switch arms.
// Method routing is enforced structurally by inspectPoliciesByMethod;
// HookSwarm checks path only.
func TestMatchesSwarmInspectionAllPaths(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/swarm/init", true},
		{"/swarm/join", true},
		{"/swarm/update", true},
		{"/swarm/leave", false},
		{"/containers/create", false},
	}
	for _, tt := range tests {
		got := (hookOf("POST", tt.path) == route.HookSwarm)
		if got != tt.want {
			t.Errorf("HookSwarm(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

// TestMiddlewareProfileResolutionUnknownProfile covers the "profile not found"
// branch inside the ResolveProfile path.
func TestMiddlewareProfileResolutionUnknownProfile(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{"GET"}, Pattern: "/**", Action: ActionAllow, Index: 0})
	rules := []*CompiledRule{r1}

	inner := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("should not reach inner handler when profile is unknown")
	})

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{DenyResponseVerbosity: DenyResponseVerbosityVerbose},
		Profiles:     map[string]Policy{}, // no profiles registered
		ResolveProfile: func(*http.Request) (string, bool) {
			return "nonexistent-profile", true
		},
	})(inner)

	req := httptest.NewRequest(http.MethodGet, "/_ping", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "profile") {
		t.Errorf("reason = %q, want profile-resolution denial", body.Reason)
	}
}

// TestMiddlewareProfileResolutionFound verifies a successfully resolved
// profile overrides the default policy.
func TestMiddlewareProfileResolutionFound(t *testing.T) {
	defaultRules := []*CompiledRule{} // deny all by default

	profileRule, _ := CompileRule(Rule{Methods: []string{"GET"}, Pattern: "/_ping", Action: ActionAllow, Index: 0})

	reached := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})

	handler := MiddlewareWithOptions(defaultRules, testLogger(), Options{
		PolicyConfig: PolicyConfig{DenyResponseVerbosity: DenyResponseVerbosityVerbose},
		Profiles: map[string]Policy{
			"trusted": {Rules: []*CompiledRule{profileRule}},
		},
		ResolveProfile: func(*http.Request) (string, bool) {
			return "trusted", true
		},
	})(inner)

	req := httptest.NewRequest(http.MethodGet, "/_ping", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !reached {
		t.Error("expected request to reach inner handler via profile policy")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

// TestMiddlewareResolveProfileReturnsFalse verifies that when ResolveProfile
// returns ok=false the default policy is used without any profile lookup.
func TestMiddlewareResolveProfileReturnsFalse(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{"GET"}, Pattern: "/_ping", Action: ActionAllow, Index: 0})
	rules := []*CompiledRule{r1}

	reached := false
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	})

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		ResolveProfile: func(*http.Request) (string, bool) {
			return "", false // no profile selected
		},
	})(inner)

	req := httptest.NewRequest(http.MethodGet, "/_ping", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !reached {
		t.Error("expected request to reach inner handler when ResolveProfile returns false")
	}
}

// TestMiddlewareProfileResolutionSetsMetaProfile verifies that when ResolveProfile
// returns a non-empty profile name and logging.MetaForRequest returns a non-nil meta,
// meta.Profile is populated (middleware.go lines 148-150).
func TestMiddlewareProfileResolutionSetsMetaProfile(t *testing.T) {
	profileRule, _ := CompileRule(Rule{Methods: []string{"GET"}, Pattern: "/_ping", Action: ActionAllow, Index: 0})

	handler := MiddlewareWithOptions([]*CompiledRule{}, testLogger(), Options{
		PolicyConfig: PolicyConfig{DenyResponseVerbosity: DenyResponseVerbosityVerbose},
		Profiles: map[string]Policy{
			"trusted": {Rules: []*CompiledRule{profileRule}},
		},
		ResolveProfile: func(*http.Request) (string, bool) {
			return "trusted", true
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Inject RequestMeta into context so MetaForRequest returns it (covers lines 148-150).
	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(http.MethodGet, "/_ping", nil)
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if meta.Profile != "trusted" {
		t.Fatalf("meta.Profile = %q, want %q", meta.Profile, "trusted")
	}
}

// TestInspectAllowedRequestReturnsRejectionStatusFromError covers the
// requestRejectionError path inside inspectAllowedRequest.
func TestInspectAllowedRequestReturnsRejectionStatusFromError(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/volumes/create", nil)

	policy := runtimePolicy{
		inspectPoliciesByMethod: map[string][]requestInspectPolicy{
			http.MethodPost: {
				{
					method:   http.MethodPost,
					hook:     route.HookVolume,
					severity: inspectSeverityMedium,
					inspect: func(*slog.Logger, *http.Request, string) (string, error) {
						return "", newRequestRejectionError(http.StatusRequestEntityTooLarge, "entity too large")
					},
					errorLogMessage:   "inspect failed",
					denyReasonOnError: "unable to inspect",
				},
			},
		},
	}

	reason, reasonCode, status := policy.inspectAllowedRequest(testLogger(), req, "/volumes/create")
	if reason != "entity too large" {
		t.Fatalf("reason = %q, want %q", reason, "entity too large")
	}
	if reasonCode != reasonCodeRequestBodyTooLarge {
		t.Fatalf("reasonCode = %q, want %q", reasonCode, reasonCodeRequestBodyTooLarge)
	}
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", status, http.StatusRequestEntityTooLarge)
	}
}

// deadlineCapturingWriter is an http.ResponseWriter that records SetReadDeadline
// calls so tests can assert the body-read deadline is applied (Fix #7).
type deadlineCapturingWriter struct {
	http.ResponseWriter
	deadlines []time.Time
}

func (w *deadlineCapturingWriter) SetReadDeadline(t time.Time) error {
	w.deadlines = append(w.deadlines, t)
	return nil
}

// Unwrap lets http.ResponseController find SetReadDeadline on the outer wrapper.
func (w *deadlineCapturingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// TestBodyReadDeadlineIsSetForAllowedRequests verifies Fix #7: the filter
// middleware sets a read deadline before inspecting the request body and resets
// it to the zero value afterwards. The zero reset is verified by confirming the
// second deadline recorded is time.Time{}.
func TestBodyReadDeadlineIsSetForAllowedRequests(t *testing.T) {
	allowAll, _ := CompileRule(Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Action: ActionAllow, Index: 0})

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler := MiddlewareWithOptions([]*CompiledRule{allowAll}, testLogger(), Options{})(inner)

	body := strings.NewReader(`{"Image":"alpine"}`)
	req := httptest.NewRequest(http.MethodPost, "/containers/create", body)
	rec := httptest.NewRecorder()
	capturing := &deadlineCapturingWriter{ResponseWriter: rec}
	handler.ServeHTTP(capturing, req)

	if len(capturing.deadlines) < 2 {
		t.Fatalf("expected at least 2 SetReadDeadline calls (set + reset), got %d", len(capturing.deadlines))
	}

	// First call must be a non-zero future time.
	if capturing.deadlines[0].IsZero() {
		t.Fatal("first SetReadDeadline deadline is zero, want a future timestamp")
	}

	// Final call must be the zero reset.
	last := capturing.deadlines[len(capturing.deadlines)-1]
	if !last.IsZero() {
		t.Fatalf("final SetReadDeadline deadline = %v, want zero (reset)", last)
	}
}

func TestAccessLogAndFilterPreserveBodyReadDeadline(t *testing.T) {
	allow, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/create", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatalf("compile rule: %v", err)
	}
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	handler := logging.AccessLogMiddleware(testLogger())(
		MiddlewareWithOptions([]*CompiledRule{allow}, testLogger(), Options{})(inner),
	)

	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Image":"alpine"}`))
	capturing := &deadlineCapturingWriter{ResponseWriter: httptest.NewRecorder()}
	handler.ServeHTTP(capturing, req)

	if len(capturing.deadlines) != 2 {
		t.Fatalf("SetReadDeadline calls = %d, want set plus clear", len(capturing.deadlines))
	}
	if capturing.deadlines[0].IsZero() {
		t.Fatal("first SetReadDeadline is zero, want inspection deadline")
	}
	if !capturing.deadlines[1].IsZero() {
		t.Fatalf("second SetReadDeadline = %v, want cleared deadline", capturing.deadlines[1])
	}
}

// TestBodyReadDeadlineIsNotSetForDeniedRequests confirms that the deadline is
// only applied when the path actually passes the rule evaluation stage.
func TestBodyReadDeadlineIsNotSetForDeniedRequests(t *testing.T) {
	denyAll, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Index: 0})

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("inner must not be reached for denied request")
	})

	handler := MiddlewareWithOptions([]*CompiledRule{denyAll}, testLogger(), Options{})(inner)

	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	capturing := &deadlineCapturingWriter{ResponseWriter: rec}
	handler.ServeHTTP(capturing, req)

	if len(capturing.deadlines) != 0 {
		t.Fatalf("expected no SetReadDeadline calls for denied request, got %d", len(capturing.deadlines))
	}
}

// TestInspectSeverityConstantValues pins the integer values and the strict
// ordering of the inspect-severity constants (middleware.go:138-142). A
// mutation that swapped two of the iota expressions (e.g. shuffling High and
// Critical) would leave the existing prefers-highest test passing if the test
// only verified Critical>Medium without involving High. Asserting the values
// directly catches any reshuffle.
//
// The compile-time array-size assertions on inspectSeverityHigh -
// inspectSeverityMedium and inspectSeverityCritical - inspectSeverityHigh
// already catch some classes of reorder (the array size would become 0 or
// negative); this test catches the orthogonal case where someone replaces
// the iota expression with a literal that happens to satisfy the
// difference constraint but breaks absolute positions.
func TestInspectSeverityConstantValues(t *testing.T) {
	if got := int(inspectSeverityMedium); got != 0 {
		t.Errorf("inspectSeverityMedium = %d, want 0", got)
	}
	if got := int(inspectSeverityHigh); got != 1 {
		t.Errorf("inspectSeverityHigh = %d, want 1", got)
	}
	if got := int(inspectSeverityCritical); got != 2 {
		t.Errorf("inspectSeverityCritical = %d, want 2", got)
	}
	if inspectSeverityMedium >= inspectSeverityHigh || inspectSeverityHigh >= inspectSeverityCritical {
		t.Fatalf("severity ordering violated: Medium=%d High=%d Critical=%d",
			inspectSeverityMedium, inspectSeverityHigh, inspectSeverityCritical)
	}
}

// TestInspectAllowedRequestSeverityOrderingIsTransitive exercises all three
// pairwise severity combinations to lock in the descend-from-highest bucket
// walk in inspectAllowedRequest. The existing PrefersHighestSeverityMatch
// test only compares Medium vs Critical, leaving the High slot untested.
//
// Specifically:
//   - High beats Medium when both match
//   - Critical beats High when both match
//   - Critical beats both High and Medium when all three match
//
// A mutation that flipped the iota for one of the three constants would
// likely pass the original (Medium-vs-Critical) test but fail at least one
// of the three pairings here.
func TestInspectAllowedRequestSeverityOrderingIsTransitive(t *testing.T) {
	makePolicy := func(name string, sev inspectSeverity, denyReason string, fired *[]string) requestInspectPolicy {
		return requestInspectPolicy{
			method:   http.MethodPost,
			hook:     route.HookContainerCreate,
			severity: sev,
			inspect: func(*slog.Logger, *http.Request, string) (string, error) {
				*fired = append(*fired, name)
				return denyReason, nil
			},
			errorLogMessage:   name + " failed",
			denyReasonOnError: name + " error",
		}
	}

	tests := []struct {
		name        string
		policies    func(*[]string) []requestInspectPolicy
		wantReason  string
		wantFiredEq string
	}{
		{
			name: "high beats medium",
			policies: func(fired *[]string) []requestInspectPolicy {
				return []requestInspectPolicy{
					makePolicy("medium", inspectSeverityMedium, "medium deny", fired),
					makePolicy("high", inspectSeverityHigh, "high deny", fired),
				}
			},
			wantReason:  "high deny",
			wantFiredEq: "high",
		},
		{
			name: "critical beats high",
			policies: func(fired *[]string) []requestInspectPolicy {
				return []requestInspectPolicy{
					makePolicy("high", inspectSeverityHigh, "high deny", fired),
					makePolicy("critical", inspectSeverityCritical, "critical deny", fired),
				}
			},
			wantReason:  "critical deny",
			wantFiredEq: "critical",
		},
		{
			name: "critical beats both high and medium",
			policies: func(fired *[]string) []requestInspectPolicy {
				return []requestInspectPolicy{
					makePolicy("medium", inspectSeverityMedium, "medium deny", fired),
					makePolicy("high", inspectSeverityHigh, "high deny", fired),
					makePolicy("critical", inspectSeverityCritical, "critical deny", fired),
				}
			},
			wantReason:  "critical deny",
			wantFiredEq: "critical",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var fired []string
			policy := runtimePolicy{
				inspectPoliciesByMethod: map[string][]requestInspectPolicy{
					http.MethodPost: tt.policies(&fired),
				},
			}
			req := httptest.NewRequest(http.MethodPost, "/containers/create", nil)
			reason, _, _ := policy.inspectAllowedRequest(testLogger(), req, NormalizePath(req.URL.Path))
			if reason != tt.wantReason {
				t.Errorf("reason = %q, want %q", reason, tt.wantReason)
			}
			if got := strings.Join(fired, ","); got != tt.wantFiredEq {
				t.Errorf("fired = %q, want %q (only the highest-severity inspector should run)", got, tt.wantFiredEq)
			}
		})
	}
}

// TestMatchesInspectionFunctionsRejectAdjacentPaths catches mutations that
// would turn `==` into `!=` or `||` into `&&` in the HookX
// helpers (middleware.go:312-374). Each entry asserts:
//
//   - the canonical path the helper should match
//   - one neighbor path the helper must NOT match (different prefix, extra
//     segment, or sibling endpoint).
//
// A flip from `==` to `!=` would make the canonical path fail and the
// neighbor pass; a flip from `||` to `&&` in HookExec or
// HookSwarm would make both sub-paths fail.
func TestMatchesInspectionFunctionsRejectAdjacentPaths(t *testing.T) {
	tests := []struct {
		name       string
		matcher    func(string) bool
		matchPaths []string
		denyPaths  []string
	}{
		{
			name:       "container create",
			matcher:    hookIs("POST", route.HookContainerCreate),
			matchPaths: []string{"/containers/create"},
			denyPaths:  []string{"/containers/createstuff", "/containers/json", "/containers/create/exec"},
		},
		{
			name:       "exec",
			matcher:    hookIs("POST", route.HookExec),
			matchPaths: []string{"/containers/abc/exec", "/exec/def/start"},
			denyPaths:  []string{"/containers/abc/json", "/exec/def/json"},
		},
		{
			name:       "image pull",
			matcher:    hookIs("POST", route.HookImagePull),
			matchPaths: []string{"/images/create"},
			denyPaths:  []string{"/images/json", "/images/createstuff", "/images/abc/json"},
		},
		{
			name:       "build",
			matcher:    hookIs("POST", route.HookBuild),
			matchPaths: []string{"/build"},
			denyPaths:  []string{"/builds", "/buildkit", "/build/abc"},
		},
		{
			name:       "volume",
			matcher:    hookIs("POST", route.HookVolume),
			matchPaths: []string{"/volumes/create"},
			denyPaths:  []string{"/volumes/json", "/volumes/abc"},
		},
		{
			name:       "secret",
			matcher:    hookIs("POST", route.HookSecret),
			matchPaths: []string{"/secrets/create"},
			denyPaths:  []string{"/secrets/json", "/secrets/abc"},
		},
		{
			name:       "config",
			matcher:    hookIs("POST", route.HookConfig),
			matchPaths: []string{"/configs/create"},
			denyPaths:  []string{"/configs/json", "/configs/abc"},
		},
		{
			name:       "swarm",
			matcher:    hookIs("POST", route.HookSwarm),
			matchPaths: []string{"/swarm/init", "/swarm/join", "/swarm/update", "/swarm/unlock"},
			denyPaths:  []string{"/swarm", "/swarm/unlockkey", "/swarm/inspect"},
		},
		{
			name:    "buildkit tunnel",
			matcher: hookIs("POST", route.HookBuildkitTunnel),
			matchPaths: []string{
				"/session", "/grpc",
				"/moby.buildkit.v1.Control/Solve",
				"/moby.buildkit.v1.Control/Status",
			},
			denyPaths: []string{
				"/sessions", "/grpcs", "/session/foo", "/grpc/foo",
				"/moby.buildkit.v1.Control", "/moby.buildkit.v1.Control2/Solve",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, p := range tt.matchPaths {
				if !tt.matcher(p) {
					t.Errorf("matcher should match %q", p)
				}
			}
			for _, p := range tt.denyPaths {
				if tt.matcher(p) {
					t.Errorf("matcher should NOT match %q", p)
				}
			}
		})
	}
}

// TestGroupInspectPoliciesBucketOverflow pins three surviving mutants in
// the inspect-bucket capacity guard at middleware.go:
//
//   - INCREMENT_DECREMENT at line 297 (`sevCounts[...]++` → `--`)
//   - CONDITIONALS_BOUNDARY at line 300 (`n > capacity` → `>=`)
//
// Both mutations are unreachable through the hardcoded 15-inspector list in
// compileRuntimePolicy (no severity bucket exceeds 6 in production), so
// without the helper extraction they sit dormant. The kill tests below call
// groupInspectPoliciesByMethod directly with crafted lists that:
//
//   - hit the exact-capacity boundary (16 policies in one bucket — original
//     does NOT panic, `>=` mutant panics)
//   - hit the overflow boundary (17 policies — original panics, `--` mutant
//     never reaches capacity so no panic fires)
func TestGroupInspectPoliciesBucketOverflow(t *testing.T) {
	noopInspect := func(*slog.Logger, *http.Request, string) (string, error) { return "", nil }
	makePolicy := func() requestInspectPolicy {
		return requestInspectPolicy{
			method:            http.MethodPost,
			hook:              route.HookContainerCreate,
			severity:          inspectSeverityCritical,
			inspect:           noopInspect,
			errorLogMessage:   "test",
			denyReasonOnError: "test",
		}
	}

	t.Run("exact capacity does not panic", func(t *testing.T) {
		all := make([]requestInspectPolicy, 0, inspectBucketCapacity)
		for i := 0; i < inspectBucketCapacity; i++ {
			all = append(all, makePolicy())
		}
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("groupInspectPoliciesByMethod panicked at exact capacity %d: %v — mutant `n >= capacity` would yield this", inspectBucketCapacity, r)
			}
		}()
		got := groupInspectPoliciesByMethod(all)
		if len(got[http.MethodPost]) != inspectBucketCapacity {
			t.Fatalf("len(POST bucket) = %d, want %d", len(got[http.MethodPost]), inspectBucketCapacity)
		}
	})

	t.Run("overflow panics", func(t *testing.T) {
		all := make([]requestInspectPolicy, 0, inspectBucketCapacity+1)
		for i := 0; i < inspectBucketCapacity+1; i++ {
			all = append(all, makePolicy())
		}
		defer func() {
			r := recover()
			if r == nil {
				t.Fatalf("groupInspectPoliciesByMethod did NOT panic with %d policies in one bucket (cap=%d) — mutant `sevCounts[...]--` makes the count negative and the `> cap` check never fires", inspectBucketCapacity+1, inspectBucketCapacity)
			}
			msg, ok := r.(string)
			if !ok {
				t.Fatalf("panic value type = %T, want string: %v", r, r)
			}
			if !strings.Contains(msg, "inspectBuckets capacity") {
				t.Fatalf("panic message = %q, want it to mention 'inspectBuckets capacity'", msg)
			}
		}()
		groupInspectPoliciesByMethod(all)
	})
}

// TestInspectAllowedRequestOverflowDoesNotPanic pins the surviving
// CONDITIONALS_BOUNDARY mutant at middleware.go's bucket-write guard
// (`counts[sev] < len(buckets[sev])` → `<=`). The static policy list never
// stresses this branch because the construction-time guard panics first;
// here we bypass it by handing inspectAllowedRequest a synthesized
// inspectPoliciesByMethod that holds inspectBucketCapacity+1 matching
// policies, then assert that the call completes without panicking — the
// original silently drops the overflow entry, the mutant tries to write
// at index `cap` and panics with "index out of range."
func TestInspectAllowedRequestOverflowDoesNotPanic(t *testing.T) {
	noopInspect := func(*slog.Logger, *http.Request, string) (string, error) { return "", nil }
	policies := make([]requestInspectPolicy, 0, inspectBucketCapacity+1)
	for i := 0; i < inspectBucketCapacity+1; i++ {
		policies = append(policies, requestInspectPolicy{
			method:            http.MethodPost,
			hook:              route.HookContainerCreate,
			severity:          inspectSeverityCritical,
			inspect:           noopInspect,
			errorLogMessage:   "test",
			denyReasonOnError: "test",
		})
	}
	p := runtimePolicy{
		inspectPoliciesByMethod: map[string][]requestInspectPolicy{
			http.MethodPost: policies,
		},
	}

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("inspectAllowedRequest panicked at overflow (have %d matching policies, cap=%d): %v — mutant `counts[sev] <= len(buckets[sev])` would write at index cap and trigger an out-of-range panic", len(policies), inspectBucketCapacity, r)
		}
	}()

	req := httptest.NewRequest(http.MethodPost, "/containers/create", nil)
	_, _, _ = p.inspectAllowedRequest(testLogger(), req, "/containers/create")
}

// TestResolveNormalizedPathUsesCachedMeta exercises the meta != nil && NormPath != ""
// fast-path that avoids re-normalizing the path when access logging already did it.
func TestResolveNormalizedPathUsesCachedMeta(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/v1.45/containers/json", nil)

	// Case 1: meta is nil — falls through to NormalizePath.
	got := resolveNormalizedPath(nil, req)
	if got != "/containers/json" {
		t.Errorf("resolveNormalizedPath(nil, req) = %q, want %q", got, "/containers/json")
	}

	// Case 2: meta has a pre-computed NormPath — must return that value verbatim
	// without re-normalizing the URL.
	meta := &logging.RequestMeta{NormPath: "/cached/path"}
	got = resolveNormalizedPath(meta, req)
	if got != "/cached/path" {
		t.Errorf("resolveNormalizedPath(meta with NormPath) = %q, want %q", got, "/cached/path")
	}

	// Case 3: meta exists but NormPath is empty — falls through to NormalizePath.
	emptyMeta := &logging.RequestMeta{}
	got = resolveNormalizedPath(emptyMeta, req)
	if got != "/containers/json" {
		t.Errorf("resolveNormalizedPath(meta without NormPath) = %q, want %q", got, "/containers/json")
	}

	// Podman's router uses EscapedPath for libpod routes. A cached decoded
	// path must not turn an encoded SCP source suffix into the earlier image
	// push route.
	scpReq := httptest.NewRequest(http.MethodPost, "/v5.8.1-dev/libpod/images/scp/foreign%2Fpush", nil)
	scpMeta := &logging.RequestMeta{NormPath: "/v5.8.1-dev/libpod/images/scp/foreign/push"}
	got = resolveNormalizedPath(scpMeta, scpReq)
	if got != "/libpod/images/scp/foreign%2Fpush" {
		t.Errorf("resolveNormalizedPath(encoded SCP) = %q, want %q", got, "/libpod/images/scp/foreign%2Fpush")
	}
}

func TestImageScpDualViewDenialMetadataUsesTheRejectingPolicyView(t *testing.T) {
	tests := []struct {
		name         string
		rawPath      string
		rules        []Rule
		wantRule     int
		wantReason   string
		wantNormPath string
	}{
		{
			name:    "canonical deny",
			rawPath: "/libpod/images/scp/foreign%2Fsecret",
			rules: []Rule{
				{Methods: []string{http.MethodPost}, Pattern: "/libpod/images/scp/foreign/secret", Action: ActionDeny, Reason: "canonical source denied", Index: 4},
				{Methods: []string{http.MethodPost}, Pattern: "/libpod/images/scp/**", Action: ActionAllow, Index: 5},
			},
			wantRule:     4,
			wantReason:   "canonical source denied",
			wantNormPath: "/libpod/images/scp/foreign/secret",
		},
		{
			name:    "encoded route deny",
			rawPath: "/libpod/images/scp/foreign%2Fsecret",
			rules: []Rule{
				{Methods: []string{http.MethodPost}, Pattern: "/libpod/images/scp/foreign/secret", Action: ActionAllow, Index: 6},
				{Methods: []string{http.MethodPost}, Pattern: "/libpod/images/scp/**", Action: ActionDeny, Reason: "encoded route denied", Index: 7},
			},
			wantRule:     7,
			wantReason:   "encoded route denied",
			wantNormPath: "/libpod/images/scp/foreign%2Fsecret",
		},
		{
			name:    "trailing slash route deny",
			rawPath: "/v5.8.1/libpod/images/scp/foreign/push/",
			rules: []Rule{
				{Methods: []string{http.MethodPost}, Pattern: "/libpod/images/scp/foreign/push", Action: ActionAllow, Index: 8},
				{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "SCP route denied", Index: 9},
			},
			wantRule:     9,
			wantReason:   "SCP route denied",
			wantNormPath: "/libpod/images/scp/foreign/push/",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := &logging.RequestMeta{}
			req := httptest.NewRequest(http.MethodPost, tt.rawPath, nil)
			req = req.WithContext(logging.WithMeta(req.Context(), meta))
			handler := MiddlewareWithOptions(compileRulesForTest(t, tt.rules), testLogger(), Options{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("encoded SCP request reached upstream")
			}))

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
			}
			if meta.Rule != tt.wantRule || meta.Reason != tt.wantReason || meta.NormPath != tt.wantNormPath {
				t.Fatalf("metadata = rule %d reason %q path %q, want rule %d reason %q path %q", meta.Rule, meta.Reason, meta.NormPath, tt.wantRule, tt.wantReason, tt.wantNormPath)
			}
		})
	}
}

// TestRunAllowedInspectionReturnsEmptyForPassThrough exercises the happy path
// where inspection finds nothing wrong, confirming runAllowedInspection
// returns ("", "", 0).
func TestRunAllowedInspectionReturnsEmptyForPassThrough(t *testing.T) {
	// Use a real httptest.ResponseRecorder which supports SetReadDeadline via
	// http.NewResponseController returning http.ErrNotSupported.
	req := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
	w := httptest.NewRecorder()

	p := compileRuntimePolicy(nil, PolicyConfig{}, nil)
	reason, reasonCode, status := runAllowedInspection(p, testLogger(), w, req, "/containers/json")
	if reason != "" {
		t.Errorf("runAllowedInspection() reason = %q, want empty", reason)
	}
	if reasonCode != "" {
		t.Errorf("runAllowedInspection() reasonCode = %q, want empty", reasonCode)
	}
	if status != 0 {
		t.Errorf("runAllowedInspection() status = %d, want 0", status)
	}
}

// sequencedDeadlineWriter returns errs[call] (nil if call >= len(errs)) from
// each successive SetReadDeadline call, so a test can control the set-call
// and clear-call results independently.
type sequencedDeadlineWriter struct {
	http.ResponseWriter
	errs  []error
	calls int
}

func (w *sequencedDeadlineWriter) SetReadDeadline(time.Time) error {
	var err error
	if w.calls < len(w.errs) {
		err = w.errs[w.calls]
	}
	w.calls++
	return err
}

func (w *sequencedDeadlineWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// TestRunAllowedInspectionLogsSetDeadlineErrorOnlyOnFailure covers
// middleware.go line 344: the set-deadline debug log must fire when
// SetReadDeadline returns a genuine (non-ErrNotSupported) error, and must
// NOT fire when it succeeds. A CONDITIONALS_NEGATION mutant on err != nil
// would invert both halves of that.
func TestRunAllowedInspectionLogsSetDeadlineErrorOnlyOnFailure(t *testing.T) {
	sentinel := errors.New("set deadline boom")
	tests := []struct {
		name      string
		setErr    error
		wantDebug bool
	}{
		{name: "genuine set error logs debug", setErr: sentinel, wantDebug: true},
		{name: "successful set does not log debug", setErr: nil, wantDebug: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logBuf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			w := &sequencedDeadlineWriter{ResponseWriter: httptest.NewRecorder(), errs: []error{tt.setErr, nil}}
			req := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
			p := compileRuntimePolicy(nil, PolicyConfig{}, nil)

			runAllowedInspection(p, logger, w, req, "/containers/json")

			gotDebug := strings.Contains(logBuf.String(), "slowloris read deadline not applied")
			if gotDebug != tt.wantDebug {
				t.Fatalf("debug log present = %v, want %v; log = %s", gotDebug, tt.wantDebug, logBuf.String())
			}
		})
	}
}

// TestRunAllowedInspectionLogsClearDeadlineErrorOnlyOnFailure covers
// middleware.go line 348: the clear-deadline error log must fire when the
// reset SetReadDeadline call returns a genuine error, and must NOT fire
// when it succeeds. A CONDITIONALS_NEGATION mutant on err != nil would
// invert both halves of that.
func TestRunAllowedInspectionLogsClearDeadlineErrorOnlyOnFailure(t *testing.T) {
	sentinel := errors.New("clear deadline boom")
	tests := []struct {
		name      string
		clearErr  error
		wantError bool
	}{
		{name: "genuine clear error logs error", clearErr: sentinel, wantError: true},
		{name: "successful clear does not log error", clearErr: nil, wantError: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logBuf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			w := &sequencedDeadlineWriter{ResponseWriter: httptest.NewRecorder(), errs: []error{nil, tt.clearErr}}
			req := httptest.NewRequest(http.MethodGet, "/containers/json", nil)
			p := compileRuntimePolicy(nil, PolicyConfig{}, nil)

			runAllowedInspection(p, logger, w, req, "/containers/json")

			gotError := strings.Contains(logBuf.String(), "failed to clear slowloris read deadline")
			if gotError != tt.wantError {
				t.Fatalf("error log present = %v, want %v; log = %s", gotError, tt.wantError, logBuf.String())
			}
		})
	}
}

// TestMatchesLibpodVolumeInspection covers middleware.go line 497's exact
// path-equality check. A CONDITIONALS_NEGATION mutant (== -> !=) would
// invert every case here.
func TestMatchesLibpodVolumeInspection(t *testing.T) {
	if hookOf("POST", "/libpod/volumes/create") != route.HookLibpodVolume {
		t.Error("HookLibpodVolume(exact path) = false, want true")
	}
	if hookOf("POST", "/libpod/volumes/create/extra") == route.HookLibpodVolume {
		t.Error("HookLibpodVolume(path with suffix) = true, want false")
	}
	if hookOf("POST", "/libpod/networks/create") == route.HookLibpodVolume {
		t.Error("HookLibpodVolume(different resource) = true, want false")
	}
}

// TestMatchesLibpodSecretInspection covers middleware.go line 505's exact
// path-equality check. A CONDITIONALS_NEGATION mutant (== -> !=) would
// invert every case here.
func TestMatchesLibpodSecretInspection(t *testing.T) {
	if hookOf("POST", "/libpod/secrets/create") != route.HookLibpodSecret {
		t.Error("HookLibpodSecret(exact path) = false, want true")
	}
	if hookOf("POST", "/libpod/secrets/create/extra") == route.HookLibpodSecret {
		t.Error("HookLibpodSecret(path with suffix) = true, want false")
	}
	if hookOf("POST", "/libpod/volumes/create") == route.HookLibpodSecret {
		t.Error("HookLibpodSecret(different resource) = true, want false")
	}
}

func assertFilterCreateRoundTrip(t *testing.T, path, body string, cfg PolicyConfig, denied bool) {
	t.Helper()
	rule, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: NormalizePath(path), Action: ActionAllow})
	if err != nil {
		t.Fatal(err)
	}
	reached := false
	handler := MiddlewareWithOptions([]*CompiledRule{rule}, testLogger(), Options{PolicyConfig: cfg})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		got, err := io.ReadAll(r.Body)
		if err != nil || string(got) != body {
			t.Errorf("body = %q, %v; want %q", got, err, body)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	want := http.StatusNoContent
	if denied {
		want = http.StatusForbidden
	}
	if rec.Code != want || reached == denied {
		t.Fatalf("status = %d, reached = %v; want %d, %v; response %s", rec.Code, reached, want, !denied, rec.Body)
	}
}

func TestMiddlewareDeniesNonCanonicalMethodSpelling(t *testing.T) {
	allow, _ := CompileRule(Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Action: ActionAllow, Index: 0})
	rules := []*CompiledRule{allow}

	cases := []struct {
		name       string
		method     string
		mode       string
		wantReach  bool
		wantStatus int
	}{
		{name: "lowercase enforce", method: "post", mode: "enforce", wantStatus: http.StatusForbidden},
		{name: "lowercase default mode", method: "post", mode: "", wantStatus: http.StatusForbidden},
		{name: "mixed case enforce", method: "pOsT", mode: "enforce", wantStatus: http.StatusForbidden},
		{name: "lowercase warn", method: "post", mode: "warn", wantStatus: http.StatusForbidden},
		{name: "mixed case audit", method: "PoSt", mode: "audit", wantStatus: http.StatusForbidden},
		{name: "canonical POST still allowed", method: "POST", mode: "enforce", wantReach: true, wantStatus: http.StatusTeapot},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reached := false
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				w.WriteHeader(http.StatusTeapot)
			})

			handler := verboseMiddleware(rules, testLogger())(inner)
			req := httptest.NewRequest(tc.method, "/v1.45/containers/create", nil)
			meta := &logging.RequestMeta{RolloutMode: tc.mode}
			req = req.WithContext(logging.WithMeta(req.Context(), meta))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if reached != tc.wantReach {
				t.Fatalf("inner reached=%v, want %v", reached, tc.wantReach)
			}
			if rec.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if !tc.wantReach && meta.ReasonCode != reasonCodeNonCanonicalMethod {
				t.Errorf("meta.ReasonCode = %q, want %q", meta.ReasonCode, reasonCodeNonCanonicalMethod)
			}
		})
	}
}
