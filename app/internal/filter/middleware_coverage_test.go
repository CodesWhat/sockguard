package filter

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

func enforceLabelMutation() MutationOptions {
	return MutationOptions{Rules: []MutationRuleOptions{{
		ID:           "label",
		Mode:         "enforce",
		Surfaces:     []string{mutationSurfaceContainerCreate},
		InjectLabels: &InjectLabelsMutationOptions{Labels: map[string]string{"com.example.team": "platform"}},
	}}}
}

// A warn or audit rollout forwards a rule-denied request, but the mandatory
// enforce-mode rewrite must still be applied first, and a rewrite that cannot
// be applied must stop the forward.
func TestMiddlewareRolloutAppliesRequiredMutationsToRuleDeniedRequests(t *testing.T) {
	denyAll, err := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	rules := []*CompiledRule{denyAll}

	tests := []struct {
		name          string
		mode          string
		body          io.Reader
		wantForwarded bool
		wantStatus    int
		wantDecision  string
		wantCode      string
		wantBodyHas   string
	}{
		{
			name: "warn forwards after the rewrite", mode: "warn", body: strings.NewReader(`{"Image":"alpine"}`),
			wantForwarded: true, wantStatus: http.StatusTeapot, wantDecision: logging.DecisionWouldDeny, wantBodyHas: "com.example.team",
		},
		{
			name: "audit forwards after the rewrite", mode: "audit", body: strings.NewReader(`{"Image":"alpine"}`),
			wantForwarded: true, wantStatus: http.StatusTeapot, wantDecision: logging.DecisionWouldDeny, wantBodyHas: "com.example.team",
		},
		{
			name: "ambiguous body that cannot be rewritten is refused", mode: "warn", body: strings.NewReader("{\"Image\":\"alpine\",\"Labels\":{\"İstanbul\":\"1\"}}"),
			wantStatus: http.StatusBadRequest, wantDecision: "deny", wantCode: reasonCodeRequestBodyAmbiguous,
		},
		{
			name: "unreadable body is refused, not forwarded unmodified", mode: "audit", body: failingBody{},
			wantStatus: http.StatusForbidden, wantDecision: "deny", wantCode: reasonCodeRequestBodyInspectionFailed,
		},
		{
			name: "enforce mode never reaches the mutation fallback", mode: "enforce", body: strings.NewReader(`{"Image":"alpine"}`),
			wantStatus: http.StatusForbidden, wantDecision: "deny", wantCode: reasonCodeMatchedDenyRule,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var forwardedBody string
			forwarded := false
			inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				forwarded = true
				b, _ := io.ReadAll(r.Body)
				forwardedBody = string(b)
				w.WriteHeader(http.StatusTeapot)
			})
			handler := MiddlewareWithOptions(rules, testLogger(), Options{Mutation: enforceLabelMutation()})(inner)
			req := httptest.NewRequest(http.MethodPost, "/containers/create", tt.body)
			meta := &logging.RequestMeta{RolloutMode: tt.mode}
			req = req.WithContext(logging.WithMeta(req.Context(), meta))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if forwarded != tt.wantForwarded {
				t.Fatalf("forwarded = %v, want %v (status %d)", forwarded, tt.wantForwarded, rec.Code)
			}
			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if meta.Decision != tt.wantDecision {
				t.Errorf("Decision = %q, want %q", meta.Decision, tt.wantDecision)
			}
			if tt.wantCode != "" && meta.ReasonCode != tt.wantCode {
				t.Errorf("ReasonCode = %q, want %q", meta.ReasonCode, tt.wantCode)
			}
			if tt.wantBodyHas != "" && !strings.Contains(forwardedBody, tt.wantBodyHas) {
				t.Errorf("forwarded body %q lacks the injected label %q", forwardedBody, tt.wantBodyHas)
			}
		})
	}
}

func TestRunRequiredMutationsOutcomes(t *testing.T) {
	enforce := newContainerCreateMutationPolicy(newMutationEngine(enforceLabelMutation()))
	warnOnly := newContainerCreateMutationPolicy(newMutationEngine(MutationOptions{Rules: []MutationRuleOptions{{
		ID: "label", Mode: "warn", Surfaces: []string{mutationSurfaceContainerCreate},
		InjectLabels: &InjectLabelsMutationOptions{Labels: map[string]string{"a": "b"}},
	}}}))
	entry := func(fn inspectorFunc) requestInspectPolicy {
		return requestInspectPolicy{method: http.MethodPost, hook: route.HookContainerCreate, inspect: fn, errorLogMessage: "x", denyReasonOnError: "unable to apply mutations"}
	}
	fails := func(err error) inspectorFunc {
		return func(*slog.Logger, *http.Request, string) (string, error) { return "", err }
	}

	tests := []struct {
		name       string
		method     string
		mutation   mutationPolicy
		inspect    inspectorFunc
		wantFailed bool
		wantReason string
		wantCode   string
		wantStatus int
	}{
		{name: "clean rewrite does not fail", method: http.MethodPost, mutation: enforce, inspect: fails(nil)},
		{name: "other method is skipped", method: http.MethodGet, mutation: enforce, inspect: fails(errors.New("must not run"))},
		{name: "surface without an enforce rule is skipped", method: http.MethodPost, mutation: warnOnly, inspect: fails(errors.New("must not run"))},
		{
			name: "inspector deny reason is a policy denial", method: http.MethodPost, mutation: enforce,
			inspect:    func(*slog.Logger, *http.Request, string) (string, error) { return "mutation conflict", nil },
			wantFailed: true, wantReason: "mutation conflict", wantCode: reasonCodeRequestBodyPolicyDenied, wantStatus: http.StatusForbidden,
		},
		{
			name: "plain error fails closed with the entry's deny reason", method: http.MethodPost, mutation: enforce,
			inspect:    fails(errors.New("disk on fire")),
			wantFailed: true, wantReason: "unable to apply mutations", wantCode: reasonCodeRequestBodyInspectionFailed, wantStatus: http.StatusForbidden,
		},
		{
			name: "rejection with its own code keeps status and code", method: http.MethodPost, mutation: enforce,
			inspect:    fails(newRequestRejectionErrorWithCode(http.StatusConflict, "custom_code", "custom reason")),
			wantFailed: true, wantReason: "custom reason", wantCode: "custom_code", wantStatus: http.StatusConflict,
		},
		{
			name: "rejection without a code derives one from its status", method: http.MethodPost, mutation: enforce,
			inspect:    fails(newRequestRejectionError(http.StatusRequestEntityTooLarge, "too big")),
			wantFailed: true, wantReason: "too big", wantCode: requestRejectionReasonCode(http.StatusRequestEntityTooLarge), wantStatus: http.StatusRequestEntityTooLarge,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := runtimePolicy{requiredMutations: []requiredMutation{{policy: entry(tt.inspect), mutation: tt.mutation}}}
			req := httptest.NewRequest(tt.method, "/containers/create", strings.NewReader(`{}`))
			reason, code, status, failed := runRequiredMutations(policy, testLogger(), httptest.NewRecorder(), req, "/containers/create")
			if failed != tt.wantFailed || reason != tt.wantReason || code != tt.wantCode || status != tt.wantStatus {
				t.Fatalf("got (%q, %q, %d, %v), want (%q, %q, %d, %v)", reason, code, status, failed, tt.wantReason, tt.wantCode, tt.wantStatus, tt.wantFailed)
			}
		})
	}
}
