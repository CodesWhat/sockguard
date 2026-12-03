package filter

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func mustCompileRule(t *testing.T, r Rule) *CompiledRule {
	t.Helper()
	cr, err := CompileRule(r)
	if err != nil {
		t.Fatalf("CompileRule(%+v) error = %v", r, err)
	}
	return cr
}

func TestCompileRuleHoldRequiresDenyAction(t *testing.T) {
	tests := []struct {
		name    string
		action  Action
		wantErr bool
	}{
		{"hold with deny action", ActionDeny, false},
		{"hold with allow action", ActionAllow, true},
		{"hold with empty action", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cr, err := CompileRule(Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Action: tt.action, Hold: true})
			if (err != nil) != tt.wantErr {
				t.Fatalf("CompileRule error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && (!cr.Hold || cr.Action != ActionDeny) {
				t.Fatalf("compiled = {Hold:%v Action:%q}, want hold deny", cr.Hold, cr.Action)
			}
		})
	}
}

func TestProjectHoldToAllow(t *testing.T) {
	hold := mustCompileRule(t, Rule{Methods: []string{"GET"}, Pattern: "/containers/*/archive", Action: ActionDeny, Hold: true, Index: 0})
	deny := mustCompileRule(t, Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Index: 1})
	rules := []*CompiledRule{hold, deny}

	projected := ProjectHoldToAllow(rules)
	if projected[0] == hold {
		t.Fatal("hold rule must be cloned, not mutated in place")
	}
	if projected[0].Action != ActionAllow || projected[0].Hold {
		t.Fatalf("projected hold = {Action:%q Hold:%v}, want a plain allow", projected[0].Action, projected[0].Hold)
	}
	if projected[1] != deny {
		t.Fatal("non-hold rules must be shared, not copied")
	}
	if hold.Action != ActionDeny || !hold.Hold {
		t.Fatal("ProjectHoldToAllow modified its input")
	}

	req := httptest.NewRequest(http.MethodGet, "/containers/abc/archive", nil)
	if action, _, _ := EvaluateStatic(projected, req); action != ActionAllow {
		t.Fatalf("static evaluation of projected rules = %q, want allow", action)
	}
	if action, _, _ := EvaluateStatic(rules, req); action != ActionDeny {
		t.Fatalf("static evaluation of the original rules = %q, want deny", action)
	}
}

// A hold rule is deny-like for matching: a constrained one matches a request
// whose query or body cannot be evaluated, so [hold when X, allow] can't be
// dodged with something the matcher cannot read.
func TestHoldRuleMatchesFailClosed(t *testing.T) {
	body := func(s string) io.ReadCloser { return io.NopCloser(strings.NewReader(s)) }
	fallthroughAllow := mustCompileRule(t, Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionAllow, Index: 1})

	tests := []struct {
		name      string
		hold      Rule
		method    string
		target    string
		body      io.ReadCloser
		wantHold  bool
		wantIndex int
	}{
		{
			name:     "query satisfied",
			hold:     Rule{Methods: []string{"POST"}, Pattern: "/containers/*/kill", Query: map[string][]string{"signal": {"KILL"}}},
			method:   http.MethodPost,
			target:   "/containers/abc/kill?signal=KILL",
			wantHold: true,
		},
		{
			name:     "query unparseable",
			hold:     Rule{Methods: []string{"POST"}, Pattern: "/containers/*/kill", Query: map[string][]string{"signal": {"KILL"}}},
			method:   http.MethodPost,
			target:   "/containers/abc/kill?signal=%zz",
			wantHold: true,
		},
		{
			name:     "query constraint not met falls through",
			hold:     Rule{Methods: []string{"POST"}, Pattern: "/containers/*/kill", Query: map[string][]string{"signal": {"KILL"}}},
			method:   http.MethodPost,
			target:   "/containers/abc/kill?signal=HUP",
			wantHold: false,
		},
		{
			name:     "body satisfied",
			hold:     Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Body: map[string][]string{"Image": {"evil*"}}},
			method:   http.MethodPost,
			target:   "/containers/create",
			body:     body(`{"Image":"evil:1"}`),
			wantHold: true,
		},
		{
			name:     "body unreadable",
			hold:     Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Body: map[string][]string{"Image": {"evil*"}}},
			method:   http.MethodPost,
			target:   "/containers/create",
			body:     body(`not json`),
			wantHold: true,
		},
		{
			name:     "body absent",
			hold:     Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Body: map[string][]string{"Image": {"evil*"}}},
			method:   http.MethodPost,
			target:   "/containers/create",
			wantHold: true,
		},
		{
			name:     "body constraint not met falls through",
			hold:     Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Body: map[string][]string{"Image": {"evil*"}}},
			method:   http.MethodPost,
			target:   "/containers/create",
			body:     body(`{"Image":"alpine"}`),
			wantHold: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.hold.Action = ActionDeny
			tt.hold.Hold = true
			tt.hold.Index = 0
			rules := []*CompiledRule{mustCompileRule(t, tt.hold), fallthroughAllow}
			req := httptest.NewRequest(tt.method, tt.target, tt.body)
			action, index, _ := Evaluate(rules, req)
			if tt.wantHold {
				if action != ActionDeny || index != 0 {
					t.Fatalf("Evaluate = (%q, %d), want the hold rule (deny, 0)", action, index)
				}
				return
			}
			if action != ActionAllow || index != 1 {
				t.Fatalf("Evaluate = (%q, %d), want the fallthrough allow (allow, 1)", action, index)
			}
		})
	}
}

func TestHoldRuleIndexesAmbiguousIndexIsNotAHold(t *testing.T) {
	hold := mustCompileRule(t, Rule{Methods: []string{"*"}, Pattern: "/a", Action: ActionDeny, Hold: true, Index: 3})
	plain := mustCompileRule(t, Rule{Methods: []string{"*"}, Pattern: "/b", Action: ActionDeny, Index: 3})
	other := mustCompileRule(t, Rule{Methods: []string{"*"}, Pattern: "/c", Action: ActionDeny, Hold: true, Index: 4})

	got := holdRuleIndexes([]*CompiledRule{hold, plain, other})
	if _, ok := got[3]; ok {
		t.Fatal("index 3 is shared with a non-hold rule and must not read as a hold")
	}
	if _, ok := got[4]; !ok {
		t.Fatal("index 4 is a lone hold and must be recorded")
	}
	if got := holdRuleIndexes([]*CompiledRule{plain}); got != nil {
		t.Fatalf("no holds = %v, want nil", got)
	}
}

func TestMiddlewareHoldRuleIsADenyWithoutApprovals(t *testing.T) {
	rules := []*CompiledRule{
		mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Action: ActionDeny, Hold: true, Reason: "needs an operator", Index: 0}),
		mustCompileRule(t, Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionAllow, Index: 1}),
	}

	tests := []struct {
		name          string
		mode          string
		target        string
		wantForwarded bool
		wantStatus    int
		wantDecision  string
		wantCode      string
	}{
		{"enforce refuses", "", "/containers/create", false, http.StatusForbidden, "deny", "matched_hold_rule"},
		{"explicit enforce refuses", "enforce", "/containers/create", false, http.StatusForbidden, "deny", "matched_hold_rule"},
		{"warn forwards as would_deny", "warn", "/containers/create", true, http.StatusTeapot, logging.DecisionWouldDeny, "matched_hold_rule"},
		{"audit forwards as would_deny", "audit", "/containers/create", true, http.StatusTeapot, logging.DecisionWouldDeny, "matched_hold_rule"},
		{"other routes keep their allow", "", "/containers/json", true, http.StatusTeapot, "allow", "matched_allow_rule"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			forwarded := false
			inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				forwarded = true
				w.WriteHeader(http.StatusTeapot)
			})
			handler := MiddlewareWithOptions(rules, testLogger(), Options{})(inner)
			method := http.MethodPost
			if tt.target == "/containers/json" {
				method = http.MethodGet
			}
			req := httptest.NewRequest(method, tt.target, strings.NewReader(`{"Image":"alpine"}`))
			meta := &logging.RequestMeta{RolloutMode: tt.mode}
			req = req.WithContext(logging.WithMeta(req.Context(), meta))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if forwarded != tt.wantForwarded {
				t.Fatalf("forwarded = %v, want %v", forwarded, tt.wantForwarded)
			}
			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if meta.Decision != tt.wantDecision {
				t.Errorf("Decision = %q, want %q", meta.Decision, tt.wantDecision)
			}
			if meta.ReasonCode != tt.wantCode {
				t.Errorf("ReasonCode = %q, want %q", meta.ReasonCode, tt.wantCode)
			}
		})
	}
}

// A deny rule and a hold rule at the same position of different lists must not
// bleed: the hold reason code belongs to the rule that matched.
func TestMiddlewareDenyRuleKeepsItsReasonCodeNextToAHold(t *testing.T) {
	rules := []*CompiledRule{
		mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/containers/create", Action: ActionDeny, Hold: true, Index: 0}),
		mustCompileRule(t, Rule{Methods: []string{"DELETE"}, Pattern: "/containers/*", Action: ActionDeny, Index: 1}),
	}
	handler := MiddlewareWithOptions(rules, testLogger(), Options{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("a deny must not forward")
	}))
	req := httptest.NewRequest(http.MethodDelete, "/containers/abc", nil)
	meta := &logging.RequestMeta{}
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if meta.ReasonCode != "matched_deny_rule" {
		t.Fatalf("ReasonCode = %q, want matched_deny_rule", meta.ReasonCode)
	}
}
