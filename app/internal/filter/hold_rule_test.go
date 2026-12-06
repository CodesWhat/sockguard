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

// A hold on one path view must not waive a separate deny on the other view of
// the libpod image-SCP route. Views that evaluate differently are not holdable.
func TestEvaluateHoldDivergentPathViewsDeny(t *testing.T) {
	const target = "/libpod/images/scp/foreign%2Fsecret"
	holdDecoded := mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/libpod/images/scp/foreign/secret", Action: ActionDeny, Hold: true, Index: 0})
	holdEncoded := mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/libpod/images/scp/foreign%2Fsecret", Action: ActionDeny, Hold: true, Index: 2})
	denyEncoded := mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/libpod/images/scp/**", Action: ActionDeny, Reason: "encoded route denied", Index: 1})
	allowAll := mustCompileRule(t, Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionAllow, Index: 3})

	tests := []struct {
		name       string
		rules      []*CompiledRule
		wantIndex  int
		wantReason string
		wantHold   bool
	}{
		{"hold on decoded, deny on route", []*CompiledRule{holdDecoded, denyEncoded}, -1, ReasonDivergentPathViews, false},
		{"hold on decoded, allow on route", []*CompiledRule{holdDecoded, allowAll}, -1, ReasonDivergentPathViews, false},
		{"allow on decoded, hold on route", []*CompiledRule{holdEncoded, allowAll}, -1, ReasonDivergentPathViews, false},
		{"views agree on one hold", []*CompiledRule{mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/libpod/images/scp/**", Action: ActionDeny, Hold: true, Index: 4}), allowAll}, 4, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, target, nil)
			norm, route, encoded := resolveNormalizedRoute(nil, req)
			if !encoded {
				t.Fatal("test request must take the encoded SCP path")
			}
			action, index, reason, _ := evaluateRequestPolicy(tt.rules, req, norm, route, encoded)
			if action != ActionDeny {
				t.Fatalf("action = %q, want deny", action)
			}
			if index != tt.wantIndex {
				t.Fatalf("index = %d, want %d", index, tt.wantIndex)
			}
			if tt.wantReason != "" && reason != tt.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tt.wantReason)
			}
			var found *CompiledRule
			for _, r := range tt.rules {
				if r.Index == index {
					found = r
				}
			}
			if got := found != nil && found.Hold; got != tt.wantHold {
				t.Fatalf("lands on a hold rule = %v, want %v", got, tt.wantHold)
			}
		})
	}

	// The middleware must not treat the divergent denial as a hold.
	handler := MiddlewareWithOptions([]*CompiledRule{holdDecoded, denyEncoded}, testLogger(), Options{})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("a divergent request must not forward")
	}))
	req := httptest.NewRequest(http.MethodPost, target, nil)
	meta := &logging.RequestMeta{}
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || meta.ReasonCode == "matched_hold_rule" {
		t.Fatalf("status = %d reason code = %q, want a plain 403 that is not a hold", rec.Code, meta.ReasonCode)
	}
}

// When both Podman path views reach the same hold rule, the path handed to
// inspectors is the route path Podman dispatches, as on the both-allow branch.
func TestEvaluateHoldBothViewsReturnRoutePath(t *testing.T) {
	hold := mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/libpod/images/scp/**", Action: ActionDeny, Hold: true, Index: 0})
	req := httptest.NewRequest(http.MethodPost, "/libpod/images/scp/foreign%2Fsecret", nil)
	norm, route, encoded := resolveNormalizedRoute(nil, req)
	if !encoded {
		t.Fatal("test request must take the encoded SCP path")
	}
	_, index, _, path := evaluateRequestPolicy([]*CompiledRule{hold}, req, norm, route, encoded)
	if index != 0 {
		t.Fatalf("index = %d, want the hold rule", index)
	}
	if path != route {
		t.Fatalf("path = %q, want route path %q", path, route)
	}
	if path == NormalizePath(req.URL.Path) {
		t.Fatalf("path = %q must differ from the decoded path", path)
	}
}

// A hold rule's scope is read under allow-side semantics before an ask: the
// body has to have been readable and a constrained query key has to appear once.
func TestHoldScopeHolds(t *testing.T) {
	tests := []struct {
		name  string
		rule  Rule
		query string
		body  string
		want  bool
	}{
		{"unconstrained rule", Rule{Methods: []string{"POST"}, Pattern: "/x"}, "a=1&a=2", `garbage`, true},
		{"query once", Rule{Methods: []string{"POST"}, Pattern: "/x", Query: map[string][]string{"signal": {"KILL"}}}, "signal=KILL", "", true},
		{"query repeated matching value", Rule{Methods: []string{"POST"}, Pattern: "/x", Query: map[string][]string{"signal": {"KILL"}}}, "signal=KILL&signal=KILL", "", false},
		{"query repeated with a second value", Rule{Methods: []string{"POST"}, Pattern: "/x", Query: map[string][]string{"signal": {"KILL"}}}, "signal=KILL&signal=HUP", "", false},
		{"query repeated in another case", Rule{Methods: []string{"POST"}, Pattern: "/x", Query: map[string][]string{"signal": {"KILL"}}}, "signal=KILL&Signal=HUP", "", false},
		{"query only in another case", Rule{Methods: []string{"POST"}, Pattern: "/x", Query: map[string][]string{"signal": {"KILL"}}}, "Signal=KILL", "", false},
		{"query unparseable", Rule{Methods: []string{"POST"}, Pattern: "/x", Query: map[string][]string{"signal": {"KILL"}}}, "signal=%zz", "", false},
		{"body readable", Rule{Methods: []string{"POST"}, Pattern: "/x", Body: map[string][]string{"Image": {"evil*"}}}, "", `{"Image":"evil:1"}`, true},
		{"body unreadable", Rule{Methods: []string{"POST"}, Pattern: "/x", Body: map[string][]string{"Image": {"evil*"}}}, "", `not json`, false},
		{"body empty", Rule{Methods: []string{"POST"}, Pattern: "/x", Body: map[string][]string{"Image": {"evil*"}}}, "", ``, false},
		{"body ambiguous", Rule{Methods: []string{"POST"}, Pattern: "/x", Body: map[string][]string{"Image": {"evil*"}}}, "", `{"Image":"evil:1","image":"alpine"}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.rule.Action = ActionDeny
			tt.rule.Hold = true
			cr := mustCompileRule(t, tt.rule)
			if got := cr.HoldScopeHolds(tt.query, []byte(tt.body)); got != tt.want {
				t.Fatalf("HoldScopeHolds = %v, want %v", got, tt.want)
			}
		})
	}
	plain := mustCompileRule(t, Rule{Methods: []string{"POST"}, Pattern: "/x", Action: ActionDeny})
	if plain.HoldScopeHolds("", nil) {
		t.Fatal("a rule that is not a hold never holds")
	}
}
