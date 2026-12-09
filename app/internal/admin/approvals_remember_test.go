package admin

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

// withSuggest rebuilds the fixture's handler with a rule suggester.
func (f *approvalsFixture) withSuggest(s RuleSuggester) {
	terminal := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) })
	f.handler = NewApprovalsInterceptor(ApprovalsOptions{
		Registry: f.reg,
		Audit:    f.audit,
		Suggest:  s,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})(terminal)
}

func decisionWith(decision, seen string, remember bool) string {
	b, _ := json.Marshal(map[string]any{"decision": decision, "seen": seen, "remember": remember})
	return string(b)
}

type decidedBody struct {
	State      string `json:"state"`
	Suggestion *struct {
		Snippet string `json:"snippet"`
		Reason  string `json:"reason"`
	} `json:"suggestion"`
}

func TestApprovalsRememberReturnsASuggestion(t *testing.T) {
	tests := []struct {
		name        string
		suggest     RuleSuggester
		remember    bool
		decision    string
		wantNil     bool
		wantSnippet string
		wantReason  string
		wantSteps   []string
		wantPath    string
	}{
		{
			name: "remember with a suggestion",
			suggest: func(approvals.Entry) RuleSuggestion {
				return RuleSuggestion{Snippet: "rules:\n", Path: "/containers/create"}
			},
			remember:    true,
			decision:    "approve",
			wantSnippet: "rules:\n",
			wantSteps:   []string{"approve_attempted", "approved", "rule_suggested"},
			wantPath:    "/containers/create",
		},
		{
			name:       "an unsafe path approves with no suggestion",
			suggest:    func(approvals.Entry) RuleSuggestion { return RuleSuggestion{Reason: "no safe suggestion: path"} },
			remember:   true,
			decision:   "approve",
			wantReason: "no safe suggestion: path",
			wantSteps:  []string{"approve_attempted", "approved"},
		},
		{
			name:       "an empty reason still says there is no suggestion",
			suggest:    func(approvals.Entry) RuleSuggestion { return RuleSuggestion{} },
			remember:   true,
			decision:   "approve",
			wantReason: "no safe suggestion",
			wantSteps:  []string{"approve_attempted", "approved"},
		},
		{
			name:       "no suggester approves with no suggestion",
			suggest:    nil,
			remember:   true,
			decision:   "approve",
			wantReason: "no safe suggestion: rule suggestions are not available here",
			wantSteps:  []string{"approve_attempted", "approved"},
		},
		{
			name: "no remember means no suggestion",
			suggest: func(approvals.Entry) RuleSuggestion {
				t.Fatal("suggester ran without remember")
				return RuleSuggestion{}
			},
			remember:  false,
			decision:  "approve",
			wantNil:   true,
			wantSteps: []string{"approve_attempted", "approved"},
		},
		{
			name:      "a denial ignores remember",
			suggest:   func(approvals.Entry) RuleSuggestion { t.Fatal("suggester ran on a denial"); return RuleSuggestion{} },
			remember:  true,
			decision:  "deny",
			wantNil:   true,
			wantSteps: []string{"denied"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newApprovalsFixture(t)
			f.withSuggest(tt.suggest)
			e := f.ask(t)

			rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decisionWith(tt.decision, e.RenderSHA256, tt.remember))
			if rec.Code != http.StatusOK {
				t.Fatalf("decide = %d %s", rec.Code, rec.Body.String())
			}
			var got decidedBody
			decodeInto(t, rec, &got)
			if tt.wantNil {
				if got.Suggestion != nil {
					t.Fatalf("suggestion = %+v, want none", got.Suggestion)
				}
			} else {
				if got.Suggestion == nil || got.Suggestion.Snippet != tt.wantSnippet || got.Suggestion.Reason != tt.wantReason {
					t.Fatalf("suggestion = %+v, want snippet %q reason %q", got.Suggestion, tt.wantSnippet, tt.wantReason)
				}
			}
			if steps := f.audit.steps(); !slices.Equal(steps, tt.wantSteps) {
				t.Fatalf("audit steps = %v, want %v", steps, tt.wantSteps)
			}
			// Remembering never changes the approval itself.
			entry, err := f.reg.Get(e.ID)
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			wantState := approvals.StateApproved
			if tt.decision == "deny" {
				wantState = approvals.StateDenied
			}
			if entry.State != wantState {
				t.Fatalf("state = %s, want %s", entry.State, wantState)
			}
			if tt.decision == "deny" {
				for _, r := range f.audit.records {
					if r.Remember {
						t.Fatalf("audit record %q has Remember set on a denial", r.Step)
					}
				}
			}
			if tt.wantPath != "" {
				last := f.audit.records[len(f.audit.records)-1]
				if last.Step != logging.ApprovalStepRuleSuggested || last.SuggestedPath != tt.wantPath || last.ApprovalID != e.ID || last.Approver == nil {
					t.Fatalf("rule_suggested record = %+v", last)
				}
			}
		})
	}
}

// The suggester sees the ask's envelope, and a refused or repeated decision
// never reaches it.
func TestApprovalsRememberOnlyAfterACommittedApproval(t *testing.T) {
	f := newApprovalsFixture(t)
	calls := 0
	f.withSuggest(func(e approvals.Entry) RuleSuggestion {
		calls++
		if e.Info.Rule != 3 || e.Info.Path != "/containers/create" || e.Profile != "ci" {
			t.Errorf("suggester got %+v", e)
		}
		return RuleSuggestion{Snippet: "rules:\n", Path: "/containers/create"}
	})
	e := f.ask(t)

	if rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decisionWith("approve", "wrong", true)); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("wrong digest = %d", rec.Code)
	}
	if calls != 0 {
		t.Fatalf("suggester ran for a refused approval")
	}
	if rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decisionWith("approve", e.RenderSHA256, true)); rec.Code != http.StatusOK {
		t.Fatalf("approve = %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decisionWith("approve", e.RenderSHA256, true)); rec.Code != http.StatusConflict {
		t.Fatalf("second approve = %d, want 409", rec.Code)
	}
	if calls != 1 {
		t.Fatalf("suggester ran %d times, want 1", calls)
	}
}

// An absent audit sink never costs the operator the suggestion
// of an approval that already went through.
func TestApprovalsRememberWithoutAuditSink(t *testing.T) {
	f := newApprovalsFixture(t)
	f.audit.enabled = false
	f.withSuggest(func(approvals.Entry) RuleSuggestion { return RuleSuggestion{Snippet: "rules:\n", Path: "/x"} })
	e := f.ask(t)

	rec := f.do(http.MethodPost, "/admin/approvals/"+e.ID, decisionWith("approve", e.RenderSHA256, true))
	var got decidedBody
	decodeInto(t, rec, &got)
	if rec.Code != http.StatusOK || got.Suggestion == nil || got.Suggestion.Snippet == "" {
		t.Fatalf("decide = %d %s", rec.Code, rec.Body.String())
	}
	if steps := f.audit.steps(); len(steps) != 0 {
		t.Fatalf("audit steps = %v, want none without a sink", steps)
	}
}
