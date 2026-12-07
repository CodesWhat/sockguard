package cmd

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// newRememberEnv is the approvals admin env with the hold rule of
// approvalsTestRules also present in the config the admin chain reads.
func newRememberEnv(t *testing.T) *approvalsAdminEnv {
	t.Helper()
	env := newApprovalsAdminEnv(t)
	env.cfg.Rules = []config.RuleConfig{
		{Match: config.MatchConfig{Method: "POST", Path: "/containers/create"}, Action: "hold", Reason: "needs sign-off"},
		{Match: config.MatchConfig{Method: "GET", Path: "/**"}, Action: "allow"},
		{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
	}
	env.admin = env.buildAdmin()
	return env
}

func (e *approvalsAdminEnv) renderDigest(t *testing.T, id string) string {
	t.Helper()
	rec := adminDo(e.admin, http.MethodGet, "/admin/approvals/"+id, "")
	var shown struct {
		RenderSHA256 string `json:"render_sha256"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &shown); err != nil || shown.RenderSHA256 == "" {
		t.Fatalf("show = %d %s", rec.Code, rec.Body.String())
	}
	return shown.RenderSHA256
}

type rememberedDecision struct {
	State      string `json:"state"`
	Suggestion *struct {
		Snippet string `json:"snippet"`
		Reason  string `json:"reason"`
	} `json:"suggestion"`
}

func (e *approvalsAdminEnv) approveRemember(t *testing.T, id string) rememberedDecision {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"decision": "approve", "seen": e.renderDigest(t, id), "remember": true})
	rec := adminDo(e.admin, http.MethodPost, "/admin/approvals/"+id, string(body))
	if rec.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body.String())
	}
	var got rememberedDecision
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	return got
}

// Remembering approves the one request and hands back a rule that compiles.
// It changes nothing about policy: the retry is forwarded once, and the next
// identical request is held again.
func TestApprovalRememberKeepsHoldingTheNextIdenticalRequest(t *testing.T) {
	env := newRememberEnv(t)
	status, id := env.hold(t)
	if status != http.StatusForbidden || id == "" {
		t.Fatalf("first request = %d id %q, want a hold", status, id)
	}

	got := env.approveRemember(t, id)
	if got.State != "approved" || got.Suggestion == nil || got.Suggestion.Snippet == "" {
		t.Fatalf("decision = %+v, want approved with a snippet", got)
	}
	for _, want := range []string{
		`path: "/containers/create"`, `method: "POST"`, "# Place it above rule 1.",
		"# Profile: none. This belongs in the root rules list.", "as broad as rule 1",
	} {
		if !strings.Contains(got.Suggestion.Snippet, want) {
			t.Errorf("snippet lacks %q:\n%s", want, got.Suggestion.Snippet)
		}
	}
	assertSnippetCompiles(t, got.Suggestion.Snippet)

	if status, _ := env.hold(t); status != http.StatusOK {
		t.Fatalf("retry after approval = %d, want it forwarded once", status)
	}
	if status, again := env.hold(t); status != http.StatusForbidden || again == "" || again == id {
		t.Fatalf("next identical request = %d id %q, want a fresh hold", status, again)
	}

	var suggested int
	for _, ev := range env.approvalAuditRecords(t) {
		ap := ev["approval"].(map[string]any)
		if ap["step"] != "rule_suggested" {
			continue
		}
		suggested++
		if ev["approval_id"] != id || ap["suggested_path"] != "/containers/create" || ap["rule"] != float64(1) {
			t.Errorf("rule_suggested record = %v", ev)
		}
		if strings.Contains(toJSON(t, ev), "alpine") {
			t.Errorf("rule_suggested record names a request leaf: %v", ev)
		}
	}
	if suggested != 1 {
		t.Fatalf("rule_suggested records = %d, want 1", suggested)
	}
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// insertAsk puts an ask for a path straight into the registry, as the filter
// would for a request the hold rule matched.
func (e *approvalsAdminEnv) insertAsk(t *testing.T, path string) approvals.Entry {
	t.Helper()
	var d approvals.Digest
	copy(d[:], path)
	entry, _, err := e.runtime.approvals.Insert(approvals.NewAsk{
		Fingerprint: approvals.Fingerprint{Epoch: e.runtime.approvals.Epoch(), Digest: d},
		Profile:     filter.HoldAnonymousProfile,
		Render:      []byte("sockguard approval request\n"),
		Info:        approvals.Info{Listener: "default", Method: "POST", Path: path, Rule: 1},
	})
	if err != nil {
		t.Fatalf("Insert: %v", err)
	}
	return entry
}

func TestApprovalRememberWithAnUnsafePathStillApproves(t *testing.T) {
	env := newRememberEnv(t)
	for _, path := range []string{"/0123456789abcdef0123", "/containers/*/create", "/containers/../create"} {
		t.Run(path, func(t *testing.T) {
			e := env.insertAsk(t, path)
			got := env.approveRemember(t, e.ID)
			if got.State != "approved" {
				t.Fatalf("state = %q, want approved", got.State)
			}
			if got.Suggestion == nil || got.Suggestion.Snippet != "" || !strings.Contains(got.Suggestion.Reason, "no safe suggestion") {
				t.Fatalf("suggestion = %+v, want no snippet and a reason", got.Suggestion)
			}
			stored, err := env.runtime.approvals.Get(e.ID)
			if err != nil || stored.State != approvals.StateApproved {
				t.Fatalf("entry = %+v, %v; want approved", stored, err)
			}
		})
	}
}

func TestApprovalsCLIApproveRememberPrintsAndAppends(t *testing.T) {
	env := newRememberEnv(t)
	sock := startApprovalsAdminSocket(t, env)
	withTerminal(t, true)
	out := filepath.Join(t.TempDir(), "suggestions.yaml")

	for i := 0; i < 2; i++ {
		_, id := env.hold(t)
		text, err := runApprovalsCLI(t, sock, strings.NewReader(""), "approve", id[:8], "--yes", "--remember", "--out", out)
		if err != nil {
			t.Fatalf("approve %d: %v\n%s", i, err, text)
		}
		for _, want := range []string{"approved " + id[:12], "# SUGGESTION ONLY", "# Place it above rule 1.", `path: "/containers/create"`, "suggestion appended to " + out} {
			if !strings.Contains(text, want) {
				t.Errorf("output lacks %q:\n%s", want, text)
			}
		}
		// Consume the grant so the next loop's request is held anew.
		if status, _ := env.hold(t); status != http.StatusOK {
			t.Fatalf("retry = %d, want it forwarded", status)
		}
	}

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read %s: %v", out, err)
	}
	if n := strings.Count(string(data), "# SUGGESTION ONLY"); n != 2 {
		t.Fatalf("file holds %d suggestions, want 2 appended:\n%s", n, data)
	}
	if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %v, %v; want 0600", info, err)
	}
}

func TestApprovalsCLIApproveRememberWithoutASafeSuggestion(t *testing.T) {
	env := newRememberEnv(t)
	sock := startApprovalsAdminSocket(t, env)
	withTerminal(t, true)
	e := env.insertAsk(t, "/0123456789abcdef0123")
	out := filepath.Join(t.TempDir(), "suggestions.yaml")

	text, err := runApprovalsCLI(t, sock, strings.NewReader(""), "approve", e.ID[:8], "--yes", "--remember", "--out", out)
	if err == nil || !strings.Contains(err.Error(), "the request is approved") {
		t.Fatalf("err = %v, want a non-zero exit saying the request is approved\n%s", err, text)
	}
	if !strings.Contains(text, "nothing appended to "+out) {
		t.Errorf("output lacks the nothing-appended notice:\n%s", text)
	}
	if !strings.Contains(text, "approved "+e.ID[:12]) || !strings.Contains(text, "no safe suggestion") || !strings.Contains(text, "The approval stands.") {
		t.Errorf("output = %s", text)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("a file was written with nothing to suggest: %v", err)
	}
}

func TestApprovalsCLIOutNeedsRemember(t *testing.T) {
	env := newRememberEnv(t)
	sock := startApprovalsAdminSocket(t, env)
	withTerminal(t, true)
	_, id := env.hold(t)

	if _, err := runApprovalsCLI(t, sock, strings.NewReader(""), "approve", id[:8], "--yes", "--out", filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "--out needs --remember") {
		t.Fatalf("err = %v, want --out needs --remember", err)
	}
	if e, err := env.runtime.approvals.Get(id); err != nil || e.State != approvals.StatePending {
		t.Fatalf("entry = %+v, %v; want it still pending", e, err)
	}
}

func TestApprovalsCLIReportsASuggestionFileThatCannotBeWritten(t *testing.T) {
	env := newRememberEnv(t)
	sock := startApprovalsAdminSocket(t, env)
	withTerminal(t, true)
	_, id := env.hold(t)

	text, err := runApprovalsCLI(t, sock, strings.NewReader(""), "approve", id[:8], "--yes", "--remember", "--out", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "the request is approved, but the suggestion was not saved") {
		t.Fatalf("err = %v, want a not-saved error", err)
	}
	if !strings.Contains(text, "# SUGGESTION ONLY") {
		t.Errorf("the suggestion was not printed before the file failed:\n%s", text)
	}
	if e, err := env.runtime.approvals.Get(id); err != nil || e.State != approvals.StateApproved {
		t.Fatalf("entry = %+v, %v; want approved", e, err)
	}
}

func TestSuggestApprovedRuleBroadnessWarnings(t *testing.T) {
	cfg := &config.Config{Rules: []config.RuleConfig{
		{Match: config.MatchConfig{Method: "POST", Path: "/containers/**"}, Action: "hold"},
	}}
	const generalized = "a path segment was generalized to *"
	const shadow = "can also shadow later deny or hold rules"
	for _, tt := range []struct {
		name, path string
		wantWarn   bool
		wantPath   string
	}{
		{"hex id", "/containers/0123456789abcdef0123/start", true, "/containers/*/start"},
		{"literal name", "/containers/web/start", false, "/containers/web/start"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := suggestApprovedRule(cfg, approvals.Entry{
				Profile: filter.HoldAnonymousProfile,
				Info:    approvals.Info{Rule: 1, Method: "POST", Path: tt.path},
			})
			if s.Path != tt.wantPath {
				t.Fatalf("suggestion = %+v, want path %q", s, tt.wantPath)
			}
			if got := strings.Contains(s.Snippet, generalized); got != tt.wantWarn {
				t.Errorf("generalized warning = %v, want %v:\n%s", got, tt.wantWarn, s.Snippet)
			}
			if !strings.Contains(s.Snippet, shadow) {
				t.Errorf("snippet lacks the shadow comment:\n%s", s.Snippet)
			}
		})
	}
}
