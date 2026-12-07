package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

// A method that is a YAML null or bool literal must come back as the string
// the request carried, not as a null or bool.
func TestSuggestApprovedRuleQuotesYAMLLiteralMethods(t *testing.T) {
	for _, method := range []string{"NULL", "TRUE", "FALSE", "YES", "NO", "ON", "OFF"} {
		t.Run(method, func(t *testing.T) {
			got := suggestApprovedRule(suggestTestConfig(), approvals.Entry{
				Profile: filter.HoldAnonymousProfile,
				Info:    approvals.Info{Method: method, Path: "/containers/create", Rule: 2},
			})
			if got.Snippet == "" {
				t.Fatalf("no snippet: %q", got.Reason)
			}
			if !strings.Contains(got.Snippet, `method: "`+method+`"`) {
				t.Errorf("method is not quoted:\n%s", got.Snippet)
			}
			cfg, err := config.LoadBytes([]byte(got.Snippet))
			if err != nil {
				t.Fatalf("snippet does not load: %v\n%s", err, got.Snippet)
			}
			if len(cfg.Rules) != 1 || cfg.Rules[0].Match.Method != method {
				t.Fatalf("method round-tripped as %+v, want %q", cfg.Rules, method)
			}
		})
	}
}

// failOnWriter fails any write containing marker and passes the rest through.
type failOnWriter struct {
	w      *strings.Builder
	marker string
}

func (f *failOnWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), f.marker) {
		return 0, errors.New("broken pipe")
	}
	return f.w.Write(p)
}

func TestApprovalsCLIReportsASuggestionThatCannotBeShown(t *testing.T) {
	env := newRememberEnv(t)
	sock := startApprovalsAdminSocket(t, env)
	withTerminal(t, true)
	_, id := env.hold(t)

	cmd := newApprovalsCommand()
	var seen strings.Builder
	cmd.SetOut(&failOnWriter{w: &seen, marker: "# SUGGESTION ONLY"})
	cmd.SetErr(&seen)
	cmd.SetIn(strings.NewReader(""))
	cmd.SetArgs([]string{"--socket", sock, "approve", id[:8], "--yes", "--remember"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "the request is approved, but the suggestion could not be written") {
		t.Fatalf("err = %v, want a could-not-be-written error\n%s", err, seen.String())
	}
	if e, gerr := env.runtime.approvals.Get(id); gerr != nil || e.State != approvals.StateApproved {
		t.Fatalf("entry = %+v, %v; want approved", e, gerr)
	}
}

func TestAppendSnippetSeparatesSuggestions(t *testing.T) {
	const snip = "# one\nrules:\n  - match:\n      method: \"POST\"\n"
	for name, existing := range map[string]string{
		"unterminated last line": "rules: []",
		"terminated last line":   "rules: []\n",
		"new file":               "",
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "out.yaml")
			if existing != "" {
				if err := os.WriteFile(file, []byte(existing), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := appendSnippet(file, snip); err != nil {
				t.Fatal(err)
			}
			if err := appendSnippet(file, snip); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			want := strings.TrimSuffix(existing, "\n")
			if want != "" {
				want += "\n\n"
			}
			want += snip + "\n" + snip
			if string(data) != want {
				t.Fatalf("file = %q, want %q", data, want)
			}
		})
	}
}
