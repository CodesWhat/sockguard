package cmd

import (
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

const suggestTestID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func suggestTestConfig() *config.Config {
	cfg := config.Defaults()
	cfg.Rules = []config.RuleConfig{
		{Match: config.MatchConfig{Method: "GET", Path: "/**"}, Action: "allow"},
		{Match: config.MatchConfig{Method: "POST", Path: "/containers/create"}, Action: "hold"},
		{Match: config.MatchConfig{Method: "POST", Path: "/containers/*/exec", Body: map[string][]string{"Cmd": {"ls", "ps*"}}}, Action: "hold"},
		{Match: config.MatchConfig{Method: "POST,PUT", Path: "/volumes/**", Query: map[string][]string{"force": {"0"}}}, Action: "hold"},
		{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
	}
	cfg.Clients.Profiles = []config.ClientProfileConfig{{
		Name: "ci",
		Rules: []config.RuleConfig{
			{Match: config.MatchConfig{Method: "GET", Path: "/**"}, Action: "allow"},
			{Match: config.MatchConfig{Method: "POST", Path: "/containers/*/restart"}, Action: "hold"},
		},
	}}
	return &cfg
}

func TestSuggestApprovedRule(t *testing.T) {
	tests := []struct {
		name     string
		profile  string
		rule     int
		method   string
		path     string
		wantPath string
		contains []string
		excludes []string
		reason   string
	}{
		{
			name: "literal names stay and the root list is named", profile: filter.HoldAnonymousProfile, rule: 2,
			method: "POST", path: "/containers/create", wantPath: "/containers/create",
			contains: []string{
				`path: "/containers/create"`, `method: "POST"`, "action: allow",
				"# Profile: none. This belongs in the root rules list.",
				"# Place it above rule 2.",
				"# WARNING: this is as broad as rule 2. It removes the approval requirement for everything rule 2 holds.",
				"SUGGESTION ONLY",
			},
		},
		{
			name: "hex ids become a star", profile: filter.HoldAnonymousProfile, rule: 3,
			method: "POST", path: "/containers/" + suggestTestID + "/exec", wantPath: "/containers/*/exec",
			contains: []string{
				`path: "/containers/*/exec"`, "# Place it above rule 3.",
				`"Cmd": ["ls", "ps*"]`,
				"# WARNING: this is as broad as rule 3.",
			},
			excludes: []string{suggestTestID},
		},
		{
			name: "a short hex-looking name is literal", profile: filter.HoldAnonymousProfile, rule: 3,
			method: "POST", path: "/containers/web/exec", wantPath: "/containers/web/exec",
			contains: []string{`path: "/containers/web/exec"`},
			excludes: []string{"WARNING"},
		},
		{
			name: "query constraints come from the hold rule", profile: filter.HoldAnonymousProfile, rule: 4,
			method: "PUT", path: "/volumes/data", wantPath: "/volumes/data",
			contains: []string{`method: "PUT"`, `"force": ["0"]`, `# Rule 4 holds "POST,PUT" on "/volumes/**".`},
			excludes: []string{"WARNING"},
		},
		{
			name: "a profile is named and the number counts in its own list", profile: "ci", rule: 2,
			method: "POST", path: "/containers/" + suggestTestID + "/restart", wantPath: "/containers/*/restart",
			contains: []string{"# Profile: ci. This belongs under that profile's rules", "# Place it above rule 2.", "WARNING"},
			excludes: []string{"Profile: none"},
		},
		{
			name: "an id first is refused", profile: filter.HoldAnonymousProfile, rule: 2,
			method: "POST", path: "/" + suggestTestID, reason: "no safe suggestion",
		},
		{
			name: "two ids in a row are refused", profile: filter.HoldAnonymousProfile, rule: 3,
			method: "POST", path: "/containers/" + suggestTestID + "/" + suggestTestID, reason: "no safe suggestion",
		},
		{
			name: "glob syntax in the path is refused", profile: filter.HoldAnonymousProfile, rule: 2,
			method: "POST", path: "/containers/*", reason: "no safe suggestion",
		},
		{
			name: "traversal is refused", profile: filter.HoldAnonymousProfile, rule: 2,
			method: "POST", path: "/containers/../create", reason: "no safe suggestion",
		},
		{
			name: "an empty path is refused", profile: filter.HoldAnonymousProfile, rule: 2,
			method: "POST", path: "", reason: "no safe suggestion",
		},
		{
			name: "an odd method is refused", profile: filter.HoldAnonymousProfile, rule: 2,
			method: "PO ST", path: "/containers/create", reason: "no safe suggestion",
		},
		{
			name: "a rule that is not a hold is refused", profile: filter.HoldAnonymousProfile, rule: 1,
			method: "POST", path: "/containers/create", reason: "not in the running configuration",
		},
		{
			name: "a rule number past the list is refused", profile: filter.HoldAnonymousProfile, rule: 99,
			method: "POST", path: "/containers/create", reason: "not in the running configuration",
		},
		{
			name: "an unknown profile is refused", profile: "gone", rule: 2,
			method: "POST", path: "/containers/create", reason: "not in the running configuration",
		},
	}
	cfg := suggestTestConfig()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := suggestApprovedRule(cfg, approvals.Entry{
				Profile: tt.profile,
				Info:    approvals.Info{Method: tt.method, Path: tt.path, Rule: tt.rule},
			})
			if tt.reason != "" {
				if got.Snippet != "" || !strings.Contains(got.Reason, tt.reason) {
					t.Fatalf("got snippet %q reason %q, want no snippet and reason containing %q", got.Snippet, got.Reason, tt.reason)
				}
				return
			}
			if got.Reason != "" || got.Snippet == "" {
				t.Fatalf("got reason %q and snippet %q, want a snippet", got.Reason, got.Snippet)
			}
			if got.Path != tt.wantPath {
				t.Errorf("Path = %q, want %q", got.Path, tt.wantPath)
			}
			for _, want := range tt.contains {
				if !strings.Contains(got.Snippet, want) {
					t.Errorf("snippet lacks %q:\n%s", want, got.Snippet)
				}
			}
			for _, bad := range tt.excludes {
				if strings.Contains(got.Snippet, bad) {
					t.Errorf("snippet contains %q:\n%s", bad, got.Snippet)
				}
			}
			assertSnippetCompiles(t, got.Snippet)
		})
	}
}

// assertSnippetCompiles loads the snippet as a config and compiles its rules
// with the same compiler the proxy uses.
func assertSnippetCompiles(t *testing.T, snippet string) {
	t.Helper()
	cfg, err := config.LoadBytes([]byte(snippet))
	if err != nil {
		t.Fatalf("snippet does not load: %v\n%s", err, snippet)
	}
	if len(cfg.Rules) != 1 || cfg.Rules[0].Action != "allow" {
		t.Fatalf("snippet loaded as %+v, want one allow rule", cfg.Rules)
	}
	if _, err := compileConfiguredRules(cfg.Rules); err != nil {
		t.Fatalf("snippet does not compile: %v\n%s", err, snippet)
	}
}

// Nothing from the tenant's request other than the sanitized path reaches the
// snippet, whatever the entry carries.
func TestSuggestApprovedRuleUsesOnlyTheEnvelopePath(t *testing.T) {
	cfg := suggestTestConfig()
	got := suggestApprovedRule(cfg, approvals.Entry{
		Profile: filter.HoldAnonymousProfile,
		Render:  []byte("Image = secret-image\nEnv = TOKEN=hunter2\n"),
		Info: approvals.Info{
			Method: "POST", Path: "/containers/create", Rule: 2, Principal: "uid:1000", RequestID: "req-secret",
		},
	})
	for _, leak := range []string{"secret-image", "hunter2", "uid:1000", "req-secret"} {
		if strings.Contains(got.Snippet, leak) {
			t.Errorf("snippet leaks %q:\n%s", leak, got.Snippet)
		}
	}
}

func TestSuggestApprovedRuleProfileLabelIsSafeInAComment(t *testing.T) {
	cfg := suggestTestConfig()
	cfg.Clients.Profiles[0].Name = "ci\nrules: []"
	got := suggestApprovedRule(cfg, approvals.Entry{
		Profile: "ci\nrules: []",
		Info:    approvals.Info{Method: "POST", Path: "/containers/x/restart", Rule: 2},
	})
	if got.Snippet == "" {
		t.Fatalf("no snippet: %s", got.Reason)
	}
	if !strings.Contains(got.Snippet, "# Profile: profile name is not printable; see the approval with `sockguard approvals show`.") || strings.Contains(got.Snippet, "ci\n") {
		t.Errorf("profile name was not neutralized:\n%s", got.Snippet)
	}
}
