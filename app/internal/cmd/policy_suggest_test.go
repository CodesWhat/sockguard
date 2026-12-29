package cmd

import (
	"os"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

func TestPolicySuggestGolden(t *testing.T) {
	stdout, stderr, err := executeRootCommand(t, "policy", "suggest", "--from", "testdata/suggest_access.jsonl")
	if err != nil {
		t.Fatalf("Execute() error = %v\nstderr:\n%s", err, stderr)
	}
	goldenPath := "testdata/suggest_access.golden.yaml"
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(goldenPath, []byte(stdout), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	if stdout != string(want) {
		t.Fatalf("output differs from golden:\n%s", stdout)
	}
	for _, leak := range []string{"hunter2", "10.0.0.9", "r1", "secret", "t=5"} {
		if strings.Contains(stdout, leak) {
			t.Errorf("output leaks %q", leak)
		}
	}
	if !strings.Contains(stderr, "skipped") {
		t.Errorf("stderr summary missing: %q", stderr)
	}
}

func TestPolicySuggestMissingFile(t *testing.T) {
	if _, _, err := executeRootCommand(t, "policy", "suggest", "--from", "testdata/nope.jsonl"); err == nil {
		t.Fatal("expected error for a missing file")
	}
}

func TestPolicySuggestFromStdin(t *testing.T) {
	rootCmd.SetIn(strings.NewReader(`{"msg":"request_would_deny","method":"GET","normalized_path":"/info","decision":"would_deny","reason_code":"no_matching_allow_rule"}` + "\n"))
	t.Cleanup(func() { rootCmd.SetIn(nil) })
	stdout, _, err := executeRootCommand(t, "policy", "suggest", "--from", "-")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, `path: "/info"`) {
		t.Fatalf("missing rule:\n%s", stdout)
	}
}

func TestPolicySuggestNoWouldDeny(t *testing.T) {
	rules, stats, err := collectSuggestions(strings.NewReader(`{"msg":"request","method":"GET","normalized_path":"/info"}` + "\n"))
	if err != nil || len(rules) != 0 || stats.WouldDeny != 0 {
		t.Fatalf("rules=%v stats=%+v err=%v", rules, stats, err)
	}
	out, err := renderSuggestions(rules, stats)
	if err != nil || !strings.Contains(out, "rules: []") {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

func TestCollectSuggestionsBounds(t *testing.T) {
	long := `{"msg":"request_would_deny","method":"GET","normalized_path":"/` + strings.Repeat("a", suggestMaxLineBytes) + `"}`
	in := long + "\n" + `{"msg":"request_would_deny","method":"GET","normalized_path":"/info","reason_code":"no_matching_allow_rule"}` // no trailing newline
	rules, stats, err := collectSuggestions(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || rules[0].path != "/info" || stats.Skipped != 1 || stats.Lines != 2 {
		t.Fatalf("rules=%v stats=%+v", rules, stats)
	}
}

func TestCollectSuggestionsRuleCap(t *testing.T) {
	var b strings.Builder
	for i := 0; i < suggestMaxRules+5; i++ {
		b.WriteString(`{"msg":"request_would_deny","method":"GET","normalized_path":"/p`)
		b.WriteString(strings.Repeat("x", 1))
		b.WriteString(strings.Repeat("a", i%7))
		b.WriteString("/n")
		b.WriteString(strings.Repeat("b", i/7+1))
		b.WriteString("\",\"reason_code\":\"no_matching_allow_rule\"}\n")
	}
	rules, stats, err := collectSuggestions(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) > suggestMaxRules || stats.DroppedRules == 0 {
		t.Fatalf("len=%d stats=%+v", len(rules), stats)
	}
}

func TestGeneralizeSuggestPath(t *testing.T) {
	for in, want := range map[string]string{
		"/containers/json":                     "/containers/json",
		"/containers/abcdef012345/logs":        "/containers/*/logs",
		"/containers/web/json":                 "/containers/web/json",
		"/containers/ABCDEF012345/json":        "/containers/ABCDEF012345/json",
		"/containers/abcdef01234/json":         "/containers/abcdef01234/json",
		"/networks/" + strings.Repeat("a", 64): "/networks/*",
		"/images/library:tag/json":             "/images/library:tag/json",
		"/libpod/containers/abcdef012345/json": "/libpod/containers/*/json",
		"/info":                                "/info",
		"/containers/0123456789ab/logs":        "/containers/*/logs",
	} {
		got, ok := generalizeSuggestPath(in)
		if !ok || got != want {
			t.Errorf("%q = %q,%v want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "x", "/a/*", "/a/**", "/a/../b", "/a/./b", "/a b", "/a?x=1", "/a/", "/", "/a//b", "/a%2fb", "/a\x00", "/[a]",
		"/0123456789ab", "/aaaaaaaaaaaa/bbbbbbbbbbbb", "/aaaaaaaaaaaa/containers", "/containers/aaaaaaaaaaaa/bbbbbbbbbbbb"} {
		if got, ok := generalizeSuggestPath(bad); ok {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func TestSafeSuggestMethod(t *testing.T) {
	for m, want := range map[string]bool{"GET": true, "": false, "G T": false, "get1": false, strings.Repeat("A", 17): false} {
		if safeSuggestMethod(m) != want {
			t.Errorf("%q", m)
		}
	}
}

func TestPolicySuggestGoldenLoadsAsConfig(t *testing.T) {
	cfg, _, err := config.LoadWithData("testdata/suggest_access.golden.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Rules) != 3 {
		t.Fatalf("rules = %d, want 3", len(cfg.Rules))
	}
	if _, err := compileConfiguredRules(cfg.Rules); err != nil {
		t.Fatal(err)
	}
}

func TestPolicySuggestNeverEmitsWildcardRoot(t *testing.T) {
	in := strings.Join([]string{
		`{"msg":"request_would_deny","method":"DELETE","normalized_path":"/aaaaaaaaaaaa/bbbbbbbbbbbb","decision":"would_deny","reason_code":"no_matching_allow_rule"}`,
		`{"msg":"request_would_deny","method":"GET","normalized_path":"/0123456789ab","decision":"would_deny","reason_code":"no_matching_allow_rule"}`,
		`{"msg":"request_would_deny","method":"POST","normalized_path":"/aaaaaaaaaaaa/bbbbbbbbbbbb/cccccccccccc","decision":"would_deny","reason_code":"no_matching_allow_rule"}`,
	}, "\n")
	rules, stats, err := collectSuggestions(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 0 || stats.WouldDeny != 3 || stats.Skipped != 3 {
		t.Fatalf("rules=%d wouldDeny=%d skipped=%d, want 0, 3, 3", len(rules), stats.WouldDeny, stats.Skipped)
	}
	out, err := renderSuggestions(rules, stats)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "rules: []\n") {
		t.Fatalf("output = %q, want rules: []", out)
	}
}

func TestPolicySuggestGoldenNeverHasWildcardRoot(t *testing.T) {
	golden, err := os.ReadFile("testdata/suggest_access.golden.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(golden), "\n") {
		if strings.Contains(line, "path:") && (strings.Contains(line, `path: "/*"`) || strings.Contains(line, "/*/*")) {
			t.Errorf("golden rule widens to a wildcard root: %s", line)
		}
	}
}

// TestSuggestReasonCodesMatchFilter pins the values the log carries, which the
// suggestion gate compares against.
func TestSuggestReasonCodesMatchFilter(t *testing.T) {
	if filter.ReasonCodeNoMatchingAllowRule != "no_matching_allow_rule" || filter.ReasonCodeMatchedDenyRule != "matched_deny_rule" {
		t.Fatalf("reason codes drifted: %q, %q", filter.ReasonCodeNoMatchingAllowRule, filter.ReasonCodeMatchedDenyRule)
	}
}

func TestPolicySuggestOnlyRuleLayerMissesBecomeRules(t *testing.T) {
	in := strings.Join([]string{
		`{"msg":"request_would_deny","method":"POST","normalized_path":"/containers/create","decision":"would_deny","reason_code":"request_body_policy_denied"}`,
		`{"msg":"request_would_deny","method":"POST","normalized_path":"/containers/abcdef012345/exec","decision":"would_deny","reason_code":"matched_deny_rule"}`,
		`{"msg":"request_would_deny","method":"GET","normalized_path":"/containers/json","decision":"would_deny","reason_code":"owner_policy_denied_access"}`,
		`{"msg":"request_would_deny","method":"GET","normalized_path":"/containers/json","decision":"would_deny","reason_code":"rate_limit_exceeded"}`,
		`{"msg":"request_would_deny","method":"GET","normalized_path":"/containers/json","decision":"would_deny"}`,
	}, "\n")
	rules, stats, err := collectSuggestions(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 0 || stats.WouldDeny != 5 || stats.ExplicitDeny != 1 || stats.OtherLayer != 4 || stats.Skipped != 0 {
		t.Fatalf("rules=%d stats=%+v", len(rules), stats)
	}
	out, err := renderSuggestions(rules, stats)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# 1 would-deny request(s) matched an explicit deny rule and were not suggested.",
		"# 4 would-deny request(s) came from body inspection, ownership, visibility or rate limiting; an allow rule cannot fix these.",
		"rules: []",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestPolicySuggestKeepsProfilesApart(t *testing.T) {
	in := strings.Join([]string{
		`{"msg":"request_would_deny","method":"GET","normalized_path":"/info","decision":"would_deny","reason_code":"no_matching_allow_rule","profile":"watchtower"}`,
		`{"msg":"request_would_deny","method":"GET","normalized_path":"/info","decision":"would_deny","reason_code":"no_matching_allow_rule","profile":"portainer"}`,
		`{"msg":"request_would_deny","method":"GET","normalized_path":"/info","decision":"would_deny","reason_code":"no_matching_allow_rule","profile":"bad\nname"}`,
	}, "\n")
	rules, stats, err := collectSuggestions(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 3 {
		t.Fatalf("rules = %d, want 3 (one per profile)", len(rules))
	}
	out, err := renderSuggestions(rules, stats)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# profile: portainer\n", "# profile: watchtower\n", "# profile: (unprintable)\n", "belong under that profile"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "profile: portainer") > strings.Index(out, "profile: watchtower") {
		t.Errorf("rules not ordered by profile:\n%s", out)
	}
}

// Sockguard's own application lines are log records, so a healthy log skips
// nothing. Anything that isn't a record still counts as skipped.
func TestCollectSuggestionsApplicationLines(t *testing.T) {
	const at = `"time":"2026-12-28T10:00:00Z",`
	tests := []struct {
		name        string
		lines       []string
		wantRecords int
		wantSkipped int
	}{
		{
			name: "healthy log",
			lines: []string{
				`{` + at + `"level":"WARN","msg":"config file not found, using built-in defaults"}`,
				`{` + at + `"level":"INFO","msg":"cgroup version detected","version":2}`,
				`{` + at + `"level":"INFO","msg":"sockguard started","listen":"unix"}`,
			},
			wantRecords: 3,
		},
		{
			name: "malformed JSON",
			lines: []string{
				`{` + at + `"level":"INFO","msg":"cut off`,
				`plain text`,
			},
			wantSkipped: 2,
		},
		{
			name: "JSON that isn't a log record",
			lines: []string{
				`{}`,
				`{"msg":"hello"}`,
				`{"level":"INFO","msg":"no time"}`,
				`{` + at + `"msg":"no level"}`,
				`{` + at + `"level":"INFO"}`,
				`{"time":"","level":"INFO","msg":"empty time"}`,
				`{` + at + `"level":"","msg":"empty level"}`,
				`{"time":1,"level":30,"msg":"other logger"}`,
				`{` + at + `"level":"info","msg":"lowercase level"}`,
				`{` + at + `"level":"WARNING","msg":"not a slog level"}`,
			},
			wantSkipped: 10,
		},
		{
			name: "every slog level",
			lines: []string{
				`{` + at + `"level":"DEBUG","msg":"a"}`,
				`{` + at + `"level":"INFO","msg":"b"}`,
				`{` + at + `"level":"WARN","msg":"c"}`,
				`{` + at + `"level":"ERROR","msg":"d"}`,
			},
			wantRecords: 4,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rules, stats, err := collectSuggestions(strings.NewReader(strings.Join(tt.lines, "\n")))
			if err != nil {
				t.Fatalf("collectSuggestions: %v", err)
			}
			if len(rules) != 0 || stats.WouldDeny != 0 || stats.Records != tt.wantRecords || stats.Skipped != tt.wantSkipped {
				t.Fatalf("rules=%d wouldDeny=%d records=%d skipped=%d, want 0, 0, %d, %d",
					len(rules), stats.WouldDeny, stats.Records, stats.Skipped, tt.wantRecords, tt.wantSkipped)
			}
		})
	}
}

// A would-deny stays a would-deny when it carries the record fields.
func TestParseSuggestLineWouldDenyWithRecordFields(t *testing.T) {
	line := `{"time":"2026-12-28T10:00:00Z","level":"INFO","msg":"request_would_deny","method":"GET","normalized_path":"/info","reason_code":"no_matching_allow_rule"}`
	if _, outcome := parseSuggestLine([]byte(line)); outcome != suggestRuleOK {
		t.Fatalf("outcome = %d, want suggestRuleOK", outcome)
	}
}

// Another program's JSON log has the same keys, but it isn't sockguard's.
func TestPolicySuggestWarnsOnDockerdLog(t *testing.T) {
	rootCmd.SetIn(strings.NewReader(
		`{"level":"info","msg":"API listen on /var/run/docker.sock","time":"2026-12-28T10:00:00.000000000Z"}` + "\n" +
			`{"level":"warning","msg":"Could not find a bridge network","time":"2026-12-28T10:00:01.000000000Z"}` + "\n"))
	t.Cleanup(func() { rootCmd.SetIn(nil) })
	_, stderr, err := executeRootCommand(t, "policy", "suggest", "--from", "-")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2 skipped", "This doesn't look like a sockguard JSON log"} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("stderr = %q, want substring %q", stderr, want)
		}
	}
}
