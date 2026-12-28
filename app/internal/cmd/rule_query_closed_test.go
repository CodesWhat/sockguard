package cmd

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
)

func TestRuleQueryKeysFromYAMLReachTheMatcher(t *testing.T) {
	cfg, err := config.LoadBytes([]byte(`
rules:
  - match: { method: GET, path: "/containers/json", query_keys: [] }
    action: allow
  - match: { method: GET, path: "/containers/json", query_keys: [all] }
    action: allow
  - match: { method: "*", path: "/**" }
    action: deny
clients:
  profiles:
    - name: ci
      rules:
        - match: { method: GET, path: "/containers/json", query_keys: [] }
          action: allow
        - match: { method: GET, path: "/containers/json" }
          action: deny
`))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	rules, err := validateAndCompileRules(cfg)
	if err != nil {
		t.Fatalf("validateAndCompileRules: %v", err)
	}
	profiles, err := compileClientProfiles(cfg)
	if err != nil {
		t.Fatalf("compileClientProfiles: %v", err)
	}
	tests := []struct {
		name  string
		rules []*filter.CompiledRule
		raw   string
		want  int
	}{
		{name: "top level, no query", rules: rules, want: 0},
		{name: "top level, listed", rules: rules, raw: "all=1", want: 1},
		{name: "top level, unlisted", rules: rules, raw: "size=1", want: 2},
		{name: "profile, no query", rules: profiles["ci"].Rules, want: 0},
		{name: "profile, unlisted", rules: profiles["ci"].Rules, raw: "all=1", want: 1},
	}
	for _, tt := range tests {
		req := &http.Request{Method: "GET", URL: &url.URL{Path: "/containers/json", RawQuery: tt.raw}}
		if _, index, _ := filter.Evaluate(tt.rules, req); index != tt.want {
			t.Errorf("%s: rule %d, want %d", tt.name, index, tt.want)
		}
	}
}

func TestMatchReportsTheQueryKeyThatBrokeARule(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(cfgPath, []byte(`
upstream:
  socket: /var/run/docker.sock
rules:
  - match: { method: GET, path: "/containers/json", query_keys: [] }
    action: allow
  - match: { method: GET, path: "/containers/json", query_keys: [all] }
    action: allow
  - match: { method: "*", path: "/**" }
    action: deny
`), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		stdout, stderr, err := executeRootCommand(t, append([]string{"-c", cfgPath}, args...)...)
		if err != nil {
			t.Fatalf("Execute() error = %v\nstderr:\n%s", err, stderr)
		}
		return stdout
	}
	wantAll := func(out string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(out, want) {
				t.Errorf("expected %q in output, got:\n%s", want, out)
			}
		}
	}

	wantAll(run("match", "-X", "GET", "--path", "/containers/json?all=1&size=1"),
		"Matched rule:    #3",
		`Skipped rule:    #1 (query keys not allowed by query_keys: "all", "size")`,
		`Skipped rule:    #2 (query keys not allowed by query_keys: "size")`,
	)
	wantAll(run("match", "-X", "GET", "--path", "/containers/json?all=%zz"),
		"Skipped rule:    #1 (query failed to parse)",
	)
	wantAll(run("match", "-X", "GET", "--path", "/containers/json?all=1"),
		"Matched rule:    #2",
		"Query keys:      [all] (every query key allowed)",
		`Skipped rule:    #1 (query keys not allowed by query_keys: "all")`,
	)

	// An empty list is still reported, so it reads apart from an unset one.
	got := matchJSON(t, cfgPath, "-X", "GET", "--path", "/containers/json")
	if got.MatchedRule == nil || got.MatchedRule.QueryKeys == nil || len(got.SkippedRules) != 0 {
		t.Errorf("result = %+v, matched rule = %+v", got, got.MatchedRule)
	}
	wantAll(run("match", "-X", "GET", "--path", "/containers/json", "-o", "json"), `"query_keys":[]`)
	got = matchJSON(t, cfgPath, "-X", "GET", "--path", "/containers/json?size=1")
	want := []skippedRuleInfo{{Index: 1, UnlistedQueryKeys: []string{"size"}}, {Index: 2, UnlistedQueryKeys: []string{"size"}}}
	if !reflect.DeepEqual(got.SkippedRules, want) {
		t.Errorf("skipped rules = %+v, want %+v", got.SkippedRules, want)
	}

	wantAll(run("validate"),
		"/containers/json query_keys=[]",
		"/containers/json query_keys=[all]",
	)
}
