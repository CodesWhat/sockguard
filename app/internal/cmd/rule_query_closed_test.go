package cmd

import (
	"net/http"
	"net/url"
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
