package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const queryKeysYAML = `
rules:
  - match: { method: GET, path: "/_ping" }
    action: allow
  - match: { method: GET, path: "/_ping", query_keys: null }
    action: allow
  - match: { method: POST, path: "/containers/*/kill", query: { signal: ["USR1"] }, query_keys: [] }
    action: allow
  - match: { method: GET, path: "/containers/json", Query_Keys: [all, Limit, filters] }
    action: allow
clients:
  profiles:
    - name: ci
      rules:
        - match: { method: GET, path: "/version" }
          action: allow
        - match:
            method: GET
            path: /info
            query_keys: []
          action: allow
        - match: { method: GET, path: "/events", query_keys: [since] }
          action: allow
`

func assertQueryKeys(t *testing.T, cfg *Config) {
	t.Helper()
	got := [][]string{}
	for _, rule := range cfg.Rules {
		got = append(got, rule.Match.QueryKeys)
	}
	for _, rule := range cfg.Clients.Profiles[0].Rules {
		got = append(got, rule.Match.QueryKeys)
	}
	// DeepEqual tells a nil slice from an empty one.
	want := [][]string{nil, nil, {}, {"all", "Limit", "filters"}, nil, {}, {"since"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("query_keys = %#v, want %#v", got, want)
	}
}

func TestRuleQueryKeysKeepUnsetAndEmptyApartThroughEveryLoader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(path, []byte(queryKeysYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	loaders := map[string]func() (*Config, error){
		"bytes": func() (*Config, error) { return LoadBytes([]byte(queryKeysYAML)) },
		"file":  func() (*Config, error) { return Load(path) },
		"reload": func() (*Config, error) {
			cfg, _, err := LoadWithDataRequired(path)
			return cfg, err
		},
	}
	for name, load := range loaders {
		t.Run(name, func(t *testing.T) {
			cfg, err := load()
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			assertQueryKeys(t, cfg)
			if err := Validate(cfg); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			assertQueryKeys(t, AdminProjection(cfg))
		})
	}
	unknown, err := UnknownKeysBytes([]byte(queryKeysYAML))
	if err != nil || len(unknown) != 0 {
		t.Fatalf("UnknownKeysBytes = %v, %v", unknown, err)
	}
}

func TestPolicyChangesReportQueryKeysBeingSetOrUnset(t *testing.T) {
	load := func(match string) *Config {
		cfg, err := LoadBytes([]byte("rules:\n  - match: { method: GET, path: /_ping" + match + " }\n    action: allow\n"))
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		return cfg
	}
	open, closed := load(""), load(", query_keys: []")
	for kind, changes := range map[string][]PolicyChange{
		"added":   PolicyChanges(open, closed),
		"removed": PolicyChanges(closed, open),
	} {
		want := []PolicyChange{{Path: "rules[0].match.query_keys", Kind: kind}}
		if !reflect.DeepEqual(changes, want) {
			t.Errorf("changes = %+v, want %+v", changes, want)
		}
	}
	if changes := PolicyChanges(closed, load(", query_keys: []")); len(changes) != 0 {
		t.Errorf("unchanged config reported %+v", changes)
	}
}

func TestRulesMatchDefaultsRefusesClosedDefaultRules(t *testing.T) {
	rules := Defaults().Rules
	rules[0].Match.QueryKeys = []string{}
	if rulesMatchDefaults(rules) {
		t.Fatal("a default rule closed with query_keys must not count as a default rule")
	}
}

func TestValidateRuleQueryKeys(t *testing.T) {
	tests := []struct {
		name   string
		action string
		match  string
		want   string
	}{
		{name: "deny", action: "deny", match: "query_keys: []", want: "put it on the allow rule"},
		{name: "hold", action: "hold", match: "query_keys: [a]", want: "put it on the allow rule"},
		{name: "empty name", action: "allow", match: `query_keys: [""]`, want: "must not be empty"},
		{name: "null name", action: "allow", match: "query_keys: [null]", want: "must not be empty"},
		{name: "control character", action: "allow", match: `query_keys: ["a\tb"]`, want: "control characters"},
		{name: "wildcard", action: "allow", match: `query_keys: ["*"]`, want: "names are literal"},
		{name: "duplicate", action: "allow", match: "query_keys: [a, a]", want: "listed twice"},
		{name: "case duplicate", action: "allow", match: "query_keys: [a, A]", want: "differ only in letter case"},
		{name: "case variant of a query key", action: "allow", match: "query: { signal: [a] }, query_keys: [Signal]", want: "differ only in letter case"},
		{name: "same name as a query key", action: "allow", match: "query: { signal: [a] }, query_keys: [signal]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := "match: { method: GET, path: /_ping, " + tt.match + " }\n"
			for scope, doc := range map[string]string{
				"rule 1: match.query_keys":                      "rules:\n  - " + rule + "    action: " + tt.action + "\n",
				"clients.profiles[0].rules[0].match.query_keys": "clients:\n  profiles:\n    - name: ci\n      rules:\n        - " + rule + "          action: " + tt.action + "\n",
			} {
				cfg, err := LoadBytes([]byte(doc))
				if err != nil {
					t.Fatalf("LoadBytes: %v", err)
				}
				err = Validate(cfg)
				switch {
				case tt.want == "" && err != nil:
					t.Errorf("%s: %v", scope, err)
				case tt.want != "" && (err == nil || !strings.Contains(err.Error(), scope) || !strings.Contains(err.Error(), tt.want)):
					t.Errorf("error = %v, want %q and %q", err, scope, tt.want)
				}
			}
		})
	}
}
