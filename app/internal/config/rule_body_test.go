package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMatchBodyParsesAndValidates pins match.body: it loads, it reaches the
// rule, and the same authoring mistakes match.query refuses are refused here.
func TestMatchBodyParsesAndValidates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	yaml := `upstream:
  socket: /var/run/docker.sock
rules:
  - match:
      method: POST
      path: /libpod/containers/create
      body: { name: ["team-app-*"] }
    action: allow
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Rules[0].Match.Body["name"]; len(got) != 1 || got[0] != "team-app-*" {
		t.Fatalf("match.body did not load: %v", cfg.Rules[0].Match.Body)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate() = %v, want nil", err)
	}
}

func TestMatchBodyValidationRefusesAuthoringMistakes(t *testing.T) {
	for name, yaml := range map[string]string{
		"empty field name": `upstream:
  socket: /var/run/docker.sock
rules:
  - match: { method: POST, path: /x, body: { "": ["a"] } }
    action: allow
`,
		"no patterns": `upstream:
  socket: /var/run/docker.sock
rules:
  - match: { method: POST, path: /x, body: { name: [] } }
    action: allow
`,
		"profile rule empty field": `upstream:
  socket: /var/run/docker.sock
clients:
  profiles:
    - name: p
      rules:
        - match: { method: POST, path: /x, body: { "": ["a"] } }
          action: allow
`,
		// A lowercase-s and a long-s key address the same field to the
		// matcher, even though their lowercasings differ.
		"case-folded field names": `upstream:
  socket: /var/run/docker.sock
rules:
  - match: { method: POST, path: /x, body: { "ſystemd": ["always"], "systemd": ["false"] } }
    action: deny
`,
		"control character in field name": `upstream:
  socket: /var/run/docker.sock
rules:
  - match: { method: POST, path: /x, body: { "bad\u0001name": ["a"] } }
    action: allow
`,
		"control character in pattern": `upstream:
  socket: /var/run/docker.sock
rules:
  - match: { method: POST, path: /x, body: { name: ["bad\u0001x"] } }
    action: allow
`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sockguard.yaml")
			if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			err = Validate(cfg)
			if err == nil {
				t.Fatalf("Validate() accepted %s", name)
			}
			if !strings.Contains(err.Error(), "match.body") {
				t.Fatalf("error %q does not name match.body", err.Error())
			}
		})
	}
}

// TestMatchBodyRestoresProfileRulesWithRealSpelling pins the case restore for
// profile rules: the raw YAML spelling survives Viper's lowercasing, and
// shapes rawMatchValueConstraints refuses leave the decoded value alone.
func TestMatchBodyRestoresProfileRulesWithRealSpelling(t *testing.T) {
	cfg := Config{}
	cfg.Clients.Profiles = []ClientProfileConfig{
		{Name: "p", Rules: []RuleConfig{
			{Match: MatchConfig{Method: "POST", Path: "/x", Body: map[string][]string{"image": {"alpine*"}}}},
		}},
		{Name: "q"},
	}
	raw := map[string]any{"clients": map[string]any{"profiles": []any{
		map[string]any{"rules": []any{map[string]any{"match": map[string]any{"body": map[string]any{"Image": "alpine*"}}}}},
	}}}
	restoreRuleMatchKeys(&cfg, raw)
	if got := cfg.Clients.Profiles[0].Rules[0].Match.Body["Image"]; len(got) != 1 || got[0] != "alpine*" {
		t.Fatalf("profile rule key not restored: %v", cfg.Clients.Profiles[0].Rules[0].Match.Body)
	}
	if _, stale := cfg.Clients.Profiles[0].Rules[0].Match.Body["image"]; stale {
		t.Fatalf("restored body kept the lowercased key: %v", cfg.Clients.Profiles[0].Rules[0].Match.Body)
	}
}

// TestRawMatchValueConstraintsRefusesUndecodableShapes pins the guards that
// leave odd raw shapes to Viper's own decoding.
func TestRawMatchValueConstraintsRefusesUndecodableShapes(t *testing.T) {
	if got, ok := rawMatchValueConstraints(map[string]any{}); ok || got != nil {
		t.Fatal("an empty constraints map is not a restore")
	}
	if got, ok := rawMatchValueConstraints(map[string]any{"name": map[string]any{"x": 1}}); ok || got != nil {
		t.Fatal("a map value is not a scalar Viper would accept")
	}
	if got, ok := rawMatchValueConstraints(map[string]any{"name": []any{[]any{"x"}}}); ok || got != nil {
		t.Fatal("a nested list is not a scalar either")
	}
	if text, ok := rawScalarText(struct{}{}); ok || text != "" {
		t.Fatal("a struct has no scalar text")
	}
}
