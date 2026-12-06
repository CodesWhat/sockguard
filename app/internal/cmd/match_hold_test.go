package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecuteMatchCommandReportsHoldRule(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sockguard.yaml")
	yaml := `
upstream:
  socket: /var/run/docker.sock
log:
  level: info
  format: json
  output: stderr
approvals:
  enabled: true
admin:
  enabled: true
  listen:
    socket: /tmp/sockguard-admin.sock
rules:
  - match: { method: POST, path: "/containers/*/kill" }
    action: hold
    reason: kills need an operator
  - match: { method: GET, path: "/_ping" }
    action: allow
  - match: { method: "*", path: "/**" }
    action: deny
`
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	tests := []struct {
		name         string
		method       string
		path         string
		wantDecision string
		wantCode     string
		wantAction   string
	}{
		{"hold rule", "POST", "/containers/abc/kill", "deny", "matched_hold_rule", "hold"},
		{"allow rule carries no hold code", "GET", "/_ping", "allow", "", "allow"},
		{"deny rule carries no hold code", "DELETE", "/containers/abc", "deny", "", "deny"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, err := executeRootCommand(t, "-c", cfgPath, "match", "--method", tt.method, "--path", tt.path, "-o", "json")
			if err != nil {
				t.Fatalf("Execute() error = %v\nstderr:\n%s", err, stderr)
			}
			var got struct {
				Decision    string `json:"decision"`
				ReasonCode  string `json:"reason_code"`
				MatchedRule *struct {
					Action string `json:"action"`
				} `json:"matched_rule"`
			}
			if err := json.Unmarshal([]byte(stdout), &got); err != nil {
				t.Fatalf("json.Unmarshal() error = %v\nstdout:\n%s", err, stdout)
			}
			if got.Decision != tt.wantDecision {
				t.Errorf("decision = %q, want %q", got.Decision, tt.wantDecision)
			}
			if got.ReasonCode != tt.wantCode {
				t.Errorf("reason_code = %q, want %q", got.ReasonCode, tt.wantCode)
			}
			if got.MatchedRule == nil || got.MatchedRule.Action != tt.wantAction {
				t.Errorf("matched_rule = %+v, want action %q", got.MatchedRule, tt.wantAction)
			}
		})
	}

	t.Run("text output names the reason code", func(t *testing.T) {
		stdout, stderr, err := executeRootCommand(t, "-c", cfgPath, "match", "--method", "POST", "--path", "/containers/abc/kill")
		if err != nil {
			t.Fatalf("Execute() error = %v\nstderr:\n%s", err, stderr)
		}
		if !strings.Contains(stdout, "matched_hold_rule") {
			t.Fatalf("text output lacks the reason code:\n%s", stdout)
		}
	})
}

func TestMatchBodyFileEvaluatesHoldConstraints(t *testing.T) {
	const cfg = `
upstream:
  socket: /var/run/docker.sock
approvals:
  enabled: true
admin:
  enabled: true
  listen:
    socket: /tmp/sockguard-admin.sock
rules:
  - match: { method: POST, path: /containers/create, body: { Image: ["alpine:3"] } }
    action: hold
  - match: { method: POST, path: /containers/create }
    action: allow
`
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sockguard.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, sample, action, bodyDecision string
		stdin                              bool
	}{
		{"file matches hold", `{"Image":"alpine:3"}`, "hold", "skipped", false},
		{"file falls through", `{"Image":"busybox:1"}`, "allow", "allow", false},
		{"stdin falls through", `{"Image":"busybox:1"}`, "allow", "allow", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bodyPath := filepath.Join(dir, "body.json")
			if tc.stdin {
				rootCmd.SetIn(strings.NewReader(tc.sample))
				bodyPath = "-"
			} else if err := os.WriteFile(bodyPath, []byte(tc.sample), 0o600); err != nil {
				t.Fatal(err)
			}
			got := matchJSON(t, cfgPath, "-X", "POST", "--path", "/containers/create", "--body-file", bodyPath)
			if got.MatchedRule == nil || got.MatchedRule.Action != tc.action {
				t.Fatalf("matched rule = %+v, want action %q", got.MatchedRule, tc.action)
			}
			if got.Body == nil || got.Body.Decision != tc.bodyDecision || got.RequestBody != "" {
				t.Fatalf("body = %+v, want %q and no echoed sample", got.Body, tc.bodyDecision)
			}
			if tc.action == "hold" && (got.ReasonCode != "matched_hold_rule" || !got.MatchedRule.BodyMatched || got.MatchedRule.BodyUnreadable) {
				t.Fatalf("hold was not reported from readable sample: %+v, code %q", got.MatchedRule, got.ReasonCode)
			}
		})
	}
}
