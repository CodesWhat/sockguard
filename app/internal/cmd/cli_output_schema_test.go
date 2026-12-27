package cmd

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/schematest"
	"github.com/codeswhat/sockguard/v3/app/internal/version"
)

// Output of the real commands has to fit the published CLI schemas.

// fitsSchema checks body against schema and returns it decoded.
func fitsSchema(t *testing.T, schema map[string]any, body string) map[string]any {
	t.Helper()
	if problems := schematest.Check(schema, []byte(body)); len(problems) > 0 {
		t.Errorf("%s\n%v", body, problems)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("%q: %v", body, err)
	}
	return out
}

const matchSchemaConfig = `
listen:
  socket: /tmp/sockguard.sock
upstream:
  socket: /var/run/docker.sock
ownership:
  owner: ci
  insecure_allow_weak_owner_selection: true
response:
  visible_resource_labels: ["com.example.team=ci"]
  name_patterns: ["ci-*"]
  image_patterns: ["ci/*"]
  visible_networks: ["ci"]
rules:
  - match: { method: GET, path: /containers/json, query_keys: [] }
    action: allow
  - match: { method: POST, path: "/containers/*/kill", query: { signal: [USR1] }, query_keys: [t] }
    action: allow
  - match: { method: POST, path: "/containers/*/stop", query: { signal: [USR1] } }
    action: deny
  - match: { method: POST, path: "/containers/*/exec", body: { User: [root] } }
    action: deny
    reason: no root exec
  - match: { method: POST, path: /containers/create }
    action: allow
  - match: { method: POST, path: /images/create }
    action: hold
    reason: needs sign-off
  - match: { method: GET, path: /_ping }
    action: allow
approvals:
  enabled: true
`

const matchSchemaProfiles = `
clients:
  source_ip_profiles:
    - { profile: watch, cidrs: ["10.0.0.0/24"] }
  unix_peer_profiles:
    - { profile: watch, uids: [1000] }
  profiles:
    - name: watch
      mode: warn
      response:
        name_patterns: ["watch-*"]
      rules:
        - match: { method: GET, path: /_ping }
          action: allow
        - match: { method: "*", path: "/**" }
          action: deny
`

func TestMatchOutputFitsSchema(t *testing.T) {
	// The hold rule needs an admin listener to be valid.
	const admin = "admin:\n  enabled: true\n  listen:\n    socket: /tmp/sockguard-admin.sock\n"
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	plain := write("plain.yaml", matchSchemaConfig+admin+matchSchemaProfiles)
	defaulted := write("default.yaml", matchSchemaConfig+admin+matchSchemaProfiles+"  default_profile: watch\n")
	schema := loadOutputSchema(t, "match.schema.json")

	run := func(cfg string, args ...string) map[string]any {
		t.Helper()
		// Flags are package variables, so each run starts from their defaults.
		matchProfile, matchSourceIP, matchBodyArg, matchBodyFile = "", "", "", ""
		stdout, stderr, err := executeRootCommand(t, append([]string{"-c", cfg, "match", "-o", "json"}, args...)...)
		if err != nil {
			t.Fatalf("match %v: %v\n%s", args, err, stderr)
		}
		return fitsSchema(t, schema, stdout)
	}
	strategy := func(got map[string]any) any { return got["selection"].(map[string]any)["strategy"] }
	want := func(got map[string]any, name string, cond bool) {
		t.Helper()
		if !cond {
			t.Errorf("%s not exercised: %v", name, got)
		}
	}

	got := run(plain, "-X", "GET", "--path", "/containers/json")
	want(got, "no selection, empty query_keys, root visibility", strategy(got) == "none" && got["matched_rule"].(map[string]any)["query_keys"] != nil)
	got = run(plain, "-X", "POST", "--path", "/containers/a/kill?signal=USR1&t=1")
	want(got, "query match", got["matched_rule"].(map[string]any)["query_matched"] == true)
	got = run(plain, "-X", "POST", "--path", "/containers/a/kill?signal=USR1&other=1")
	want(got, "skipped rule", got["skipped_rules"] != nil && got["matched_rule"] == nil)
	got = run(plain, "-X", "POST", "--path", "/containers/a/kill?%zz")
	want(got, "skipped rule with a parse error", got["skipped_rules"] != nil)
	got = run(plain, "-X", "POST", "--path", "/containers/a/stop?%zz")
	want(got, "rule query parse error", got["matched_rule"].(map[string]any)["query_parse_error"] == true)
	got = run(plain, "-X", "POST", "--path", "/containers/a/exec", "--body", `{"User":"root"}`)
	want(got, "body match", got["matched_rule"].(map[string]any)["body_matched"] == true)
	got = run(plain, "-X", "POST", "--path", "/containers/a/exec")
	want(got, "unreadable body", got["matched_rule"].(map[string]any)["body_unreadable"] == true)
	got = run(plain, "-X", "POST", "--path", "/images/create?fromImage=alpine")
	want(got, "hold", got["reason_code"] == "matched_hold_rule")

	got = run(plain, "-X", "GET", "--path", "/_ping", "--profile", "watch")
	want(got, "explicit profile", strategy(got) == "explicit_profile")
	got = run(plain, "-X", "DELETE", "--path", "/containers/a", "--source-ip", "10.0.0.5")
	want(got, "source ip pass through", strategy(got) == "source_ip" && got["pass_through"] == true)
	got = run(plain, "-X", "GET", "--path", "/_ping", "--source-ip", "192.0.2.1")
	want(got, "unassigned source ip", strategy(got) == "none" && got["selection"].(map[string]any)["source_ip"] != nil)
	got = run(defaulted, "-X", "GET", "--path", "/_ping", "--source-ip", "192.0.2.1")
	want(got, "default profile", strategy(got) == "default_profile")

	verdict := func(got map[string]any) any { return got["body"].(map[string]any)["decision"] }
	create := write("create.json", `{"Image":"alpine"}`)
	got = run(plain, "-X", "POST", "--path", "/containers/create", "--body-file", create)
	want(got, "body allow", verdict(got) == "allow")
	got = run(plain, "-X", "POST", "--path", "/containers/create", "--body-file", write("privileged.json", `{"HostConfig":{"Privileged":true}}`))
	want(got, "body deny", verdict(got) == "deny")
	denied := got
	got = run(plain, "-X", "GET", "--path", "/_ping", "--body-file", create)
	want(got, "body not inspected", verdict(got) == "not_inspected")
	got = run(plain, "-X", "DELETE", "--path", "/containers/a", "--body-file", create)
	want(got, "body skipped", verdict(got) == "skipped")

	t.Setenv("INFO", "1")
	got = run(write("compat.yaml", "upstream:\n  socket: /var/run/docker.sock\n"), "-X", "GET", "--path", "/containers/json")
	want(got, "compat mode", got["compat_mode"] == true)

	rejects(t, schema, denied, map[string]func(map[string]any){
		"unknown decision": setKey("decision", "maybe"),
		"unknown strategy": setKey("selection", map[string]any{"strategy": "guess"}),
		"unknown verdict":  setKey("body", map[string]any{"source": "a", "decision": "maybe"}),
		"null notes":       setKey("not_inspected", nil),
		"unknown key":      setKey("other", true),
	})
}

func TestVerifyOutputFitsSchema(t *testing.T) {
	clearDockerEnv(t)
	schema := loadOutputSchema(t, "verify.schema.json")
	env := newVerifyEnv(t)
	writeVerifyConfig(t, env.dir, baseVerifyConfig(env))

	run := func(wantStatus string) map[string]any {
		t.Helper()
		_, out, err := runVerifyForTest(t, newServeDeps())
		got := fitsSchema(t, schema, out)
		if got["status"] != wantStatus || (err != nil) != (wantStatus == verifyStatusFail) {
			t.Errorf("status = %v, err = %v, want %s", got["status"], err, wantStatus)
		}
		return got
	}
	run(verifyStatusFail) // no daemon
	startFakeDockerDaemon(t, env.upstreamSocket)
	startFakeSockguardListener(t, env.listenSocket, http.StatusOK)
	passed := run(verifyStatusOK)
	writeVerifyConfig(t, env.dir, "rules: [")
	run(verifyStatusFail) // the config does not load

	rejects(t, schema, passed, map[string]func(map[string]any){
		"skip overall":   setKey("status", "skip"),
		"unknown check":  setKey("checks", []any{map[string]any{"name": "dns", "status": "ok", "detail": ""}}),
		"missing checks": dropKey("checks"),
	})
}

func TestCredentialOutputFitsSchema(t *testing.T) {
	schema := loadOutputSchema(t, "credential.schema.json")
	run := func(args ...string) map[string]any {
		t.Helper()
		stdout, _, err := runCredentialNewCmd(t, append([]string{"--profile", "ci", "--format", "json"}, args...)...)
		if err != nil {
			t.Fatal(err)
		}
		return fitsSchema(t, schema, stdout)
	}
	printed := run("--valid-for", "90d")
	if printed["credential"] == nil || printed["expires"] == nil {
		t.Error("want a printed credential with an expiry")
	}
	saved := run("--no-expiry", "--out", filepath.Join(secureTempDir(t), "credential"))
	if saved["file"] == nil || saved["credential"] != nil || saved["expires"] != nil {
		t.Errorf("want a file and a null expiry: %v", saved)
	}
	rejects(t, schema, saved, map[string]func(map[string]any){
		"neither credential nor file": dropKey("file"),
		"missing expires":             dropKey("expires"),
		"expires as number":           setKey("expires", 1),
	})
}

func TestVersionOutputFitsSchema(t *testing.T) {
	schema := loadOutputSchema(t, "version.schema.json")
	oldOutput, oldVersion, oldCommit, oldBuilt := versionOutput, version.Version, version.Commit, version.BuildDate
	t.Cleanup(func() {
		versionOutput, version.Version, version.Commit, version.BuildDate = oldOutput, oldVersion, oldCommit, oldBuilt
	})
	// Printable text survives the %q formatting. Control characters are not
	// covered: Go quotes them in escapes JSON does not have.
	for _, value := range []string{"3.5.12", `v1 "quoted" \ back`, "é 版 <&>", "a\tb\nc"} {
		version.Version, version.Commit, version.BuildDate = value, value, value
		stdout, _, err := executeRootCommand(t, "version", "-o", "json")
		if err != nil {
			t.Fatal(err)
		}
		if got := fitsSchema(t, schema, stdout); got["version"] != value {
			t.Errorf("version = %q, want %q", got["version"], value)
		}
	}
	rejects(t, schema, map[string]any{"version": "1", "commit": "2", "built": "3", "go": "4"}, map[string]func(map[string]any){
		"missing go": dropKey("go"), "number": setKey("version", 1), "unknown key": setKey("os", "linux"),
	})
}

func TestReportOutputFitsSchema(t *testing.T) {
	schema := loadOutputSchema(t, "report.schema.json")
	oldOutput, oldCfg := reportOutput, cfgFile
	t.Cleanup(func() { reportOutput, cfgFile = oldOutput, oldCfg })
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	// A warn profile and body-blind writes add report notes and rollout
	// evidence. The TCP listener gives 2.6 something to look at.
	config := "insecure_allow_body_blind_writes: true\nlisten:\n  socket: /tmp/sockguard.sock\n" + strings.TrimPrefix(matchSchemaProfiles, "\n") +
		"rules:\n  - match: { method: \"*\", path: \"/**\" }\n    action: deny\n"
	for _, content := range []string{config, "listen:\n  address: 127.0.0.1:2375\n  socket: \"\"\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := executeRootCommand(t, "-c", path, "report", "-o", "json")
		if err != nil {
			t.Fatalf("report: %v\n%s", err, stderr)
		}
		got := fitsSchema(t, schema, stdout)
		rejects(t, schema, got, map[string]func(map[string]any){
			"unknown status": setKey("controls", []any{map[string]any{
				"id": "1", "title": "t", "category": "enforced", "status": "maybe", "evidence": []any{}, "notes": []any{},
			}}),
			"missing summary": dropKey("summary"),
			"unknown key":     setKey("generated", "now"),
		})
	}
}
