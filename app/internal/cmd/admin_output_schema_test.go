package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/admin"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/policybundle"
	"github.com/codeswhat/sockguard/v3/app/internal/schematest"
)

// Responses of the real admin chain have to fit the published admin and
// approvals API schemas.

func loadSchemaDef(t *testing.T, file, def string) map[string]any {
	t.Helper()
	schema, err := schematest.Def(loadOutputSchema(t, file), def)
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

// fitsDef checks body against one $defs entry and against the root anyOf, and
// returns it decoded.
func fitsDef(t *testing.T, file, def string, body []byte) map[string]any {
	t.Helper()
	for _, schema := range []map[string]any{loadSchemaDef(t, file, def), loadOutputSchema(t, file)} {
		if problems := schematest.Check(schema, body); len(problems) > 0 {
			t.Errorf("%s %s: %s\n%v", file, def, body, problems)
		}
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("%s: %v", body, err)
	}
	return out
}

// rejects checks that schema refuses every edited copy of body.
func rejects(t *testing.T, schema map[string]any, body map[string]any, edits map[string]func(map[string]any)) {
	t.Helper()
	original, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range edits {
		var bad map[string]any
		if err := json.Unmarshal(original, &bad); err != nil {
			t.Fatal(err)
		}
		edit(bad)
		encoded, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if len(schematest.Check(schema, encoded)) == 0 {
			t.Errorf("%s: %s was accepted", name, encoded)
		}
	}
}

func setKey(key string, value any) func(map[string]any) {
	return func(body map[string]any) { body[key] = value }
}

func dropKey(key string) func(map[string]any) {
	return func(body map[string]any) { delete(body, key) }
}

func TestAdminResponsesFitSchema(t *testing.T) {
	// A compat variable makes the validator report compat_active.
	t.Setenv("INFO", "1")
	const file = "admin-api.schema.json"
	cfg := config.Defaults()
	cfg.Admin.Enabled = true
	versioner := admin.NewPolicyVersioner()
	cfg.PolicyBundle.SignaturePath = "/etc/sockguard/policy.sigstore.json"
	versioner.Update(buildInitialPolicySnapshot(newServeTestDeps(), &cfg, nil, false, nil))
	handler := buildAdminHandlerChain(&cfg, newDiscardLogger(), nil, versioner, nil)

	call := func(def string, status int, method, target, body string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(method, target, strings.NewReader(body)))
		if rec.Code != status {
			t.Fatalf("%s %s = %d, want %d: %s", method, target, rec.Code, status, rec.Body.String())
		}
		return fitsDef(t, file, def, rec.Body.Bytes())
	}

	valid := call("validate", http.StatusOK, http.MethodPost, cfg.Admin.Path, "response:\n  redact_container_env: false\n")
	if valid["ok"] != true || valid["compat_active"] != true {
		t.Errorf("validate = %v, want ok with compat_active", valid)
	}
	profiled := call("validate", http.StatusOK, http.MethodPost, cfg.Admin.Path,
		"clients:\n  profiles:\n    - name: ci\n      rules:\n        - match: { method: GET, path: /_ping }\n          action: allow\n        - match: { method: \"*\", path: \"/**\" }\n          action: deny\n")
	if profiled["profiles"] != 1.0 {
		t.Errorf("validate = %v, want one profile", profiled)
	}
	for _, candidate := range []string{"rules: [", "rules:\n  - match: { method: GET, path: /version }\n    action: nope\n"} {
		invalid := call("validate", http.StatusUnprocessableEntity, http.MethodPost, cfg.Admin.Path, candidate)
		if invalid["ok"] != false || invalid["errors"] == nil {
			t.Errorf("validate %q = %v", candidate, invalid)
		}
	}

	startup := call("policy_version", http.StatusOK, http.MethodGet, cfg.Admin.PolicyVersionPath, "")
	if startup["source"] != "startup" || startup["bundle_digest"] != nil {
		t.Errorf("version = %v", startup)
	}
	signed := buildInitialPolicySnapshot(newServeTestDeps(), &cfg, nil, false,
		&policybundle.VerifyResult{Signer: "keyed:example", DigestHex: "abcd"})
	signed.Source = admin.PolicySourceReload
	versioner.Update(signed)
	bundled := call("policy_version", http.StatusOK, http.MethodGet, cfg.Admin.PolicyVersionPath, "")
	for _, key := range []string{"config_sha256", "bundle_source", "bundle_signer", "bundle_digest"} {
		if bundled[key] == nil {
			t.Errorf("version has no %s: %v", key, bundled)
		}
	}

	changed := call("policy_diff", http.StatusOK, http.MethodPost, cfg.Admin.PolicyDiffPath,
		"admin:\n  enabled: true\nupstream:\n  socket: /tmp/other.sock\nunknown-setting: true\n")
	if changed["changed"] != true || changed["unknown_keys"] != 1.0 || changed["restart_required"] != true {
		t.Errorf("diff = %v, want changes, one unknown key and a restart", changed)
	}

	// The same candidate against the generation it describes.
	same, err := config.LoadBytes([]byte("admin:\n  enabled: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	config.ApplyCompat(same, discardLogger)
	versioner.Update(buildInitialPolicySnapshot(newServeTestDeps(), same, nil, true, nil))
	unchanged := call("policy_diff", http.StatusOK, http.MethodPost, cfg.Admin.PolicyDiffPath, "admin:\n  enabled: true\n")
	if unchanged["changed"] != false {
		t.Errorf("diff = %v, want no change", unchanged)
	}
	var failed map[string]any
	for _, candidate := range []string{"rules: [", "rules:\n  - match: { method: GET, path: /version }\n    action: nope\n"} {
		failed = call("policy_diff", http.StatusUnprocessableEntity, http.MethodPost, cfg.Admin.PolicyDiffPath, candidate)
		if changes, ok := failed["changes"].([]any); !ok || len(changes) != 0 || failed["error"] == nil {
			t.Errorf("diff %q = %v, want an error and empty changes", candidate, failed)
		}
	}

	rejects(t, loadSchemaDef(t, file, "validate"), valid, map[string]func(map[string]any){
		"missing ok": dropKey("ok"), "unknown key": setKey("other", true), "rules as text": setKey("rules", "1"),
	})
	rejects(t, loadSchemaDef(t, file, "policy_version"), bundled, map[string]func(map[string]any){
		"unknown source": setKey("source", "other"), "missing version": dropKey("version"),
	})
	rejects(t, loadSchemaDef(t, file, "policy_diff"), changed, map[string]func(map[string]any){
		"null changes":       setKey("changes", nil),
		"unknown kind":       setKey("changes", []any{map[string]any{"path": "a", "kind": "moved"}}),
		"unknown validation": setKey("validation", "full"),
	})
	rejects(t, loadOutputSchema(t, file), map[string]any{}, map[string]func(map[string]any){
		"an error body": setKey("message", "not found"),
	})
}

func TestApprovalsResponsesFitSchema(t *testing.T) {
	const file = "approvals-api.schema.json"
	env := newApprovalsAdminEnv(t)
	call := func(h http.Handler, def, method, target, body string) map[string]any {
		t.Helper()
		rec := adminDo(h, method, target, body)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s = %d %s", method, target, rec.Code, rec.Body.String())
		}
		return fitsDef(t, file, def, rec.Body.Bytes())
	}
	list := func(state string) []any {
		t.Helper()
		body := call(env.admin, "list", http.MethodGet, "/admin/approvals?state="+state, "")
		return body["approvals"].([]any)
	}
	detail := func(id, state string) map[string]any {
		t.Helper()
		body := call(env.admin, "detail", http.MethodGet, "/admin/approvals/"+id, "")
		if body["state"] != state {
			t.Errorf("state = %v, want %s", body["state"], state)
		}
		return body
	}
	decide := func(id, decision string, remember bool) map[string]any {
		t.Helper()
		seen := detail(id, "pending")["render_sha256"]
		body, err := json.Marshal(map[string]any{"decision": decision, "seen": seen, "note": "n", "remember": remember})
		if err != nil {
			t.Fatal(err)
		}
		return call(env.admin, "decision", http.MethodPost, "/admin/approvals/"+id, string(body))
	}
	hold := func() string {
		t.Helper()
		status, id := env.hold(t)
		if status != http.StatusForbidden || id == "" {
			t.Fatalf("hold = %d %q", status, id)
		}
		return id
	}
	// A denial sticks to the request it was made on, so later asks need another.
	holdImage := func(image string) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Image":"`+image+`"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		env.main.ServeHTTP(rec, req)
		var body struct {
			Approval struct {
				ID string `json:"id"`
			} `json:"approval"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Approval.ID == "" {
			t.Fatalf("hold %s = %d %s", image, rec.Code, rec.Body.String())
		}
		return body.Approval.ID
	}

	if got := list("all"); len(got) != 0 {
		t.Errorf("empty list = %v", got)
	}

	// The default config holds no hold rule, so no rule can be suggested.
	first := hold()
	refused := decide(first, "approve", true)
	if refused["profile"] != filter.HoldAnonymousProfile {
		t.Errorf("profile = %v, want the anonymous one", refused["profile"])
	}
	if s, ok := refused["suggestion"].(map[string]any); !ok || s["reason"] == nil {
		t.Errorf("suggestion = %v, want a reason", refused["suggestion"])
	}
	detail(first, "approved")
	if got := list("approved"); len(got) != 1 {
		t.Errorf("approved list = %v", got)
	}
	if status, _ := env.hold(t); status != http.StatusOK {
		t.Fatalf("retry = %d, want it forwarded", status)
	}
	detail(first, "consumed")

	env.cfg.Rules = []config.RuleConfig{
		{Match: config.MatchConfig{Method: "POST", Path: "/containers/create"}, Action: "hold", Reason: "needs sign-off"},
		{Match: config.MatchConfig{Method: "GET", Path: "/**"}, Action: "allow"},
		{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
	}
	env.admin = env.buildAdmin()
	second := hold()
	suggested := decide(second, "approve", true)
	if s, ok := suggested["suggestion"].(map[string]any); !ok || s["snippet"] == nil {
		t.Errorf("suggestion = %v, want a snippet", suggested["suggestion"])
	}
	if status, _ := env.hold(t); status != http.StatusOK {
		t.Fatalf("retry = %d, want it forwarded", status)
	}

	denied := hold()
	decide(denied, "deny", false)
	detail(denied, "denied")
	if got := list("denied"); len(got) != 1 {
		t.Errorf("denied list = %v", got)
	}

	third := holdImage("alpine:third")
	pending := detail(third, "pending")
	items := list("pending")
	if len(items) != 1 {
		t.Fatalf("pending list = %v", items)
	}

	rejects(t, loadSchemaDef(t, file, "detail"), pending, map[string]func(map[string]any){
		"unknown state":  setKey("state", "held"),
		"unknown flag":   setKey("risk_flags", []any{"other"}),
		"missing digest": dropKey("render_sha256"),
		"unknown key":    setKey("other", true),
	})
	rejects(t, loadSchemaDef(t, file, "list"), map[string]any{"approvals": items}, map[string]func(map[string]any){
		"null list": setKey("approvals", nil), "item without id": setKey("approvals", []any{map[string]any{}}),
	})
	rejects(t, loadSchemaDef(t, file, "decision"), suggested, map[string]func(map[string]any){
		"empty suggestion": setKey("suggestion", map[string]any{}),
	})

	// The CLI prints the same documents.
	socket := shortSocketPath(t, "approvals-cli")
	serveOnUnixSocket(t, socket, env.admin)
	cli := func(def string, args ...string) {
		t.Helper()
		var out strings.Builder
		command := newApprovalsCommand()
		command.SetOut(&out)
		command.SetArgs(append(args, "--socket", socket, "--json"))
		if err := command.ExecuteContext(t.Context()); err != nil {
			t.Fatalf("approvals %v: %v", args, err)
		}
		fitsDef(t, file, def, []byte(out.String()))
	}
	cli("list", "list", "--all")
	cli("detail", "show", third)

	// A new policy epoch cancels what is pending.
	if err := env.runtime.approvals.ActivateEpoch(env.runtime.approvals.ReserveEpoch()); err != nil {
		t.Fatal(err)
	}
	detail(third, "canceled")
}

func TestExpiredApprovalFitsSchema(t *testing.T) {
	env := newApprovalsAdminEnv(t, func(cfg *config.Config) { cfg.Approvals.AskTTL = "20ms" })
	_, id := env.hold(t)
	deadline := time.Now().Add(5 * time.Second)
	for {
		rec := adminDo(env.admin, http.MethodGet, "/admin/approvals/"+id, "")
		body := fitsDef(t, "approvals-api.schema.json", "detail", rec.Body.Bytes())
		if body["state"] == "expired" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("still %v", body["state"])
		}
		time.Sleep(5 * time.Millisecond)
	}
}
