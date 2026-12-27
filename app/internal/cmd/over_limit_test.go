package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/ui"
)

const overLimitMatchConfig = `
approvals:
  enabled: true
admin:
  enabled: true
  listen:
    socket: /run/sockguard-admin.sock
request_body:
  container_create:
    max_pids: 100
rules:
  - match: { method: POST, path: /containers/create }
    action: ACTION
    over_limit:
      max_pids: 1000
  - match: { method: "*", path: "/**" }
    action: deny
`

func TestMatchBodyFileReportsOverLimitHold(t *testing.T) {
	const (
		inside = `{"Image":"alpine:3","HostConfig":{"PidsLimit":50}}`
		over   = `{"Image":"alpine:3","HostConfig":{"PidsLimit":500}}`
		beyond = `{"Image":"alpine:3","HostConfig":{"PidsLimit":5000}}`
		hostly = `{"Image":"alpine:3","HostConfig":{"PidsLimit":500,"Privileged":true}}`
	)
	run := func(t *testing.T, action, body string) matchResult {
		t.Helper()
		dir := t.TempDir()
		cfgPath, bodyPath := filepath.Join(dir, "sockguard.yaml"), filepath.Join(dir, "body.json")
		for path, content := range map[string]string{cfgPath: strings.Replace(overLimitMatchConfig, "ACTION", action, 1), bodyPath: body} {
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return matchJSON(t, cfgPath, "-X", "POST", "--path", "/containers/create", "--body-file", bodyPath)
	}
	for _, action := range []string{"allow", "hold"} {
		t.Run(action, func(t *testing.T) {
			got := run(t, action, over)
			if got.OverLimit == nil || !got.OverLimit.Held || !strings.Contains(got.OverLimit.Refused, "max_pids") {
				t.Fatalf("over_limit = %+v, want a hold naming max_pids", got.OverLimit)
			}
			if !slices.Equal(got.OverLimit.Exceeded, []string{"max_pids"}) {
				t.Fatalf("exceeded = %v", got.OverLimit.Exceeded)
			}
			if got.Decision != "deny" {
				t.Fatalf("decision = %q, want the deny a held request is until approved", got.Decision)
			}
			for name, body := range map[string]string{"inside": inside, "beyond": beyond, "privileged": hostly} {
				if got := run(t, action, body); got.OverLimit != nil {
					t.Errorf("%s: over_limit = %+v, want none", name, got.OverLimit)
				}
			}
		})
	}
}

func TestWriteMatchOverLimit(t *testing.T) {
	var out strings.Builder
	label := func(s string) string { return s }
	writeMatchOverLimit(&out, label, nil)
	if out.Len() != 0 {
		t.Fatalf("output = %q, want none", out.String())
	}
	writeMatchOverLimit(&out, label, &matchOverLimit{Held: true, Refused: "too many processes", Exceeded: []string{"allowed_images", "max_pids"}})
	for _, want := range []string{
		"would be held for operator approval; the normal limits refuse it: too many processes\n",
		"past: allowed_images, max_pids\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output = %q, want %q", out.String(), want)
		}
	}
}

func TestSuggestApprovedRuleOverLimit(t *testing.T) {
	got := suggestApprovedRule(suggestTestConfig(), approvals.Entry{
		Profile: filter.HoldAnonymousProfile,
		Info:    approvals.Info{Method: "POST", Path: "/containers/create", Rule: 2, OverLimit: true},
	})
	if got.Snippet != "" || !strings.Contains(got.Reason, "request_body.container_create") {
		t.Errorf("suggestion = %+v, want only a pointer to the limit", got)
	}
}

func TestCompileConfiguredRulesCarriesOverLimit(t *testing.T) {
	pids := int64(1000)
	rules, err := compileConfiguredRules([]config.RuleConfig{{
		Match:     config.MatchConfig{Method: "POST", Path: "/containers/create"},
		Action:    config.RuleActionHold,
		OverLimit: &config.OverLimitConfig{MaxPids: &pids},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if rules[0].OverLimit == nil || rules[0].OverLimit.MaxPids != pids {
		t.Fatalf("OverLimit = %+v", rules[0].OverLimit)
	}
}

// The serve chain carries over_limit from config to the filter, for the root
// rules and for a client profile's.
func TestServeChainAsksOverLimit(t *testing.T) {
	for _, scope := range []string{"root", "profile"} {
		t.Run(scope, func(t *testing.T) {
			cfg := approvalsTestConfig(t)
			cfg.Approvals.Wait = "0s"
			pids := int64(1000)
			rules := []config.RuleConfig{
				{
					Match:     config.MatchConfig{Method: "POST", Path: "/containers/create"},
					Action:    "allow",
					OverLimit: &config.OverLimitConfig{MaxPids: &pids},
				},
				{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
			}
			if scope == "root" {
				cfg.Rules = rules
				cfg.RequestBody.ContainerCreate.MaxPids = 100
			} else {
				profile := config.ClientProfileConfig{Name: "ci", Rules: rules}
				profile.RequestBody.ContainerCreate.MaxPids = 100
				cfg.Clients.Profiles = []config.ClientProfileConfig{profile}
				cfg.Clients.DefaultProfile = "ci"
			}
			compiled, err := compileConfiguredRules(cfg.Rules)
			if err != nil {
				t.Fatal(err)
			}
			deps := newServeTestDeps()
			runtime, err := newServeRuntime(&cfg, newDiscardLogger(), deps)
			if err != nil {
				t.Fatalf("newServeRuntime: %v", err)
			}
			t.Cleanup(runtime.closeApprovals)
			handler, teardown, _ := buildServeHandlerChainWithRuntime(serveHandlerBuild{
				Cfg: &cfg, Logger: newDiscardLogger(), Rules: compiled, Deps: deps, Runtime: runtime,
			})
			t.Cleanup(teardown)

			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Image":"alpine","HostConfig":{"PidsLimit":500}}`))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			asks := runtime.approvals.List(approvals.StatePending)
			if rec.Code != http.StatusForbidden || len(asks) != 1 || !asks[0].Info.OverLimit {
				t.Fatalf("status %d body %s asks %+v, want one over-limit ask", rec.Code, rec.Body.String(), asks)
			}
		})
	}
}

// An ask from a hold rule with over_limit for a request inside the limits gets
// a suggestion, which has to say what it would take away.
func TestSuggestApprovedRuleWarnsAboutLostOverLimit(t *testing.T) {
	const warning = "has over_limit and this allow rule does not"
	cfg := suggestTestConfig()
	ask := approvals.Entry{
		Profile: filter.HoldAnonymousProfile,
		Info:    approvals.Info{Method: "POST", Path: "/containers/create", Rule: 2},
	}
	if got := suggestApprovedRule(cfg, ask); got.Snippet == "" || strings.Contains(got.Snippet, warning) {
		t.Fatalf("suggestion without the block = %+v", got)
	}
	pids := int64(1000)
	cfg.Rules[1].OverLimit = &config.OverLimitConfig{MaxPids: &pids}
	got := suggestApprovedRule(cfg, ask)
	if !strings.Contains(got.Snippet, "# WARNING: rule 2 "+warning) {
		t.Fatalf("suggestion = %+v, want the over_limit warning", got)
	}
}

func TestRuleListingsShowOverLimit(t *testing.T) {
	pids := int64(1000)
	rule := config.RuleConfig{
		Match:     config.MatchConfig{Method: "POST", Path: "/containers/create"},
		Action:    "allow",
		OverLimit: &config.OverLimitConfig{AllowedImages: []string{"ghcr.io/acme/debug:1"}, MaxPids: &pids},
	}
	cfg := &config.Config{
		Rules:   []config.RuleConfig{rule},
		Clients: config.ClientsConfig{Profiles: []config.ClientProfileConfig{{Name: "ci", Rules: []config.RuleConfig{rule}}}},
	}
	for name, print := range map[string]func(*bytes.Buffer){
		"root":    func(out *bytes.Buffer) { printRules(out, ui.New(out), cfg, 1) },
		"profile": func(out *bytes.Buffer) { printClientProfiles(out, ui.New(out), cfg) },
	} {
		var out bytes.Buffer
		print(&out)
		if want := "/containers/create over_limit=[allowed_images,max_pids]\n"; !strings.Contains(out.String(), want) {
			t.Errorf("%s listing = %q, want %q", name, out.String(), want)
		}
	}
	if got := ruleOverLimitSuffix(&config.OverLimitConfig{AllowedCapabilities: []string{"NET_ADMIN"}, MaxMemoryBytes: &pids, MaxMemorySwapBytes: &pids, MaxNanoCPUs: &pids}); got != " over_limit=[allowed_capabilities,max_memory_bytes,max_memory_swap_bytes,max_nano_cpus]" {
		t.Errorf("suffix = %q", got)
	}
}
