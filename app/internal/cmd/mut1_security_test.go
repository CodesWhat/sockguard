package cmd

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/clientacl"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

// Tests in this file pin security-decision survivors from the MUT-1 mutation
// triage (.planning/mut1-triage.md).

// The --valid-for cap is exactly 36500 days: the cap itself is a lifetime, one
// second past it is not.
func TestParseCredentialValidForUpperBoundIsInclusive(t *testing.T) {
	t.Parallel()
	const capHours = "876000h" // 36500 * 24
	got, err := parseCredentialValidFor(capHours)
	if err != nil {
		t.Fatalf("parseCredentialValidFor(%q) error = %v, want the cap accepted", capHours, err)
	}
	if want := 36500 * 24 * time.Hour; got != want {
		t.Fatalf("parseCredentialValidFor(%q) = %v, want %v", capHours, got, want)
	}
	if _, err := parseCredentialValidFor("876000h0m1s"); err == nil {
		t.Fatal("parseCredentialValidFor one second past the cap = nil error, want rejection")
	}
	if _, err := parseCredentialValidFor("876001h"); err == nil {
		t.Fatal("parseCredentialValidFor one hour past the cap = nil error, want rejection")
	}
	if got, err := parseCredentialValidFor("1h"); err != nil || got != time.Hour {
		t.Fatalf("parseCredentialValidFor(1h) = %v, %v, want 1h", got, err)
	}
}

// An image pull from an unqualified reference is resolved by Podman through
// registries.conf, so the registry allowlist cannot vouch for it. The Podman
// flavor has to reach the image_pull policy in both the root and a named
// profile policy; Docker resolves the same reference to docker.io.
func TestWithFilterCarriesPodmanFlavorIntoImagePull(t *testing.T) {
	t.Parallel()
	for _, flavor := range []upstreamflavor.Flavor{upstreamflavor.Docker, upstreamflavor.Podman} {
		for _, namedProfile := range []bool{false, true} {
			name := string(flavor) + "/global"
			if namedProfile {
				name = string(flavor) + "/profile"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				cfg := flavorTestConfig("auto")
				cfg.RequestBody.ImagePull = config.ImagePullRequestBodyConfig{AllowedRegistries: []string{"docker.io"}}
				cfg.Response.DenyVerbosity = "verbose"
				rule, err := filter.CompileRule(filter.Rule{Methods: []string{http.MethodPost}, Pattern: "/images/create", Action: filter.ActionAllow})
				if err != nil {
					t.Fatal(err)
				}
				rules := []*filter.CompiledRule{rule}
				profiles := map[string]filter.Policy{}
				if namedProfile {
					policy := cfg.RequestBody.ToFilterOptions()
					policy.DenyResponseVerbosity = filter.DenyResponseVerbosityVerbose
					profiles["client"] = filter.Policy{Rules: rules, PolicyConfig: policy}
					rules = nil
				}
				logger, _ := flavorTestLogger()
				handler := withFilter(cfg, nil, logger, rules, profiles, flavor, nil, flavor == upstreamflavor.Docker)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusNoContent)
				}))
				if namedProfile {
					handler = clientacl.MiddlewareWithRoundTripper(nil, logger, clientacl.Options{Profiles: clientacl.ProfileOptions{DefaultProfile: "client"}})(handler)
				}
				req := httptest.NewRequest(http.MethodPost, "/images/create?fromImage=alpine&tag=3", nil)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				want := http.StatusNoContent
				if flavor == upstreamflavor.Podman {
					want = http.StatusForbidden
				}
				if rec.Code != want {
					t.Fatalf("status=%d, want %d: %s", rec.Code, want, rec.Body.String())
				}
				if flavor == upstreamflavor.Podman && !strings.Contains(rec.Body.String(), "unqualified image reference") {
					t.Fatalf("denial body=%q, want the unqualified-reference reason", rec.Body.String())
				}
			})
		}
	}
}

const mut1MatchConfig = `
upstream:
  socket: /var/run/docker.sock
log:
  level: info
  format: json
  output: stderr
rules:
  - match: { method: GET, path: "/_ping" }
    action: allow
  - match: { method: POST, path: "/containers/create", body: { Image: ["alpine:3"] } }
    action: allow
  - match: { method: "*", path: "/**" }
    action: deny
`

func writeMut1MatchConfig(t *testing.T) string {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(cfgPath, []byte(mut1MatchConfig), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return cfgPath
}

// A rule with no match.query or match.body constraints decided the request
// without weighing any, so the tool must not claim it did.
func TestMatchRuleWithoutConstraintsClaimsNoQueryOrBodyEvaluation(t *testing.T) {
	cfgPath := writeMut1MatchConfig(t)
	for _, path := range []string{"/_ping", "/_ping?a=1", "/_ping?a=%zz"} {
		got := matchJSON(t, cfgPath, "-X", "GET", "--path", path)
		if got.Decision != "allow" || got.MatchedRule == nil {
			t.Fatalf("%s: decision = %q rule = %+v, want allow with a matched rule", path, got.Decision, got.MatchedRule)
		}
		mr := got.MatchedRule
		if mr.QueryMatched || mr.QueryParseError || mr.BodyMatched || mr.BodyUnreadable {
			t.Fatalf("%s: unconstrained rule reported evaluation flags: %+v", path, mr)
		}
	}
}

// A rule with match.body constraints that decided the request reports the body
// witness as matched; one without constraints reports nothing.
func TestMatchBodyConstrainedRuleReportsBodyWitness(t *testing.T) {
	cfgPath := writeMut1MatchConfig(t)

	readable := matchJSON(t, cfgPath, "-X", "POST", "--path", "/containers/create", "--body", `{"Image":"alpine:3"}`)
	if readable.Decision != "allow" || readable.MatchedRule == nil || !readable.MatchedRule.BodyMatched || readable.MatchedRule.BodyUnreadable {
		t.Fatalf("readable body: decision = %q rule = %+v, want allow with body_matched", readable.Decision, readable.MatchedRule)
	}

	// Without a body the constrained rule cannot match; the catch-all deny
	// decides, and it carries no body constraints to report on.
	absent := matchJSON(t, cfgPath, "-X", "POST", "--path", "/containers/create", "--body", "")
	if absent.Decision != "deny" || absent.MatchedRule == nil || absent.MatchedRule.Index != 3 {
		t.Fatalf("absent body: decision = %q rule = %+v, want the catch-all deny", absent.Decision, absent.MatchedRule)
	}
	if absent.MatchedRule.BodyMatched || absent.MatchedRule.BodyUnreadable {
		t.Fatalf("absent body: catch-all rule has no body constraints, got %+v", absent.MatchedRule)
	}
}

// The text report echoes the --body argument only when one was given.
func TestMatchTextOutputEchoesBodyArgumentOnlyWhenGiven(t *testing.T) {
	cfgPath := writeMut1MatchConfig(t)

	with, stderr, err := executeRootCommand(t, "-c", cfgPath, "match", "-X", "POST", "--path", "/containers/create", "--body", `{"Image":"alpine:3"}`)
	if err != nil {
		t.Fatalf("Execute() error = %v\nstderr:\n%s", err, stderr)
	}
	if !strings.Contains(with, `Body arg:`) || !strings.Contains(with, `{"Image":"alpine:3"}`) {
		t.Fatalf("expected the body argument in the report, got:\n%s", with)
	}

	without, stderr, err := executeRootCommand(t, "-c", cfgPath, "match", "-X", "GET", "--path", "/_ping", "--body", "")
	if err != nil {
		t.Fatalf("Execute() error = %v\nstderr:\n%s", err, stderr)
	}
	if strings.Contains(without, "Body arg:") {
		t.Fatalf("no --body was given, report must not print a body argument:\n%s", without)
	}
}
