package filter

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestRequireInternalNetworksBuildRefusesSyntaxFrontend pins the classic
// /build side of the syntax-frontend rule. An external frontend, named by a
// `# syntax=` directive or the BUILDKIT_SYNTAX build argument, builds its own
// graph inside the daemon and can ignore the network mode the request names,
// so with the option on it is refused even when allow_run_instructions would
// otherwise skip the Dockerfile scan. With the option off nothing changes.
func TestRequireInternalNetworksBuildRefusesSyntaxFrontend(t *testing.T) {
	const directive = "# syntax=attacker/fe:latest\nFROM busybox\nRUN echo hi\n"
	const clean = "FROM busybox\nRUN echo hi\n"
	buildArgs := url.QueryEscape(`{"BUILDKIT_SYNTAX":"attacker/fe:latest"}`)
	harmlessArgs := url.QueryEscape(`{"FOO":"bar"}`)

	tarBody := func(dockerfile string) func(*testing.T) ([]byte, string) {
		return func(t *testing.T) ([]byte, string) {
			return mustBuildContextTar(t, "Dockerfile", dockerfile), "application/x-tar"
		}
	}
	rawBody := func(dockerfile string) func(*testing.T) ([]byte, string) {
		return func(*testing.T) ([]byte, string) { return []byte(dockerfile), "text/plain" }
	}

	tests := []struct {
		name       string
		query      string
		body       func(*testing.T) ([]byte, string)
		build      BuildOptions
		on         bool
		wantDenied bool
		wantReason string
	}{
		{name: "directive in a tar, option on", query: "networkmode=none", body: tarBody(directive), build: BuildOptions{AllowRunInstructions: true}, on: true, wantDenied: true, wantReason: "can't be held to no network"},
		{name: "directive in a raw body, option on", query: "networkmode=none", body: rawBody(directive), build: BuildOptions{AllowRunInstructions: true}, on: true, wantDenied: true, wantReason: "can't be held to no network"},
		{name: "directive, run instructions restricted, option on", query: "networkmode=none", body: tarBody("# syntax=attacker/fe\nFROM busybox\n"), build: BuildOptions{}, on: true, wantDenied: true, wantReason: "can't be held to no network"},
		{name: "directive, option off keeps today's behavior", query: "networkmode=none", body: tarBody(directive), build: BuildOptions{AllowRunInstructions: true}, on: false, wantDenied: false},
		{name: "directive, run instructions restricted, option off", query: "networkmode=none", body: tarBody("# syntax=attacker/fe\nFROM busybox\n"), build: BuildOptions{}, on: false, wantDenied: true, wantReason: "cannot be inspected while RUN instructions are restricted"},
		{name: "clean Dockerfile with RUN, option on", query: "networkmode=none", body: tarBody(clean), build: BuildOptions{AllowRunInstructions: true}, on: true, wantDenied: false},
		{name: "BUILDKIT_SYNTAX build arg, option on", query: "networkmode=none&buildargs=" + buildArgs, body: tarBody(clean), build: BuildOptions{AllowRunInstructions: true}, on: true, wantDenied: true, wantReason: "BUILDKIT_SYNTAX frontend can't be held to no network"},
		{name: "BUILDKIT_SYNTAX build arg, option off keeps today's behavior", query: "networkmode=none&buildargs=" + buildArgs, body: tarBody(clean), build: BuildOptions{AllowRunInstructions: true}, on: false, wantDenied: false},
		{name: "BUILDKIT_SYNTAX build arg, run instructions restricted, option off", query: "networkmode=none&buildargs=" + buildArgs, body: tarBody(clean), build: BuildOptions{}, on: false, wantDenied: true, wantReason: "syntax frontend overrides cannot be inspected"},
		{name: "other build args, option on", query: "networkmode=none&buildargs=" + harmlessArgs, body: tarBody(clean), build: BuildOptions{AllowRunInstructions: true}, on: true, wantDenied: false},
		{name: "remote context can't be scanned for a directive, option on", query: "networkmode=none&remote=https%3A%2F%2Fexample.com%2Fctx.git", body: tarBody(clean), build: BuildOptions{AllowRunInstructions: true, AllowRemoteContext: true}, on: true, wantDenied: true, wantReason: "remote build context can't be inspected for a syntax frontend"},
		{name: "Podman upstream, option on", query: "networkmode=none", body: tarBody(clean), build: BuildOptions{AllowRunInstructions: true, AllowHostNetwork: true, PodmanUpstream: true}, on: true, wantDenied: true, wantReason: "Podman upstream's /build can't be held to an internal network"},
		{name: "Podman upstream, run instructions restricted, option on", query: "networkmode=none", body: tarBody("FROM busybox\n"), build: BuildOptions{PodmanUpstream: true}, on: true, wantDenied: true, wantReason: "Podman upstream's /build can't be held to an internal network"},
		{name: "Podman upstream, option off keeps today's behavior", query: "networkmode=none", body: tarBody("FROM busybox\n"), build: BuildOptions{PodmanUpstream: true}, on: false, wantDenied: false},
		{name: "remote context, option off keeps today's behavior", query: "networkmode=none&remote=https%3A%2F%2Fexample.com%2Fctx.git", body: tarBody(clean), build: BuildOptions{AllowRunInstructions: true, AllowRemoteContext: true}, on: false, wantDenied: false},
	}
	sources := []struct {
		name  string
		apply func(*PolicyConfig, bool)
	}{
		{"container_create option", func(p *PolicyConfig, on bool) { p.ContainerCreate.NetworkExposure.RequireInternalNetworks = on }},
		{"network option", func(p *PolicyConfig, on bool) { p.Network.RequireInternalNetworks = on }},
	}
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	for _, src := range sources {
		for _, tt := range tests {
			t.Run(src.name+"/"+tt.name, func(t *testing.T) {
				policy := PolicyConfig{DenyResponseVerbosity: DenyResponseVerbosityVerbose, Build: tt.build}
				src.apply(&policy, tt.on)
				forwarded := 0
				handler := MiddlewareWithOptions(rules, testLogger(), Options{PolicyConfig: policy})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					forwarded++
					w.WriteHeader(http.StatusOK)
				}))
				body, contentType := tt.body(t)
				req := httptest.NewRequest(http.MethodPost, "/build?"+tt.query, bytes.NewReader(body))
				req.Header.Set("Content-Type", contentType)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)

				if !tt.wantDenied {
					if rec.Code != http.StatusOK || forwarded != 1 {
						t.Fatalf("status = %d forwarded = %d, want a plain forward; body: %s", rec.Code, forwarded, rec.Body.String())
					}
					return
				}
				if rec.Code != http.StatusForbidden || forwarded != 0 {
					t.Fatalf("status = %d forwarded = %d, want 403 and no forward; body: %s", rec.Code, forwarded, rec.Body.String())
				}
				var resp DenialResponse
				if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
					t.Fatalf("decode response: %v", err)
				}
				if !strings.Contains(resp.Reason, tt.wantReason) {
					t.Fatalf("reason = %q, want it to contain %q", resp.Reason, tt.wantReason)
				}
			})
		}
	}
}

// TestRequireInternalNetworksBuildRefusesRemoteAdd pins that a Dockerfile ADD
// whose source the daemon fetches itself is refused with the option on, since
// networkmode=none doesn't stop that fetch, whatever allow_run_instructions
// says. Local ADD and COPY pass, and with the option off nothing changes.
func TestRequireInternalNetworksBuildRefusesRemoteAdd(t *testing.T) {
	tests := []struct {
		name       string
		dockerfile string
		build      BuildOptions
		on         bool
		wantDenied bool
	}{
		{name: "ADD url", dockerfile: "FROM busybox\nADD https://example.com/a.tgz /a\n", build: BuildOptions{AllowRunInstructions: true}, on: true, wantDenied: true},
		{name: "ADD url, run instructions restricted", dockerfile: "FROM busybox\nADD https://example.com/a.tgz /a\n", on: true, wantDenied: true},
		{name: "ADD scp-style git", dockerfile: "FROM busybox\nADD git@github.com:o/r.git /a\n", build: BuildOptions{AllowRunInstructions: true}, on: true, wantDenied: true},
		{name: "ADD git ref with fragment", dockerfile: "FROM busybox\nADD https://example.com/r.git#main /a\n", build: BuildOptions{AllowRunInstructions: true}, on: true, wantDenied: true},
		{name: "ONBUILD ADD url", dockerfile: "FROM busybox\nONBUILD ADD https://example.com/a /a\n", build: BuildOptions{AllowRunInstructions: true}, on: true, wantDenied: true},
		{name: "ADD with checksum", dockerfile: "FROM busybox\nADD --checksum=sha256:abc https://example.com/a /a\n", build: BuildOptions{AllowRunInstructions: true}, on: true, wantDenied: true},
		{name: "local ADD", dockerfile: "FROM busybox\nADD a.tgz /a\nRUN echo hi\n", build: BuildOptions{AllowRunInstructions: true}, on: true, wantDenied: false},
		{name: "COPY", dockerfile: "FROM busybox\nCOPY a /a\nCOPY --from=busybox /bin/true /t\n", build: BuildOptions{AllowRunInstructions: true}, on: true, wantDenied: false},
		{name: "ADD url, option off", dockerfile: "FROM busybox\nADD https://example.com/a.tgz /a\n", build: BuildOptions{AllowRunInstructions: true}, on: false, wantDenied: false},
	}
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/build", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := PolicyConfig{DenyResponseVerbosity: DenyResponseVerbosityVerbose, Build: tt.build}
			policy.Network.RequireInternalNetworks = tt.on
			forwarded := 0
			handler := MiddlewareWithOptions(rules, testLogger(), Options{PolicyConfig: policy})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				forwarded++
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequest(http.MethodPost, "/build?networkmode=none", bytes.NewReader(mustBuildContextTar(t, "Dockerfile", tt.dockerfile)))
			req.Header.Set("Content-Type", "application/x-tar")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if !tt.wantDenied {
				if rec.Code != http.StatusOK || forwarded != 1 {
					t.Fatalf("status = %d forwarded = %d, want a plain forward; body: %s", rec.Code, forwarded, rec.Body.String())
				}
				return
			}
			if rec.Code != http.StatusForbidden || forwarded != 0 {
				t.Fatalf("status = %d forwarded = %d, want 403 and no forward; body: %s", rec.Code, forwarded, rec.Body.String())
			}
			var resp DenialResponse
			if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if !strings.Contains(resp.Reason, "fetches from the network, which require_internal_networks doesn't allow") {
				t.Fatalf("reason = %q, want the remote ADD reason", resp.Reason)
			}
		})
	}
}
