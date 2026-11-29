package filter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMiddlewareDeniesUnallowlistedExecCreateCommand(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/*/exec", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := verboseMiddleware(rules, testLogger())(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected exec create to be denied")
	}))

	req := httptest.NewRequest(
		http.MethodPost,
		"/containers/abc123/exec",
		strings.NewReader(`{"Cmd":["/bin/sh","-c","id"],"AttachStdout":true}`),
	)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "allowlisted") {
		t.Fatalf("reason = %q, want allowlist denial", body.Reason)
	}
}

func TestExecBlindWritesOnlyLiftsCommandAllowlistGate(t *testing.T) {
	tests := []struct {
		name       string
		opts       ExecOptions
		result     ExecInspectResult
		wantReason string
	}{
		{
			name:       "clean exec is allowed without a command allowlist",
			opts:       ExecOptions{AllowBlindWrites: true, AllowRootUser: true},
			result:     ExecInspectResult{Command: []string{"/bin/sh", "-c", "id"}, User: "1000"},
			wantReason: "",
		},
		{
			name:       "privileged exec remains denied",
			opts:       ExecOptions{AllowBlindWrites: true, AllowRootUser: true},
			result:     ExecInspectResult{Command: []string{"/bin/sh"}, Privileged: true, User: "1000"},
			wantReason: "exec denied: privileged exec is not allowed",
		},
		{
			name:       "root exec remains denied",
			opts:       ExecOptions{AllowBlindWrites: true},
			result:     ExecInspectResult{Command: []string{"/bin/sh"}, User: "root"},
			wantReason: "exec denied: root exec user is not allowed",
		},
		{
			name:       "denylisted env var remains denied",
			opts:       ExecOptions{AllowBlindWrites: true, AllowRootUser: true, DeniedEnvVars: []string{"LD_PRELOAD"}},
			result:     ExecInspectResult{Command: []string{"/bin/sh"}, Env: []string{"LD_PRELOAD=/evil.so"}},
			wantReason: `exec denied: environment variable "LD_PRELOAD" is denylisted`,
		},
		{
			name: "configured command allowlist still wins",
			opts: ExecOptions{
				AllowBlindWrites: true,
				AllowRootUser:    true,
				AllowedCommands:  [][]string{{"/bin/true"}},
			},
			result:     ExecInspectResult{Command: []string{"/bin/sh"}, User: "1000"},
			wantReason: `exec denied: command "/bin/sh" is not allowlisted`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := newExecPolicy(tt.opts).denyReason(tt.result); got != tt.wantReason {
				t.Fatalf("denyReason() = %q, want %q", got, tt.wantReason)
			}
		})
	}
}

func TestMiddlewareAllowsAllowlistedExecCreateCommand(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/*/exec", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	payload := []byte(`{"Cmd":["/usr/local/bin/pre-update","--check"],"AttachStdout":true}`)
	wantDigest := sha256.Sum256(payload)

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			Exec: ExecOptions{
				AllowedCommands: [][]string{{"/usr/local/bin/pre-update", "--check"}},
				AllowRootUser:   true,
			},
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if gotDigest := sha256.Sum256(body); gotDigest != wantDigest {
			t.Fatalf("body sha256 = %s, want %s", hex.EncodeToString(gotDigest[:]), hex.EncodeToString(wantDigest[:]))
		}
		w.WriteHeader(http.StatusCreated)
	}))

	req := httptest.NewRequest(http.MethodPost, "/containers/abc123/exec", bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
}

func TestMiddlewareDeniesPrivilegedAndRootExecCreate(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/*/exec", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	tests := []struct {
		name    string
		payload string
		want    string
	}{
		{
			name:    "privileged exec",
			payload: `{"Cmd":["/usr/local/bin/pre-update"],"Privileged":true}`,
			want:    "privileged",
		},
		{
			name:    "root user exec",
			payload: `{"Cmd":["/usr/local/bin/pre-update"],"User":"root"}`,
			want:    "root",
		},
		{
			// dockerd resolves a numeric exec User with strconv.Atoi, so a
			// sign prefix still means UID 0.
			name:    "signed +0 user exec",
			payload: `{"Cmd":["/usr/local/bin/pre-update"],"User":"+0"}`,
			want:    "root",
		},
		{
			name:    "signed -0 user exec",
			payload: `{"Cmd":["/usr/local/bin/pre-update"],"User":"-0"}`,
			want:    "root",
		},
		{
			name:    "signed +0 with group exec",
			payload: `{"Cmd":["/usr/local/bin/pre-update"],"User":"+0:0"}`,
			want:    "root",
		},
		{
			// Omitting User makes Docker run the exec as the container's
			// configured user (commonly root); it must not bypass AllowRootUser=false.
			name:    "omitted user exec defaults to root",
			payload: `{"Cmd":["/usr/local/bin/pre-update"]}`,
			want:    "root",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := MiddlewareWithOptions(rules, testLogger(), Options{
				PolicyConfig: PolicyConfig{
					DenyResponseVerbosity: DenyResponseVerbosityVerbose,
					Exec: ExecOptions{
						AllowedCommands: [][]string{{"/usr/local/bin/pre-update"}},
					},
				},
			})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("expected exec create to be denied")
			}))

			req := httptest.NewRequest(http.MethodPost, "/containers/abc123/exec", strings.NewReader(tt.payload))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
			}

			var body DenialResponse
			if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if !strings.Contains(body.Reason, tt.want) {
				t.Fatalf("reason = %q, want substring %q", body.Reason, tt.want)
			}
		})
	}
}

func TestMiddlewareDeniesOversizedExecCreateBody(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/*/exec", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityVerbose,
			Exec: ExecOptions{
				AllowedCommands: [][]string{{"/usr/local/bin/pre-update"}},
			},
		},
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected oversized exec request body to be denied")
	}))

	padding := strings.Repeat("A", maxExecBodyBytes)
	payload := fmt.Sprintf(`{"Cmd":["/usr/local/bin/pre-update"],"Pad":"%s"}`, padding)
	req := httptest.NewRequest(http.MethodPost, "/containers/abc123/exec", strings.NewReader(payload))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusRequestEntityTooLarge, rec.Body.String())
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "exceeds") {
		t.Fatalf("reason = %q, want body-limit denial", body.Reason)
	}
}

func TestMiddlewareDeniesExecStartWhenInspectedExecViolatesPolicy(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/exec/*/start", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityVerbose,
			Exec: ExecOptions{
				AllowedCommands: [][]string{{"/usr/local/bin/pre-update"}},
				AllowRootUser:   true,
				InspectStart: func(context.Context, string) (ExecInspectResult, bool, error) {
					return ExecInspectResult{
						Command:    []string{"/bin/sh", "-c", "id"},
						Privileged: false,
					}, true, nil
				},
			},
		},
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected exec start to be denied")
	}))

	req := httptest.NewRequest(http.MethodPost, "/exec/exec-123/start", strings.NewReader(`{"Detach":false,"Tty":false}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "allowlisted") {
		t.Fatalf("reason = %q, want allowlist denial", body.Reason)
	}
}

func TestMiddlewareAllowsExecCreateEnvVarInAllowlist(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/*/exec", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			Exec: ExecOptions{
				AllowedCommands: [][]string{{"/bin/sh"}},
				AllowRootUser:   true,
				AllowedEnvVars:  []string{"PATH", "HOME"},
			},
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))

	req := httptest.NewRequest(http.MethodPost, "/containers/abc123/exec", strings.NewReader(`{"Cmd":["/bin/sh"],"Env":["PATH=/usr/bin","HOME=/root"]}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
}

func TestMiddlewareDeniesExecCreateEnvVarNotInAllowlist(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/*/exec", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityVerbose,
			Exec: ExecOptions{
				AllowedCommands: [][]string{{"/bin/sh"}},
				AllowRootUser:   true,
				AllowedEnvVars:  []string{"PATH", "HOME"},
			},
		},
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected exec create to be denied")
	}))

	req := httptest.NewRequest(http.MethodPost, "/containers/abc123/exec", strings.NewReader(`{"Cmd":["/bin/sh"],"Env":["PATH=/usr/bin","LD_PRELOAD=/tmp/x.so"]}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "not allowlisted") {
		t.Fatalf("reason = %q, want 'not allowlisted' denial", body.Reason)
	}
}

func TestMiddlewareDeniesExecCreateEnvVarInDenylist(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/*/exec", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityVerbose,
			Exec: ExecOptions{
				AllowedCommands: [][]string{{"/bin/sh"}},
				AllowRootUser:   true,
				DeniedEnvVars:   []string{"LD_PRELOAD"},
			},
		},
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected exec create to be denied")
	}))

	req := httptest.NewRequest(http.MethodPost, "/containers/abc123/exec", strings.NewReader(`{"Cmd":["/bin/sh"],"Env":["LD_PRELOAD=/tmp/x.so"]}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "denylisted") {
		t.Fatalf("reason = %q, want 'denylisted' denial", body.Reason)
	}
}

func TestMiddlewareDeniesExecCreateEnvVarDenylistWinsOverAllowlist(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/*/exec", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityVerbose,
			Exec: ExecOptions{
				AllowedCommands: [][]string{{"/bin/sh"}},
				AllowRootUser:   true,
				// LD_PRELOAD is present in both lists — denylist must win.
				AllowedEnvVars: []string{"LD_PRELOAD"},
				DeniedEnvVars:  []string{"LD_PRELOAD"},
			},
		},
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected exec create to be denied")
	}))

	req := httptest.NewRequest(http.MethodPost, "/containers/abc123/exec", strings.NewReader(`{"Cmd":["/bin/sh"],"Env":["LD_PRELOAD=/tmp/x.so"]}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	var body DenialResponse
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !strings.Contains(body.Reason, "denylisted") {
		t.Fatalf("reason = %q, want 'denylisted' denial (denylist wins over allowlist)", body.Reason)
	}
	if strings.Contains(body.Reason, "not allowlisted") {
		t.Fatalf("reason = %q, must not be the allowlist denial", body.Reason)
	}
}

func TestMiddlewareAllowsExecCreateWhenEnvAllowlistAndDenylistBothEmpty(t *testing.T) {
	// Core backward-compat guarantee: with neither list configured, Env
	// passes through completely unfiltered — even names like LD_PRELOAD that
	// would be denied by an explicit denylist. This must be its own explicit
	// test, not inferred from the other cases above.
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/*/exec", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			Exec: ExecOptions{
				AllowedCommands: [][]string{{"/bin/sh"}},
				AllowRootUser:   true,
			},
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))

	req := httptest.NewRequest(http.MethodPost, "/containers/abc123/exec", strings.NewReader(`{"Cmd":["/bin/sh"],"Env":["LD_PRELOAD=/tmp/x.so","ARBITRARY=value"]}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
}

func TestMiddlewareDeniesExecStartUnaffectedByEnvAllowlist(t *testing.T) {
	// Docker's GET /exec/{id}/json ProcessConfig omits Env entirely, so the
	// exec-start re-check (InspectStart) always sees Env == nil. A restrictive
	// AllowedEnvVars must not deny exec-start on that basis — this documents
	// the create-time-only enforcement boundary explicitly.
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/exec/*/start", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			DenyResponseVerbosity: DenyResponseVerbosityVerbose,
			Exec: ExecOptions{
				AllowedCommands: [][]string{{"/usr/local/bin/pre-update"}},
				AllowRootUser:   true,
				AllowedEnvVars:  []string{"ONLY_THIS_NAME_IS_ALLOWED"},
				InspectStart: func(context.Context, string) (ExecInspectResult, bool, error) {
					return ExecInspectResult{
						Command:    []string{"/usr/local/bin/pre-update"},
						Privileged: false,
					}, true, nil
				},
			},
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/exec/exec-123/start", strings.NewReader(`{"Detach":false,"Tty":false}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
}

func TestExecCommandAllowlistOverlapHandling(t *testing.T) {
	allowExec, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/*/exec", Action: ActionAllow, Index: 0})
	denyContainers, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/**", Action: ActionDeny, Reason: "container deny", Index: 1})
	denyAll, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 2})
	rules := []*CompiledRule{allowExec, denyContainers, denyAll}

	tests := []struct {
		name       string
		payload    string
		wantStatus int
		wantReason string
	}{
		{
			name:       "shorter exact command allowed",
			payload:    `{"Cmd":["/usr/local/bin/pre-update"]}`,
			wantStatus: http.StatusCreated,
		},
		{
			name:       "longer exact command allowed",
			payload:    `{"Cmd":["/usr/local/bin/pre-update","--check"]}`,
			wantStatus: http.StatusCreated,
		},
		{
			name:       "overlapping prefix command still denied",
			payload:    `{"Cmd":["/usr/local/bin/pre-update","--check","--force"]}`,
			wantStatus: http.StatusForbidden,
			wantReason: "allowlisted",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := MiddlewareWithOptions(rules, testLogger(), Options{
				PolicyConfig: PolicyConfig{
					DenyResponseVerbosity: DenyResponseVerbosityVerbose,
					Exec: ExecOptions{
						AllowedCommands: [][]string{
							{"/usr/local/bin/pre-update"},
							{"/usr/local/bin/pre-update", "--check"},
						},
						AllowRootUser: true,
					},
				},
			})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := NormalizePath(r.URL.Path); got != "/containers/abc123/exec" {
					t.Fatalf("NormalizePath(%q) = %q, want %q", r.URL.Path, got, "/containers/abc123/exec")
				}
				w.WriteHeader(http.StatusCreated)
			}))

			req := httptest.NewRequest(http.MethodPost, "/v1.53/containers/abc123/exec", strings.NewReader(tt.payload))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if tt.wantReason == "" {
				return
			}

			var body DenialResponse
			if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if !strings.Contains(body.Reason, tt.wantReason) {
				t.Fatalf("reason = %q, want substring %q", body.Reason, tt.wantReason)
			}
		})
	}
}

func TestExecAttachHijackStreamInterruption(t *testing.T) {
	allowExecStart, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/exec/*/start", Action: ActionAllow, Index: 0})
	allowAttach, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/*/attach", Action: ActionAllow, Index: 1})
	denyAll, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 2})
	rules := []*CompiledRule{allowExecStart, allowAttach, denyAll}

	streamErr := errors.New("stream interrupted")

	tests := []struct {
		name            string
		path            string
		payload         string
		wantInspectID   string
		wantInspectCall bool
	}{
		{
			name:            "exec start passes interrupted body downstream after inspection",
			path:            "/v1.53/exec/exec-123/start",
			payload:         `{"Detach":false,"Tty":false}`,
			wantInspectID:   "exec-123",
			wantInspectCall: true,
		},
		{
			name:            "attach passes interrupted body downstream unchanged",
			path:            "/v1.53/containers/abc123/attach",
			payload:         "stdin chunk",
			wantInspectCall: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inspectCalls := 0
			var gotBody string
			var gotBodyErr error

			handler := MiddlewareWithOptions(rules, testLogger(), Options{
				PolicyConfig: PolicyConfig{
					DenyResponseVerbosity: DenyResponseVerbosityVerbose,
					Exec: ExecOptions{
						AllowedCommands: [][]string{{"/usr/local/bin/pre-update"}},
						AllowRootUser:   true,
						InspectStart: func(_ context.Context, execID string) (ExecInspectResult, bool, error) {
							inspectCalls++
							if execID != tt.wantInspectID {
								t.Fatalf("inspect exec id = %q, want %q", execID, tt.wantInspectID)
							}
							return ExecInspectResult{
								Command: []string{"/usr/local/bin/pre-update"},
							}, true, nil
						},
					},
				},
			})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				gotBody = string(body)
				gotBodyErr = err
				w.WriteHeader(http.StatusSwitchingProtocols)
			}))

			req := httptest.NewRequest(http.MethodPost, tt.path, nil)
			req.Body = io.NopCloser(io.MultiReader(strings.NewReader(tt.payload), execTestErrorReader{err: streamErr}))
			req.ContentLength = int64(len(tt.payload))

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusSwitchingProtocols {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusSwitchingProtocols, rec.Body.String())
			}
			if gotBody != tt.payload {
				t.Fatalf("downstream body = %q, want %q", gotBody, tt.payload)
			}
			if !errors.Is(gotBodyErr, streamErr) {
				t.Fatalf("downstream body error = %v, want %v", gotBodyErr, streamErr)
			}

			wantCalls := 0
			if tt.wantInspectCall {
				wantCalls = 1
			}
			if inspectCalls != wantCalls {
				t.Fatalf("inspect calls = %d, want %d", inspectCalls, wantCalls)
			}
		})
	}
}

func TestDecodeExecCommandWrapsSentinelErrors(t *testing.T) {
	tests := []struct {
		name        string
		raw         json.RawMessage
		want        error
		wantMessage string
	}{
		{
			name:        "missing cmd",
			raw:         json.RawMessage("null"),
			want:        errExecMissingCmd,
			wantMessage: "missing Cmd",
		},
		{
			name:        "empty cmd array",
			raw:         json.RawMessage("[]"),
			want:        errExecEmptyCmdArray,
			wantMessage: "empty Cmd array",
		},
		{
			name:        "empty cmd string",
			raw:         json.RawMessage(`"   "`),
			want:        errExecEmptyCmdString,
			wantMessage: "empty Cmd string",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := decodeExecCommand(tt.raw)
			if err == nil {
				t.Fatal("expected decodeExecCommand() to fail")
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("errors.Is(err, %v) = false, err = %v", tt.want, err)
			}
			if !strings.Contains(err.Error(), tt.wantMessage) {
				t.Fatalf("err = %q, want message %q", err, tt.wantMessage)
			}
		})
	}
}

type execTestErrorReader struct {
	err error
}

func (r execTestErrorReader) Read([]byte) (int, error) {
	return 0, r.err
}

func TestNewExecPolicyFiltersEmptyCommands(t *testing.T) {
	// Empty slices in AllowedCommands should be silently dropped.
	policy := newExecPolicy(ExecOptions{
		AllowedCommands: [][]string{
			{},
			{"/usr/bin/env"},
			{},
		},
	})
	if len(policy.allowedCommands) != 1 {
		t.Fatalf("allowedCommands = %v, want 1 entry", policy.allowedCommands)
	}
	if !policy.allowedCommands[0].matches([]string{"/usr/bin/env"}) {
		t.Fatalf("allowedCommands[0] should match [/usr/bin/env]")
	}
}

func TestNewExecPolicyNormalizesEnvVarNames(t *testing.T) {
	// Whitespace is trimmed and duplicates are dropped (first occurrence
	// wins), mirroring TestNewExecPolicyFiltersEmptyCommands above and
	// normalizePluginSetEnvPrefixes elsewhere in this package.
	policy := newExecPolicy(ExecOptions{
		AllowedEnvVars: []string{" PATH ", "PATH", "HOME", "", "  "},
		DeniedEnvVars:  []string{"LD_PRELOAD", "LD_PRELOAD", " ", "LD_LIBRARY_PATH"},
	})
	if got := policy.allowedEnvVars; len(got) != 2 || got[0] != "PATH" || got[1] != "HOME" {
		t.Fatalf("allowedEnvVars = %#v, want [PATH HOME]", got)
	}
	if got := policy.deniedEnvVars; len(got) != 2 || got[0] != "LD_PRELOAD" || got[1] != "LD_LIBRARY_PATH" {
		t.Fatalf("deniedEnvVars = %#v, want [LD_PRELOAD LD_LIBRARY_PATH]", got)
	}
}

func TestExecAllowlistGlobMatching(t *testing.T) {
	tests := []struct {
		name    string
		allowed [][]string
		command []string
		wantOK  bool
	}{
		{
			name:    "literal entry matches exactly",
			allowed: [][]string{{"/bin/sh"}},
			command: []string{"/bin/sh"},
			wantOK:  true,
		},
		{
			name:    "literal entry rejects a different command",
			allowed: [][]string{{"/bin/sh"}},
			command: []string{"/bin/bash"},
			wantOK:  false,
		},
		{
			name:    "single-token wildcard matches a variable argument",
			allowed: [][]string{{"drydock", "finalize", "*"}},
			command: []string{"drydock", "finalize", "run-abc123"},
			wantOK:  true,
		},
		{
			name:    "single-token wildcard does not span a slash",
			allowed: [][]string{{"drydock", "finalize", "*"}},
			command: []string{"drydock", "finalize", "nested/value"},
			wantOK:  false,
		},
		{
			name:    "double-star token spans a slash",
			allowed: [][]string{{"drydock", "finalize", "**"}},
			command: []string{"drydock", "finalize", "/var/run/token"},
			wantOK:  true,
		},
		{
			name:    "fewer tokens than the entry is denied",
			allowed: [][]string{{"drydock", "finalize", "*"}},
			command: []string{"drydock", "finalize"},
			wantOK:  false,
		},
		{
			name:    "more tokens than the entry is denied",
			allowed: [][]string{{"drydock", "finalize", "*"}},
			command: []string{"drydock", "finalize", "a", "b"},
			wantOK:  false,
		},
		{
			name:    "prefix glob within a token",
			allowed: [][]string{{"deploy-*"}},
			command: []string{"deploy-2026"},
			wantOK:  true,
		},
		{
			name:    "prefix glob still requires the literal prefix",
			allowed: [][]string{{"deploy-*"}},
			command: []string{"deploy"},
			wantOK:  false,
		},
		{
			name:    "regex metacharacters in a token stay literal",
			allowed: [][]string{{"a.b"}},
			command: []string{"aXb"},
			wantOK:  false,
		},
		{
			name:    "trailing newline does not satisfy a literal token",
			allowed: [][]string{{"foo"}},
			command: []string{"foo\n"},
			wantOK:  false,
		},
		{
			name:    "a later allowlist entry can match",
			allowed: [][]string{{"/bin/sh"}, {"drydock", "*"}},
			command: []string{"drydock", "status"},
			wantOK:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// AllowRootUser so the empty-User (root-by-default) check does not
			// short-circuit before command-allowlist matching is exercised.
			policy := newExecPolicy(ExecOptions{AllowedCommands: tt.allowed, AllowRootUser: true})
			reason := policy.denyReason(ExecInspectResult{Command: tt.command})
			switch {
			case tt.wantOK && reason != "":
				t.Fatalf("denyReason(%v) = %q, want allowed", tt.command, reason)
			case !tt.wantOK && reason == "":
				t.Fatalf("denyReason(%v) = allowed, want denied", tt.command)
			case !tt.wantOK && !strings.Contains(reason, "not allowlisted"):
				t.Fatalf("denyReason(%v) = %q, want an 'not allowlisted' denial", tt.command, reason)
			}
		})
	}
}

// TestExecDenyReasonAllowBlindWritesOff pins the unchanged default: an empty
// AllowedCommands list denies every exec regardless of what else is
// configured, exactly as before AllowBlindWrites existed.
func TestExecDenyReasonAllowBlindWritesOff(t *testing.T) {
	policy := newExecPolicy(ExecOptions{AllowRootUser: true, AllowPrivileged: true})
	reason := policy.denyReason(ExecInspectResult{Command: []string{"/bin/sh", "-c", "id"}})
	if reason != "exec denied: no commands are allowlisted" {
		t.Fatalf("denyReason() = %q, want the no-allowlist denial", reason)
	}
}

// TestMiddlewareAllowsBlindExecCreateWhenFlagEnabled exercises the flag
// through the full middleware, matching the shape of
// TestMiddlewareAllowsAllowlistedExecCreateCommand, to confirm the wiring
// reaches an actual HTTP request rather than only the unit-level denyReason.
func TestMiddlewareAllowsBlindExecCreateWhenFlagEnabled(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/containers/*/exec", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	handler := MiddlewareWithOptions(rules, testLogger(), Options{
		PolicyConfig: PolicyConfig{
			Exec: ExecOptions{
				AllowBlindWrites: true,
				AllowRootUser:    true,
			},
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))

	req := httptest.NewRequest(http.MethodPost, "/containers/abc123/exec", strings.NewReader(`{"Cmd":["bash","-c","whoami"]}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
}

func TestExecEnvDenyReasonNameOnlyIgnoresValue(t *testing.T) {
	// Same allowlisted name, different values — the decision must never
	// depend on the value half of a NAME=VALUE Env entry.
	policy := newExecPolicy(ExecOptions{
		AllowedCommands: [][]string{{"/bin/sh"}},
		AllowRootUser:   true,
		AllowedEnvVars:  []string{"PATH"},
	})

	tests := []struct {
		name string
		env  []string
	}{
		{name: "simple value", env: []string{"PATH=/usr/bin"}},
		{name: "value containing colons and slashes", env: []string{"PATH=/opt/bin:/usr/local/bin:/usr/bin"}},
		{name: "empty value", env: []string{"PATH="}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reason := policy.denyReason(ExecInspectResult{Command: []string{"/bin/sh"}, Env: tt.env})
			if reason != "" {
				t.Fatalf("denyReason(env=%v) = %q, want allowed (value must never gate the decision)", tt.env, reason)
			}
		})
	}
}

func TestExecEnvDenyReasonBareNameEntryNoEquals(t *testing.T) {
	// An Env entry with no "=" at all is matched/denied by its whole string
	// as the name, exactly like a NAME=VALUE entry's name half.
	policy := newExecPolicy(ExecOptions{
		AllowedCommands: [][]string{{"/bin/sh"}},
		AllowRootUser:   true,
		DeniedEnvVars:   []string{"LD_PRELOAD"},
	})

	reason := policy.denyReason(ExecInspectResult{Command: []string{"/bin/sh"}, Env: []string{"LD_PRELOAD"}})
	if !strings.Contains(reason, "denylisted") {
		t.Fatalf("denyReason(env with no '=') = %q, want a denylisted denial", reason)
	}
	if !strings.Contains(reason, `"LD_PRELOAD"`) {
		t.Fatalf("denyReason(env with no '=') = %q, want it to name LD_PRELOAD", reason)
	}
}

func TestExecEnvVarNameExtraction(t *testing.T) {
	tests := []struct {
		name  string
		entry string
		want  string
	}{
		{name: "value contains an embedded equals", entry: "FOO=bar=baz", want: "FOO"},
		{name: "no equals at all", entry: "FOO", want: "FOO"},
		{name: "empty string entry", entry: "", want: ""},
		{name: "leading equals yields an empty name", entry: "=leading", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := execEnvVarName(tt.entry); got != tt.want {
				t.Fatalf("execEnvVarName(%q) = %q, want %q", tt.entry, got, tt.want)
			}
		})
	}
}

func TestExecEnvDenyReasonEmptyBothListsAlwaysAllows(t *testing.T) {
	// Explicit regression test for the zero-behavior-change guarantee: with
	// both lists empty (the default), envDenyReason must return "" for any
	// Env content, including names that look dangerous.
	policy := newExecPolicy(ExecOptions{})
	env := []string{"LD_PRELOAD=/tmp/x.so", "PATH=/evil", "", "=leading", "NO_EQUALS_AT_ALL"}
	if reason := policy.envDenyReason(env); reason != "" {
		t.Fatalf("envDenyReason(%v) = %q, want empty when both lists are unset", env, reason)
	}
}

func TestExecInspectNilRequestReturnsEmpty(t *testing.T) {
	policy := newExecPolicy(ExecOptions{})
	reason, err := policy.inspect(nil, nil, "/containers/abc/exec")
	if err != nil {
		t.Fatalf("inspect(nil) error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestExecInspectNonPostReturnsEmpty(t *testing.T) {
	policy := newExecPolicy(ExecOptions{})
	req := httptest.NewRequest(http.MethodGet, "/containers/abc/exec", nil)
	reason, err := policy.inspect(nil, req, "/containers/abc/exec")
	if err != nil {
		t.Fatalf("inspect(GET) error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestExecInspectDefaultPathReturnsEmpty(t *testing.T) {
	// A POST to a path that is neither exec-create nor exec-start.
	policy := newExecPolicy(ExecOptions{})
	req := httptest.NewRequest(http.MethodPost, "/containers/abc/logs", nil)
	reason, err := policy.inspect(nil, req, "/containers/abc/logs")
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestExecInspectNilBodyReturnsEmpty(t *testing.T) {
	policy := newExecPolicy(ExecOptions{AllowedCommands: [][]string{{"/bin/sh"}}})
	req := httptest.NewRequest(http.MethodPost, "/containers/abc/exec", nil)
	req.Body = nil
	reason, err := policy.inspect(nil, req, "/containers/abc/exec")
	if err != nil {
		t.Fatalf("inspect(nil body) error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestExecStartIdentifierMissingIDReturnsNotOK(t *testing.T) {
	// Path /exec//start has empty ID segment.
	id, _, ok := execStartIdentifier("/exec//start")
	if ok {
		t.Fatalf("expected ok=false for empty id, got id=%q", id)
	}
}

func TestExecStartIdentifierWrongTailReturnsNotOK(t *testing.T) {
	// Path /exec/abc123/json is not a start path.
	id, _, ok := execStartIdentifier("/exec/abc123/json")
	if ok {
		t.Fatalf("expected ok=false for wrong tail, got id=%q", id)
	}
}

func TestExecStartIdentifierNoPrefixReturnsNotOK(t *testing.T) {
	_, _, ok := execStartIdentifier("/containers/abc/start")
	if ok {
		t.Fatal("expected ok=false for non-exec path")
	}
}

func TestExecStartIdentifierLibpodPrefixReportsLibpodFamily(t *testing.T) {
	id, isLibpod, ok := execStartIdentifier("/libpod/exec/abc123/start")
	if !ok || id != "abc123" || !isLibpod {
		t.Fatalf("execStartIdentifier(libpod) = (%q, %v, %v), want (\"abc123\", true, true)", id, isLibpod, ok)
	}

	id, isLibpod, ok = execStartIdentifier("/exec/abc123/start")
	if !ok || id != "abc123" || isLibpod {
		t.Fatalf("execStartIdentifier(compat) = (%q, %v, %v), want (\"abc123\", false, true)", id, isLibpod, ok)
	}
}

func TestNewDockerExecInspectorConstructor(t *testing.T) {
	// Verifies the constructor returns a non-nil function without panicking.
	fn := NewDockerExecInspector("/var/run/docker.sock")
	if fn == nil {
		t.Fatal("NewDockerExecInspector() returned nil")
	}
}

func TestNewDockerExecInspectorDialError(t *testing.T) {
	// Exercises lines 261-263: client.Do fails when the socket doesn't exist.
	fn := NewDockerExecInspector("/nonexistent/path/docker.sock")
	_, _, err := fn(context.Background(), "abc123")
	if err == nil {
		t.Fatal("expected dial error for nonexistent socket")
	}
}

func TestNewDockerExecInspectorNilContext(t *testing.T) {
	// Exercises lines 257-259: http.NewRequestWithContext returns error for nil context.
	fn := NewDockerExecInspector("/nonexistent/docker.sock")
	//nolint:staticcheck // intentionally passing nil to test error branch
	_, _, err := fn(nil, "abc123") //nolint:SA1012
	if err == nil {
		t.Fatal("expected error for nil context")
	}
}

func TestNewDockerExecInspectorUsesHTTPServer(t *testing.T) {
	// Spin up a mock upstream that responds to GET /exec/{id}/json with a
	// minimal response, and wire the inspector to it via a TCP address.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exec/notfound/json":
			w.WriteHeader(http.StatusNotFound)
		case "/exec/errored/json":
			w.WriteHeader(http.StatusInternalServerError)
		case "/exec/badjson/json":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{not json"))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			body := `{"ProcessConfig":{"entrypoint":"/bin/sh","arguments":["-c","id"],"privileged":false,"user":""}}`
			_, _ = w.Write([]byte(body))
		}
	})

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	// Build an inspector backed by TCP (not unix) to avoid needing root.
	transport := &http.Transport{}
	client := &http.Client{Transport: transport}
	inspectFn := func(ctx context.Context, id string) (ExecInspectResult, bool, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/exec/"+id+"/json", nil)
		if err != nil {
			return ExecInspectResult{}, false, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return ExecInspectResult{}, false, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode == http.StatusNotFound {
			return ExecInspectResult{}, false, nil
		}
		if resp.StatusCode != http.StatusOK {
			return ExecInspectResult{}, false, fmt.Errorf("upstream returned %s", resp.Status)
		}
		var decoded execInspectResponse
		if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
			return ExecInspectResult{}, false, err
		}
		command := make([]string, 0, 1+len(decoded.ProcessConfig.Arguments))
		if decoded.ProcessConfig.Entrypoint != "" {
			command = append(command, decoded.ProcessConfig.Entrypoint)
		}
		command = append(command, decoded.ProcessConfig.Arguments...)
		return ExecInspectResult{
			Command:    command,
			Privileged: decoded.ProcessConfig.Privileged,
			User:       decoded.ProcessConfig.User,
		}, true, nil
	}

	ctx := context.Background()

	// Success case.
	result, found, err := inspectFn(ctx, "abc123")
	if err != nil {
		t.Fatalf("inspectFn success: error = %v", err)
	}
	if !found {
		t.Fatal("inspectFn success: found = false")
	}
	if len(result.Command) == 0 || result.Command[0] != "/bin/sh" {
		t.Fatalf("command = %v, want [/bin/sh -c id]", result.Command)
	}

	// Not found.
	_, found, err = inspectFn(ctx, "notfound")
	if err != nil {
		t.Fatalf("inspectFn notfound: error = %v", err)
	}
	if found {
		t.Fatal("inspectFn notfound: found = true, want false")
	}

	// Upstream error.
	_, _, err = inspectFn(ctx, "errored")
	if err == nil {
		t.Fatal("inspectFn errored: expected error")
	}

	// Bad JSON.
	_, _, err = inspectFn(ctx, "badjson")
	if err == nil {
		t.Fatal("inspectFn badjson: expected JSON decode error")
	}
}

func TestInspectExistingNilInspectStartDenies(t *testing.T) {
	// inspectExisting with nil inspectStart should deny.
	policy := newExecPolicy(ExecOptions{
		AllowedCommands: [][]string{{"/bin/sh"}},
		InspectStart:    nil,
	})
	reason, err := policy.inspectExisting(context.Background(), "/exec/abc123/start")
	if err != nil {
		t.Fatalf("inspectExisting() error = %v", err)
	}
	if reason == "" {
		t.Fatal("expected denial when inspectStart is nil")
	}
}

func TestInspectExistingInspectStartError(t *testing.T) {
	sentinel := errors.New("inspect failed")
	policy := newExecPolicy(ExecOptions{
		AllowedCommands: [][]string{{"/bin/sh"}},
		InspectStart: func(context.Context, string) (ExecInspectResult, bool, error) {
			return ExecInspectResult{}, false, sentinel
		},
	})
	_, err := policy.inspectExisting(context.Background(), "/exec/abc123/start")
	if !errors.Is(err, sentinel) {
		t.Fatalf("errors.Is(err, sentinel) = false, err = %v", err)
	}
}

func TestInspectExistingNotFoundReturnsEmpty(t *testing.T) {
	policy := newExecPolicy(ExecOptions{
		AllowedCommands: [][]string{{"/bin/sh"}},
		InspectStart: func(context.Context, string) (ExecInspectResult, bool, error) {
			return ExecInspectResult{}, false, nil // not found
		},
	})
	reason, err := policy.inspectExisting(context.Background(), "/exec/abc123/start")
	if err != nil {
		t.Fatalf("inspectExisting() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty when exec not found", reason)
	}
}

func TestInspectCreateEmptyBodyReturnsEmpty(t *testing.T) {
	policy := newExecPolicy(ExecOptions{AllowedCommands: [][]string{{"/bin/sh"}}})
	req := httptest.NewRequest(http.MethodPost, "/containers/abc/exec", bytes.NewReader([]byte{}))
	reason, err := policy.inspectCreate(nil, req)
	if err != nil {
		t.Fatalf("inspectCreate(empty body) error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty", reason)
	}
}

func TestInspectCreateMalformedJSONWithLogger(t *testing.T) {
	policy := newExecPolicy(ExecOptions{AllowedCommands: [][]string{{"/bin/sh"}}})
	logs := &collectingHandler{}
	req := httptest.NewRequest(http.MethodPost, "/containers/abc/exec", strings.NewReader("{bad"))
	reason, err := policy.inspectCreate(slog.New(logs), req)
	if err != nil {
		t.Fatalf("inspectCreate() error = %v", err)
	}
	// Malformed JSON must be denied (fail-closed).
	const wantReason = "exec denied: request body could not be inspected"
	if reason != wantReason {
		t.Fatalf("reason = %q, want %q", reason, wantReason)
	}
	if len(logs.snapshot()) != 1 {
		t.Fatalf("log records = %d, want 1", len(logs.snapshot()))
	}
}

func TestInspectExistingInvalidPathReturnsEmpty(t *testing.T) {
	// execStartIdentifier returns false for non-start paths.
	policy := newExecPolicy(ExecOptions{
		AllowedCommands: [][]string{{"/bin/sh"}},
		InspectStart:    func(context.Context, string) (ExecInspectResult, bool, error) { return ExecInspectResult{}, true, nil },
	})
	reason, err := policy.inspectExisting(context.Background(), "/exec/abc/json")
	if err != nil {
		t.Fatalf("inspectExisting() error = %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty for non-start path", reason)
	}
}

func TestDecodeExecCommandStringFallback(t *testing.T) {
	// Exercises the string fallback path in decodeExecCommand.
	raw := json.RawMessage(`"/bin/sh -c id"`)
	argv, err := decodeExecCommand(raw)
	if err != nil {
		t.Fatalf("decodeExecCommand() error = %v", err)
	}
	if len(argv) == 0 || argv[0] != "/bin/sh" {
		t.Fatalf("argv = %v, want [/bin/sh -c id]", argv)
	}
}

func TestDecodeExecCommandInvalidJSONFails(t *testing.T) {
	raw := json.RawMessage(`{not json}`)
	_, err := decodeExecCommand(raw)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestInspectCreateUnparseableCmdWithLoggerDeniesFail_Closed(t *testing.T) {
	// Valid JSON body with Cmd as an object (not array or string) causes
	// decodeExecCommand to fail. Must deny (fail-closed) and log at Debug.
	policy := newExecPolicy(ExecOptions{AllowedCommands: [][]string{{"/bin/sh"}}})
	logs := &collectingHandler{}
	// {"Cmd":{}} parses as execCreateRequest but Cmd={} fails both []string and string unmarshal.
	req := httptest.NewRequest(http.MethodPost, "/containers/abc/exec", strings.NewReader(`{"Cmd":{}}`))
	reason, err := policy.inspectCreate(slog.New(logs), req)
	if err != nil {
		t.Fatalf("inspectCreate() error = %v", err)
	}
	const wantReason = "exec denied: request body could not be inspected"
	if reason != wantReason {
		t.Fatalf("reason = %q, want %q", reason, wantReason)
	}
	if len(logs.snapshot()) != 1 {
		t.Fatalf("log records = %d, want 1", len(logs.snapshot()))
	}
}

func TestNewDockerExecInspectorViaUnixSocket(t *testing.T) {
	// Create a temporary unix socket and serve a minimal exec inspect HTTP server.
	// macOS limits unix socket paths to 104 bytes; use os.MkdirTemp with a short prefix.
	tmpDir, err := os.MkdirTemp("", "sg")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpDir) })
	socketPath := filepath.Join(tmpDir, "d.sock")

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("Listen unix: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/exec/abc123/json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ProcessConfig":{"entrypoint":"/bin/sh","arguments":["-c","id"],"privileged":false,"user":""}}`))
	})
	mux.HandleFunc("/exec/notfound/json", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/exec/errored/json", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	mux.HandleFunc("/exec/badjson/json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{not json"))
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	inspectFn := NewDockerExecInspector(socketPath)
	ctx := context.Background()

	// Success path.
	result, found, err := inspectFn(ctx, "abc123")
	if err != nil {
		t.Fatalf("inspect abc123: error = %v", err)
	}
	if !found {
		t.Fatal("inspect abc123: found = false, want true")
	}
	if len(result.Command) == 0 || result.Command[0] != "/bin/sh" {
		t.Fatalf("command = %v, want [/bin/sh -c id]", result.Command)
	}

	// Not found path.
	_, found, err = inspectFn(ctx, "notfound")
	if err != nil {
		t.Fatalf("inspect notfound: error = %v", err)
	}
	if found {
		t.Fatal("inspect notfound: found = true, want false")
	}

	// Upstream error path.
	_, _, err = inspectFn(ctx, "errored")
	if err == nil {
		t.Fatal("inspect errored: expected error from non-200 response")
	}

	// Bad JSON path.
	_, _, err = inspectFn(ctx, "badjson")
	if err == nil {
		t.Fatal("inspect badjson: expected JSON decode error")
	}
}

func TestExecInspectCreateDeniesUnparseableCmdField(t *testing.T) {
	// When the Cmd field cannot be decoded (e.g. it is an integer or nested
	// object rather than an array or string), inspectCreate must deny rather
	// than skip the allowedCommands check (fail-closed, not fail-open).
	policy := newExecPolicy(ExecOptions{
		AllowedCommands: [][]string{{"/safe/cmd"}},
	})

	tests := []struct {
		name    string
		payload string
	}{
		{
			name:    "Cmd is an integer",
			payload: `{"Cmd":42}`,
		},
		{
			name:    "Cmd is a nested object",
			payload: `{"Cmd":{"exec":"/bin/sh"}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/containers/abc123/exec", strings.NewReader(tt.payload))
			reason, err := policy.inspectCreate(nil, req)
			if err != nil {
				t.Fatalf("inspectCreate() error = %v", err)
			}
			const wantReason = "exec denied: request body could not be inspected"
			if reason != wantReason {
				t.Fatalf("reason = %q, want %q", reason, wantReason)
			}
		})
	}
}

func TestExecInspectCreateDeniesUnparseableEnvField(t *testing.T) {
	// Env is strictly typed as []string on execCreateRequest (unlike Cmd's
	// json.RawMessage dual array/string decoding), so a wrong-shaped Env
	// fails the whole execCreateRequest unmarshal. inspectCreate must deny
	// (fail-closed), not silently forward the request evaluated on Cmd/
	// Privileged/User alone.
	policy := newExecPolicy(ExecOptions{
		AllowedCommands: [][]string{{"/safe/cmd"}},
		DeniedEnvVars:   []string{"LD_PRELOAD"},
	})

	tests := []struct {
		name    string
		payload string
	}{
		{
			name:    "Env is an object",
			payload: `{"Cmd":["/safe/cmd"],"Env":{"FOO":"bar"}}`,
		},
		{
			name:    "Env is an array of non-strings",
			payload: `{"Cmd":["/safe/cmd"],"Env":[1,2,3]}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/containers/abc123/exec", strings.NewReader(tt.payload))
			reason, err := policy.inspectCreate(nil, req)
			if err != nil {
				t.Fatalf("inspectCreate() error = %v", err)
			}
			const wantReason = "exec denied: request body could not be inspected"
			if reason != wantReason {
				t.Fatalf("reason = %q, want %q", reason, wantReason)
			}
		})
	}
}

// --- #148: libpod exec parity ---
//
// libpod's POST /libpod/containers/{name}/exec and POST /libpod/exec/{id}/start
// route to the identical Go handlers the Docker-compat paths do (confirmed
// against Podman's own route table — see exec.go's inspect doc comment), so
// the design doc (decision C3) mandates ONE shared execPolicy/ExecOptions for
// both route families rather than a parallel libpod_exec config. These tests
// pin that: identical bodies must produce identical verdicts regardless of
// which path family carried them.

func TestExecCreateParityBetweenDockerAndLibpodPaths(t *testing.T) {
	tests := []struct {
		name    string
		opts    ExecOptions
		payload string
	}{
		{
			name:    "denied: no commands allowlisted",
			opts:    ExecOptions{},
			payload: `{"Cmd":["/bin/sh"]}`,
		},
		{
			name:    "allowed: command matches allowlist",
			opts:    ExecOptions{AllowedCommands: [][]string{{"/bin/sh"}}},
			payload: `{"Cmd":["/bin/sh"]}`,
		},
		{
			name:    "denied: privileged not allowed",
			opts:    ExecOptions{AllowedCommands: [][]string{{"/bin/sh"}}},
			payload: `{"Cmd":["/bin/sh"],"Privileged":true}`,
		},
		{
			name:    "denied: root user not allowed",
			opts:    ExecOptions{AllowedCommands: [][]string{{"/bin/sh"}}},
			payload: `{"Cmd":["/bin/sh"],"User":"root"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newExecPolicy(tt.opts)

			dockerReq := httptest.NewRequest(http.MethodPost, "/containers/abc123/exec", strings.NewReader(tt.payload))
			dockerReason, err := policy.inspect(nil, dockerReq, NormalizePath(dockerReq.URL.Path))
			if err != nil {
				t.Fatalf("docker inspect() error = %v", err)
			}

			libpodReq := httptest.NewRequest(http.MethodPost, "/libpod/containers/abc123/exec", strings.NewReader(tt.payload))
			libpodReason, err := policy.inspect(nil, libpodReq, NormalizePath(libpodReq.URL.Path))
			if err != nil {
				t.Fatalf("libpod inspect() error = %v", err)
			}

			if (dockerReason == "") != (libpodReason == "") {
				t.Fatalf("verdicts diverged: docker reason = %q, libpod reason = %q", dockerReason, libpodReason)
			}
		})
	}
}

func TestExecStartDispatchesToMatchingFamilysInspector(t *testing.T) {
	dockerCalled, libpodCalled := false, false
	policy := newExecPolicy(ExecOptions{
		AllowedCommands: [][]string{{"/bin/sh"}},
		InspectStart: func(context.Context, string) (ExecInspectResult, bool, error) {
			dockerCalled = true
			return ExecInspectResult{Command: []string{"/bin/sh"}}, true, nil
		},
		InspectStartLibpod: func(context.Context, string) (ExecInspectResult, bool, error) {
			libpodCalled = true
			return ExecInspectResult{Command: []string{"/bin/sh"}}, true, nil
		},
	})

	if _, err := policy.inspectExisting(context.Background(), "/exec/abc123/start"); err != nil {
		t.Fatalf("docker inspectExisting() error = %v", err)
	}
	if !dockerCalled || libpodCalled {
		t.Fatalf("docker path called = %v, libpod path called = %v; want only docker", dockerCalled, libpodCalled)
	}

	dockerCalled, libpodCalled = false, false
	if _, err := policy.inspectExisting(context.Background(), "/libpod/exec/abc123/start"); err != nil {
		t.Fatalf("libpod inspectExisting() error = %v", err)
	}
	if dockerCalled || !libpodCalled {
		t.Fatalf("docker path called = %v, libpod path called = %v; want only libpod", dockerCalled, libpodCalled)
	}
}

func TestExecStartLibpodDeniesWhenOnlyDockerInspectStartConfigured(t *testing.T) {
	// InspectStart and InspectStartLibpod are independent fields — configuring
	// one must not silently satisfy the other's fail-closed "no exec
	// inspection configured" guard.
	policy := newExecPolicy(ExecOptions{
		AllowedCommands: [][]string{{"/bin/sh"}},
		InspectStart: func(context.Context, string) (ExecInspectResult, bool, error) {
			return ExecInspectResult{Command: []string{"/bin/sh"}}, true, nil
		},
	})

	reason, err := policy.inspectExisting(context.Background(), "/libpod/exec/abc123/start")
	if err != nil {
		t.Fatalf("inspectExisting() error = %v", err)
	}
	if reason == "" {
		t.Fatal("expected denial: InspectStartLibpod is not configured")
	}
}

func TestNewLibpodExecInspectorConstructor(t *testing.T) {
	fn := NewLibpodExecInspector("/var/run/podman.sock")
	if fn == nil {
		t.Fatal("NewLibpodExecInspector() returned nil")
	}
}

func TestNewLibpodExecInspectorDialError(t *testing.T) {
	fn := NewLibpodExecInspector("/nonexistent/path/podman.sock")
	_, _, err := fn(context.Background(), "abc123")
	if err == nil {
		t.Fatal("expected dial error for nonexistent socket")
	}
}

func TestNewLibpodExecInspectorWithRoundTripperUsesLibpodPath(t *testing.T) {
	// The libpod constructor must query /libpod/exec/{id}/json — NOT
	// /exec/{id}/json — so a mock upstream that only understands the libpod
	// path proves the request actually landed there.
	var gotPath string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if r.URL.Path != "/libpod/exec/abc123/json" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ProcessConfig":{"entrypoint":"/bin/sh","arguments":["-c","id"],"privileged":false,"user":""}}`))
	})
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	rt := execRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		target, err := http.NewRequestWithContext(req.Context(), req.Method, srv.URL+req.URL.Path, req.Body)
		if err != nil {
			return nil, err
		}
		return http.DefaultTransport.RoundTrip(target)
	})

	fn := NewLibpodExecInspectorWithRoundTripper(rt)
	result, found, err := fn(context.Background(), "abc123")
	if err != nil {
		t.Fatalf("fn() error = %v", err)
	}
	if !found {
		t.Fatal("fn() found = false, want true")
	}
	if len(result.Command) == 0 || result.Command[0] != "/bin/sh" {
		t.Fatalf("command = %v, want [/bin/sh -c id]", result.Command)
	}
	if gotPath != "/libpod/exec/abc123/json" {
		t.Fatalf("gotPath = %q, want /libpod/exec/abc123/json", gotPath)
	}
}

func TestNewHTTPExecInspectorBoundsResponseBody(t *testing.T) {
	// newHTTPExecInspector must reject an exec-inspect response body over
	// MaxResponseBodyBytes rather than decoding it unbounded (#188).
	tests := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{
			name:    "over limit response is rejected",
			body:    strings.Repeat("x", MaxResponseBodyBytes+1),
			wantErr: true,
		},
		{
			name:    "normal size response decodes",
			body:    `{"ProcessConfig":{"entrypoint":"/bin/sh","arguments":["-c","id"],"privileged":false,"user":""}}`,
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt := execRoundTripperFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(tt.body)),
				}, nil
			})

			fn := NewDockerExecInspectorWithRoundTripper(rt)
			result, found, err := fn(context.Background(), "abc123")
			if tt.wantErr {
				if err == nil {
					t.Fatal("fn() error = nil, want error for oversized response")
				}
				return
			}
			if err != nil {
				t.Fatalf("fn() error = %v", err)
			}
			if !found {
				t.Fatal("fn() found = false, want true")
			}
			if len(result.Command) == 0 || result.Command[0] != "/bin/sh" {
				t.Fatalf("command = %v, want [/bin/sh -c id]", result.Command)
			}
		})
	}
}

type execRoundTripperFunc func(*http.Request) (*http.Response, error)

func (f execRoundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestExecEnvDenyReasonAllowedEnvValuesAloneGatesFiltering covers
// exec.go's envDenyReason short-circuit (line 352): with AllowedEnvVars and
// DeniedEnvVars both unset but AllowedEnvValues configured, the third
// zero-check clause must be false (non-empty), so the early "" return does
// NOT fire and per-value filtering actually runs. A mutant that negates the
// third == 0 comparison would make the early return fire whenever
// AllowedEnvValues is non-empty, unconditionally bypassing the value pin.
func TestExecEnvDenyReasonAllowedEnvValuesAloneGatesFiltering(t *testing.T) {
	policy := newExecPolicy(ExecOptions{
		AllowedCommands:  [][]string{{"/bin/sh"}},
		AllowRootUser:    true,
		AllowedEnvValues: []string{"FOO=bar"},
	})

	reason := policy.denyReason(ExecInspectResult{Command: []string{"/bin/sh"}, Env: []string{"FOO=baz"}})
	if !strings.Contains(reason, "disallowed value") {
		t.Fatalf("denyReason() = %q, want a disallowed-value denial (AllowedEnvValues must still gate when the other two lists are empty)", reason)
	}
}

// TestExecEnvDenyReasonAllowedEnvVarsEmptyDoesNotDenyEverything covers
// exec.go's allowedEnvVars gate (line 360): len(p.allowedEnvVars) > 0 must
// stay false when the allowlist is unset, so the "not allowlisted" branch is
// skipped entirely and only DeniedEnvVars applies. A boundary mutant
// (> 0 -> >= 0) would make this always true, denying every Env entry as
// "not allowlisted" the moment any other list is configured.
func TestExecEnvDenyReasonAllowedEnvVarsEmptyDoesNotDenyEverything(t *testing.T) {
	policy := newExecPolicy(ExecOptions{
		AllowedCommands: [][]string{{"/bin/sh"}},
		AllowRootUser:   true,
		DeniedEnvVars:   []string{"SOME_OTHER_VAR"},
	})

	reason := policy.denyReason(ExecInspectResult{Command: []string{"/bin/sh"}, Env: []string{"PATH=/usr/bin"}})
	if reason != "" {
		t.Fatalf("denyReason() = %q, want empty (AllowedEnvVars unset must not deny every entry)", reason)
	}
}

func TestMiddlewareDeniesSignedRootUserOnLibpodExecCreate(t *testing.T) {
	r1, _ := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/libpod/containers/*/exec", Action: ActionAllow, Index: 0})
	r2, _ := CompileRule(Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny, Reason: "deny all", Index: 1})
	rules := []*CompiledRule{r1, r2}

	for _, user := range []string{"+0", "-0", "+00", "+0:0"} {
		t.Run(user, func(t *testing.T) {
			handler := MiddlewareWithOptions(rules, testLogger(), Options{
				PolicyConfig: PolicyConfig{
					DenyResponseVerbosity: DenyResponseVerbosityVerbose,
					Exec: ExecOptions{
						AllowedCommands: [][]string{{"/usr/local/bin/pre-update"}},
					},
				},
			})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("expected libpod exec create to be denied")
			}))

			payload := `{"Cmd":["/usr/local/bin/pre-update"],"User":"` + user + `"}`
			req := httptest.NewRequest(http.MethodPost, "/libpod/containers/abc123/exec", strings.NewReader(payload))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
			}
			var body DenialResponse
			if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if !strings.Contains(body.Reason, "root") {
				t.Fatalf("reason = %q, want substring %q", body.Reason, "root")
			}
		})
	}
}

func TestExecDenyReasonAllowedUsers(t *testing.T) {
	cmd := []string{"sh", "-c", "id"}
	tests := []struct {
		name   string
		users  []string
		root   bool
		user   string
		denied bool
	}{
		{"no pin admits any user", nil, true, "0", false},
		{"unset pin admits empty", []string{""}, true, "", false},
		{"unset pin denies whitespace-only", []string{""}, true, "  ", true},
		{"named pin denies padded request", []string{"app"}, true, " app", true},
		{"unset pin denies root", []string{""}, true, "root", true},
		{"unset pin denies uid 0", []string{""}, true, "0", true},
		{"unset pin denies 0:0", []string{""}, true, "0:0", true},
		{"unset pin denies named user", []string{""}, true, "app", true},
		{"unset pin denies group-only user", []string{""}, true, ":5", true},
		{"named pin admits exact", []string{"app"}, true, "app", false},
		{"named pin is case sensitive", []string{"app"}, true, "APP", true},
		{"named pin denies group suffix", []string{"app"}, true, "app:wheel", true},
		{"named pin denies padded uid", []string{"1000"}, true, "01000", true},
		{"multi pin admits second", []string{"", "app"}, true, "app", false},
		{"root still gated by allow_root_user", []string{"", "app"}, false, "", true},
		{"root user pin needs allow_root_user", []string{"root"}, false, "root", true},
		{"root user pin with allow_root_user", []string{"root"}, true, "root", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newExecPolicy(ExecOptions{
				AllowRootUser:   tt.root,
				AllowedUsers:    tt.users,
				AllowedCommands: [][]string{cmd},
			})
			got := p.denyReason(ExecInspectResult{Command: cmd, User: tt.user})
			if tt.denied && got == "" {
				t.Fatalf("User %q admitted, want denied", tt.user)
			}
			if !tt.denied && got != "" {
				t.Fatalf("User %q denied (%s), want admitted", tt.user, got)
			}
		})
	}
}

func TestExecAllowedUsersCoversCreateStartAndLibpod(t *testing.T) {
	cmd := []string{"sh", "-c", "id"}
	stored := map[string]ExecInspectResult{
		"unset": {Command: cmd},
		"root":  {Command: cmd, User: "0"},
	}
	inspect := func(_ context.Context, id string) (ExecInspectResult, bool, error) {
		r, ok := stored[id]
		return r, ok, nil
	}
	p := newExecPolicy(ExecOptions{
		AllowRootUser:      true,
		AllowedUsers:       []string{""},
		AllowedCommands:    [][]string{cmd},
		InspectStart:       inspect,
		InspectStartLibpod: inspect,
	})

	post := func(path, body string) string {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		reason, err := p.inspect(slog.New(slog.NewTextHandler(io.Discard, nil)), req, path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return reason
	}

	for _, prefix := range []string{"", "/libpod"} {
		if r := post(prefix+"/containers/abc/exec", `{"Cmd":["sh","-c","id"]}`); r != "" {
			t.Fatalf("%s create without User denied: %s", prefix, r)
		}
		if r := post(prefix+"/containers/abc/exec", `{"Cmd":["sh","-c","id"],"User":"0"}`); r == "" {
			t.Fatalf("%s create with User 0 admitted", prefix)
		}
		if r := post(prefix+"/exec/unset/start", `{}`); r != "" {
			t.Fatalf("%s start of unset-user exec denied: %s", prefix, r)
		}
		if r := post(prefix+"/exec/root/start", `{}`); r == "" {
			t.Fatalf("%s start of root exec admitted", prefix)
		}
	}
}

// TestExecStartRecheckConfigUserCountsAsUnset covers the exec-start re-check
// against Docker's behavior of storing the container's configured user as
// the User of an exec created without one.
func TestExecStartRecheckConfigUserCountsAsUnset(t *testing.T) {
	cmd := []string{"sh", "-c", "id"}
	targetID := strings.Repeat("c", 64)
	tests := []struct {
		name          string
		allowedUsers  []string
		allowRoot     bool
		storedUser    string
		configUser    string
		noTarget      bool
		targetMissing bool
		wantReason    string
	}{
		{name: "named config user", allowedUsers: []string{""}, allowRoot: true, storedUser: "node", configUser: "node"},
		{name: "numeric config user", allowedUsers: []string{""}, allowRoot: true, storedUser: "1000", configUser: "1000"},
		{name: "stored differs from config user", allowedUsers: []string{""}, allowRoot: true, storedUser: "node", configUser: "app", wantReason: "exec denied: exec user is not allowlisted"},
		{name: "root stored with empty config user", allowedUsers: []string{""}, allowRoot: true, storedUser: "0", configUser: "", wantReason: "exec denied: exec user is not allowlisted"},
		{name: "no target inspector", allowedUsers: []string{""}, allowRoot: true, storedUser: "node", noTarget: true, wantReason: "exec denied: exec user is not allowlisted"},
		{name: "target not found", allowedUsers: []string{""}, allowRoot: true, storedUser: "node", targetMissing: true},
		{name: "root config user still hits root gate", allowedUsers: []string{""}, storedUser: "0", configUser: "0", wantReason: "exec denied: root exec user is not allowed"},
		{name: "root named config user still hits root gate", allowedUsers: []string{""}, storedUser: "root", configUser: "root", wantReason: "exec denied: root exec user is not allowed"},
		{name: "no empty entry means no normalization", allowedUsers: []string{"app"}, allowRoot: true, storedUser: "node", configUser: "node", wantReason: "exec denied: exec user is not allowlisted"},
		{name: "explicit entry still matches", allowedUsers: []string{"node"}, allowRoot: true, storedUser: "node", configUser: "node"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := ExecOptions{
				AllowRootUser:   tt.allowRoot,
				AllowedUsers:    tt.allowedUsers,
				AllowedCommands: [][]string{cmd},
				InspectStart: func(context.Context, string) (ExecInspectResult, bool, error) {
					return ExecInspectResult{ContainerID: targetID, Command: cmd, User: tt.storedUser}, true, nil
				},
			}
			if !tt.noTarget {
				opts.InspectTarget = func(context.Context, string) (ExecTargetInspectResult, bool, error) {
					if tt.targetMissing {
						return ExecTargetInspectResult{}, false, nil
					}
					return ExecTargetInspectResult{ContainerID: targetID, ConfigUser: tt.configUser}, true, nil
				}
			}
			p := newExecPolicy(opts)
			req := httptest.NewRequest(http.MethodPost, "/exec/abc/start", strings.NewReader(`{}`))
			reason, err := p.inspect(slog.New(slog.NewTextHandler(io.Discard, nil)), req, "/exec/abc/start")
			if tt.targetMissing {
				if err == nil {
					t.Fatal("missing target admitted, want a rejection error")
				}
				return
			}
			if err != nil {
				t.Fatalf("inspect: %v", err)
			}
			if reason != tt.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tt.wantReason)
			}
		})
	}
}

// TestExecCreateWorkingDirectoryWithCommandAllowlist proves a pinned argv is
// not enough when the client can pick the directory a relative script path
// resolves against: with allowed_commands set a WorkingDir override is denied
// on both the Docker-compat and libpod create routes, and without it the field
// stays unconstrained.
func TestExecCreateWorkingDirectoryWithCommandAllowlist(t *testing.T) {
	const denied = "exec denied: working directory override is not allowed with allowed_commands"
	pinned := newExecPolicy(ExecOptions{
		AllowedCommands: [][]string{{"node", "dist/finalize.js"}},
		AllowRootUser:   true,
	})
	blind := newExecPolicy(ExecOptions{AllowRootUser: true, AllowBlindWrites: true})
	for _, tc := range []struct {
		name   string
		policy execPolicy
		path   string
		body   string
		want   string
	}{
		{"no override", pinned, "/containers/abc/exec", `{"Cmd":["node","dist/finalize.js"]}`, ""},
		{"empty override", pinned, "/containers/abc/exec", `{"Cmd":["node","dist/finalize.js"],"WorkingDir":""}`, ""},
		{"override", pinned, "/containers/abc/exec", `{"Cmd":["node","dist/finalize.js"],"WorkingDir":"/tmp/x"}`, denied},
		{"override, other letter case", pinned, "/containers/abc/exec", `{"Cmd":["node","dist/finalize.js"],"workingdir":"/tmp/x"}`, denied},
		{"relative override", pinned, "/containers/abc/exec", `{"Cmd":["node","dist/finalize.js"],"WorkingDir":"../x"}`, denied},
		{"libpod override", pinned, "/libpod/containers/abc/exec", `{"Cmd":["node","dist/finalize.js"],"WorkingDir":"/tmp/x"}`, denied},
		{"override with a disallowed command", pinned, "/containers/abc/exec", `{"Cmd":["sh"],"WorkingDir":"/tmp/x"}`, denied},
		{"blind writes carry no argv pin to subvert", blind, "/containers/abc/exec", `{"Cmd":["sh"],"WorkingDir":"/tmp/x"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			reason, err := tc.policy.inspectCreate(testLogger(), req)
			if err != nil {
				t.Fatalf("inspectCreate() error = %v", err)
			}
			if reason != tc.want {
				t.Fatalf("inspectCreate() reason = %q, want %q", reason, tc.want)
			}
		})
	}
}
