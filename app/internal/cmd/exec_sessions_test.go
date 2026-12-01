package cmd

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/clientacl"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/responsefilter"
)

const execSessionTestID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestNewExecSessionRegistry(t *testing.T) {
	cfg := config.Defaults()
	if got := newExecSessionRegistry(&cfg); got != nil {
		t.Fatal("registry built while exec_sessions is disabled")
	}
	cfg.ExecSessions = config.ExecSessionsConfig{Enabled: true, TTL: "5m", MaxEntries: 2}
	reg := newExecSessionRegistry(&cfg)
	if reg == nil {
		t.Fatal("registry not built while exec_sessions is enabled")
	}
	// MaxEntries is honored.
	reg.Admit("a", "")
	reg.Admit("b", "")
	reg.Admit("c", "")
	if got := reg.Len(); got != 2 {
		t.Fatalf("Len = %d, want 2", got)
	}
	// An unparseable TTL falls back to the package default rather than
	// disabling the control.
	cfg.ExecSessions.TTL = "not-a-duration"
	if newExecSessionRegistry(&cfg) == nil {
		t.Fatal("bad ttl disabled the registry")
	}
}

type failingResponseBody struct{ err error }

func (b failingResponseBody) Read([]byte) (int, error) { return 0, b.err }
func (failingResponseBody) Close() error               { return nil }

func TestServeResponseHookRecordsExecCreate(t *testing.T) {
	create := func() *http.Response {
		return &http.Response{
			StatusCode: http.StatusCreated,
			Request:    httptest.NewRequest(http.MethodPost, "/containers/abc/exec", nil),
			Body:       io.NopCloser(strings.NewReader(`{"Id":"` + execSessionTestID + `"}`)),
		}
	}
	rf := responsefilter.New(responsefilter.Options{})

	// Registry off: the chain is just the response filter.
	if err := (serveResponseHook{filter: rf}).ModifyResponse(create()); err != nil {
		t.Fatalf("modify (off) = %v", err)
	}

	reg := filter.NewExecSessionRegistry(filter.ExecSessionRegistryOptions{})
	resp := create()
	if err := (serveResponseHook{filter: rf, sessions: reg}).ModifyResponse(resp); err != nil {
		t.Fatalf("modify (on) = %v", err)
	}
	if !reg.Authorize(execSessionTestID, "") {
		t.Fatal("exec create response was not recorded")
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || !strings.Contains(string(body), execSessionTestID) {
		t.Fatalf("client body = %q, %v", body, err)
	}
	// The recorder never fails a response, even on a broken body.
	broken := create()
	broken.Body = failingResponseBody{errors.New("boom")}
	if err := (serveResponseHook{filter: rf, sessions: reg}).ModifyResponse(broken); err != nil {
		t.Fatalf("modify with a broken body = %v, want nil", err)
	}
}

// TestServeChainExecSessionRegistryAcrossProfiles drives the production wiring
// end to end: the registry from exec_sessions, the filter layer, the recorder
// in the response hook, and clientacl's profile selection. A session created
// under one profile starts under it and nowhere else, and one this process
// never saw created is refused.
func TestServeChainExecSessionRegistryAcrossProfiles(t *testing.T) {
	t.Parallel()
	cfg, err := config.LoadBytes([]byte(`
insecure_allow_body_blind_writes: true
exec_sessions:
  enabled: true
rules:
  - match: { method: POST, path: "/containers/*/exec" }
    action: allow
  - match: { method: POST, path: "/exec/*/start" }
    action: allow
  - match: { method: POST, path: "/exec/*/resize" }
    action: allow
clients:
  profiles:
    - name: ci
      rules:
        - match: { method: POST, path: "/containers/*/exec" }
          action: allow
        - match: { method: POST, path: "/exec/*/start" }
          action: allow
        - match: { method: POST, path: "/exec/*/resize" }
          action: allow
    - name: ops
      rules:
        - match: { method: POST, path: "/containers/*/exec" }
          action: allow
        - match: { method: POST, path: "/exec/*/start" }
          action: allow
        - match: { method: POST, path: "/exec/*/resize" }
          action: allow
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("Validate() = %v", err)
	}
	rules, err := validateAndCompileRulesStructural(cfg)
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := compileClientProfiles(cfg)
	if err != nil {
		t.Fatal(err)
	}
	reg := newExecSessionRegistry(cfg)
	rf := responsefilter.New(responsefilter.Options{})
	record := serveResponseHook{filter: rf, sessions: reg}.ModifyResponse
	logger, _ := flavorTestLogger()

	// The stand-in daemon: exec create answers 201 with an ID and runs the
	// same response hook the reverse proxy would; everything else is a 200.
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/web/exec" {
			resp := &http.Response{
				StatusCode: http.StatusCreated,
				Request:    r,
				Body:       io.NopCloser(strings.NewReader(`{"Id":"` + execSessionTestID + `"}`)),
			}
			if err := record(resp); err != nil {
				t.Errorf("record: %v", err)
			}
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	chain := func(profile string) http.Handler {
		h := withFilterExecSessions(cfg, nil, logger, rules, profiles, "docker", nil, false, reg)(upstream)
		return clientacl.MiddlewareWithRoundTripper(nil, logger, clientacl.Options{Profiles: clientacl.ProfileOptions{DefaultProfile: profile}})(h)
	}
	// notAdmitted reports whether the request was refused with the registry's
	// reason code. Start also runs the daemon-backed re-check, which has no
	// daemon to ask here, so the reason code is the signal rather than status.
	notAdmitted := func(profile, method, path string) (status int, refused bool) {
		meta := &logging.RequestMeta{}
		req := httptest.NewRequest(method, path, nil)
		req = req.WithContext(logging.WithMeta(req.Context(), meta))
		rec := httptest.NewRecorder()
		chain(profile).ServeHTTP(rec, req)
		return rec.Code, meta.ReasonCode == "exec_session_not_admitted"
	}
	start := "/exec/" + execSessionTestID + "/start"
	resize := "/exec/" + execSessionTestID + "/resize"

	if _, refused := notAdmitted("ci", http.MethodPost, start); !refused {
		t.Fatal("start before any create was not refused by the registry")
	}
	if status, _ := notAdmitted("ci", http.MethodPost, "/containers/web/exec"); status != http.StatusCreated {
		t.Fatalf("create = %d, want 201", status)
	}
	for _, path := range []string{start, resize} {
		if _, refused := notAdmitted("ci", http.MethodPost, path); refused {
			t.Errorf("%s by the admitting profile was refused by the registry", path)
		}
		if status, refused := notAdmitted("ops", http.MethodPost, path); !refused || status != http.StatusForbidden {
			t.Errorf("%s by another profile = %d refused=%v, want 403 from the registry", path, status, refused)
		}
	}
	if status, refused := notAdmitted("ci", http.MethodPost, resize); refused || status != http.StatusOK {
		t.Errorf("resize by the admitting profile = %d refused=%v, want 200", status, refused)
	}
}
