package filter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

const (
	sessionIDA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	sessionIDB = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1_700_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// profileFromHeader resolves the profile from a test header, standing in for
// clientacl.RequestProfile, which the filter package cannot import.
func profileFromHeader(r *http.Request) (string, bool) {
	name := r.Header.Get("X-Test-Profile")
	return name, name != ""
}

func TestExecSessionRegistryDefaults(t *testing.T) {
	r := NewExecSessionRegistry(ExecSessionRegistryOptions{})
	if r.ttl != DefaultExecSessionTTL || r.max != DefaultExecSessionMaxEntries || r.now == nil {
		t.Fatalf("defaults = ttl %v max %d now-nil %v", r.ttl, r.max, r.now == nil)
	}
	if got := NewExecSessionRegistry(ExecSessionRegistryOptions{TTL: -time.Second, MaxEntries: -1}); got.ttl != DefaultExecSessionTTL || got.max != DefaultExecSessionMaxEntries {
		t.Fatalf("negative options were not defaulted: ttl %v max %d", got.ttl, got.max)
	}
}

func TestExecSessionRegistryAdmitAuthorize(t *testing.T) {
	tests := []struct {
		name    string
		admit   [][2]string
		id      string
		profile string
		want    bool
	}{
		{"admitted same profile", [][2]string{{sessionIDA, "ci"}}, sessionIDA, "ci", true},
		{"admitted default profile", [][2]string{{sessionIDA, ""}}, sessionIDA, "", true},
		{"unknown id", [][2]string{{sessionIDA, "ci"}}, sessionIDB, "ci", false},
		{"different profile", [][2]string{{sessionIDA, "ci"}}, sessionIDA, "ops", false},
		{"named profile vs default", [][2]string{{sessionIDA, "ci"}}, sessionIDA, "", false},
		{"default vs named profile", [][2]string{{sessionIDA, ""}}, sessionIDA, "ci", false},
		{"empty registry", nil, sessionIDA, "ci", false},
		{"empty id never admitted", [][2]string{{"", "ci"}}, "", "ci", false},
		{"id with slash never admitted", [][2]string{{"a/b", "ci"}}, "a/b", "ci", false},
		{"id with space never admitted", [][2]string{{"a b", "ci"}}, "a b", "ci", false},
		{"overlong id never admitted", [][2]string{{strings.Repeat("a", maxExecSessionIDLen+1), "ci"}}, strings.Repeat("a", maxExecSessionIDLen+1), "ci", false},
		{"max length id admitted", [][2]string{{strings.Repeat("a", maxExecSessionIDLen), "ci"}}, strings.Repeat("a", maxExecSessionIDLen), "ci", true},
		{"id is case sensitive", [][2]string{{"AbC", "ci"}}, "abc", "ci", false},
		{"re-admit rebinds profile", [][2]string{{sessionIDA, "ci"}, {sessionIDA, "ops"}}, sessionIDA, "ci", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewExecSessionRegistry(ExecSessionRegistryOptions{})
			for _, a := range tt.admit {
				r.Admit(a[0], a[1])
			}
			if got := r.Authorize(tt.id, tt.profile); got != tt.want {
				t.Fatalf("Authorize(%q, %q) = %v, want %v", tt.id, tt.profile, got, tt.want)
			}
		})
	}
}

func TestExecSessionRegistryNilIsOff(t *testing.T) {
	var r *ExecSessionRegistry
	r.Admit(sessionIDA, "ci")
	if r.Authorize(sessionIDA, "ci") {
		t.Fatal("nil registry authorized a session")
	}
	if r.Len() != 0 {
		t.Fatalf("nil Len = %d", r.Len())
	}
	if got := r.profileOf(httptest.NewRequest(http.MethodPost, "/", nil)); got != "" {
		t.Fatalf("nil profileOf = %q", got)
	}
	if err := r.ModifyResponse(&http.Response{}); err != nil {
		t.Fatalf("nil ModifyResponse = %v", err)
	}
}

func TestExecSessionRegistryTTL(t *testing.T) {
	clock := newFakeClock()
	r := NewExecSessionRegistry(ExecSessionRegistryOptions{TTL: time.Minute, Now: clock.Now})
	r.Admit(sessionIDA, "ci")
	r.Admit(sessionIDB, "ci")

	clock.Advance(59 * time.Second)
	if !r.Authorize(sessionIDA, "ci") {
		t.Fatal("session expired before its TTL")
	}
	// A is renewed, B is not.
	clock.Advance(30 * time.Second)
	if r.Authorize(sessionIDB, "ci") {
		t.Fatal("unrenewed session outlived its TTL")
	}
	if !r.Authorize(sessionIDA, "ci") {
		t.Fatal("renewed session expired")
	}
	if got := r.Len(); got != 1 {
		t.Fatalf("Len after expiry = %d, want 1", got)
	}
	clock.Advance(time.Minute)
	if r.Authorize(sessionIDA, "ci") {
		t.Fatal("session outlived its renewed TTL")
	}
	if got := r.Len(); got != 0 {
		t.Fatalf("Len after all expired = %d, want 0", got)
	}
}

func TestExecSessionRegistryFailedAuthorizeDoesNotRenew(t *testing.T) {
	clock := newFakeClock()
	r := NewExecSessionRegistry(ExecSessionRegistryOptions{TTL: time.Minute, Now: clock.Now})
	r.Admit(sessionIDA, "ci")
	clock.Advance(40 * time.Second)
	if r.Authorize(sessionIDA, "ops") {
		t.Fatal("foreign profile authorized")
	}
	clock.Advance(30 * time.Second)
	if r.Authorize(sessionIDA, "ci") {
		t.Fatal("a refused check renewed the session")
	}
}

func TestExecSessionRegistryEvictsLeastRecentlyUsed(t *testing.T) {
	r := NewExecSessionRegistry(ExecSessionRegistryOptions{MaxEntries: 3})
	for _, id := range []string{"a", "b", "c"} {
		r.Admit(id, "ci")
	}
	// Touch "a" so "b" becomes the least recently used.
	if !r.Authorize("a", "ci") {
		t.Fatal("a not authorized")
	}
	r.Admit("d", "ci")
	if got := r.Len(); got != 3 {
		t.Fatalf("Len = %d, want 3", got)
	}
	if r.Authorize("b", "ci") {
		t.Fatal("least recently used entry was not evicted")
	}
	for _, id := range []string{"a", "c", "d"} {
		if !r.Authorize(id, "ci") {
			t.Fatalf("%q was evicted", id)
		}
	}
}

func TestExecSessionRegistryBoundedUnderFlood(t *testing.T) {
	const max = 64
	r := NewExecSessionRegistry(ExecSessionRegistryOptions{MaxEntries: max})
	for i := 0; i < 10*max; i++ {
		r.Admit(fmt.Sprintf("id%d", i), "ci")
		if got := r.Len(); got > max {
			t.Fatalf("Len = %d exceeds MaxEntries %d", got, max)
		}
	}
	if len(r.entries) != r.order.Len() {
		t.Fatalf("map has %d entries, list has %d", len(r.entries), r.order.Len())
	}
}

func TestExecSessionRegistryReadmitDoesNotGrow(t *testing.T) {
	r := NewExecSessionRegistry(ExecSessionRegistryOptions{MaxEntries: 2})
	r.Admit("a", "ci")
	r.Admit("a", "ci")
	r.Admit("a", "ci")
	if got := r.Len(); got != 1 {
		t.Fatalf("Len = %d, want 1", got)
	}
}

func TestExecSessionRegistryProfileOf(t *testing.T) {
	r := NewExecSessionRegistry(ExecSessionRegistryOptions{ResolveProfile: profileFromHeader})
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("X-Test-Profile", "ci")
	if got := r.profileOf(req); got != "ci" {
		t.Fatalf("profileOf = %q, want ci", got)
	}
	if got := r.profileOf(httptest.NewRequest(http.MethodPost, "/", nil)); got != "" {
		t.Fatalf("profileOf without header = %q", got)
	}
	if got := r.profileOf(nil); got != "" {
		t.Fatalf("profileOf(nil) = %q", got)
	}
	noResolver := NewExecSessionRegistry(ExecSessionRegistryOptions{})
	if got := noResolver.profileOf(req); got != "" {
		t.Fatalf("profileOf without resolver = %q", got)
	}
}

type closeTracker struct {
	io.Reader
	closed bool
}

func (c *closeTracker) Close() error { c.closed = true; return nil }

func createResponse(method, path string, status int, body io.ReadCloser, profile string) *http.Response {
	req := httptest.NewRequest(method, path, nil)
	if profile != "" {
		req.Header.Set("X-Test-Profile", profile)
	}
	return &http.Response{StatusCode: status, Request: req, Body: body}
}

func TestExecSessionRegistryModifyResponse(t *testing.T) {
	body := `{"Id":"` + sessionIDA + `"}`
	tests := []struct {
		name       string
		method     string
		path       string
		status     int
		body       string
		wantRecord bool
	}{
		{"docker create", http.MethodPost, "/containers/abc/exec", http.StatusCreated, body, true},
		{"versioned docker create", http.MethodPost, "/v1.45/containers/abc/exec", http.StatusCreated, body, true},
		{"libpod create", http.MethodPost, "/libpod/containers/abc/exec", http.StatusCreated, body, true},
		{"versioned libpod create", http.MethodPost, "/v5.0.0/libpod/containers/abc/exec", http.StatusCreated, body, true},
		{"slash container name", http.MethodPost, "/containers/team/web/exec", http.StatusCreated, body, true},
		{"200 ok also records", http.MethodPost, "/containers/abc/exec", http.StatusOK, body, true},
		{"daemon error not recorded", http.MethodPost, "/containers/abc/exec", http.StatusConflict, body, false},
		{"server error not recorded", http.MethodPost, "/containers/abc/exec", http.StatusInternalServerError, body, false},
		{"get not recorded", http.MethodGet, "/containers/abc/exec", http.StatusOK, body, false},
		{"exec start not recorded", http.MethodPost, "/exec/" + sessionIDB + "/start", http.StatusOK, body, false},
		{"other path not recorded", http.MethodPost, "/containers/create", http.StatusCreated, body, false},
		{"bad json not recorded", http.MethodPost, "/containers/abc/exec", http.StatusCreated, `{"Id":`, false},
		{"missing id not recorded", http.MethodPost, "/containers/abc/exec", http.StatusCreated, `{}`, false},
		{"empty id not recorded", http.MethodPost, "/containers/abc/exec", http.StatusCreated, `{"Id":""}`, false},
		{"path-like id not recorded", http.MethodPost, "/containers/abc/exec", http.StatusCreated, `{"Id":"../x"}`, false},
		{"empty body not recorded", http.MethodPost, "/containers/abc/exec", http.StatusCreated, ``, false},
		{"oversized body not recorded", http.MethodPost, "/containers/abc/exec", http.StatusCreated, `{"Id":"` + sessionIDA + `","pad":"` + strings.Repeat("x", maxExecCreateResponseBytes) + `"}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewExecSessionRegistry(ExecSessionRegistryOptions{ResolveProfile: profileFromHeader})
			tracker := &closeTracker{Reader: strings.NewReader(tt.body)}
			resp := createResponse(tt.method, tt.path, tt.status, tracker, "ci")
			if err := r.ModifyResponse(resp); err != nil {
				t.Fatalf("ModifyResponse() = %v", err)
			}
			if got := r.Authorize(sessionIDA, "ci"); got != tt.wantRecord {
				t.Fatalf("recorded = %v, want %v", got, tt.wantRecord)
			}
			if r.Authorize(sessionIDA, "ops") {
				t.Fatal("session authorized for a different profile")
			}
			// The client always receives the body byte for byte.
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read restored body: %v", err)
			}
			if string(got) != tt.body {
				t.Fatalf("restored body = %q, want %q", got, tt.body)
			}
			if err := resp.Body.Close(); err != nil || !tracker.closed {
				t.Fatalf("Close() = %v, underlying closed = %v", err, tracker.closed)
			}
		})
	}
}

func TestExecSessionRegistryModifyResponseRecordsProfile(t *testing.T) {
	r := NewExecSessionRegistry(ExecSessionRegistryOptions{ResolveProfile: profileFromHeader})
	for _, profile := range []string{"ci", ""} {
		resp := createResponse(http.MethodPost, "/containers/abc/exec", http.StatusCreated,
			io.NopCloser(strings.NewReader(`{"Id":"`+sessionIDA+`"}`)), profile)
		if err := r.ModifyResponse(resp); err != nil {
			t.Fatal(err)
		}
		if !r.Authorize(sessionIDA, profile) {
			t.Fatalf("session not recorded under profile %q", profile)
		}
	}
}

func TestExecSessionRegistryModifyResponseReadError(t *testing.T) {
	r := NewExecSessionRegistry(ExecSessionRegistryOptions{})
	boom := errors.New("boom")
	resp := createResponse(http.MethodPost, "/containers/abc/exec", http.StatusCreated, io.NopCloser(errReader{boom}), "")
	if err := r.ModifyResponse(resp); err != nil {
		t.Fatalf("ModifyResponse() = %v, want nil", err)
	}
	if r.Len() != 0 {
		t.Fatal("a failed read recorded a session")
	}
	if _, err := io.ReadAll(resp.Body); !errors.Is(err, boom) {
		t.Fatalf("restored body error = %v, want the original read error", err)
	}
}

func TestExecSessionRegistryModifyResponseIgnoresIncompleteResponses(t *testing.T) {
	r := NewExecSessionRegistry(ExecSessionRegistryOptions{})
	for name, resp := range map[string]*http.Response{
		"nil":         nil,
		"no request":  {StatusCode: http.StatusCreated, Body: io.NopCloser(strings.NewReader("{}"))},
		"no body":     {StatusCode: http.StatusCreated, Request: httptest.NewRequest(http.MethodPost, "/containers/a/exec", nil)},
		"no url":      {StatusCode: http.StatusCreated, Request: &http.Request{Method: http.MethodPost}, Body: io.NopCloser(strings.NewReader("{}"))},
		"not success": {StatusCode: http.StatusNotFound, Request: httptest.NewRequest(http.MethodPost, "/containers/a/exec", nil), Body: io.NopCloser(strings.NewReader("{}"))},
	} {
		if err := r.ModifyResponse(resp); err != nil {
			t.Fatalf("%s: ModifyResponse() = %v", name, err)
		}
	}
	if r.Len() != 0 {
		t.Fatal("an incomplete response recorded a session")
	}
}

func TestExecSessionIdentifier(t *testing.T) {
	tests := []struct {
		path   string
		wantID string
		wantOK bool
	}{
		{"/exec/abc/start", "abc", true},
		{"/exec/abc/resize", "abc", true},
		{"/libpod/exec/abc/start", "abc", true},
		{"/libpod/exec/abc/resize", "abc", true},
		{"/exec/abc/json", "", false},
		{"/exec/abc/kill", "", false},
		{"/exec//start", "", false},
		{"/exec/abc", "", false},
		{"/exec/abc/start/extra", "", false},
		{"/containers/abc/start", "", false},
		{"/libpod/containers/abc/start", "", false},
		{"", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			id, ok := execSessionIdentifier(tt.path)
			if id != tt.wantID || ok != tt.wantOK {
				t.Fatalf("execSessionIdentifier(%q) = (%q, %v), want (%q, %v)", tt.path, id, ok, tt.wantID, tt.wantOK)
			}
		})
	}
}

func TestIsExecResizePath(t *testing.T) {
	for path, want := range map[string]bool{
		"/exec/abc/resize":        true,
		"/libpod/exec/abc/resize": true,
		"/exec/abc/start":         false,
		"/exec//resize":           false,
		"/containers/abc/resize":  false,
	} {
		if got := isExecResizePath(path); got != want {
			t.Errorf("isExecResizePath(%q) = %v, want %v", path, got, want)
		}
	}
}

func execSessionMiddleware(t *testing.T, sessions *ExecSessionRegistry, reached *int) http.Handler {
	t.Helper()
	allow, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/**", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	inspect := func(context.Context, string) (ExecInspectResult, bool, error) {
		// Not found, so the existing start re-check admits it and the only
		// gate left under test is the registry.
		return ExecInspectResult{}, false, nil
	}
	return MiddlewareWithOptions([]*CompiledRule{allow}, testLogger(), Options{
		PolicyConfig: PolicyConfig{Exec: ExecOptions{
			AllowedCommands:    [][]string{{"/bin/true"}},
			AllowRootUser:      true,
			InspectStart:       inspect,
			InspectStartLibpod: inspect,
		}},
		ExecSessions: sessions,
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		*reached++
		w.WriteHeader(http.StatusOK)
	}))
}

func TestMiddlewareExecSessionRegistry(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		profile  string
		admitted [][2]string
		off      bool
		want     int
	}{
		{"start admitted same profile", "/exec/" + sessionIDA + "/start", "ci", [][2]string{{sessionIDA, "ci"}}, false, http.StatusOK},
		{"start unknown id", "/exec/" + sessionIDB + "/start", "ci", [][2]string{{sessionIDA, "ci"}}, false, http.StatusForbidden},
		{"start other profile", "/exec/" + sessionIDA + "/start", "ops", [][2]string{{sessionIDA, "ci"}}, false, http.StatusForbidden},
		{"start default profile admitted by named", "/exec/" + sessionIDA + "/start", "", [][2]string{{sessionIDA, "ci"}}, false, http.StatusForbidden},
		{"start empty registry", "/exec/" + sessionIDA + "/start", "ci", nil, false, http.StatusForbidden},
		{"versioned start unknown", "/v1.45/exec/" + sessionIDB + "/start", "ci", nil, false, http.StatusForbidden},
		{"libpod start admitted", "/libpod/exec/" + sessionIDA + "/start", "ci", [][2]string{{sessionIDA, "ci"}}, false, http.StatusOK},
		{"libpod start unknown", "/libpod/exec/" + sessionIDB + "/start", "ci", nil, false, http.StatusForbidden},
		{"resize admitted", "/exec/" + sessionIDA + "/resize", "ci", [][2]string{{sessionIDA, "ci"}}, false, http.StatusOK},
		{"resize unknown", "/exec/" + sessionIDB + "/resize", "ci", nil, false, http.StatusForbidden},
		{"resize other profile", "/exec/" + sessionIDA + "/resize", "ops", [][2]string{{sessionIDA, "ci"}}, false, http.StatusForbidden},
		{"libpod resize unknown", "/libpod/exec/" + sessionIDB + "/resize", "ci", nil, false, http.StatusForbidden},
		{"libpod resize admitted", "/libpod/exec/" + sessionIDA + "/resize", "ci", [][2]string{{sessionIDA, "ci"}}, false, http.StatusOK},
		{"registry off start unchanged", "/exec/" + sessionIDB + "/start", "ci", nil, true, http.StatusOK},
		{"registry off resize unchanged", "/exec/" + sessionIDB + "/resize", "ci", nil, true, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var sessions *ExecSessionRegistry
			if !tt.off {
				sessions = NewExecSessionRegistry(ExecSessionRegistryOptions{ResolveProfile: profileFromHeader})
				for _, a := range tt.admitted {
					sessions.Admit(a[0], a[1])
				}
			}
			reached := 0
			handler := execSessionMiddleware(t, sessions, &reached)
			meta := &logging.RequestMeta{}
			req := httptest.NewRequest(http.MethodPost, tt.path, nil)
			req = req.WithContext(logging.WithMeta(req.Context(), meta))
			if tt.profile != "" {
				req.Header.Set("X-Test-Profile", tt.profile)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, tt.want, rec.Body.String())
			}
			if tt.want == http.StatusForbidden {
				if reached != 0 {
					t.Fatal("refused request reached the upstream handler")
				}
				if meta.ReasonCode != reasonCodeExecSessionNotAdmitted {
					t.Fatalf("reason code = %q, want %q", meta.ReasonCode, reasonCodeExecSessionNotAdmitted)
				}
				if !strings.Contains(rec.Body.String(), "exec session") && !strings.Contains(meta.Reason, "exec session") {
					t.Fatalf("refusal does not name the exec session: %q / %q", rec.Body.String(), meta.Reason)
				}
				if strings.Contains(rec.Body.String(), sessionIDA) || strings.Contains(rec.Body.String(), sessionIDB) {
					t.Fatalf("refusal echoed the exec id: %s", rec.Body.String())
				}
			} else if reached != 1 {
				t.Fatalf("handler reached %d times, want 1", reached)
			}
		})
	}
}

func TestMiddlewareExecSessionRegistryAppliesToProfiles(t *testing.T) {
	allow, err := CompileRule(Rule{Methods: []string{http.MethodPost}, Pattern: "/**", Action: ActionAllow, Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	sessions := NewExecSessionRegistry(ExecSessionRegistryOptions{ResolveProfile: profileFromHeader})
	sessions.Admit(sessionIDA, "ci")
	reached := 0
	handler := MiddlewareWithOptions([]*CompiledRule{allow}, testLogger(), Options{
		Profiles: map[string]Policy{
			"ci":  {Rules: []*CompiledRule{allow}},
			"ops": {Rules: []*CompiledRule{allow}},
		},
		ResolveProfile: profileFromHeader,
		ExecSessions:   sessions,
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached++
		w.WriteHeader(http.StatusOK)
	}))
	for profile, want := range map[string]int{"ci": http.StatusOK, "ops": http.StatusForbidden} {
		req := httptest.NewRequest(http.MethodPost, "/exec/"+sessionIDA+"/resize", nil)
		req.Header.Set("X-Test-Profile", profile)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("profile %q: status = %d, want %d", profile, rec.Code, want)
		}
	}
	if reached != 1 {
		t.Fatalf("handler reached %d times, want 1", reached)
	}
}

func TestExecSessionRegistryCreateStartEndToEnd(t *testing.T) {
	sessions := NewExecSessionRegistry(ExecSessionRegistryOptions{ResolveProfile: profileFromHeader})
	reached := 0
	handler := execSessionMiddleware(t, sessions, &reached)

	start := func(profile string) int {
		req := httptest.NewRequest(http.MethodPost, "/exec/"+sessionIDA+"/start", nil)
		req.Header.Set("X-Test-Profile", profile)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := start("ci"); got != http.StatusForbidden {
		t.Fatalf("start before create = %d, want 403", got)
	}
	resp := createResponse(http.MethodPost, "/containers/abc/exec", http.StatusCreated,
		io.NopCloser(strings.NewReader(`{"Id":"`+sessionIDA+`"}`)), "ci")
	if err := sessions.ModifyResponse(resp); err != nil {
		t.Fatal(err)
	}
	if got := start("ops"); got != http.StatusForbidden {
		t.Fatalf("start by another profile = %d, want 403", got)
	}
	if got := start("ci"); got != http.StatusOK {
		t.Fatalf("start by the admitting profile = %d, want 200", got)
	}
}

func TestExecSessionRegistryConcurrent(t *testing.T) {
	clock := newFakeClock()
	r := NewExecSessionRegistry(ExecSessionRegistryOptions{TTL: time.Second, MaxEntries: 32, Now: clock.Now, ResolveProfile: profileFromHeader})
	const workers, iterations = 8, 400
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			profile := fmt.Sprintf("p%d", w%3)
			for i := 0; i < iterations; i++ {
				id := fmt.Sprintf("id%d", (w*iterations+i)%64)
				switch i % 5 {
				case 0, 1:
					r.Admit(id, profile)
				case 2:
					r.Authorize(id, profile)
				case 3:
					if got := r.Len(); got > 32 {
						t.Errorf("Len = %d exceeds MaxEntries", got)
					}
				default:
					clock.Advance(time.Millisecond)
					resp := createResponse(http.MethodPost, "/containers/abc/exec", http.StatusCreated,
						io.NopCloser(strings.NewReader(`{"Id":"`+id+`"}`)), profile)
					_ = r.ModifyResponse(resp)
				}
			}
		}(w)
	}
	wg.Wait()
	if len(r.entries) != r.order.Len() || r.order.Len() > 32 {
		t.Fatalf("inconsistent state: map %d list %d", len(r.entries), r.order.Len())
	}
}

func TestSessionDenyErrorFailsClosedWithoutID(t *testing.T) {
	policy := newExecPolicy(ExecOptions{sessions: NewExecSessionRegistry(ExecSessionRegistryOptions{})})
	err := policy.sessionDenyError(httptest.NewRequest(http.MethodPost, "/exec//start", nil), "/exec//start")
	rejection, ok := requestRejectionFromError(err)
	if !ok || rejection.reasonCode != reasonCodeExecSessionNotAdmitted || rejection.status != http.StatusForbidden {
		t.Fatalf("sessionDenyError() = %v, want a 403 %s rejection", err, reasonCodeExecSessionNotAdmitted)
	}
	if err := newExecPolicy(ExecOptions{}).sessionDenyError(httptest.NewRequest(http.MethodPost, "/exec//start", nil), "/exec//start"); err != nil {
		t.Fatalf("sessionDenyError() with the registry off = %v, want nil", err)
	}
}
