package cmd

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/ownership"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

func TestOwnerScopesCarryImplicitVolumes(t *testing.T) {
	create := config.OwnershipImplicitVolumesCreate
	deny := config.OwnershipImplicitVolumesDeny
	cfg := config.Defaults()
	cfg.Ownership.Owner = "root"
	cfg.Ownership.ImplicitVolumes = create
	cfg.Clients.Profiles = []config.ClientProfileConfig{
		{Name: "strict", Ownership: config.ClientProfileOwnershipConfig{ImplicitVolumes: &deny}},
		{Name: "inherit"},
	}

	scopes := newOwnerScopes(&cfg)
	root := scopes.keyFor("", false).options(&cfg, upstreamflavor.Capabilities{})
	if root.ImplicitVolumes != ownership.ImplicitVolumesCreate {
		t.Errorf("root ImplicitVolumes = %q, want %q", root.ImplicitVolumes, ownership.ImplicitVolumesCreate)
	}
	if got := scopes.keyFor("inherit", true).options(&cfg, upstreamflavor.Capabilities{}).ImplicitVolumes; got != ownership.ImplicitVolumesCreate {
		t.Errorf("inheriting profile ImplicitVolumes = %q, want create", got)
	}
	if got := scopes.keyFor("strict", true).options(&cfg, upstreamflavor.Capabilities{}).ImplicitVolumes; got != deny {
		t.Errorf("strict profile ImplicitVolumes = %q, want deny", got)
	}
	if config.OwnershipImplicitVolumesCreate != ownership.ImplicitVolumesCreate {
		t.Errorf("config and ownership disagree on the create value")
	}
}

type volumeStubTransport struct {
	mu    sync.Mutex
	calls []string
}

func (s *volumeStubTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.calls = append(s.calls, r.Method+" "+r.URL.Path)
	s.mu.Unlock()
	status, body := http.StatusNotFound, `{"message":"no such volume"}`
	if r.Method == http.MethodPost && r.URL.Path == "/volumes/create" {
		status, body = http.StatusCreated, `{"Name":"cache","Labels":{"com.sockguard.owner":"ci"}}`
	}
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    r,
	}, nil
}

func (s *volumeStubTransport) created() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		if c == "POST /volumes/create" {
			n++
		}
	}
	return n
}

// The serve chain ends in the executor, so a guard between ownership and the
// proxy that refuses the request leaves no volume behind.
func TestWithOwnershipCreatesImplicitVolumesAfterLaterGuards(t *testing.T) {
	cfg := config.Defaults()
	cfg.Ownership.Owner = "ci"
	cfg.Ownership.ImplicitVolumes = config.OwnershipImplicitVolumesCreate
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	run := func(guardDenies bool) (*volumeStubTransport, int, int) {
		stub := &volumeStubTransport{}
		forwarded := 0
		final := ownership.ExecutePendingVolumeCreates(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			forwarded++
			w.WriteHeader(http.StatusNoContent)
		}))
		guard := http.Handler(final)
		if guardDenies {
			guard = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
		}
		handler := withOwnership(&cfg, stub, logger, upstreamflavor.Capabilities{}, nil)(guard)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"HostConfig":{"Binds":["cache:/cache"]}}`)))
		return stub, rec.Code, forwarded
	}

	stub, code, forwarded := run(true)
	if code != http.StatusForbidden || forwarded != 0 || stub.created() != 0 {
		t.Fatalf("denying guard: status %d, forwarded %d, creates %d; want 403, 0, 0 (calls %v)", code, forwarded, stub.created(), stub.calls)
	}
	stub, code, forwarded = run(false)
	if code != http.StatusNoContent || forwarded != 1 || stub.created() != 1 {
		t.Fatalf("admitting guard: status %d, forwarded %d, creates %d; want 204, 1, 1 (calls %v)", code, forwarded, stub.created(), stub.calls)
	}
}
