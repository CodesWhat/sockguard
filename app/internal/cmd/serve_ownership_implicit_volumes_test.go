package cmd

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/ownership"
	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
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
		locks := ownership.NewKeyedLocks(0, 0)
		executor := ownership.NewVolumeCreateExecutor(locks)
		final := executor.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			forwarded++
			w.WriteHeader(http.StatusNoContent)
		}))
		guard := http.Handler(final)
		if guardDenies {
			guard = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
		}
		handler := withOwnership(&cfg, stub, logger, upstreamflavor.Capabilities{}, locks, executor)(guard)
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

// implicitVolumeDaemon is a daemon with a volume store: it answers inspects,
// takes volume creates with their labels, and creates containers.
type implicitVolumeDaemon struct {
	mu      sync.Mutex
	volumes map[string]map[string]string
	calls   []string
}

func (d *implicitVolumeDaemon) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	path := r.URL.Path
	if i := strings.Index(path[1:], "/"); strings.HasPrefix(path, "/v") && i > 0 {
		path = path[i+1:]
	}
	d.calls = append(d.calls, r.Method+" "+r.URL.Path)
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodPost && path == "/volumes/create":
		var body struct {
			Name   string
			Labels map[string]string
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if _, ok := d.volumes[body.Name]; !ok {
			d.volumes[body.Name] = body.Labels
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"Name": body.Name, "Labels": d.volumes[body.Name]})
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/volumes/"):
		labels, ok := d.volumes[strings.TrimPrefix(path, "/volumes/")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"no such volume"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Name": strings.TrimPrefix(path, "/volumes/"), "Labels": labels})
	case r.Method == http.MethodPost && path == "/containers/create":
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"abc","Warnings":[]}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// The real serve chain installs the executor: an implicit volume is created,
// at the client's API version, before the container create is forwarded. If
// the chain stopped installing the executor, the ownership layer would refuse
// the request with a 500 and this test would fail.
func TestServeChainCreatesImplicitVolumesThroughTheExecutor(t *testing.T) {
	socketPath := shortSocketPath(t, "implicit-vol")
	daemon := &implicitVolumeDaemon{volumes: map[string]map[string]string{}}
	startUnixHTTPUpstream(t, socketPath, daemon)

	cfg := config.Defaults()
	cfg.Upstream.Socket = socketPath
	cfg.Health.Enabled = false
	cfg.Log.AccessLog = false
	cfg.Ownership.Owner = "ci"
	cfg.Ownership.LabelKey = ownerScopesLabelKey
	cfg.Ownership.ImplicitVolumes = config.OwnershipImplicitVolumesCreate
	cfg.Rules = []config.RuleConfig{
		{Match: config.MatchConfig{Method: http.MethodPost, Path: "/containers/create"}, Action: "allow"},
		{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny", Reason: "deny all"},
	}
	rules, err := compileRuleConfigsForTest(cfg.Rules)
	if err != nil {
		t.Fatal(err)
	}
	handler := buildServeHandler(t, &cfg, newDiscardLogger(), nil, rules, newServeTestDeps())

	req := httptest.NewRequest(http.MethodPost, "/v1.45/containers/create", strings.NewReader(`{"HostConfig":{"Binds":["cache:/cache"]}}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s; want 201 (calls %v)", rec.Code, rec.Body.String(), daemon.calls)
	}
	daemon.mu.Lock()
	defer daemon.mu.Unlock()
	if got := daemon.volumes["cache"][ownerScopesLabelKey]; got != "ci" {
		t.Fatalf("volume labels = %v, want the owner label", daemon.volumes["cache"])
	}
	want := []string{"POST /v1.45/volumes/create", "POST /v1.45/containers/create"}
	var seen []string
	for _, c := range daemon.calls {
		if c == want[0] || c == want[1] {
			seen = append(seen, c)
		}
	}
	if strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Fatalf("calls = %v, want the volume create before the container create", daemon.calls)
	}
}

// The terminal handler the serve chain really uses refuses a request whose
// implicit volume plan was never executed. The chain here calls Wrap, which
// marks the executor installed, but leaves the wrapped handler out, so only
// the guard at the proxy hand-off stands between the request and the daemon.
func TestUpstreamHandlerRefusesUnexecutedVolumePlans(t *testing.T) {
	socketPath := shortSocketPath(t, "implicit-guard")
	daemon := &implicitVolumeDaemon{volumes: map[string]map[string]string{}}
	startUnixHTTPUpstream(t, socketPath, daemon)

	cfg := config.Defaults()
	cfg.Upstream.Socket = socketPath
	cfg.Health.Enabled = false
	cfg.Ownership.Owner = "ci"
	cfg.Ownership.LabelKey = ownerScopesLabelKey
	cfg.Ownership.ImplicitVolumes = config.OwnershipImplicitVolumesCreate
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	resolver := upstream.NewSingleSocket(socketPath)

	locks := ownership.NewKeyedLocks(0, 0)
	executor := ownership.NewVolumeCreateExecutor(locks)
	terminal := newServeUpstreamHandler(&cfg, resolver, logger, &serveRuntime{})
	_ = executor.Wrap(terminal)
	handler := withOwnership(&cfg, resolver, logger, upstreamflavor.Capabilities{}, locks, executor)(terminal)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1.45/containers/create", strings.NewReader(`{"HostConfig":{"Binds":["cache:/cache"]}}`)))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d %s, want 500", rec.Code, rec.Body.String())
	}
	daemon.mu.Lock()
	defer daemon.mu.Unlock()
	for _, call := range daemon.calls {
		if strings.HasPrefix(call, "POST ") {
			t.Fatalf("upstream saw %q, want no writes (calls %v)", call, daemon.calls)
		}
	}
}

func TestOwnerScopesCarryImplicitVolumeNames(t *testing.T) {
	create := config.OwnershipImplicitVolumesCreate
	cfg := config.Defaults()
	cfg.Ownership.Owner = "root"
	cfg.Ownership.ImplicitVolumes = create
	cfg.Ownership.ImplicitVolumeNames = []string{"runner-*", "cache"}
	cfg.Clients.Profiles = []config.ClientProfileConfig{
		{Name: "own", Ownership: config.ClientProfileOwnershipConfig{ImplicitVolumeNames: []string{"data-*"}}},
		{Name: "open", Ownership: config.ClientProfileOwnershipConfig{ImplicitVolumeNames: []string{}}},
		{Name: "inherit"},
	}

	scopes := newOwnerScopes(&cfg)
	opts := func(profile string, has bool) []string {
		return scopes.keyFor(profile, has).options(&cfg, upstreamflavor.Capabilities{}).ImplicitVolumeNames
	}
	if got := opts("", false); strings.Join(got, ",") != "runner-*,cache" {
		t.Errorf("root = %v", got)
	}
	if got := opts("inherit", true); strings.Join(got, ",") != "runner-*,cache" {
		t.Errorf("inherit = %v", got)
	}
	if got := opts("own", true); strings.Join(got, ",") != "data-*" {
		t.Errorf("own = %v", got)
	}
	if got := opts("open", true); len(got) != 0 {
		t.Errorf("open = %v, want none", got)
	}
}
