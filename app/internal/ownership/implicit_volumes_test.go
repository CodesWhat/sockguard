package ownership

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

const implicitTestLabelKey = "com.sockguard.owner"

type createdVolume struct {
	libpod bool
	prefix string
	name   string
	labels map[string]string
}

// volumeStore stands in for the daemon's volume store: inspect reads it, and
// create answers the way both engines do, with the stored volume when the
// name is already held.
type volumeStore struct {
	mu      sync.Mutex
	volumes map[string]map[string]string
	created []createdVolume
	// raceLabels, when set, makes create find a volume another client made
	// between the inspect and the create, with these labels.
	raceLabels map[string]string
	createErr  error
	delay      time.Duration
	inspects   []string
	// failOn makes the create of one name fail, leaving the volume absent
	// unless failLeaves holds labels for it (Podman's native create answers
	// an existing name with an error).
	failOn     string
	failLeaves map[string]string
	deleted    []string
}

func newVolumeStore(existing map[string]map[string]string) *volumeStore {
	if existing == nil {
		existing = map[string]map[string]string{}
	}
	return &volumeStore{volumes: existing}
}

func (s *volumeStore) inspect(_ context.Context, kind dockerresource.Kind, id string) (map[string]string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if kind != dockerresource.KindVolume {
		return nil, false, nil
	}
	s.inspects = append(s.inspects, id)
	labels, ok := s.volumes[id]
	return labels, ok, nil
}

func (s *volumeStore) create(_ context.Context, libpod bool, prefix, name string, labels map[string]string) (map[string]string, error) {
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.created = append(s.created, createdVolume{libpod: libpod, prefix: prefix, name: name, labels: labels})
	if s.createErr != nil {
		return nil, s.createErr
	}
	if name == s.failOn {
		if s.failLeaves != nil {
			s.volumes[name] = s.failLeaves
		}
		return nil, io.ErrUnexpectedEOF
	}
	if s.raceLabels != nil {
		s.volumes[name] = s.raceLabels
	}
	if existing, ok := s.volumes[name]; ok {
		return existing, nil
	}
	s.volumes[name] = labels
	return labels, nil
}

func (s *volumeStore) remove(_ context.Context, _ bool, _, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleted = append(s.deleted, name)
	delete(s.volumes, name)
	return nil
}

func (s *volumeStore) createdNames() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	for _, c := range s.created {
		names = append(names, c.name)
	}
	return names
}

func implicitHandler(t *testing.T, store *volumeStore, mode string, forwarded *atomic.Int32) http.Handler {
	t.Helper()
	opts := Options{
		Owner:              "job-123",
		LabelKey:           implicitTestLabelKey,
		AllowUnownedImages: true,
		ImplicitVolumes:    mode,
		createVolume:       store.create,
		deleteVolume:       store.remove,
		Locks:              NewKeyedLocks(0, 0),
	}
	return middlewareWithDeps(testLogger(), opts, store.inspect, fakeInspector{}.inspectExec)(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			forwarded.Add(1)
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusNoContent)
		}))
}

func TestImplicitVolumesCreate(t *testing.T) {
	t.Parallel()
	owned := map[string]string{implicitTestLabelKey: "job-123"}
	foreign := map[string]string{implicitTestLabelKey: "someone-else"}

	tests := []struct {
		name        string
		path        string
		body        string
		mode        string
		existing    map[string]map[string]string
		raceLabels  map[string]string
		createErr   error
		wantStatus  int
		wantCreated []string
		wantLibpod  bool
		wantLabels  map[string]string
		wantBody    string
	}{
		{
			name:        "compat Binds missing volume is created and stamped",
			path:        "/containers/create",
			body:        `{"HostConfig":{"Binds":["cache:/cache"]}}`,
			mode:        ImplicitVolumesCreate,
			wantStatus:  http.StatusNoContent,
			wantCreated: []string{"cache"},
			wantLabels:  owned,
		},
		{
			name:        "compat Binds with mode suffix",
			path:        "/containers/create",
			body:        `{"HostConfig":{"Binds":["cache:/cache:ro"]}}`,
			mode:        ImplicitVolumesCreate,
			wantStatus:  http.StatusNoContent,
			wantCreated: []string{"cache"},
			wantLabels:  owned,
		},
		{
			name:        "compat Mounts volume missing is created and stamped",
			path:        "/containers/create",
			body:        `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"cache","Target":"/cache"}]}}`,
			mode:        ImplicitVolumesCreate,
			wantStatus:  http.StatusNoContent,
			wantCreated: []string{"cache"},
			wantLabels:  owned,
		},
		{
			name:        "compat lowercase keys",
			path:        "/containers/create",
			body:        `{"hostconfig":{"mounts":[{"type":"volume","source":"cache","target":"/cache"}]}}`,
			mode:        ImplicitVolumesCreate,
			wantStatus:  http.StatusNoContent,
			wantCreated: []string{"cache"},
			wantLabels:  owned,
		},
		{
			name:        "Mounts VolumeOptions labels are kept and the owner label wins",
			path:        "/containers/create",
			body:        `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"cache","Target":"/cache","VolumeOptions":{"Labels":{"team":"ci","` + implicitTestLabelKey + `":"someone-else"}}}]}}`,
			mode:        ImplicitVolumesCreate,
			wantStatus:  http.StatusNoContent,
			wantCreated: []string{"cache"},
			wantLabels:  map[string]string{"team": "ci", implicitTestLabelKey: "job-123"},
		},
		{
			name:        "VolumeDriver local is the default driver",
			path:        "/containers/create",
			body:        `{"HostConfig":{"VolumeDriver":"local","Binds":["cache:/cache"]}}`,
			mode:        ImplicitVolumesCreate,
			wantStatus:  http.StatusNoContent,
			wantCreated: []string{"cache"},
			wantLabels:  owned,
		},
		{
			name:        "several missing volumes are all created",
			path:        "/containers/create",
			body:        `{"HostConfig":{"Binds":["a1:/a","b1:/b"],"Mounts":[{"Type":"volume","Source":"c1","Target":"/c"}]}}`,
			mode:        ImplicitVolumesCreate,
			wantStatus:  http.StatusNoContent,
			wantCreated: []string{"a1", "b1", "c1"},
			wantLabels:  owned,
		},
		{
			name:       "opt-out keeps the 404 for Binds",
			path:       "/containers/create",
			body:       `{"HostConfig":{"Binds":["cache:/cache"]}}`,
			mode:       "",
			wantStatus: http.StatusNotFound,
			wantBody:   "could not resolve volume",
		},
		{
			name:       "deny mode keeps the 404 for Mounts",
			path:       "/containers/create",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"cache","Target":"/cache"}]}}`,
			mode:       "deny",
			wantStatus: http.StatusNotFound,
			wantBody:   "could not resolve volume",
		},
		{
			name:       "volume another client made first is refused",
			path:       "/containers/create",
			body:       `{"HostConfig":{"Binds":["cache:/cache"]}}`,
			mode:       ImplicitVolumesCreate,
			raceLabels: foreign,
			wantStatus: http.StatusForbidden,
			wantBody:   "denied access to volume",
			// The create was attempted and its answer refused.
			wantCreated: []string{"cache"},
		},
		{
			name:        "volume made first with no owner label is refused",
			path:        "/containers/create",
			body:        `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"cache","Target":"/cache"}]}}`,
			mode:        ImplicitVolumesCreate,
			raceLabels:  map[string]string{},
			wantStatus:  http.StatusForbidden,
			wantBody:    "denied access to volume",
			wantCreated: []string{"cache"},
		},
		{
			name:        "volume made first by the same owner is accepted",
			path:        "/containers/create",
			body:        `{"HostConfig":{"Binds":["cache:/cache"]}}`,
			mode:        ImplicitVolumesCreate,
			raceLabels:  owned,
			wantStatus:  http.StatusNoContent,
			wantCreated: []string{"cache"},
		},
		{
			name:       "existing unowned volume is still denied and not created",
			path:       "/containers/create",
			body:       `{"HostConfig":{"Binds":["cache:/cache"]}}`,
			mode:       ImplicitVolumesCreate,
			existing:   map[string]map[string]string{"cache": {}},
			wantStatus: http.StatusForbidden,
			wantBody:   "denied access to volume",
		},
		{
			name:       "existing foreign volume is still denied and not created",
			path:       "/containers/create",
			body:       `{"HostConfig":{"Binds":["cache:/cache"]}}`,
			mode:       ImplicitVolumesCreate,
			existing:   map[string]map[string]string{"cache": foreign},
			wantStatus: http.StatusForbidden,
			wantBody:   "denied access to volume",
		},
		{
			name:       "existing owned volume is used without a create",
			path:       "/containers/create",
			body:       `{"HostConfig":{"Binds":["cache:/cache"]}}`,
			mode:       ImplicitVolumesCreate,
			existing:   map[string]map[string]string{"cache": owned},
			wantStatus: http.StatusNoContent,
		},
		{
			name:        "existing volumes are checked and only the missing one is created",
			path:        "/containers/create",
			body:        `{"HostConfig":{"Binds":["cache:/cache","fresh:/fresh"]}}`,
			mode:        ImplicitVolumesCreate,
			existing:    map[string]map[string]string{"cache": owned},
			wantStatus:  http.StatusNoContent,
			wantCreated: []string{"fresh"},
		},
		{
			name:       "an unowned existing volume still denies when another is missing",
			path:       "/containers/create",
			body:       `{"HostConfig":{"Binds":["cache:/cache","fresh:/fresh"]}}`,
			mode:       ImplicitVolumesCreate,
			existing:   map[string]map[string]string{"cache": {}},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "host path bind is not a volume",
			path:       "/containers/create",
			body:       `{"HostConfig":{"Binds":["/srv/data:/data"]}}`,
			mode:       ImplicitVolumesCreate,
			wantStatus: http.StatusNoContent,
		},
		{
			name:       "anonymous volume mount names nothing",
			path:       "/containers/create",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Target":"/anon"}]}}`,
			mode:       ImplicitVolumesCreate,
			wantStatus: http.StatusNoContent,
		},
		{
			name:       "bind mount type is not a volume",
			path:       "/containers/create",
			body:       `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/srv/data","Target":"/data"}]}}`,
			mode:       ImplicitVolumesCreate,
			wantStatus: http.StatusNoContent,
		},
		{
			name:       "relative path source is no volume name",
			path:       "/containers/create",
			body:       `{"HostConfig":{"Binds":["./data:/data"]}}`,
			mode:       ImplicitVolumesCreate,
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "mount driver options are refused",
			path:       "/containers/create",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"cache","Target":"/cache","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"none","o":"bind","device":"/etc"}}}}]}}`,
			mode:       ImplicitVolumesCreate,
			wantStatus: http.StatusForbidden,
			wantBody:   "driver or driver options",
		},
		{
			name:       "mount driver name other than local is refused",
			path:       "/containers/create",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"cache","Target":"/cache","VolumeOptions":{"DriverConfig":{"Name":"nfs"}}}]}}`,
			mode:       ImplicitVolumesCreate,
			wantStatus: http.StatusForbidden,
			wantBody:   "driver or driver options",
		},
		{
			name:        "mount driver config naming local with no options is the default",
			path:        "/containers/create",
			body:        `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"cache","Target":"/cache","VolumeOptions":{"DriverConfig":{"Name":"local"}}}]}}`,
			mode:        ImplicitVolumesCreate,
			wantStatus:  http.StatusNoContent,
			wantCreated: []string{"cache"},
			wantLabels:  owned,
		},
		{
			name:       "HostConfig VolumeDriver other than local is refused",
			path:       "/containers/create",
			body:       `{"HostConfig":{"VolumeDriver":"nfs","Binds":["cache:/cache"]}}`,
			mode:       ImplicitVolumesCreate,
			wantStatus: http.StatusForbidden,
			wantBody:   "VolumeDriver",
		},
		{
			name:       "mount driver options on an existing volume are not an implicit create",
			path:       "/containers/create",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"cache","Target":"/cache","VolumeOptions":{"DriverConfig":{"Name":"nfs"}}}]}}`,
			mode:       ImplicitVolumesCreate,
			existing:   map[string]map[string]string{"cache": owned},
			wantStatus: http.StatusNoContent,
		},
		{
			name:        "create failure fails closed",
			path:        "/containers/create",
			body:        `{"HostConfig":{"Binds":["cache:/cache"]}}`,
			mode:        ImplicitVolumesCreate,
			createErr:   io.ErrUnexpectedEOF,
			wantStatus:  http.StatusBadGateway,
			wantCreated: []string{"cache"},
		},
		{
			name:        "libpod container create volumes",
			path:        "/libpod/containers/create",
			body:        `{"volumes":[{"Name":"cache","Dest":"/cache"}]}`,
			mode:        ImplicitVolumesCreate,
			wantStatus:  http.StatusNoContent,
			wantCreated: []string{"cache"},
			wantLibpod:  true,
			wantLabels:  owned,
		},
		{
			name:        "libpod pod create volumes",
			path:        "/libpod/pods/create",
			body:        `{"volumes":[{"Name":"cache","Dest":"/cache"}]}`,
			mode:        ImplicitVolumesCreate,
			wantStatus:  http.StatusNoContent,
			wantCreated: []string{"cache"},
			wantLibpod:  true,
			wantLabels:  owned,
		},
		{
			name:       "libpod opt-out keeps the 404",
			path:       "/libpod/containers/create",
			body:       `{"volumes":[{"Name":"cache","Dest":"/cache"}]}`,
			mode:       "",
			wantStatus: http.StatusNotFound,
			wantBody:   "could not resolve volume",
		},
		{
			name:        "libpod volume made first by another owner is refused",
			path:        "/libpod/containers/create",
			body:        `{"volumes":[{"Name":"cache","Dest":"/cache"}]}`,
			mode:        ImplicitVolumesCreate,
			raceLabels:  foreign,
			wantStatus:  http.StatusForbidden,
			wantBody:    "libpod owner policy denied access to volume",
			wantCreated: []string{"cache"},
			wantLibpod:  true,
		},
		{
			name:       "libpod existing unowned volume is still denied",
			path:       "/libpod/containers/create",
			body:       `{"volumes":[{"Name":"cache","Dest":"/cache"}]}`,
			mode:       ImplicitVolumesCreate,
			existing:   map[string]map[string]string{"cache": {}},
			wantStatus: http.StatusForbidden,
			wantBody:   "denied access to volume",
		},
		{
			name:       "libpod existing owned volume needs no create",
			path:       "/libpod/containers/create",
			body:       `{"volumes":[{"Name":"cache","Dest":"/cache"}]}`,
			mode:       ImplicitVolumesCreate,
			existing:   map[string]map[string]string{"cache": owned},
			wantStatus: http.StatusNoContent,
		},
		{
			name:       "libpod anonymous volume keeps its refusal",
			path:       "/libpod/containers/create",
			body:       `{"volumes":[{"Name":"anon1","Dest":"/anon","IsAnonymous":true}]}`,
			mode:       ImplicitVolumesCreate,
			wantStatus: http.StatusNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := newVolumeStore(tt.existing)
			store.raceLabels = tt.raceLabels
			store.createErr = tt.createErr
			var forwarded atomic.Int32
			handler := implicitHandler(t, store, tt.mode, &forwarded)

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tt.path, strings.NewReader(tt.body)))

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if tt.wantBody != "" && !strings.Contains(rec.Body.String(), tt.wantBody) {
				t.Fatalf("body = %q, want it to contain %q", rec.Body.String(), tt.wantBody)
			}
			wantForwarded := int32(0)
			if tt.wantStatus == http.StatusNoContent {
				wantForwarded = 1
			}
			if got := forwarded.Load(); got != wantForwarded {
				t.Fatalf("forwarded = %d, want %d", got, wantForwarded)
			}
			got := store.createdNames()
			if !slices.Equal(got, tt.wantCreated) {
				t.Fatalf("created = %v, want %v", got, tt.wantCreated)
			}
			for _, c := range store.created {
				if c.libpod != tt.wantLibpod {
					t.Fatalf("create of %q libpod = %v, want %v", c.name, c.libpod, tt.wantLibpod)
				}
				if tt.wantLabels != nil && !mapsEqual(c.labels, tt.wantLabels) {
					t.Fatalf("create of %q labels = %v, want %v", c.name, c.labels, tt.wantLabels)
				}
			}
		})
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// A request the authorization pass refuses for another reason must leave no
// volume behind.
func TestImplicitVolumesNotCreatedWhenRequestIsDenied(t *testing.T) {
	t.Parallel()
	store := newVolumeStore(nil)
	var forwarded atomic.Int32
	handler := implicitHandler(t, store, ImplicitVolumesCreate, &forwarded)

	// The network resolves to nothing, so the create is a 404 already.
	body := `{"HostConfig":{"Binds":["cache:/cache"],"NetworkMode":"team-net"}}`
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body)))

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404; body: %s", rec.Code, rec.Body.String())
	}
	if len(store.created) != 0 || forwarded.Load() != 0 {
		t.Fatalf("created %v, forwarded %d; want neither", store.created, forwarded.Load())
	}
}

// Without a create function (a test that stubs only the inspects) the setting
// has nothing to call, so it keeps the default refusal.
func TestImplicitVolumesNeedsCreateFunction(t *testing.T) {
	t.Parallel()
	store := newVolumeStore(nil)
	handler := middlewareWithDeps(testLogger(), Options{Owner: "job-123", LabelKey: implicitTestLabelKey, ImplicitVolumes: ImplicitVolumesCreate}, store.inspect, fakeInspector{}.inspectExec)(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("forwarded") }))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"HostConfig":{"Binds":["cache:/cache"]}}`)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

// Two creates naming the same missing volume go through the volume name lock,
// so the second sees the first's volume and creates nothing.
func TestImplicitVolumesConcurrentCreatesSerialize(t *testing.T) {
	t.Parallel()
	store := newVolumeStore(nil)
	store.delay = 50 * time.Millisecond
	var forwarded atomic.Int32
	handler := implicitHandler(t, store, ImplicitVolumesCreate, &forwarded)

	var wg sync.WaitGroup
	codes := make([]int, 4)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"HostConfig":{"Binds":["cache:/cache"]}}`)))
			codes[i] = rec.Code
		}()
	}
	wg.Wait()

	for i, code := range codes {
		if code != http.StatusNoContent {
			t.Fatalf("request %d status = %d, want 204", i, code)
		}
	}
	if got := store.createdNames(); !slices.Equal(got, []string{"cache"}) {
		t.Fatalf("created = %v, want exactly one create of cache", got)
	}
}

func TestImplicitVolumesLockNames(t *testing.T) {
	t.Parallel()
	body := `{"HostConfig":{"Binds":["cache:/cache","/srv:/srv","bad name:/x"],"Mounts":[{"Type":"volume","Source":"m1","Target":"/m"}]}}`

	locked := func(mode string) []lockKey {
		req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))
		opts := Options{Owner: "job-123", LabelKey: implicitTestLabelKey, ImplicitVolumes: mode, createVolume: newVolumeStore(nil).create, VolumeWriteLocks: true}
		refs, err := mutateOwnershipRequest(req, "/containers/create", opts)
		if err != nil {
			t.Fatalf("mutate: %v", err)
		}
		refs = refs.withVolumeLocks(opts, req.Method, "/containers/create")
		return lockKeysFor(refs)
	}

	on := locked(ImplicitVolumesCreate)
	for _, name := range []string{"cache", "m1"} {
		if !slices.Contains(on, lockKey{kind: dockerresource.KindVolume, name: name}) {
			t.Fatalf("lock keys %v missing volume %q", on, name)
		}
	}
	for _, key := range on {
		if key.name == "bad name" || key.name == "/srv" {
			t.Fatalf("lock keys %v include %q", on, key.name)
		}
	}
	if off := locked(""); len(off) != 0 {
		t.Fatalf("default mode locks %v, want none", off)
	}
}

func TestImplicitVolumesAllOwnersUnchanged(t *testing.T) {
	t.Parallel()
	store := newVolumeStore(nil)
	var forwarded atomic.Int32
	opts := Options{Owner: "admin", LabelKey: implicitTestLabelKey, AllOwners: true, ImplicitVolumes: ImplicitVolumesCreate, createVolume: store.create}
	handler := middlewareWithDeps(testLogger(), opts, store.inspect, fakeInspector{}.inspectExec)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { forwarded.Add(1); w.WriteHeader(http.StatusNoContent) }))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"HostConfig":{"Binds":["cache:/cache"]}}`)))
	if rec.Code != http.StatusNoContent || forwarded.Load() != 1 || len(store.created) != 0 {
		t.Fatalf("status %d, forwarded %d, created %v; want a plain pass-through", rec.Code, forwarded.Load(), store.created)
	}
}

// createVolume against a stub engine: the body it sends, the route for each
// flavor, and what it does with the answer.
func TestUpstreamCreateVolume(t *testing.T) {
	t.Parallel()
	type seen struct {
		path, body, contentType string
	}
	tests := []struct {
		name       string
		libpod     bool
		prefix     string
		status     int
		response   string
		wantPath   string
		wantLabels map[string]string
		wantErr    bool
	}{
		{name: "compat versioned", prefix: "/v1.45", status: http.StatusCreated, response: `{"Name":"cache","Labels":{"com.sockguard.owner":"job-123"}}`, wantPath: "/v1.45/volumes/create", wantLabels: map[string]string{"com.sockguard.owner": "job-123"}},
		{name: "libpod versioned", libpod: true, prefix: "/v5.0.0", status: http.StatusCreated, response: `{"Name":"cache","Labels":{"com.sockguard.owner":"job-123"}}`, wantPath: "/v5.0.0/libpod/volumes/create", wantLabels: map[string]string{"com.sockguard.owner": "job-123"}},
		{name: "compat", status: http.StatusCreated, response: `{"Name":"cache","Labels":{"com.sockguard.owner":"job-123"}}`, wantPath: "/volumes/create", wantLabels: map[string]string{"com.sockguard.owner": "job-123"}},
		{name: "libpod", libpod: true, status: http.StatusCreated, response: `{"Name":"cache","Labels":{"com.sockguard.owner":"job-123"}}`, wantPath: "/libpod/volumes/create", wantLabels: map[string]string{"com.sockguard.owner": "job-123"}},
		{name: "no labels in the answer", status: http.StatusCreated, response: `{"Name":"cache"}`, wantPath: "/volumes/create", wantLabels: map[string]string{}},
		{name: "engine error", status: http.StatusInternalServerError, response: `{"message":"boom"}`, wantPath: "/volumes/create", wantErr: true},
		{name: "unreadable answer", status: http.StatusCreated, response: `not json`, wantPath: "/volumes/create", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got seen
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				got = seen{path: r.URL.Path, body: string(raw), contentType: r.Header.Get("Content-Type")}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.response))
			}))
			defer srv.Close()
			inspector := upstreamInspector{client: &http.Client{Transport: rewriteHostTransport{target: srv.URL}}}

			labels, err := inspector.createVolume(t.Context(), tt.libpod, tt.prefix, "cache", map[string]string{"com.sockguard.owner": "job-123"})
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got.path != tt.wantPath {
				t.Fatalf("path = %q, want %q", got.path, tt.wantPath)
			}
			if got.contentType != "application/json" {
				t.Fatalf("content type = %q", got.contentType)
			}
			if !strings.Contains(got.body, `"Name":"cache"`) || !strings.Contains(got.body, `"com.sockguard.owner":"job-123"`) {
				t.Fatalf("body = %s", got.body)
			}
			if strings.Contains(got.body, "Driver") {
				t.Fatalf("body %s names a driver", got.body)
			}
			if !tt.wantErr && !mapsEqual(labels, tt.wantLabels) {
				t.Fatalf("labels = %v, want %v", labels, tt.wantLabels)
			}
		})
	}
}

type rewriteHostTransport struct{ target string }

func (rt rewriteHostTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	u := *r.URL
	u.Scheme = "http"
	u.Host = strings.TrimPrefix(rt.target, "http://")
	r2 := r.Clone(r.Context())
	r2.URL = &u
	return http.DefaultTransport.RoundTrip(r2)
}
