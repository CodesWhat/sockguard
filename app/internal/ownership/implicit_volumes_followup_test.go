package ownership

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

func deferredHandler(store *volumeStore, locks *KeyedLocks, guard func(http.Handler) http.Handler, forwarded *atomic.Int32) http.Handler {
	executor := NewVolumeCreateExecutor(locks)
	opts := Options{
		Owner:              "job-123",
		LabelKey:           implicitTestLabelKey,
		AllowUnownedImages: true,
		ImplicitVolumes:    ImplicitVolumesCreate,
		VolumeExecutor:     executor,
		createVolume:       store.create,
		Locks:              locks,
	}
	final := http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	final = executor.Wrap(final)
	if guard != nil {
		final = guard(final)
	}
	return middlewareWithDeps(testLogger(), opts, store.inspect, fakeInspector{}.inspectExec)(final)
}

func post(handler http.Handler, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	return rec
}

// A guard between ownership and the proxy that refuses the request leaves no
// volume behind, because the create runs in the last handler.
func TestImplicitVolumesDeferredPastLaterGuards(t *testing.T) {
	t.Parallel()
	denyingGuard := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "network exposure", http.StatusForbidden)
		})
	}

	t.Run("later guard denies", func(t *testing.T) {
		t.Parallel()
		store := newVolumeStore(nil)
		var forwarded atomic.Int32
		rec := post(deferredHandler(store, NewKeyedLocks(0, 0), denyingGuard, &forwarded), "/containers/create", `{"HostConfig":{"Binds":["cache:/cache"]}}`)
		if rec.Code != http.StatusForbidden || forwarded.Load() != 0 || len(store.created) != 0 {
			t.Fatalf("status %d, forwarded %d, created %v; want a 403 with nothing created", rec.Code, forwarded.Load(), store.created)
		}
	})

	t.Run("later guard admits", func(t *testing.T) {
		t.Parallel()
		store := newVolumeStore(nil)
		var forwarded atomic.Int32
		pass := func(next http.Handler) http.Handler { return next }
		rec := post(deferredHandler(store, NewKeyedLocks(0, 0), pass, &forwarded), "/containers/create", `{"HostConfig":{"Binds":["cache:/cache"]}}`)
		if rec.Code != http.StatusNoContent || forwarded.Load() != 1 || !slices.Equal(store.createdNames(), []string{"cache"}) {
			t.Fatalf("status %d, forwarded %d, created %v", rec.Code, forwarded.Load(), store.createdNames())
		}
	})

	t.Run("create refusal in the last handler is not forwarded", func(t *testing.T) {
		t.Parallel()
		store := newVolumeStore(nil)
		store.raceLabels = map[string]string{implicitTestLabelKey: "other"}
		var forwarded atomic.Int32
		rec := post(deferredHandler(store, NewKeyedLocks(0, 0), nil, &forwarded), "/containers/create", `{"HostConfig":{"Binds":["cache:/cache"]}}`)
		if rec.Code != http.StatusForbidden || forwarded.Load() != 0 {
			t.Fatalf("status %d, forwarded %d; want 403 and not forwarded", rec.Code, forwarded.Load())
		}
	})
}

// There is no rollback: a success response can't prove this request made a
// volume, so a batch that fails part way leaves the earlier volumes behind,
// owned and empty, and deletes nothing.
func TestImplicitVolumesBatchFailureKeepsEarlierVolumes(t *testing.T) {
	t.Parallel()
	body := `{"HostConfig":{"Binds":["first:/a","second:/b"]}}`

	t.Run("a later create fails", func(t *testing.T) {
		t.Parallel()
		store := newVolumeStore(nil)
		store.failOn = "second"
		var forwarded atomic.Int32
		rec := post(implicitHandler(t, store, ImplicitVolumesCreate, &forwarded), "/containers/create", body)
		if rec.Code != http.StatusBadGateway || forwarded.Load() != 0 {
			t.Fatalf("status %d, forwarded %d; want 502, not forwarded", rec.Code, forwarded.Load())
		}
		if got := store.volumes["first"][implicitTestLabelKey]; got != "job-123" {
			t.Fatalf("first volume = %v, want it left behind and owned", store.volumes["first"])
		}
	})

	t.Run("a later volume is another owner's", func(t *testing.T) {
		t.Parallel()
		store := newVolumeStore(nil)
		store.failOn = "second"
		store.failLeaves = map[string]string{implicitTestLabelKey: "other"}
		var forwarded atomic.Int32
		rec := post(implicitHandler(t, store, ImplicitVolumesCreate, &forwarded), "/containers/create", body)
		if rec.Code != http.StatusForbidden || forwarded.Load() != 0 {
			t.Fatalf("status %d, forwarded %d; want 403, not forwarded", rec.Code, forwarded.Load())
		}
		if _, ok := store.volumes["first"]; !ok {
			t.Fatal("first volume was removed")
		}
		if got := store.volumes["second"][implicitTestLabelKey]; got != "other" {
			t.Fatalf("the other owner's volume = %v, want it untouched", store.volumes["second"])
		}
	})
}

// Podman's native create answers an existing name with an error. The volume is
// read again and accepted only when it is this owner's.
func TestImplicitVolumesCreateErrorReinspects(t *testing.T) {
	t.Parallel()
	body := `{"volumes":[{"Name":"cache","Dest":"/cache"}]}`
	tests := []struct {
		name       string
		leaves     map[string]string
		wantStatus int
	}{
		{"owned volume is accepted", map[string]string{implicitTestLabelKey: "job-123"}, http.StatusNoContent},
		{"foreign volume is refused", map[string]string{implicitTestLabelKey: "other"}, http.StatusForbidden},
		{"unlabeled volume is refused", map[string]string{}, http.StatusForbidden},
		{"no volume at all fails closed", nil, http.StatusBadGateway},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := newVolumeStore(nil)
			store.failOn = "cache"
			store.failLeaves = tt.leaves
			var forwarded atomic.Int32
			rec := post(implicitHandler(t, store, ImplicitVolumesCreate, &forwarded), "/libpod/containers/create", body)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tt.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestImplicitVolumesPassesVersionPrefix(t *testing.T) {
	t.Parallel()
	tests := []struct {
		path, body, wantPrefix string
		wantLibpod             bool
	}{
		{"/v1.45/containers/create", `{"HostConfig":{"Binds":["cache:/cache"]}}`, "/v1.45", false},
		{"/containers/create", `{"HostConfig":{"Binds":["cache:/cache"]}}`, "", false},
		{"/v5.0.0/libpod/containers/create", `{"volumes":[{"Name":"cache","Dest":"/cache"}]}`, "/v5.0.0", true},
		{"/libpod/containers/create", `{"volumes":[{"Name":"cache","Dest":"/cache"}]}`, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			store := newVolumeStore(nil)
			var forwarded atomic.Int32
			rec := post(implicitHandler(t, store, ImplicitVolumesCreate, &forwarded), tt.path, tt.body)
			if rec.Code != http.StatusNoContent || len(store.created) != 1 {
				t.Fatalf("status %d, created %v", rec.Code, store.created)
			}
			if got := store.created[0]; got.prefix != tt.wantPrefix || got.libpod != tt.wantLibpod {
				t.Fatalf("create = %+v, want prefix %q libpod %v", got, tt.wantPrefix, tt.wantLibpod)
			}
		})
	}
}

func TestImplicitVolumesNocreateAndOptions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		path       string
		body       string
		existing   map[string]map[string]string
		wantStatus int
		wantBody   string
		wantCreate []string
	}{
		{"nocreate bind keeps the 404", "/containers/create", `{"HostConfig":{"Binds":["cache:/cache:nocreate"]}}`, nil, http.StatusNotFound, "could not resolve volume", nil},
		{"nocreate among other modes", "/containers/create", `{"HostConfig":{"Binds":["cache:/cache:ro,nocreate"]}}`, nil, http.StatusNotFound, "could not resolve volume", nil},
		{"other modes are created", "/containers/create", `{"HostConfig":{"Binds":["cache:/cache:ro,nocopy"]}}`, nil, http.StatusNoContent, "", []string{"cache"}},
		{"nocreate on one bind leaves the other plannable", "/containers/create", `{"HostConfig":{"Binds":["a1:/a:nocreate","b1:/b"]}}`, nil, http.StatusNotFound, "could not resolve volume", nil},
		{"libpod volume options refused when it must be created", "/libpod/containers/create", `{"volumes":[{"Name":"cache","Dest":"/cache","Options":["type=tmpfs"]}]}`, nil, http.StatusForbidden, "driver or driver options", nil},
		{"libpod volume options ignored for an existing volume", "/libpod/containers/create", `{"volumes":[{"Name":"cache","Dest":"/cache","Options":["ro"]}]}`, map[string]map[string]string{"cache": {implicitTestLabelKey: "job-123"}}, http.StatusNoContent, "", nil},
		{"libpod empty options are plain", "/libpod/containers/create", `{"volumes":[{"Name":"cache","Dest":"/cache","Options":[]}]}`, nil, http.StatusNoContent, "", []string{"cache"}},
		{"libpod non-list options are refused", "/libpod/containers/create", `{"volumes":[{"Name":"cache","Dest":"/cache","Options":"ro"}]}`, nil, http.StatusForbidden, "driver or driver options", nil},
		{"padded bind name is not trimmed into a volume", "/containers/create", `{"HostConfig":{"Binds":[" cache:/cache"]}}`, nil, http.StatusNotFound, "could not resolve volume", nil},
		{"padded mount name is not trimmed into a volume", "/containers/create", `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"cache ","Target":"/cache"}]}}`, nil, http.StatusNotFound, "could not resolve volume", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := newVolumeStore(tt.existing)
			var forwarded atomic.Int32
			rec := post(implicitHandler(t, store, ImplicitVolumesCreate, &forwarded), tt.path, tt.body)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if tt.wantBody != "" && !strings.Contains(rec.Body.String(), tt.wantBody) {
				t.Fatalf("body = %q, want %q", rec.Body.String(), tt.wantBody)
			}
			if got := store.createdNames(); !slices.Equal(got, tt.wantCreate) {
				t.Fatalf("created = %v, want %v", got, tt.wantCreate)
			}
		})
	}
}

// With the setting off, or for an all-owners scope, nothing is collected.
func TestImplicitVolumesCollectionIsSkipped(t *testing.T) {
	t.Parallel()
	body := `{"HostConfig":{"Binds":["cache:/cache"]}}`
	libpodBody := `{"volumes":[{"Name":"cache","Dest":"/cache"}]}`
	for name, opts := range map[string]Options{
		"deny":       {Owner: "o", LabelKey: implicitTestLabelKey, createVolume: newVolumeStore(nil).create},
		"all owners": {Owner: "o", LabelKey: implicitTestLabelKey, ImplicitVolumes: ImplicitVolumesCreate, AllOwners: true, createVolume: newVolumeStore(nil).create},
		"no create":  {Owner: "o", LabelKey: implicitTestLabelKey, ImplicitVolumes: ImplicitVolumesCreate},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			refs, err := mutateOwnershipRequest(httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body)), "/containers/create", opts)
			if err != nil || refs.implicitVolumes != nil {
				t.Fatalf("compat: err %v, candidates %v; want none", err, refs.implicitVolumes)
			}
			refs, err = mutateOwnershipRequest(httptest.NewRequest(http.MethodPost, "/libpod/containers/create", strings.NewReader(libpodBody)), "/libpod/containers/create", opts)
			if err != nil || refs.libpodCreate.implicitVolumes != nil {
				t.Fatalf("libpod: err %v; want no candidates", err)
			}
		})
	}
}

func TestImplicitVolumeCandidatesDedupAndCap(t *testing.T) {
	t.Parallel()
	c := &implicitVolumeCandidates{}
	for range 10000 {
		c.add("same", nil, "")
	}
	if len(c.names) != 1 {
		t.Fatalf("names = %v, want one", c.names)
	}
	c = &implicitVolumeCandidates{}
	for i := range embeddedReferencesMax * 3 {
		c.add(strings.Repeat("v", 1)+string(rune('a'+i%26))+strings.Repeat("x", i), nil, "")
	}
	if len(c.names) != embeddedReferencesMax {
		t.Fatalf("collected %d names, want the cap %d", len(c.names), embeddedReferencesMax)
	}
}

// Names that differ only in case share one lock.
func TestImplicitVolumesLockKeysFoldCase(t *testing.T) {
	t.Parallel()
	refs := &ownershipRequestReferences{}
	refs.addLockName(dockerresource.KindVolume, "Cache")
	refs.addLockName(dockerresource.KindVolume, "cache")
	keys := lockKeysFor(refs)
	if len(keys) != 2 || keys[0] != keys[1] || keys[0].name != "cache" {
		t.Fatalf("keys = %v, want both folded to cache", keys)
	}

	locks := NewKeyedLocks(20*time.Millisecond, 0)
	release, err := locks.Acquire(t.Context(), []lockKey{{kind: dockerresource.KindVolume, name: normalizeLockName(dockerresource.KindVolume, "Cache")}})
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, err := locks.Acquire(t.Context(), []lockKey{{kind: dockerresource.KindVolume, name: normalizeLockName(dockerresource.KindVolume, "cache")}}); err == nil {
		t.Fatal("cache and Cache took separate locks")
	}
}

// A delete or prune takes the volume lock in the terminal handler, with no
// ownership middleware in front of it at all (an unscoped request), and it
// waits while a holder has the volume's lock or the volume write key.
func TestVolumeDeleteAndPruneTakeLocksInTheExecutor(t *testing.T) {
	t.Parallel()
	vol := func(n string) lockKey { return lockKey{kind: dockerresource.KindVolume, name: n} }
	tests := []struct {
		name, method, path string
		hold               lockKey
		blocks             bool
	}{
		{"compat delete", http.MethodDelete, "/volumes/Cache", vol("cache"), true},
		{"versioned compat delete", http.MethodDelete, "/v1.45/volumes/cache", vol("cache"), true},
		{"libpod delete", http.MethodDelete, "/libpod/volumes/cache", vol("cache"), true},
		{"versioned libpod delete", http.MethodDelete, "/v5.0.0/libpod/volumes/cache", vol("cache"), true},
		{"compat prune", http.MethodPost, "/volumes/prune", vol(volumeWriteSentinel), true},
		{"libpod prune", http.MethodPost, "/libpod/volumes/prune", vol(volumeWriteSentinel), true},
		{"delete of another name", http.MethodDelete, "/volumes/other", vol("cache"), false},
		{"read", http.MethodGet, "/volumes/cache", vol("cache"), false},
		{"create is not locked here", http.MethodPost, "/volumes/create", vol("cache"), false},
		{"network prune", http.MethodPost, "/networks/prune", vol(volumeWriteSentinel), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			locks := NewKeyedLocks(0, 0)
			var forwarded atomic.Int32
			handler := NewVolumeCreateExecutor(locks).Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				forwarded.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			held, err := locks.Acquire(t.Context(), []lockKey{tt.hold})
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(tt.method, tt.path, nil))
			}()
			if tt.blocks {
				// The held key has one user (the holder); a second means the
				// request is parked on it.
				waitForLockUsers(t, locks, tt.hold, 2)
			} else {
				<-done
			}
			if blocked := forwarded.Load() == 0; blocked != tt.blocks {
				t.Fatalf("forwarded while held = %v, want blocked = %v", !blocked, tt.blocks)
			}
			held()
			<-done
			if forwarded.Load() != 1 {
				t.Fatalf("forwarded = %d after release, want 1", forwarded.Load())
			}
		})
	}
}

// Requests that name the volume write key and names take them in one fixed
// order, so crossed requests can't deadlock.
func TestVolumeLocksAcquireInFixedOrder(t *testing.T) {
	t.Parallel()
	locks := NewKeyedLocks(0, 0)
	vol := func(n string) lockKey { return lockKey{kind: dockerresource.KindVolume, name: n} }
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				keys := []lockKey{vol("a"), vol(volumeWriteSentinel), vol("b")}
				if i%2 == 0 {
					keys = []lockKey{vol("b"), vol("a"), vol(volumeWriteSentinel)}
				}
				release, err := locks.Acquire(context.Background(), keys)
				if err != nil {
					t.Errorf("Acquire: %v", err)
					return
				}
				release()
			}
		}()
	}
	wg.Wait()
	if volumeWriteSentinel >= "0" || volumeWriteSentinel >= "a" {
		t.Fatalf("the volume write key %q has to sort before every volume name", volumeWriteSentinel)
	}
}

func TestVolumePruneWaitsForImplicitCreate(t *testing.T) {
	t.Parallel()
	store := newVolumeStore(nil)
	store.delay = 100 * time.Millisecond
	locks := NewKeyedLocks(0, 0)
	var forwarded atomic.Int32
	var order []string
	var mu sync.Mutex
	record := func(s string) { mu.Lock(); order = append(order, s); mu.Unlock() }
	createStarted := make(chan struct{})
	executor := NewVolumeCreateExecutor(locks)
	opts := Options{
		Owner: "job-123", LabelKey: implicitTestLabelKey, AllowUnownedImages: true,
		ImplicitVolumes: ImplicitVolumesCreate, VolumeExecutor: executor,
		createVolume: func(ctx context.Context, libpod bool, prefix, name string, labels map[string]string) (map[string]string, error) {
			record("create")
			close(createStarted)
			out, err := store.create(ctx, libpod, prefix, name, labels)
			record("created")
			return out, err
		},
		Locks: locks,
	}
	final := executor.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		if r.URL.Path == "/volumes/prune" {
			record("prune")
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	handler := middlewareWithDeps(testLogger(), opts, store.inspect, fakeInspector{}.inspectExec)(final)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		post(handler, "/containers/create", `{"HostConfig":{"Binds":["cache:/cache"]}}`)
	}()
	<-createStarted
	post(handler, "/volumes/prune", ``)
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(order, []string{"create", "created", "prune"}) {
		t.Fatalf("order = %v, want the prune after the create finished", order)
	}
}

// A doubled wrapper runs the plan once.
func TestVolumeExecutorRunsPlanOnce(t *testing.T) {
	t.Parallel()
	store := newVolumeStore(nil)
	locks := NewKeyedLocks(0, 0)
	executor := NewVolumeCreateExecutor(locks)
	var forwarded atomic.Int32
	final := executor.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forwarded.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	opts := Options{
		Owner: "job-123", LabelKey: implicitTestLabelKey, AllowUnownedImages: true,
		ImplicitVolumes: ImplicitVolumesCreate, VolumeExecutor: executor, createVolume: store.create, Locks: locks,
	}
	// Two executors in a row, the second with no delete or prune lock to take.
	doubled := NewVolumeCreateExecutor(nil).Wrap(final)
	rec := post(middlewareWithDeps(testLogger(), opts, store.inspect, fakeInspector{}.inspectExec)(doubled), "/containers/create", `{"HostConfig":{"Binds":["cache:/cache"]}}`)
	if rec.Code != http.StatusNoContent || forwarded.Load() != 1 {
		t.Fatalf("status %d, forwarded %d", rec.Code, forwarded.Load())
	}
	if got := store.createdNames(); !slices.Equal(got, []string{"cache"}) {
		t.Fatalf("created = %v, want one create", got)
	}
}

// An ownership middleware holding an executor the chain never installed
// refuses a request that has volumes to create, instead of forwarding it for
// the daemon to create them unowned.
func TestVolumeExecutorNeverInstalledRefuses(t *testing.T) {
	t.Parallel()
	store := newVolumeStore(nil)
	locks := NewKeyedLocks(0, 0)
	opts := Options{
		Owner: "job-123", LabelKey: implicitTestLabelKey, AllowUnownedImages: true,
		ImplicitVolumes: ImplicitVolumesCreate, VolumeExecutor: NewVolumeCreateExecutor(locks), createVolume: store.create, Locks: locks,
	}
	var forwarded atomic.Int32
	handler := middlewareWithDeps(testLogger(), opts, store.inspect, fakeInspector{}.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forwarded.Add(1)
	}))
	rec := post(handler, "/containers/create", `{"HostConfig":{"Binds":["cache:/cache"]}}`)
	if rec.Code != http.StatusInternalServerError || forwarded.Load() != 0 || len(store.created) != 0 {
		t.Fatalf("status %d, forwarded %d, created %v; want 500 and nothing else", rec.Code, forwarded.Load(), store.created)
	}
	// A request with nothing to create is unaffected.
	if rec := post(handler, "/containers/create", `{}`); rec.Code != http.StatusNoContent && rec.Code != http.StatusOK {
		t.Fatalf("plain create status = %d", rec.Code)
	}
}

func failingPlan(store *volumeStore, libpod bool) *implicitVolumePlan {
	store.createErr = io.ErrUnexpectedEOF
	return &implicitVolumePlan{
		libpod:  libpod,
		create:  []plannedVolume{{name: "cache"}},
		opts:    Options{Owner: "job-123", LabelKey: implicitTestLabelKey, createVolume: store.create},
		inspect: store.inspect,
	}
}

// A plan that failed stays failed. The first run answers the request, and a
// second run, as a doubled wrapper makes, refuses again instead of reporting
// the plan as done, so the request is not forwarded.
func TestPendingVolumePlanRecordsItsOutcome(t *testing.T) {
	t.Parallel()
	t.Run("failed plan refuses again", func(t *testing.T) {
		t.Parallel()
		store := newVolumeStore(nil)
		pending := &pendingVolumeCreates{plan: failingPlan(store, false), logger: testLogger()}
		req := httptest.NewRequest(http.MethodPost, "/containers/create", nil)

		first := httptest.NewRecorder()
		if pending.run(first, req) || first.Code != http.StatusBadGateway {
			t.Fatalf("first run: status %d; want a refusal with 502", first.Code)
		}
		second := httptest.NewRecorder()
		if pending.run(second, req) {
			t.Fatal("second run of a failed plan reported success")
		}
		if got := store.createdNames(); len(got) != 1 {
			t.Fatalf("creates = %v, want the failed attempt only", got)
		}
		if pending.succeeded() {
			t.Fatal("a failed plan reports success")
		}
	})

	t.Run("refused plan refuses again", func(t *testing.T) {
		t.Parallel()
		store := newVolumeStore(nil)
		store.raceLabels = map[string]string{implicitTestLabelKey: "other"}
		plan := &implicitVolumePlan{
			create:  []plannedVolume{{name: "cache"}},
			opts:    Options{Owner: "job-123", LabelKey: implicitTestLabelKey, createVolume: store.create},
			inspect: store.inspect,
		}
		pending := &pendingVolumeCreates{plan: plan, logger: testLogger()}
		req := httptest.NewRequest(http.MethodPost, "/containers/create", nil)
		first := pending.run(httptest.NewRecorder(), req)
		second := pending.run(httptest.NewRecorder(), req)
		if first || second {
			t.Fatalf("a refused plan went through: first %v, second %v", first, second)
		}
	})

	t.Run("succeeded plan stays succeeded and creates once", func(t *testing.T) {
		t.Parallel()
		store := newVolumeStore(nil)
		plan := &implicitVolumePlan{
			create:  []plannedVolume{{name: "cache"}},
			opts:    Options{Owner: "job-123", LabelKey: implicitTestLabelKey, createVolume: store.create},
			inspect: store.inspect,
		}
		pending := &pendingVolumeCreates{plan: plan, logger: testLogger()}
		req := httptest.NewRequest(http.MethodPost, "/containers/create", nil)
		first := pending.run(httptest.NewRecorder(), req)
		second := pending.run(httptest.NewRecorder(), req)
		if !first || !second || !pending.succeeded() {
			t.Fatalf("a succeeded plan stopped reporting success: first %v, second %v", first, second)
		}
		if got := store.createdNames(); len(got) != 1 {
			t.Fatalf("creates = %v, want one", got)
		}
	})
}

// With a failed plan, a doubled wrapper forwards nothing: the first executor
// answers, and the proxy-side guard refuses the plan too.
func TestFailedVolumePlanIsNeverForwarded(t *testing.T) {
	t.Parallel()
	store := newVolumeStore(nil)
	store.createErr = io.ErrUnexpectedEOF
	locks := NewKeyedLocks(0, 0)
	executor := NewVolumeCreateExecutor(locks)
	var forwarded atomic.Int32
	terminal := RequireVolumePlansExecuted(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forwarded.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	doubled := NewVolumeCreateExecutor(locks).Wrap(executor.Wrap(terminal))
	opts := Options{
		Owner: "job-123", LabelKey: implicitTestLabelKey, AllowUnownedImages: true,
		ImplicitVolumes: ImplicitVolumesCreate, VolumeExecutor: executor, createVolume: store.create, Locks: nil,
	}
	rec := post(middlewareWithDeps(testLogger(), opts, store.inspect, fakeInspector{}.inspectExec)(doubled), "/containers/create", `{"HostConfig":{"Binds":["cache:/cache"]}}`)
	if rec.Code != http.StatusBadGateway || forwarded.Load() != 0 {
		t.Fatalf("status %d, forwarded %d; want 502, not forwarded", rec.Code, forwarded.Load())
	}
}

// The guard sits at the point every forwarded request passes through. A chain
// that calls Wrap but leaves the wrapped handler out of the live chain loses
// the executor, and the guard still refuses the request with a 500 before the
// upstream sees it.
func TestUpstreamGuardRefusesWhenTheExecutorIsOutOfTheChain(t *testing.T) {
	t.Parallel()
	store := newVolumeStore(nil)
	locks := NewKeyedLocks(0, 0)
	executor := NewVolumeCreateExecutor(locks)
	var upstreamCalls atomic.Int32
	terminal := RequireVolumePlansExecuted(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	_ = executor.Wrap(terminal) // installed, but the live chain below doesn't use it
	opts := Options{
		Owner: "job-123", LabelKey: implicitTestLabelKey, AllowUnownedImages: true,
		ImplicitVolumes: ImplicitVolumesCreate, VolumeExecutor: executor, createVolume: store.create, Locks: locks,
	}
	rec := post(middlewareWithDeps(testLogger(), opts, store.inspect, fakeInspector{}.inspectExec)(terminal), "/containers/create", `{"HostConfig":{"Binds":["cache:/cache"]}}`)
	if rec.Code != http.StatusInternalServerError || upstreamCalls.Load() != 0 || len(store.created) != 0 {
		t.Fatalf("status %d, upstream calls %d, creates %v; want 500, none, none", rec.Code, upstreamCalls.Load(), store.created)
	}
	// A request with no plan passes the guard.
	if rec := post(middlewareWithDeps(testLogger(), opts, store.inspect, fakeInspector{}.inspectExec)(terminal), "/containers/create", `{}`); rec.Code != http.StatusNoContent {
		t.Fatalf("plain create status = %d, want the guard to pass it", rec.Code)
	}
}

// A guard that returns early, or panics, never reaches the executor: nothing is
// created and nothing is forwarded.
func TestImplicitVolumesGuardEarlyReturnOrPanicCreatesNothing(t *testing.T) {
	t.Parallel()
	body := `{"HostConfig":{"Binds":["cache:/cache"]}}`
	t.Run("early return", func(t *testing.T) {
		t.Parallel()
		store := newVolumeStore(nil)
		var forwarded atomic.Int32
		guard := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
		}
		post(deferredHandler(store, NewKeyedLocks(0, 0), guard, &forwarded), "/containers/create", body)
		if forwarded.Load() != 0 || len(store.created) != 0 {
			t.Fatalf("forwarded %d, created %v", forwarded.Load(), store.created)
		}
	})
	t.Run("panic", func(t *testing.T) {
		t.Parallel()
		store := newVolumeStore(nil)
		var forwarded atomic.Int32
		guard := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("guard blew up") })
		}
		func() {
			defer func() { _ = recover() }()
			post(deferredHandler(store, NewKeyedLocks(0, 0), guard, &forwarded), "/containers/create", body)
		}()
		if forwarded.Load() != 0 || len(store.created) != 0 {
			t.Fatalf("forwarded %d, created %v", forwarded.Load(), store.created)
		}
	})
}

// nocreate marks only names that are candidates, so the set stays within the
// same cap.
func TestImplicitVolumeNoCreateIsBoundedByTheCap(t *testing.T) {
	t.Parallel()
	c := &implicitVolumeCandidates{}
	for i := range embeddedReferencesMax {
		c.add("v"+strings.Repeat("x", i+1), nil, "")
	}
	c.markNoCreate("overflow-name")
	if len(c.noCreate) != 0 {
		t.Fatalf("noCreate = %v, want a non-candidate left unmarked", c.noCreate)
	}
	var binds []string
	for i := range embeddedReferencesMax * 2 {
		binds = append(binds, `"n`+strings.Repeat("y", i+1)+`:/d:nocreate"`)
	}
	body := `{"HostConfig":{"Binds":[` + strings.Join(binds, ",") + `]}}`
	var decoded map[string]any
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		t.Fatal(err)
	}
	cands := collectCompatImplicitVolumes(decoded)
	if len(cands.names) != embeddedReferencesMax || len(cands.noCreate) > embeddedReferencesMax {
		t.Fatalf("names %d, noCreate %d; want both within %d", len(cands.names), len(cands.noCreate), embeddedReferencesMax)
	}
}

// A create that fills the reference cap with volume names can still be locked:
// the per-request lock limit makes room for those names and the volume write
// key, so it isn't refused with a 503 a retry can't clear. Other requests keep
// the bound.
func TestImplicitVolumesLockLimitCoversTheReferenceCap(t *testing.T) {
	t.Parallel()
	owned := map[string]string{implicitTestLabelKey: "job-123"}
	existing := map[string]map[string]string{}
	binds := make([]string, 0, embeddedReferencesMax)
	for i := range embeddedReferencesMax {
		name := "vol" + strings.Repeat("x", i+1)
		existing[name] = owned
		binds = append(binds, `"`+name+`:/d`+strings.Repeat("y", 1)+`"`)
	}
	store := newVolumeStore(existing)
	var forwarded atomic.Int32
	body := `{"HostConfig":{"Binds":[` + strings.Join(binds, ",") + `]}}`
	rec := post(implicitHandler(t, store, ImplicitVolumesCreate, &forwarded), "/containers/create?name=job", body)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d (not a lock capacity 503): %.200s", rec.Code, http.StatusNoContent, rec.Body.String())
	}
}

// waitForLockUsers returns once key has at least n users (the holder plus
// waiters), so a test knows a goroutine is parked on the lock without
// guessing how long scheduling takes.
func waitForLockUsers(t *testing.T, locks *KeyedLocks, key lockKey, n int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		locks.mu.Lock()
		entry := locks.entries[key]
		users := 0
		if entry != nil {
			users = entry.users
		}
		locks.mu.Unlock()
		if users >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("lock %v never reached %d users (has %d)", key, n, users)
		}
		runtime.Gosched()
	}
}
