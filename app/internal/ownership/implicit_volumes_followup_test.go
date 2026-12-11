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

func deferredHandler(store *volumeStore, locks *KeyedLocks, guard func(http.Handler) http.Handler, forwarded *atomic.Int32) http.Handler {
	opts := Options{
		Owner:              "job-123",
		LabelKey:           implicitTestLabelKey,
		AllowUnownedImages: true,
		ImplicitVolumes:    ImplicitVolumesCreate,
		DeferVolumeCreates: true,
		VolumeWriteLocks:   true,
		createVolume:       store.create,
		deleteVolume:       store.remove,
		Locks:              locks,
	}
	final := ExecutePendingVolumeCreates(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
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

func TestImplicitVolumesBatchRollback(t *testing.T) {
	t.Parallel()
	body := `{"HostConfig":{"Binds":["first:/a","second:/b"]}}`

	t.Run("a later create fails and the earlier volume is deleted", func(t *testing.T) {
		t.Parallel()
		store := newVolumeStore(nil)
		store.failOn = "second"
		var forwarded atomic.Int32
		rec := post(implicitHandler(t, store, ImplicitVolumesCreate, &forwarded), "/containers/create", body)
		if rec.Code != http.StatusBadGateway || forwarded.Load() != 0 {
			t.Fatalf("status %d, forwarded %d; want 502, not forwarded", rec.Code, forwarded.Load())
		}
		if !slices.Equal(store.deleted, []string{"first"}) {
			t.Fatalf("deleted = %v, want [first]", store.deleted)
		}
		if _, ok := store.volumes["first"]; ok {
			t.Fatal("first volume survived the rollback")
		}
	})

	t.Run("a later volume that is another owner's is refused and never deleted", func(t *testing.T) {
		t.Parallel()
		store := newVolumeStore(nil)
		store.failOn = "second"
		store.failLeaves = map[string]string{implicitTestLabelKey: "other"}
		var forwarded atomic.Int32
		rec := post(implicitHandler(t, store, ImplicitVolumesCreate, &forwarded), "/containers/create", body)
		if rec.Code != http.StatusForbidden || forwarded.Load() != 0 {
			t.Fatalf("status %d, forwarded %d; want 403, not forwarded", rec.Code, forwarded.Load())
		}
		if !slices.Equal(store.deleted, []string{"first"}) {
			t.Fatalf("deleted = %v, want only the volume this request made", store.deleted)
		}
		if _, ok := store.volumes["second"]; !ok {
			t.Fatal("the other owner's volume was deleted")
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
		wantDelete bool
	}{
		{"owned volume is accepted", map[string]string{implicitTestLabelKey: "job-123"}, http.StatusNoContent, false},
		{"foreign volume is refused", map[string]string{implicitTestLabelKey: "other"}, http.StatusForbidden, false},
		{"unlabeled volume is refused", map[string]string{}, http.StatusForbidden, false},
		{"no volume at all fails closed", nil, http.StatusBadGateway, false},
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
			if len(store.deleted) != 0 {
				t.Fatalf("deleted %v, want none: nothing was freshly created", store.deleted)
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

func TestVolumeWriteLocks(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "o", LabelKey: implicitTestLabelKey, VolumeWriteLocks: true}
	vol := func(n string) lockKey { return lockKey{kind: dockerresource.KindVolume, name: n} }
	tests := []struct {
		method, path string
		want         []lockKey
	}{
		{http.MethodDelete, "/volumes/Cache", []lockKey{vol("cache")}},
		{http.MethodDelete, "/libpod/volumes/cache", []lockKey{vol("cache")}},
		{http.MethodPost, "/volumes/prune", []lockKey{vol("*")}},
		{http.MethodPost, "/libpod/volumes/prune", []lockKey{vol("*")}},
		{http.MethodGet, "/volumes/cache", nil},
		{http.MethodPost, "/volumes/create", nil},
		{http.MethodPost, "/networks/prune", nil},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			t.Parallel()
			got := lockKeysFor((*ownershipRequestReferences)(nil).withVolumeLocks(opts, tt.method, tt.path))
			if !slices.Equal(got, tt.want) {
				t.Fatalf("keys = %v, want %v", got, tt.want)
			}
			if off := lockKeysFor((*ownershipRequestReferences)(nil).withVolumeLocks(Options{}, tt.method, tt.path)); len(off) != 0 {
				t.Fatalf("without VolumeWriteLocks keys = %v, want none", off)
			}
		})
	}
}

// A delete or prune waits while a request that may create the volume holds
// its lock, so it can't remove the volume before the container create is
// forwarded.
func TestVolumeDeleteWaitsForImplicitCreate(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ name, path string }{
		{"compat delete", "/volumes/cache"},
		{"libpod delete", "/libpod/volumes/cache"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			owned := map[string]string{implicitTestLabelKey: "job-123"}
			store := newVolumeStore(map[string]map[string]string{"cache": owned})
			locks := NewKeyedLocks(0, 0)
			var forwarded atomic.Int32
			handler := deferredHandler(store, locks, nil, &forwarded)

			held, err := locks.Acquire(t.Context(), []lockKey{{kind: dockerresource.KindVolume, name: "cache"}})
			if err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, tt.path, nil))
			}()
			time.Sleep(50 * time.Millisecond)
			if forwarded.Load() != 0 {
				t.Fatal("delete was forwarded while the volume's lock was held")
			}
			held()
			wg.Wait()
			if forwarded.Load() != 1 {
				t.Fatalf("forwarded = %d, want the delete after release", forwarded.Load())
			}
		})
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
	opts := Options{
		Owner: "job-123", LabelKey: implicitTestLabelKey, AllowUnownedImages: true,
		ImplicitVolumes: ImplicitVolumesCreate, VolumeWriteLocks: true, DeferVolumeCreates: true,
		createVolume: func(ctx context.Context, libpod bool, prefix, name string, labels map[string]string) (map[string]string, error) {
			record("create")
			out, err := store.create(ctx, libpod, prefix, name, labels)
			record("created")
			return out, err
		},
		Locks: locks,
	}
	final := ExecutePendingVolumeCreates(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	time.Sleep(30 * time.Millisecond)
	post(handler, "/volumes/prune", ``)
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(order, []string{"create", "created", "prune"}) {
		t.Fatalf("order = %v, want the prune after the create finished", order)
	}
}
