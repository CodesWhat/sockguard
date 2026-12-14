package ownership

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

func implicitNamesHandler(t *testing.T, store *volumeStore, names []string, flavor upstreamflavor.Flavor, forwarded *atomic.Int32) http.Handler {
	t.Helper()
	opts := Options{
		Owner:               "job-123",
		LabelKey:            implicitTestLabelKey,
		AllowUnownedImages:  true,
		ImplicitVolumes:     ImplicitVolumesCreate,
		ImplicitVolumeNames: names,
		UpstreamFlavor:      flavor,
		createVolume:        store.create,
		Locks:               NewKeyedLocks(0, 0),
	}
	return middlewareWithDeps(testLogger(), opts, store.inspect, fakeInspector{}.inspectExec)(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			forwarded.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}))
}

// Every path that collects an implicit volume candidate goes through the same
// plan, so each entry path gets the same allowlist: a matching missing name is
// created, a non-matching one gets the missing-volume refusal and nothing is
// created.
func TestImplicitVolumeNamesAllowlistAcrossEntryPaths(t *testing.T) {
	t.Parallel()
	paths := []struct {
		name   string
		path   string
		flavor upstreamflavor.Flavor
		body   func(vol string) string
		libpod bool
	}{
		{"binds", "/containers/create", upstreamflavor.Docker, func(v string) string { return `{"HostConfig":{"Binds":["` + v + `:/data"]}}` }, false},
		{"mounts", "/containers/create", upstreamflavor.Docker, func(v string) string {
			return `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"` + v + `","Target":"/data"}]}}`
		}, false},
		{"podman top-level volumes map", "/containers/create", upstreamflavor.Podman, func(v string) string { return `{"Volumes":{"` + v + `:/data":{}}}` }, false},
		{"libpod container create", "/libpod/containers/create", upstreamflavor.Podman, func(v string) string { return `{"volumes":[{"Name":"` + v + `","Dest":"/data"}]}` }, true},
		{"libpod pod create", "/libpod/pods/create", upstreamflavor.Podman, func(v string) string { return `{"volumes":[{"Name":"` + v + `","Dest":"/data"}]}` }, true},
	}
	for _, p := range paths {
		t.Run(p.name+" matching name is created", func(t *testing.T) {
			t.Parallel()
			store := newVolumeStore(nil)
			var forwarded atomic.Int32
			rec := post(implicitNamesHandler(t, store, []string{"runner-*", "cache"}, p.flavor, &forwarded), p.path, p.body("runner-abc-cache"))
			if rec.Code != http.StatusNoContent || forwarded.Load() != 1 {
				t.Fatalf("status %d forwarded %d, want 204 forwarded; body %s", rec.Code, forwarded.Load(), rec.Body.String())
			}
			if got := store.createdNames(); len(got) != 1 || got[0] != "runner-abc-cache" {
				t.Fatalf("created = %v, want [runner-abc-cache]", got)
			}
			if store.created[0].libpod != p.libpod {
				t.Fatalf("libpod = %v, want %v", store.created[0].libpod, p.libpod)
			}
			if got := store.volumes["runner-abc-cache"][implicitTestLabelKey]; got != "job-123" {
				t.Fatalf("owner label = %q, want job-123", got)
			}
		})
		t.Run(p.name+" non-matching name is refused and not created", func(t *testing.T) {
			t.Parallel()
			store := newVolumeStore(nil)
			var forwarded atomic.Int32
			rec := post(implicitNamesHandler(t, store, []string{"runner-*"}, p.flavor, &forwarded), p.path, p.body("postgres-data"))
			if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "could not resolve volume") {
				t.Fatalf("status %d body %s, want the missing-volume 404", rec.Code, rec.Body.String())
			}
			if forwarded.Load() != 0 {
				t.Fatal("request was forwarded")
			}
			if got := store.createdNames(); len(got) != 0 {
				t.Fatalf("created = %v, want nothing", got)
			}
			if _, ok := store.volumes["postgres-data"]; ok {
				t.Fatal("the daemon holds a volume that should never have been created")
			}
		})
	}
}

// The refusal matches what implicit_volumes: deny answers for the same body.
func TestImplicitVolumeNamesRefusalMatchesDeny(t *testing.T) {
	t.Parallel()
	const body = `{"HostConfig":{"Binds":["postgres-data:/data"]}}`
	var forwarded atomic.Int32
	denied := post(implicitHandler(t, newVolumeStore(nil), "", &forwarded), "/containers/create", body)
	listed := post(implicitNamesHandler(t, newVolumeStore(nil), []string{"runner-*"}, upstreamflavor.Docker, &forwarded), "/containers/create", body)
	if denied.Code != listed.Code || denied.Body.String() != listed.Body.String() {
		t.Fatalf("allowlist refusal = %d %q, deny = %d %q; want identical", listed.Code, listed.Body.String(), denied.Code, denied.Body.String())
	}
}

// A name the allowlist doesn't cover is still checked normally when it exists:
// an owned volume passes, a foreign one is refused, and nothing is created.
func TestImplicitVolumeNamesExistingVolumesUnaffected(t *testing.T) {
	t.Parallel()
	store := newVolumeStore(map[string]map[string]string{
		"mine":   {implicitTestLabelKey: "job-123"},
		"theirs": {implicitTestLabelKey: "someone-else"},
	})
	var forwarded atomic.Int32
	h := implicitNamesHandler(t, store, []string{"runner-*"}, upstreamflavor.Docker, &forwarded)
	if rec := post(h, "/containers/create", `{"HostConfig":{"Binds":["mine:/data"]}}`); rec.Code != http.StatusNoContent {
		t.Fatalf("own existing volume: status %d, want 204; body %s", rec.Code, rec.Body.String())
	}
	if rec := post(h, "/containers/create", `{"HostConfig":{"Binds":["theirs:/data"]}}`); rec.Code != http.StatusForbidden {
		t.Fatalf("foreign existing volume: status %d, want 403; body %s", rec.Code, rec.Body.String())
	}
	if got := store.createdNames(); len(got) != 0 {
		t.Fatalf("created = %v, want nothing", got)
	}
}

// One non-matching name refuses the whole create, and the matching name beside
// it is not created either.
func TestImplicitVolumeNamesMixedRequestCreatesNothing(t *testing.T) {
	t.Parallel()
	store := newVolumeStore(nil)
	var forwarded atomic.Int32
	h := implicitNamesHandler(t, store, []string{"runner-*"}, upstreamflavor.Docker, &forwarded)
	rec := post(h, "/containers/create", `{"HostConfig":{"Binds":["runner-1:/a","postgres-data:/b"]}}`)
	if rec.Code != http.StatusNotFound || forwarded.Load() != 0 {
		t.Fatalf("status %d forwarded %d, want 404 not forwarded", rec.Code, forwarded.Load())
	}
	if got := store.createdNames(); len(got) != 0 {
		t.Fatalf("created = %v, want nothing", got)
	}
}

func TestImplicitVolumeNameGlobSemantics(t *testing.T) {
	t.Parallel()
	tests := []struct {
		patterns []string
		name     string
		want     bool
	}{
		{nil, "anything", true},
		{[]string{}, "anything", true},
		{[]string{"runner-*"}, "runner-abc-cache-1", true},
		{[]string{"runner-*"}, "runner-", true},
		{[]string{"runner-*"}, "xrunner-1", false},
		{[]string{"runner-*"}, "runner", false},
		{[]string{"cache"}, "cache", true},
		{[]string{"cache"}, "cache2", false},
		{[]string{"a.b"}, "axb", false},
		{[]string{"*-cache", "data"}, "job-cache", true},
		{[]string{"*-cache", "data"}, "data", true},
		{[]string{"*-cache", "data"}, "other", false},
	}
	for _, tt := range tests {
		opts := Options{ImplicitVolumeNames: tt.patterns}.normalized()
		if got := opts.implicitVolumeNameAllowed(tt.name); got != tt.want {
			t.Errorf("patterns %v name %q = %v, want %v", tt.patterns, tt.name, got, tt.want)
		}
	}
}
