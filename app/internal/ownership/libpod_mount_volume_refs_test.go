package ownership

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

// These run the ownership middleware alone, with no create filter in front of
// it. The filter denies a type "volume" mount today, so a body that gets
// through here would be forwarded by ownership if the volume check were
// missing: the ownership layer has to refuse it on its own.

func libpodMountBody(source string) string {
	return `{"mounts":[{"type":"volume","source":"` + source + `","destination":"/data"}]}`
}

func TestMiddlewareChecksLibpodVolumeMountOwner(t *testing.T) {
	t.Parallel()
	existing := map[string]map[string]string{
		"mine":     {implicitTestLabelKey: "job-123"},
		"theirs":   {implicitTestLabelKey: "someone-else"},
		"unlabele": {},
	}
	tests := []struct {
		name       string
		path       string
		source     string
		wantStatus int
	}{
		{"foreign volume is refused", "/libpod/containers/create", "theirs", http.StatusForbidden},
		{"unlabeled volume is refused", "/libpod/containers/create", "unlabele", http.StatusForbidden},
		{"owned volume is allowed", "/libpod/containers/create", "mine", http.StatusNoContent},
		{"missing volume is refused", "/libpod/containers/create", "absent", http.StatusNotFound},
		{"pod create foreign volume is refused", "/libpod/pods/create", "theirs", http.StatusForbidden},
		{"pod create owned volume is allowed", "/libpod/pods/create", "mine", http.StatusNoContent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := newVolumeStore(existing)
			var forwarded atomic.Int32
			opts := Options{Owner: "job-123", LabelKey: implicitTestLabelKey, UpstreamFlavor: upstreamflavor.Podman}
			h := middlewareWithDeps(testLogger(), opts, store.inspect, fakeInspector{}.inspectExec)(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					forwarded.Add(1)
					w.WriteHeader(http.StatusNoContent)
				}))
			rec := post(h, tt.path, libpodMountBody(tt.source))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status %d, want %d; body %s", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if (forwarded.Load() == 1) != (tt.wantStatus == http.StatusNoContent) {
				t.Fatalf("forwarded %d with status %d", forwarded.Load(), rec.Code)
			}
			if len(store.inspects) == 0 || store.inspects[0] != tt.source {
				t.Fatalf("inspects = %v, want a lookup of %q", store.inspects, tt.source)
			}
			if got := store.createdNames(); len(got) != 0 {
				t.Fatalf("created = %v, want nothing", got)
			}
		})
	}
}

func TestMiddlewareLibpodVolumeMountImplicitCreate(t *testing.T) {
	t.Parallel()
	t.Run("allowed name is created for the caller", func(t *testing.T) {
		t.Parallel()
		store := newVolumeStore(nil)
		var forwarded atomic.Int32
		h := implicitNamesHandler(t, store, []string{"runner-*"}, upstreamflavor.Podman, &forwarded)
		rec := post(h, "/libpod/containers/create", libpodMountBody("runner-cache"))
		if rec.Code != http.StatusNoContent || forwarded.Load() != 1 {
			t.Fatalf("status %d forwarded %d, want 204 forwarded; body %s", rec.Code, forwarded.Load(), rec.Body.String())
		}
		if got := store.createdNames(); len(got) != 1 || got[0] != "runner-cache" || !store.created[0].libpod {
			t.Fatalf("created = %v, want [runner-cache] through the libpod route", got)
		}
		if got := store.volumes["runner-cache"][implicitTestLabelKey]; got != "job-123" {
			t.Fatalf("owner label = %q, want job-123", got)
		}
	})
	t.Run("name outside the allowlist is refused and not created", func(t *testing.T) {
		t.Parallel()
		store := newVolumeStore(nil)
		var forwarded atomic.Int32
		h := implicitNamesHandler(t, store, []string{"runner-*"}, upstreamflavor.Podman, &forwarded)
		rec := post(h, "/libpod/containers/create", libpodMountBody("postgres-data"))
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "could not resolve volume") {
			t.Fatalf("status %d body %s, want the missing-volume 404", rec.Code, rec.Body.String())
		}
		if forwarded.Load() != 0 || len(store.createdNames()) != 0 {
			t.Fatalf("forwarded %d created %v, want neither", forwarded.Load(), store.createdNames())
		}
	})
}

// overlay_volumes sources are the overlay's lowerdir, a host path that Podman
// 5.8.1 hands to overlay.MountWithOptions and never to a volume lookup, and
// the other mount types name host paths too. None of them creates or reads a
// volume, so owner isolation has nothing to check and must not invent a
// lookup or an implicit create for them.
func TestMiddlewareLibpodOverlayVolumesNameNoVolume(t *testing.T) {
	t.Parallel()
	bodies := map[string]string{
		"overlay_volumes":  `{"overlay_volumes":[{"destination":"/data","source":"runner-cache"}]}`,
		"bind mount":       `{"mounts":[{"type":"bind","source":"runner-cache","destination":"/data"}]}`,
		"empty volume src": `{"mounts":[{"type":"volume","source":"","destination":"/data"}]}`,
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			store := newVolumeStore(nil)
			var forwarded atomic.Int32
			h := implicitNamesHandler(t, store, []string{"*"}, upstreamflavor.Podman, &forwarded)
			rec := post(h, "/libpod/containers/create", body)
			if rec.Code != http.StatusNoContent || forwarded.Load() != 1 {
				t.Fatalf("status %d forwarded %d, want 204 forwarded; body %s", rec.Code, forwarded.Load(), rec.Body.String())
			}
			if len(store.inspects) != 0 || len(store.createdNames()) != 0 {
				t.Fatalf("inspects %v created %v, want no volume lookup or create", store.inspects, store.createdNames())
			}
		})
	}
}

// Podman decodes a mount with encoding/json, which matches a type value's
// letter case through the runtime and a key in any letter case, so a mount that
// only differs in spelling still names a volume and is held to the owner check.
func TestMiddlewareLibpodVolumeMountSpellingVariants(t *testing.T) {
	t.Parallel()
	existing := map[string]map[string]string{
		"theirs": {implicitTestLabelKey: "someone-else"},
	}
	tests := []struct {
		name string
		path string
		body string
	}{
		{"mixed case type value", "/libpod/containers/create", `{"mounts":[{"type":"VOLUME","source":"theirs","destination":"/data"}]}`},
		{"mixed case type value on a pod", "/libpod/pods/create", `{"mounts":[{"type":"Volume","source":"theirs","destination":"/data"}]}`},
		{"capitalized keys", "/libpod/containers/create", `{"mounts":[{"Type":"volume","Source":"theirs","Destination":"/data"}]}`},
		{"capitalized keys and mixed case value", "/libpod/containers/create", `{"mounts":[{"Type":"VOLUME","Source":"theirs","Destination":"/data"}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := newVolumeStore(existing)
			var forwarded atomic.Int32
			opts := Options{Owner: "job-123", LabelKey: implicitTestLabelKey, UpstreamFlavor: upstreamflavor.Podman}
			h := middlewareWithDeps(testLogger(), opts, store.inspect, fakeInspector{}.inspectExec)(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					forwarded.Add(1)
					w.WriteHeader(http.StatusNoContent)
				}))
			rec := post(h, tt.path, tt.body)
			if rec.Code != http.StatusForbidden || forwarded.Load() != 0 {
				t.Fatalf("status %d forwarded %d, want 403 not forwarded; body %s", rec.Code, forwarded.Load(), rec.Body.String())
			}
			if len(store.inspects) == 0 || store.inspects[0] != "theirs" {
				t.Fatalf("inspects = %v, want a lookup of %q", store.inspects, "theirs")
			}
		})
	}
}

// A pod created with no infra container attaches none of its mounts, so a
// foreign volume named there is forwarded and never looked up. This is the
// documented no_infra behavior in libpodPodCreateReferences.
func TestMiddlewareLibpodNoInfraPodMountIsForwarded(t *testing.T) {
	t.Parallel()
	store := newVolumeStore(map[string]map[string]string{
		"theirs": {implicitTestLabelKey: "someone-else"},
	})
	var forwarded atomic.Int32
	opts := Options{Owner: "job-123", LabelKey: implicitTestLabelKey, UpstreamFlavor: upstreamflavor.Podman}
	h := middlewareWithDeps(testLogger(), opts, store.inspect, fakeInspector{}.inspectExec)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			forwarded.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}))
	rec := post(h, "/libpod/pods/create", `{"no_infra":true,"mounts":[{"type":"volume","source":"theirs","destination":"/data"}]}`)
	if rec.Code != http.StatusNoContent || forwarded.Load() != 1 {
		t.Fatalf("status %d forwarded %d, want 204 forwarded; body %s", rec.Code, forwarded.Load(), rec.Body.String())
	}
	if len(store.inspects) != 0 {
		t.Fatalf("inspects = %v, want no volume lookup", store.inspects)
	}
}
