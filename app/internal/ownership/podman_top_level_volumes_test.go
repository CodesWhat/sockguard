package ownership

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

// Podman reads the keys of the top-level Volumes map as "-v" specs, so a
// "name:/dst" key mounts a named volume that appears in neither Binds nor
// Mounts. Docker takes the keys as anonymous destinations.
func TestPodmanTopLevelVolumeKeysAreNamedVolumeReferences(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		body     string
		flavor   upstreamflavor.Flavor
		want     []embeddedOwnershipReference
		implicit []string
	}{
		{
			name:     "podman named source",
			body:     `{"Volumes":{"theirs:/dst":{}}}`,
			flavor:   upstreamflavor.Podman,
			want:     []embeddedOwnershipReference{{dockerresource.KindVolume, "theirs", "container Volumes"}},
			implicit: []string{"theirs"},
		},
		{
			name:     "podman named source with options and folded key",
			body:     `{"volumes":{"theirs:/dst:ro":{},"theirs:/other":{}}}`,
			flavor:   upstreamflavor.Podman,
			want:     []embeddedOwnershipReference{{dockerresource.KindVolume, "theirs", "container Volumes"}},
			implicit: []string{"theirs"},
		},
		{name: "podman anonymous destination", body: `{"Volumes":{"/data":{}}}`, flavor: upstreamflavor.Podman},
		{name: "podman host path", body: `{"Volumes":{"/host:/dst":{},"./rel:/dst2":{}}}`, flavor: upstreamflavor.Podman},
		{name: "podman empty source", body: `{"Volumes":{":/dst":{}}}`, flavor: upstreamflavor.Podman},
		{name: "docker ignores the keys", body: `{"Volumes":{"theirs:/dst":{}}}`, flavor: upstreamflavor.Docker},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var decoded map[string]any
			if err := json.Unmarshal([]byte(tt.body), &decoded); err != nil {
				t.Fatal(err)
			}
			got, overflow, _ := collectContainerCreateEmbeddedReferencesForFlavor(decoded, tt.flavor)
			if overflow || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("refs = %#v overflow = %v, want %#v", got, overflow, tt.want)
			}

			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body))
			refs, err := mutateContainerCreateOwnershipBodyWith(req, DefaultLabelKey, "job-123", tt.flavor, true)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			if refs.implicitVolumes != nil {
				names = refs.implicitVolumes.names
			}
			if !reflect.DeepEqual(names, tt.implicit) {
				t.Fatalf("implicit candidates = %v, want %v", names, tt.implicit)
			}
		})
	}
}

func TestMiddlewareChecksPodmanTopLevelVolumeKeys(t *testing.T) {
	t.Parallel()
	const body = `{"Image":"mine/app","Volumes":{"%s:/dst":{}}}`
	tests := []struct {
		name      string
		flavor    upstreamflavor.Flavor
		volume    string
		inspect   inspectResult
		wantCode  int
		forwarded bool
	}{
		{"podman foreign volume is denied", upstreamflavor.Podman, "theirs", ownerLabel("someone-else"), http.StatusForbidden, false},
		{"podman own volume passes", upstreamflavor.Podman, "mine", ownerLabel("job-123"), http.StatusOK, true},
		{"docker never reads the keys", upstreamflavor.Docker, "theirs", ownerLabel("someone-else"), http.StatusOK, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			resources := map[string]map[string]inspectResult{
				"images":  {"mine/app": ownerLabel("job-123")},
				"volumes": {tt.volume: tt.inspect},
			}
			code, forwarded, _ := embeddedTestRun(t, Options{UpstreamFlavor: tt.flavor}, resources, http.MethodPost, "/containers/create", fmt.Sprintf(body, tt.volume))
			if code != tt.wantCode || forwarded != tt.forwarded {
				t.Fatalf("status = %d forwarded = %v, want %d / %v", code, forwarded, tt.wantCode, tt.forwarded)
			}
		})
	}
}

// A top-level Volumes key takes the same mode syntax as a Binds entry, so
// nocreate keeps the proxy from creating it, and a non-local VolumeDriver is
// still refused when the body has no Binds or Mounts.
func TestPodmanTopLevelVolumeKeysKeepModeAndDriverRefusal(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		body         string
		wantNames    []string
		wantNoCreate []string
		wantDriver   bool
	}{
		{"nocreate mode", `{"Volumes":{"cache:/cache:nocreate":{}}}`, []string{"cache"}, []string{"cache"}, false},
		{"nocreate among modes", `{"Volumes":{"cache:/cache:ro,nocreate":{}}}`, []string{"cache"}, []string{"cache"}, false},
		{"other modes are plannable", `{"Volumes":{"cache:/cache:ro":{}}}`, []string{"cache"}, nil, false},
		{"nocreate on any key for a name wins", `{"Volumes":{"cache:/a":{},"cache:/b:nocreate":{}}}`, []string{"cache"}, []string{"cache"}, false},
		{"driver refusal survives with only top-level volumes", `{"HostConfig":{"VolumeDriver":"nfs-vol"},"Volumes":{"cache:/dst":{}}}`, []string{"cache"}, nil, true},
		{"local driver is no refusal", `{"HostConfig":{"VolumeDriver":"local"},"Volumes":{"cache:/dst":{}}}`, []string{"cache"}, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body))
			refs, err := mutateContainerCreateOwnershipBodyWith(req, DefaultLabelKey, "job-123", upstreamflavor.Podman, true)
			if err != nil {
				t.Fatal(err)
			}
			c := refs.implicitVolumes
			if c == nil {
				t.Fatal("no implicit candidates")
			}
			if !reflect.DeepEqual(c.names, tt.wantNames) {
				t.Fatalf("names = %v, want %v", c.names, tt.wantNames)
			}
			var noCreate []string
			for name := range c.noCreate {
				noCreate = append(noCreate, name)
			}
			if !reflect.DeepEqual(noCreate, tt.wantNoCreate) {
				t.Fatalf("noCreate = %v, want %v", noCreate, tt.wantNoCreate)
			}
			if c.volumeDriverRefusal != tt.wantDriver {
				t.Fatalf("volumeDriverRefusal = %v, want %v", c.volumeDriverRefusal, tt.wantDriver)
			}
		})
	}
}

// Dedup uses a set, so many keys naming one source stay linear.
func TestPodmanTopLevelVolumeSourcesDedup(t *testing.T) {
	t.Parallel()
	volumes := map[string]any{}
	for i := range 20000 {
		volumes[fmt.Sprintf("same:/d%d", i)] = map[string]any{}
	}
	got := podmanTopLevelVolumeSources(map[string]any{"Volumes": volumes})
	if len(got) != 1 || got[0].name != "same" {
		t.Fatalf("sources = %v, want one named same", got)
	}
}
