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
