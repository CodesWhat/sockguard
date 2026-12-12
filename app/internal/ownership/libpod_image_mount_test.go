package ownership

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

func TestLibpodCreateReferencesReadImageMounts(t *testing.T) {
	t.Parallel()
	for _, create := range []struct {
		name   string
		read   func(map[string]any) *libpodCreateReferences
		source string
	}{
		{name: "container create", read: libpodContainerCreateReferences, source: "container create mounts"},
		{name: "pod create", read: libpodPodCreateReferences, source: "pod create mounts"},
	} {
		t.Run(create.name, func(t *testing.T) {
			t.Parallel()
			refs := create.read(decodeLibpodCreateBody(t, `{"mounts":[
				{"type":"bind","source":"/srv/data","destination":"/data"},
				{"type":"image","source":"`+testImageID+`","destination":"/x"},
				{"TYPE":"IMAGE","SOURCE":"`+testImageID+`","destination":"/y"},
				{"type":"image","source":"`+testOtherImageID+`","destination":"/z"},
				{"type":"tmpfs","destination":"/tmp"},
				null
			]}`))
			want := []string{
				"images " + testImageID + " <- " + create.source,
				"images " + testOtherImageID + " <- " + create.source,
			}
			if refs == nil || refs.denyReason != "" || !slices.Equal(libpodCreateRefStrings(refs), want) {
				t.Fatalf("references = %+v (%v), want %v", refs, libpodCreateRefStrings(refs), want)
			}
			if !refs.imageVolumeIDs[testImageID] || !refs.imageVolumeIDs[testOtherImageID] {
				t.Fatalf("imageVolumeIDs = %v, want both IDs pinned", refs.imageVolumeIDs)
			}
		})
	}
}

func TestLibpodCreateReferencesLeaveOtherMountTypesAlone(t *testing.T) {
	t.Parallel()
	refs := libpodContainerCreateReferences(decodeLibpodCreateBody(t, `{"mounts":[{"type":"bind","source":"theirs/app","destination":"/a"},{"type":"tmpfs","destination":"/b"},{"destination":"/c"}]}`))
	if refs != nil {
		t.Fatalf("references = %+v, want none", refs)
	}
}

func TestLibpodCreateReferencesRefuseAnImageMountNotNamedByFullID(t *testing.T) {
	t.Parallel()
	sources := map[string]string{
		"a name":        `"tools"`,
		"a name:tag":    `"registry.example/team/tools:1.2"`,
		"a short ID":    `"111111111111"`,
		"an empty one":  `""`,
		"a null one":    `null`,
		"a padded ID":   `" ` + testImageID + `"`,
		"a name@digest": `"tools@sha256:` + testImageID + `"`,
	}
	for _, create := range []struct {
		name string
		read func(map[string]any) *libpodCreateReferences
	}{
		{name: "container create", read: libpodContainerCreateReferences},
		{name: "pod create", read: libpodPodCreateReferences},
	} {
		want := fmt.Sprintf(libpodCreateDenyImageVolumeName, create.name)
		for name, source := range sources {
			t.Run(create.name+"/"+name, func(t *testing.T) {
				t.Parallel()
				refs := create.read(decodeLibpodCreateBody(t, `{"mounts":[{"type":"image","source":`+source+`,"destination":"/x"}]}`))
				if refs == nil || refs.denyReason != want {
					t.Fatalf("references = %+v, want denyReason %q", refs, want)
				}
			})
		}
	}
}

func TestLibpodCreateReferencesRefuseUnreadableMounts(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"mounts not a list":  `{"mounts":"image"}`,
		"a mount not object": `{"mounts":["image"]}`,
		"type not a string":  `{"mounts":[{"type":7,"source":"x"}]}`,
		"source not string":  `{"mounts":[{"type":"image","source":7}]}`,
		"mounts spelled two": `{"mounts":[],"Mounts":[]}`,
		"type spelled two":   `{"mounts":[{"type":"image","Type":"bind"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			refs := libpodContainerCreateReferences(decodeLibpodCreateBody(t, body))
			want := fmt.Sprintf(libpodCreateDenyUnreadable, "container create", "mounts")
			if refs == nil || refs.denyReason != want {
				t.Fatalf("references = %+v, want denyReason %q", refs, want)
			}
		})
	}
}

func TestMiddlewareChecksLibpodImageMounts(t *testing.T) {
	t.Parallel()
	const label = "com.sockguard.owner"
	foreign := inspectResult{labels: map[string]string{label: "job-999"}, found: true}
	own := inspectResult{labels: map[string]string{label: "job-123"}, found: true}
	unowned := inspectResult{labels: map[string]string{}, found: true}
	tests := []struct {
		name         string
		path         string
		body         string
		image        *inspectResult
		allowUnowned bool
		wantStatus   int
	}{
		{name: "foreign owner", path: "/libpod/containers/create", image: &foreign, wantStatus: http.StatusForbidden},
		{name: "same owner", path: "/libpod/containers/create", image: &own, wantStatus: http.StatusAccepted},
		{name: "unowned denied by default", path: "/libpod/containers/create", image: &unowned, wantStatus: http.StatusForbidden},
		{name: "unowned follows allow_unowned_images", path: "/libpod/containers/create", image: &unowned, allowUnowned: true, wantStatus: http.StatusAccepted},
		{name: "unresolved", path: "/libpod/containers/create", wantStatus: http.StatusNotFound},
		{name: "lookup failure", path: "/libpod/containers/create", image: &inspectResult{err: errors.New("upstream returned 500")}, wantStatus: http.StatusBadGateway},
		{name: "name is refused without a lookup", path: "/libpod/containers/create", body: `{"mounts":[{"type":"image","source":"theirs/app:latest","destination":"/x"}]}`, wantStatus: http.StatusForbidden},
		{name: "pod foreign owner", path: "/libpod/pods/create", image: &foreign, wantStatus: http.StatusForbidden},
		{name: "pod same owner", path: "/libpod/pods/create", image: &own, wantStatus: http.StatusAccepted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			body := tt.body
			if body == "" {
				body = `{"mounts":[{"type":"image","source":"` + testImageID + `","destination":"/x"}]}`
			}
			fi := &recordingInspector{resources: map[string]map[string]inspectResult{}}
			if tt.image != nil {
				fi.resources[string(dockerresource.KindImage)] = map[string]inspectResult{testImageID: *tt.image}
			}
			opts := Options{Owner: "job-123", LabelKey: label, AllowUnownedImages: tt.allowUnowned}
			code, forwarded := runLibpodCreate(t, opts, fi, tt.path, body)
			if code != tt.wantStatus || forwarded != (tt.wantStatus == http.StatusAccepted) {
				t.Fatalf("status = %d forwarded = %v, want %d", code, forwarded, tt.wantStatus)
			}
			if strings.Contains(tt.name, "without a lookup") && len(fi.calls) != 0 {
				t.Fatalf("inspect calls = %#v, want none", fi.calls)
			}
		})
	}
}

func runLibpodCreate(t *testing.T, opts Options, fi *recordingInspector, path, body string) (code int, forwarded bool) {
	t.Helper()
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forwarded = true
		w.WriteHeader(http.StatusAccepted)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	return rec.Code, forwarded
}
