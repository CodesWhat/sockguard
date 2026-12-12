package ownership

import (
	"errors"
	"net/http"
	"reflect"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

func TestContainerVolumesFromSourcesAreCollected(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		`{"HostConfig":{"VolumesFrom":["victim","other:ro","/slash:rw","dup:ro","dup","  spaced :ro",17,null]}}`,
		`{"hostconfig":{"volumesfrom":["victim","other:ro","/slash:rw","dup:ro","dup","  spaced :ro"]}}`,
	} {
		decoded := decodeLibpodCreateBody(t, body)
		want := []embeddedOwnershipReference{
			{dockerresource.KindContainer, "victim", "container HostConfig.VolumesFrom"},
			{dockerresource.KindContainer, "other", "container HostConfig.VolumesFrom"},
			{dockerresource.KindContainer, "slash", "container HostConfig.VolumesFrom"},
			{dockerresource.KindContainer, "dup", "container HostConfig.VolumesFrom"},
			{dockerresource.KindContainer, "spaced", "container HostConfig.VolumesFrom"},
		}
		if got := containerCreateEmbeddedOwnershipReferences(decoded); !reflect.DeepEqual(got, want) {
			t.Fatalf("references = %#v, want %#v", got, want)
		}
	}
}

func TestMiddlewareAuthorizesVolumesFromSourcesOnContainerCreate(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	container := func(id string, r inspectResult) map[string]map[string]inspectResult {
		return map[string]map[string]inspectResult{string(dockerresource.KindContainer): {id: r}}
	}
	tests := []struct {
		name      string
		body      string
		resources map[string]map[string]inspectResult
		wantCode  int
	}{
		{name: "foreign owner", body: `{"HostConfig":{"VolumesFrom":["victim"]}}`, resources: container("victim", ownerLabel("job-999")), wantCode: http.StatusForbidden},
		{name: "foreign owner with ro suffix", body: `{"HostConfig":{"VolumesFrom":["victim:ro"]}}`, resources: container("victim", ownerLabel("job-999")), wantCode: http.StatusForbidden},
		{name: "foreign owner with rw suffix", body: `{"HostConfig":{"VolumesFrom":["victim:rw"]}}`, resources: container("victim", ownerLabel("job-999")), wantCode: http.StatusForbidden},
		{name: "leading slash", body: `{"HostConfig":{"VolumesFrom":["/victim:ro"]}}`, resources: container("victim", ownerLabel("job-999")), wantCode: http.StatusForbidden},
		{name: "lowercase keys", body: `{"hostconfig":{"volumesfrom":["victim:ro"]}}`, resources: container("victim", ownerLabel("job-999")), wantCode: http.StatusForbidden},
		{name: "unowned", body: `{"HostConfig":{"VolumesFrom":["victim"]}}`, resources: container("victim", inspectResult{labels: map[string]string{}, found: true}), wantCode: http.StatusForbidden},
		{name: "missing", body: `{"HostConfig":{"VolumesFrom":["victim:ro"]}}`, resources: map[string]map[string]inspectResult{}, wantCode: http.StatusNotFound},
		{name: "lookup failure", body: `{"HostConfig":{"VolumesFrom":["victim"]}}`, resources: container("victim", inspectResult{err: errors.New("boom")}), wantCode: http.StatusBadGateway},
		{name: "same owner", body: `{"HostConfig":{"VolumesFrom":["mine"]}}`, resources: container("mine", ownerLabel("job-123")), wantCode: http.StatusOK},
		{name: "same owner with ro suffix", body: `{"HostConfig":{"VolumesFrom":["mine:ro"]}}`, resources: container("mine", ownerLabel("job-123")), wantCode: http.StatusOK},
		{name: "no volumes from", body: `{"HostConfig":{"VolumesFrom":[]}}`, resources: map[string]map[string]inspectResult{}, wantCode: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			code, _, _ := embeddedTestRun(t, opts, tt.resources, http.MethodPost, "/containers/create", tt.body)
			if code != tt.wantCode {
				t.Fatalf("status = %d, want %d", code, tt.wantCode)
			}
		})
	}
}
