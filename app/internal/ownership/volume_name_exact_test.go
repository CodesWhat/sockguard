package ownership

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

// A compat create's volume sources are checked as the exact bytes Docker will
// see. A padded name is not authorized as its trimmed spelling: it is looked up
// as written, finds nothing and takes the 404 path.
func TestContainerCreateVolumeNamesAreNotTrimmed(t *testing.T) {
	t.Parallel()
	owned := inspectResult{labels: map[string]string{DefaultLabelKey: "job-123"}, found: true}
	tests := []struct {
		name       string
		body       string
		wantStatus int
		wantLookup string
	}{
		{"exact bind source", `{"HostConfig":{"Binds":["cache:/c"]}}`, http.StatusNoContent, "cache"},
		{"leading space bind source", `{"HostConfig":{"Binds":[" cache:/c"]}}`, http.StatusNotFound, " cache"},
		{"trailing space bind source", `{"HostConfig":{"Binds":["cache :/c"]}}`, http.StatusNotFound, "cache "},
		{"exact mount source", `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"cache","Target":"/c"}]}}`, http.StatusNoContent, "cache"},
		{"padded mount source", `{"HostConfig":{"Mounts":[{"Type":"volume","Source":" cache ","Target":"/c"}]}}`, http.StatusNotFound, " cache "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fi := &recordingInspector{resources: map[string]map[string]inspectResult{
				string(dockerresource.KindVolume): {"cache": owned},
			}}
			handler := middlewareWithDeps(testLogger(), Options{Owner: "job-123", LabelKey: DefaultLabelKey, AllowUnownedImages: true}, fi.inspectResource, fi.inspectExec)(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body)))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tt.wantStatus, rec.Body.String())
			}
			found := false
			for _, c := range fi.calls {
				if c.kind == dockerresource.KindVolume && c.id == tt.wantLookup {
					found = true
				}
			}
			if !found {
				t.Fatalf("inspect calls = %v, want a volume lookup of %q", fi.calls, tt.wantLookup)
			}
		})
	}
}

func TestEmbeddedIdentifierTrimsOnlyNonVolumeKinds(t *testing.T) {
	t.Parallel()
	if got, ok := embeddedIdentifier(dockerresource.KindVolume, " v "); !ok || got != " v " {
		t.Errorf("volume = %q, %v; want the exact bytes", got, ok)
	}
	if got, ok := embeddedIdentifier(kindClusterVolume, "v "); !ok || got != "v " {
		t.Errorf("cluster volume = %q, %v; want the exact bytes", got, ok)
	}
	if got, ok := embeddedIdentifier(dockerresource.KindNetwork, " n "); !ok || got != "n" {
		t.Errorf("network = %q, %v; want trimmed", got, ok)
	}
	if _, ok := embeddedIdentifier(dockerresource.KindVolume, "  "); ok {
		t.Error("a blank volume name must name nothing")
	}
}
