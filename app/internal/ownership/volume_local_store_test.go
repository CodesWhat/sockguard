package ownership

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

// The real inspector answers a cluster volume as missing when the caller asks
// for the local store only, and leaves every other lookup alone.
func TestInspectResourceLocalVolumeOnly(t *testing.T) {
	t.Parallel()
	const owner = implicitTestLabelKey
	cluster := `{"Name":"data","Driver":"csi","Scope":"global","Labels":{"` + owner + `":"job-123"},"ClusterVolume":{"ID":"abc","Spec":{}}}`
	local := `{"Name":"data","Driver":"local","Scope":"local","Labels":{"` + owner + `":"job-123"}}`
	globalLocal := `{"Name":"data","Driver":"plugin","Scope":"global","Labels":{"` + owner + `":"job-123"},"ClusterVolume":null}`
	tests := []struct {
		name      string
		body      string
		localOnly bool
		wantFound bool
	}{
		{"cluster volume is missing for a mount", cluster, true, false},
		{"cluster volume still answers a plain inspect", cluster, false, true},
		{"local volume is found for a mount", local, true, true},
		{"global-scope local volume is still local", globalLocal, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()
			inspector := upstreamInspector{client: &http.Client{Transport: rewriteHostTransport{target: srv.URL}}}
			ctx := t.Context()
			if tt.localOnly {
				ctx = withLocalVolumeOnly(ctx)
			}
			labels, found, err := inspector.inspectResource(ctx, dockerresource.KindVolume, "data")
			if err != nil || found != tt.wantFound {
				t.Fatalf("found = %v err = %v, want found %v", found, err, tt.wantFound)
			}
			if found && labels[owner] != "job-123" {
				t.Fatalf("labels = %v", labels)
			}
		})
	}
}

// clusterAwareInspect answers like a Swarm manager: the local volume when one
// has the name, otherwise the cluster volume, which a local-only lookup treats
// as missing.
func clusterAwareInspect(local, cluster map[string]map[string]string) func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error) {
	return func(ctx context.Context, kind dockerresource.Kind, id string) (map[string]string, bool, error) {
		if kind != dockerresource.KindVolume {
			return nil, false, nil
		}
		if labels, ok := local[id]; ok {
			return labels, true, nil
		}
		if labels, ok := cluster[id]; ok && !localVolumeOnly(ctx) {
			return labels, true, nil
		}
		return nil, false, nil
	}
}

func TestContainerCreateMountChecksTheLocalVolumeStore(t *testing.T) {
	t.Parallel()
	owned := map[string]string{implicitTestLabelKey: "job-123"}
	clusterOwned := map[string]map[string]string{"shared": owned}
	tests := []struct {
		name        string
		body        string
		mode        string
		local       map[string]map[string]string
		wantStatus  int
		wantCreated []string
	}{
		{
			name:       "cluster-only volume does not stand in for a local one",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"shared","Target":"/x"}]}}`,
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "cluster-only volume through Binds",
			body:       `{"HostConfig":{"Binds":["shared:/x"]}}`,
			wantStatus: http.StatusNotFound,
		},
		{
			name:        "create mode plans the local volume",
			body:        `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"shared","Target":"/x"}]}}`,
			mode:        ImplicitVolumesCreate,
			wantStatus:  http.StatusNoContent,
			wantCreated: []string{"shared"},
		},
		{
			name:       "an owned local volume passes",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"shared","Target":"/x"}]}}`,
			local:      map[string]map[string]string{"shared": owned},
			wantStatus: http.StatusNoContent,
		},
		{
			name:       "a foreign local volume still wins over an owned cluster one",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"shared","Target":"/x"}]}}`,
			local:      map[string]map[string]string{"shared": {implicitTestLabelKey: "someone-else"}},
			wantStatus: http.StatusForbidden,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := newVolumeStore(tt.local)
			inspect := clusterAwareInspect(store.volumes, clusterOwned)
			var forwarded atomic.Int32
			opts := Options{
				Owner:              "job-123",
				LabelKey:           implicitTestLabelKey,
				AllowUnownedImages: true,
				ImplicitVolumes:    tt.mode,
				createVolume:       store.create,
				Locks:              NewKeyedLocks(0, 0),
			}
			handler := middlewareWithDeps(testLogger(), opts, inspect, fakeInspector{}.inspectExec)(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					forwarded.Add(1)
					_, _ = io.Copy(io.Discard, r.Body)
					w.WriteHeader(http.StatusNoContent)
				}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body)))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if got := store.createdNames(); strings.Join(got, ",") != strings.Join(tt.wantCreated, ",") {
				t.Fatalf("created = %v, want %v", got, tt.wantCreated)
			}
		})
	}
}
