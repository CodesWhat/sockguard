package ownership

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/upstreamflavor"
)

const mountLabelKey = "com.sockguard.owner"

// A volume mount's VolumeOptions.Labels become the labels of a volume the
// daemon creates, named or anonymous, so the owner label in them is rewritten
// to the caller's own value.
func TestMountVolumeOptionsOwnerLabelIsRewritten(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		path string
		body string
		want map[string]any
	}{
		{
			name: "anonymous volume claiming another owner",
			path: "/containers/create",
			body: `{"HostConfig":{"Mounts":[{"Type":"volume","Target":"/x","VolumeOptions":{"Labels":{"` + mountLabelKey + `":"someone-else","team":"ci"}}}]}}`,
			want: map[string]any{mountLabelKey: "job-123", "team": "ci"},
		},
		{
			name: "named volume claiming another owner",
			path: "/containers/create",
			body: `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"cache","Target":"/x","VolumeOptions":{"Labels":{"` + mountLabelKey + `":"someone-else"}}}]}}`,
			want: map[string]any{mountLabelKey: "job-123"},
		},
		{
			name: "folded key spellings and an odd type",
			path: "/containers/create",
			body: `{"hostconfig":{"MOUNTS":[{"type":"Volume","target":"/x","volumeoptions":{"LABELS":{"` + mountLabelKey + `":""}}}]}}`,
			want: map[string]any{mountLabelKey: "job-123"},
		},
		{
			name: "a case variant of the key is a different label and is kept",
			path: "/containers/create",
			body: `{"HostConfig":{"Mounts":[{"Type":"volume","Target":"/x","VolumeOptions":{"Labels":{"COM.SOCKGUARD.OWNER":"someone-else","team":"ci"}}}]}}`,
			want: map[string]any{"COM.SOCKGUARD.OWNER": "someone-else", "team": "ci"},
		},
		{
			name: "labels without the owner key are left as sent",
			path: "/containers/create",
			body: `{"HostConfig":{"Mounts":[{"Type":"volume","Target":"/x","VolumeOptions":{"Labels":{"team":"ci"}}}]}}`,
			want: map[string]any{"team": "ci"},
		},
		{
			name: "service mount",
			path: "/services/create",
			body: `{"TaskTemplate":{"ContainerSpec":{"Image":"x","Mounts":[{"Type":"volume","Target":"/x","VolumeOptions":{"Labels":{"` + mountLabelKey + `":"someone-else"}}}]}}}`,
			want: map[string]any{mountLabelKey: "job-123"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := Options{Owner: "job-123", LabelKey: mountLabelKey, UpstreamFlavor: upstreamflavor.Docker}
			var forwarded map[string]any
			handler := middlewareWithDeps(testLogger(), opts, ownedInspect, fakeInspector{}.inspectExec)(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					raw, _ := io.ReadAll(r.Body)
					if err := json.Unmarshal(raw, &forwarded); err != nil {
						t.Errorf("forwarded body: %v", err)
					}
					w.WriteHeader(http.StatusNoContent)
				}))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tt.path, strings.NewReader(tt.body)))
			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}
			labels := firstMountLabels(t, forwarded)
			if len(labels) != len(tt.want) {
				t.Fatalf("labels = %v, want %v", labels, tt.want)
			}
			for k, v := range tt.want {
				if labels[k] != v {
					t.Fatalf("labels = %v, want %v", labels, tt.want)
				}
			}
		})
	}
}

func ownedInspect(_ context.Context, _ dockerresource.Kind, _ string) (map[string]string, bool, error) {
	return map[string]string{mountLabelKey: "job-123"}, true, nil
}

func firstMountLabels(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	var mounts any
	for k, v := range body {
		if strings.EqualFold(k, "hostconfig") {
			mounts = lookupFolded(v, "mounts")
		}
		if strings.EqualFold(k, "tasktemplate") {
			mounts = lookupFolded(lookupFolded(v, "containerspec"), "mounts")
		}
	}
	list, _ := mounts.([]any)
	if len(list) == 0 {
		t.Fatalf("no mounts in %v", body)
	}
	labels, _ := lookupFolded(lookupFolded(list[0], "volumeoptions"), "labels").(map[string]any)
	return labels
}

func lookupFolded(v any, key string) any {
	m, _ := v.(map[string]any)
	for k, value := range m {
		if strings.EqualFold(k, key) {
			return value
		}
	}
	return nil
}
