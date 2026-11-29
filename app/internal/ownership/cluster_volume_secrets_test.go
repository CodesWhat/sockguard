package ownership

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// clusterVolumeCreateRun sends a volume create as job-123 to an upstream that
// answers with an owned volume, and reports the status and whether it was
// forwarded.
func clusterVolumeCreateRun(t *testing.T, res map[string]map[string]inspectResult, path, body string) (int, bool) {
	t.Helper()
	opts := Options{Owner: "job-123", LabelKey: embeddedTestLabel}
	fi := &recordingInspector{resources: res}
	forwarded := false
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		forwarded = true
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"Name":"v","Labels":{"`+embeddedTestLabel+`":"job-123"}}`)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	return rec.Code, forwarded
}

// TestClusterVolumeCreateAuthorizesSecretReferences pins that every
// ClusterVolumeSpec.Secrets entry is authorized as a secret the caller owns
// before the create reaches the daemon, since each one is handed to the CSI
// plugin. The new volume's own label check cannot see them.
func TestClusterVolumeCreateAuthorizesSecretReferences(t *testing.T) {
	t.Parallel()
	owned := ownerLabel("job-123")
	foreign := ownerLabel("job-999")
	tests := []struct {
		name     string
		path     string
		body     string
		secrets  map[string]inspectResult
		wantCode int
	}{
		{"owned secret", "/volumes/create", `{"Name":"v","Driver":"csi","ClusterVolumeSpec":{"Secrets":[{"Key":"k","Secret":"mine"}]}}`, map[string]inspectResult{"mine": owned}, http.StatusOK},
		{"foreign secret", "/volumes/create", `{"Name":"v","Driver":"csi","ClusterVolumeSpec":{"Secrets":[{"Key":"k","Secret":"theirs"}]}}`, map[string]inspectResult{"theirs": foreign}, http.StatusForbidden},
		{"foreign among owned", "/volumes/create", `{"ClusterVolumeSpec":{"Secrets":[{"Key":"a","Secret":"mine"},{"Key":"b","Secret":"theirs"}]}}`, map[string]inspectResult{"mine": owned, "theirs": foreign}, http.StatusForbidden},
		{"unlabeled secret", "/volumes/create", `{"ClusterVolumeSpec":{"Secrets":[{"Key":"k","Secret":"bare"}]}}`, map[string]inspectResult{"bare": {labels: map[string]string{}, found: true}}, http.StatusForbidden},
		{"missing secret", "/volumes/create", `{"ClusterVolumeSpec":{"Secrets":[{"Key":"k","Secret":"ghost"}]}}`, nil, http.StatusNotFound},
		{"versioned path", "/v1.45/volumes/create", `{"ClusterVolumeSpec":{"Secrets":[{"Key":"k","Secret":"theirs"}]}}`, map[string]inspectResult{"theirs": foreign}, http.StatusForbidden},
		{"case-variant keys", "/volumes/create", `{"clustervolumespec":{"SECRETS":[{"key":"k","SECRET":"theirs"}]}}`, map[string]inspectResult{"theirs": foreign}, http.StatusForbidden},
		{"secret by ID", "/volumes/create", `{"ClusterVolumeSpec":{"Secrets":[{"Key":"k","Secret":"abc123"}]}}`, map[string]inspectResult{"abc123": foreign}, http.StatusForbidden},
		{"no secrets", "/volumes/create", `{"Name":"v","ClusterVolumeSpec":{"Group":"g"}}`, nil, http.StatusOK},
		{"local volume", "/volumes/create", `{"Name":"v","Driver":"local"}`, nil, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			res := map[string]map[string]inspectResult{"secrets": tt.secrets}
			code, forwarded := clusterVolumeCreateRun(t, res, tt.path, tt.body)
			if tt.wantCode == http.StatusOK {
				tt.wantCode = http.StatusCreated
			}
			if code != tt.wantCode {
				t.Fatalf("status = %d, want %d", code, tt.wantCode)
			}
			if forwarded != (tt.wantCode == http.StatusCreated) {
				t.Fatalf("forwarded = %v with status %d", forwarded, code)
			}
		})
	}
}

func TestClusterVolumeCreateSecretReferencesAreBounded(t *testing.T) {
	t.Parallel()
	var entries []string
	for i := range embeddedReferencesMax + 1 {
		entries = append(entries, fmt.Sprintf(`{"Key":"k%d","Secret":"s%d"}`, i, i))
	}
	body := `{"ClusterVolumeSpec":{"Secrets":[` + strings.Join(entries, ",") + `]}}`
	code, forwarded := clusterVolumeCreateRun(t, nil, "/volumes/create", body)
	if code != http.StatusForbidden || forwarded {
		t.Fatalf("status = %d forwarded = %v, want 403 not forwarded", code, forwarded)
	}
}
