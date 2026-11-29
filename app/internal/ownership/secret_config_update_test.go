package ownership

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// updateForwardedLabels runs a labels update as job-123 and returns the status,
// whether it was forwarded, and the Labels the daemon would have received.
func updateForwardedLabels(t *testing.T, opts Options, res map[string]map[string]inspectResult, path, body string) (int, bool, map[string]any) {
	t.Helper()
	if opts.Owner == "" {
		opts.Owner = "job-123"
	}
	opts.LabelKey = embeddedTestLabel
	fi := &recordingInspector{resources: res}
	var forwarded bool
	var labels map[string]any
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded = true
		raw, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Errorf("forwarded body is not JSON: %v", err)
			return
		}
		labels, _ = decoded["Labels"].(map[string]any)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	return rec.Code, forwarded, labels
}

// TestSecretAndConfigUpdateKeepOwnerLabel pins that a labels update cannot
// drop or replace the proxy-managed owner label: the stored labels are what
// every later ownership check reads.
func TestSecretAndConfigUpdateKeepOwnerLabel(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"secrets", "configs"} {
		for _, tc := range []struct {
			name       string
			path       string
			body       string
			wantLabels map[string]any
		}{
			{"omitted labels", "/" + kind + "/obj1/update?version=3", `{"Name":"obj1"}`, map[string]any{embeddedTestLabel: "job-123"}},
			{"replaced owner", "/v1.45/" + kind + "/obj1/update?version=3", `{"Name":"obj1","Labels":{"` + embeddedTestLabel + `":"job-999","env":"prod"}}`, map[string]any{embeddedTestLabel: "job-123", "env": "prod"}},
			{"emptied owner", "/" + kind + "/obj1/update?version=3", `{"Labels":{"` + embeddedTestLabel + `":""}}`, map[string]any{embeddedTestLabel: "job-123"}},
			{"ordinary change", "/" + kind + "/obj1/update?version=3", `{"Labels":{"tier":"gold"}}`, map[string]any{embeddedTestLabel: "job-123", "tier": "gold"}},
			{"lowercase labels key", "/" + kind + "/obj1/update?version=3", `{"labels":{"` + embeddedTestLabel + `":"job-999"}}`, map[string]any{embeddedTestLabel: "job-123"}},
		} {
			t.Run(kind+" "+tc.name, func(t *testing.T) {
				t.Parallel()
				res := map[string]map[string]inspectResult{kind: {"obj1": ownerLabel("job-123")}}
				code, forwarded, labels := updateForwardedLabels(t, Options{}, res, tc.path, tc.body)
				if code != http.StatusOK || !forwarded {
					t.Fatalf("status = %d forwarded = %v, want 200 forwarded", code, forwarded)
				}
				if len(labels) != len(tc.wantLabels) {
					t.Fatalf("forwarded labels = %v, want %v", labels, tc.wantLabels)
				}
				for key, want := range tc.wantLabels {
					if labels[key] != want {
						t.Fatalf("forwarded labels = %v, want %v", labels, tc.wantLabels)
					}
				}
			})
		}
	}
}

func TestSecretAndConfigUpdateOfForeignObjectIsDenied(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"secrets", "configs"} {
		res := map[string]map[string]inspectResult{kind: {"obj1": ownerLabel("job-999")}}
		code, forwarded, _ := updateForwardedLabels(t, Options{}, res, "/"+kind+"/obj1/update?version=3", `{"Labels":{"a":"b"}}`)
		if code != http.StatusForbidden || forwarded {
			t.Errorf("%s: status = %d forwarded = %v, want 403 not forwarded", kind, code, forwarded)
		}
	}
}

// TestSecretAndConfigUpdateAdminScopeKeepsBody pins that an all-owners scope is
// not stamped: it updates objects of any owner and must not take them over.
func TestSecretAndConfigUpdateAdminScopeKeepsBody(t *testing.T) {
	t.Parallel()
	res := map[string]map[string]inspectResult{"secrets": {"obj1": ownerLabel("job-999")}}
	code, forwarded, labels := updateForwardedLabels(t, Options{AllOwners: true}, res, "/secrets/obj1/update?version=3", `{"Labels":{"`+embeddedTestLabel+`":"job-999"}}`)
	if code != http.StatusOK || !forwarded {
		t.Fatalf("status = %d forwarded = %v, want 200 forwarded", code, forwarded)
	}
	if labels[embeddedTestLabel] != "job-999" {
		t.Fatalf("admin update labels = %v, want the body's owner label kept", labels)
	}
}

func TestIsSecretOrConfigUpdatePath(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]bool{
		"/secrets/a/update":    true,
		"/configs/a/update":    true,
		"/secrets/create":      false,
		"/secrets/a":           false,
		"/secrets//update":     false,
		"/secrets/a/b/update":  false,
		"/services/a/update":   false,
		"/configs/a/updatexyz": false,
		"/nodes/a/update":      false,
	} {
		if got := isSecretOrConfigUpdatePath(path); got != want {
			t.Errorf("isSecretOrConfigUpdatePath(%q) = %v, want %v", path, got, want)
		}
	}
}
