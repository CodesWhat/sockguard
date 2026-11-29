package visibility

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

func serveCreate(t *testing.T, opts Options, deps visibilityDeps, target, body string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	var forwarded string
	reached := false
	handler := middlewareWithDeps(testVisibilityLogger(), opts, deps)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		b, _ := io.ReadAll(r.Body)
		forwarded = string(b)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"Name":"x"}`)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, target, strings.NewReader(body)))
	if !reached && rec.Code == http.StatusCreated {
		t.Fatal("inconsistent state")
	}
	if !reached {
		forwarded = "<not forwarded>"
	}
	return rec, forwarded
}

func TestCreatePreflightRefusesHiddenExistingResource(t *testing.T) {
	t.Parallel()
	stored := map[string]map[string]string{
		"visible-vol": {"tier": "prod"},
		"hidden-vol":  {"tier": "dev"},
	}
	deps := visibilityDeps{inspectResource: func(_ context.Context, kind dockerresource.Kind, id string) (map[string]string, bool, error) {
		if id == "boom" {
			return nil, false, errors.New("daemon down")
		}
		labels, ok := stored[id]
		return labels, ok, nil
	}}
	opts := Options{VisibleResourceLabels: []string{"tier=prod"}}

	for _, tc := range []struct {
		name, path, body string
		wantCode         int
		wantForwarded    bool
	}{
		{"compat hidden", "/volumes/create", `{"Name":"hidden-vol"}`, http.StatusNotFound, false},
		{"versioned compat hidden", "/v1.45/volumes/create", `{"Name":"hidden-vol"}`, http.StatusNotFound, false},
		{"libpod volume hidden", "/v5.0.0/libpod/volumes/create", `{"Name":"hidden-vol"}`, http.StatusNotFound, false},
		{"libpod network hidden", "/libpod/networks/create", `{"name":"hidden-vol"}`, http.StatusNotFound, false},
		{"case variant key", "/volumes/create", `{"NAME":"hidden-vol"}`, http.StatusNotFound, false},
		{"visible existing passes", "/volumes/create", `{"Name":"visible-vol"}`, http.StatusCreated, true},
		{"new name passes", "/volumes/create", `{"Name":"fresh"}`, http.StatusCreated, true},
		{"anonymous volume passes", "/volumes/create", `{}`, http.StatusCreated, true},
		{"empty body passes", "/volumes/create", ``, http.StatusCreated, true},
		{"undecodable body is left to the daemon", "/volumes/create", `{"Name":`, http.StatusCreated, true},
		{"lookup error fails closed", "/volumes/create", `{"Name":"boom"}`, http.StatusBadGateway, false},
		{"oversize body fails closed", "/volumes/create", `{"Name":"x","pad":"` + strings.Repeat("a", maxCreatePreflightBodyBytes) + `"}`, http.StatusBadRequest, false},
		{"compat network create not covered", "/networks/create", `{"Name":"hidden-vol"}`, http.StatusCreated, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec, forwarded := serveCreate(t, opts, deps, tc.path, tc.body)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tc.wantCode, rec.Body.String())
			}
			if tc.wantForwarded {
				if forwarded != tc.body {
					t.Errorf("forwarded body = %q, want it untouched", forwarded)
				}
			} else if forwarded != "<not forwarded>" {
				t.Errorf("request reached the daemon: %q", forwarded)
			}
		})
	}
}

func TestCreatePreflightSkippedWithoutSelectors(t *testing.T) {
	t.Parallel()
	called := false
	deps := visibilityDeps{inspectResource: func(context.Context, dockerresource.Kind, string) (map[string]string, bool, error) {
		called = true
		return nil, true, nil
	}}
	// A patterns-only policy has no label selector to compare, and volumes and
	// networks are outside the name and image axes.
	rec, _ := serveCreate(t, Options{NamePatterns: []string{"web*"}}, deps, "/volumes/create", `{"Name":"v"}`)
	if rec.Code != http.StatusCreated || called {
		t.Errorf("status = %d, lookup called = %v", rec.Code, called)
	}
}
