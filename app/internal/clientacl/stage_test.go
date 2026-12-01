package clientacl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestMiddlewareStages(t *testing.T) {
	opts := func(stage Stage) Options {
		return Options{
			AllowedCIDRs:    []string{"10.0.0.0/8"},
			ContainerLabels: ContainerLabelOptions{Enabled: true},
			Profiles:        ProfileOptions{DefaultProfile: "default"},
			Stage:           stage,
		}
	}

	tests := []struct {
		name         string
		stage        Stage
		remote       string
		wantStatus   int
		wantLookups  int
		wantProfile  string
		wantReaching bool
	}{
		{name: "all denies outside CIDR before lookup", stage: StageAll, remote: "192.0.2.1:1", wantStatus: http.StatusForbidden},
		{name: "all selects profile then resolves labels", stage: StageAll, remote: "10.0.0.1:1", wantStatus: http.StatusNoContent, wantLookups: 1, wantProfile: "default", wantReaching: true},
		{name: "identity denies outside CIDR", stage: StageIdentity, remote: "192.0.2.1:1", wantStatus: http.StatusForbidden},
		{name: "identity selects profile and never resolves labels", stage: StageIdentity, remote: "10.0.0.1:1", wantStatus: http.StatusNoContent, wantProfile: "default", wantReaching: true},
		{name: "labels skips CIDR and profile, still resolves", stage: StageLabels, remote: "192.0.2.1:1", wantStatus: http.StatusNoContent, wantLookups: 1, wantReaching: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lookups := 0
			resolve := func(_ context.Context, _ netip.Addr) (resolvedClient, bool, error) {
				lookups++
				return resolvedClient{}, false, nil
			}
			reached := false
			var gotProfile string
			handler := middlewareWithDeps(testLogger(), opts(tt.stage), resolve)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				gotProfile, _ = RequestProfile(r)
				w.WriteHeader(http.StatusNoContent)
			}))

			req := httptest.NewRequest(http.MethodGet, "/version", nil)
			req.RemoteAddr = tt.remote
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if lookups != tt.wantLookups {
				t.Fatalf("label lookups = %d, want %d", lookups, tt.wantLookups)
			}
			if reached != tt.wantReaching {
				t.Fatalf("reached next = %v, want %v", reached, tt.wantReaching)
			}
			if gotProfile != tt.wantProfile {
				t.Fatalf("profile = %q, want %q", gotProfile, tt.wantProfile)
			}
		})
	}
}

func TestMiddlewareStagePassesThroughWhenNothingToDo(t *testing.T) {
	// Identity stage with only label ACL enabled has no work, and the label
	// stage with only CIDRs configured has none either.
	for _, opts := range []Options{
		{ContainerLabels: ContainerLabelOptions{Enabled: true}, Stage: StageIdentity},
		{AllowedCIDRs: []string{"10.0.0.0/8"}, Stage: StageLabels},
	} {
		called := false
		inner := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
		handler := middlewareWithDeps(testLogger(), opts, nil)(inner)
		req := httptest.NewRequest(http.MethodGet, "/version", nil)
		req.RemoteAddr = "192.0.2.1:1"
		handler.ServeHTTP(httptest.NewRecorder(), req)
		if !called {
			t.Fatalf("stage %d with %+v did not pass through", opts.Stage, opts)
		}
	}
}
