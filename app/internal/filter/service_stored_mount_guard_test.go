package filter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func TestStoredServiceMountPolicy(t *testing.T) {
	const (
		known = `{"TaskTemplate":{"ContainerSpec":{"Mounts":[{"Type":"bind","Source":"/srv/approved"}]},"Resources":{"Limits":{"NanoCPUs":1}}}}`
		other = `{"TaskTemplate":{"ContainerSpec":{"Mounts":[{"Type":"bind","Source":"/srv/unlisted"}]},"Resources":{"Limits":{"NanoCPUs":1}}}}`
	)
	for _, tc := range []struct {
		name, target, body, current, previous string
		rollout                               string
		status, lookups                       int
	}{
		{"manual allowed", "?version=7&rollback=previous", `{}`, other, known, "", http.StatusNoContent, 1},
		{"manual policy denial", "?version=7&rollback=previous", `{}`, known, other, "", http.StatusForbidden, 1},
		{"automatic allowed", "?version=7", `{"UpdateConfig":{"FailureAction":"rollback"},"TaskTemplate":{"Resources":{"Limits":{"NanoCPUs":1}}}}`, known, other, "", http.StatusNoContent, 1},
		{"automatic policy denial", "?version=7", `{"UpdateConfig":{"FailureAction":"rollback"}}`, other, known, "", http.StatusForbidden, 1},
		{"warn continues", "?version=7&rollback=previous", `{}`, known, other, "warn", http.StatusNoContent, 1},
		{"audit continues", "?version=7&rollback=previous", `{}`, known, other, "audit", http.StatusNoContent, 1},
		{"unavailable in audit", "?version=7&rollback=previous", `{}`, known, `{}`, "audit", http.StatusBadGateway, 1},
		{"unsupported stored runtime", "?version=7&rollback=previous", `{}`, known, `{"TaskTemplate":{"Runtime":"plugin","PluginSpec":{}}}`, "audit", http.StatusBadGateway, 1},
		{"unmodeled mount type", "?version=7&rollback=previous", `{}`, known, `{"TaskTemplate":{"ContainerSpec":{"Mounts":[{"Type":"npipe","Source":"unmodeled"}]}}}`, "warn", http.StatusBadGateway, 1},
		{"explicit container runtime without mounts", "?version=7&rollback=previous", `{}`, known, `{"TaskTemplate":{"Runtime":"container","ContainerSpec":{"Args":["--serve"]},"Resources":{"Limits":{"NanoCPUs":1}}}}`, "", http.StatusNoContent, 1},
		{"no rollback target", "?version=7&rollback=previous", `{}`, known, `null`, "", http.StatusConflict, 1},
		{"missing version", "?rollback=previous", `{}`, known, known, "", http.StatusBadRequest, 0},
		{"repeated rollback selection", "?version=7&rollback=none&rollback=none", `{}`, known, known, "warn", http.StatusBadRequest, 0},
		{"stale version", "?version=6&rollback=previous", `{}`, known, known, "", http.StatusConflict, 1},
		{"ordinary update", "?version=7", `{"TaskTemplate":{"Resources":{"Limits":{"NanoCPUs":1}}}}`, other, other, "", http.StatusNoContent, 0},
		{"ordinary update with explicit pause", "?version=7", `{"updateconfig":{"failureaction":"pause"},"TaskTemplate":{"Resources":{"Limits":{"NanoCPUs":1}}}}`, other, other, "audit", http.StatusNoContent, 0},
		{"malformed update JSON in warn", "?version=7", `{"UpdateConfig":`, known, known, "warn", http.StatusBadRequest, 0},
		{"invalid failure action type in audit", "?version=7", `{"UpdateConfig":{"FailureAction":5}}`, known, known, "audit", http.StatusBadRequest, 0},
		{"repeated update config in warn", "?version=7", `{"UpdateConfig":{},"updateconfig":{}}`, known, known, "warn", http.StatusBadRequest, 0},
		{"repeated failure action in audit", "?version=7", `{"UpdateConfig":{"FailureAction":"pause","FailureAction":"pause"}}`, known, known, "audit", http.StatusBadRequest, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookups := 0
			inspector := NewDockerServiceInspectorWithRoundTripper(roundTripFunc(func(r *http.Request) (*http.Response, error) {
				lookups++
				if r.Method != http.MethodGet || r.URL.Path != "/services/example" {
					t.Errorf("inspect request = %s %s", r.Method, r.URL.Path)
				}
				doc := fmt.Sprintf(`{"Version":{"Index":7},"Spec":%s,"PreviousSpec":%s}`, tc.current, tc.previous)
				return dockerInspectResponse(http.StatusOK, doc), nil
			}))
			h := ResourceLimitGuardWithOptions(testLogger(), ResourceLimitGuardOptions{
				PolicyConfig: PolicyConfig{
					DenyResponseVerbosity: DenyResponseVerbosityVerbose,
					Service:               ServiceOptions{AllowedBindMounts: []string{"/srv/approved"}, RequireCPULimit: true, NetworkExposure: NetworkExposureOptions{DenyPublishedPorts: true}},
				},
				InspectService:           inspector,
				CheckStoredServiceMounts: true,
			})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.RawQuery != strings.TrimPrefix(tc.target, "?") {
					t.Errorf("forwarded query = %q", r.URL.RawQuery)
				}
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != tc.body {
					t.Errorf("forwarded body = %q, error = %v", body, err)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			req := httptest.NewRequest(http.MethodPost, "/services/example/update"+tc.target, strings.NewReader(tc.body))
			meta := &logging.RequestMeta{RolloutMode: tc.rollout}
			req = req.WithContext(logging.WithMeta(req.Context(), meta))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.status || lookups != tc.lookups {
				t.Fatalf("status/queries = %d/%d, want %d/%d (body %q)", rec.Code, lookups, tc.status, tc.lookups, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "/srv/") || strings.Contains(meta.Reason, "/srv/") {
				t.Error("stored mount source exposed in denial diagnostics")
			}
			if strings.HasSuffix(tc.name, "continues") && meta.Decision != logging.DecisionWouldDeny {
				t.Errorf("decision = %q, want would-deny", meta.Decision)
			}
			if tc.status == http.StatusBadRequest && tc.rollout != "" && meta.Decision != string(ActionDeny) {
				t.Errorf("decision = %q, want hard deny", meta.Decision)
			}
		})
	}
}

func TestStoredServiceMountGuardRequestBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name          string
		path          string
		body          io.Reader
		contentLength int64
		status        int
	}{
		{name: "service creation has no previous spec", path: "/services/create", body: strings.NewReader(`{}`), status: http.StatusNoContent},
		{name: "empty update uses daemon defaults", path: "/services/example/update?version=7", status: http.StatusNoContent},
		{name: "unreadable update body", path: "/services/example/update?version=7", body: failingBody{}, status: http.StatusBadRequest},
		{name: "declared body exceeds limit", path: "/services/example/update?version=7", body: strings.NewReader(`{}`), contentLength: maxServiceBodyBytes + 1, status: http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := ResourceLimitGuardWithOptions(testLogger(), ResourceLimitGuardOptions{
				PolicyConfig:             PolicyConfig{Service: ServiceOptions{AllowHostNetwork: true}},
				CheckStoredServiceMounts: true,
				InspectService: func(context.Context, string) (ServiceInspectResult, bool, error) {
					t.Fatal("request should not inspect stored state")
					return ServiceInspectResult{}, false, nil
				},
			})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			req := httptest.NewRequest(http.MethodPost, tc.path, tc.body)
			if tc.contentLength != 0 {
				req.ContentLength = tc.contentLength
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Errorf("status = %d, want %d", rec.Code, tc.status)
			}
		})
	}
}

func TestStoredServiceMountGuardLookupFailures(t *testing.T) {
	for _, tc := range []struct {
		name    string
		inspect ServiceInspectFunc
		status  int
		lookups int
	}{
		{name: "inspector unavailable", status: http.StatusBadGateway},
		{name: "transport unavailable", inspect: NewDockerServiceInspectorWithRoundTripper(roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("private transport detail")
		})), status: http.StatusBadGateway, lookups: 1},
		{name: "service gone", inspect: NewDockerServiceInspectorWithRoundTripper(roundTripFunc(func(*http.Request) (*http.Response, error) {
			return dockerInspectResponse(http.StatusNotFound, `{}`), nil
		})), status: http.StatusNotFound, lookups: 1},
		{name: "inspect version missing", inspect: NewDockerServiceInspectorWithRoundTripper(roundTripFunc(func(*http.Request) (*http.Response, error) {
			return dockerInspectResponse(http.StatusOK, `{"Spec":{"TaskTemplate":{"ContainerSpec":{}}}}`), nil
		})), status: http.StatusBadGateway, lookups: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookups := 0
			inspect := tc.inspect
			if inspect != nil {
				inspect = func(ctx context.Context, id string) (ServiceInspectResult, bool, error) {
					lookups++
					return tc.inspect(ctx, id)
				}
			}
			h := ResourceLimitGuardWithOptions(testLogger(), ResourceLimitGuardOptions{
				PolicyConfig:             PolicyConfig{DenyResponseVerbosity: DenyResponseVerbosityVerbose},
				CheckStoredServiceMounts: true,
				InspectService:           inspect,
			})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("request reached upstream without a verified rollback target")
			}))
			req := httptest.NewRequest(http.MethodPost, "/services/example/update?version=7&rollback=previous", strings.NewReader(`{}`))
			meta := &logging.RequestMeta{RolloutMode: "warn"}
			req = req.WithContext(logging.WithMeta(req.Context(), meta))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.status || lookups != tc.lookups || meta.Decision != string(ActionDeny) {
				t.Errorf("status = %d, lookups = %d, decision = %q, want %d, %d, deny", rec.Code, lookups, meta.Decision, tc.status, tc.lookups)
			}
			if strings.Contains(rec.Body.String(), "private transport detail") || strings.Contains(meta.Reason, "private transport detail") {
				t.Error("lookup diagnostic exposed raw transport error")
			}
		})
	}
}
