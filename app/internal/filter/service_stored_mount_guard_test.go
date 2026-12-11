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

// TestStoredServiceWorkloadPolicy holds the spec the daemon re-applies on a
// rollback to the same workload rules a submitted spec answers to, not just
// its mounts.
func TestStoredServiceWorkloadPolicy(t *testing.T) {
	spec := func(container string) string {
		return `{"TaskTemplate":{"ContainerSpec":` + container + `,"Resources":{"Limits":{"NanoCPUs":1}}}}`
	}
	const (
		clean   = `{"Image":"nginx:1","User":"1000","ReadOnly":true,"CapabilityDrop":["ALL"],"Privileges":{"NoNewPrivileges":true}}`
		manual  = "?version=7&rollback=previous"
		auto    = "?version=7"
		autoReq = `{"UpdateConfig":{"FailureAction":"rollback"},"TaskTemplate":{"Resources":{"Limits":{"NanoCPUs":1}}}}`
	)
	hardened := ServiceOptions{
		AllowOfficial:              true,
		AllowedCapabilities:        []string{"NET_BIND_SERVICE"},
		RequireNonRootUser:         true,
		RequireNoNewPrivileges:     true,
		RequireReadonlyRootfs:      true,
		RequireDropAllCapabilities: true,
		DenyUnconfinedSeccomp:      true,
		DenyCustomSeccompProfiles:  true,
		DenyUnconfinedAppArmor:     true,
		DenySelinuxDisable:         true,
		DenySelinuxLabelOverride:   true,
		AllowedLogDrivers:          []string{"json-file"},
	}
	withContainer := func(field string) string {
		return strings.Replace(clean, `"Image":"nginx:1",`, `"Image":"nginx:1",`+field+`,`, 1)
	}
	for _, tc := range []struct {
		name     string
		target   string
		body     string
		current  string
		previous string
		service  ServiceOptions
		rollout  string
		status   int
	}{
		{"compliant previous spec", manual, `{}`, spec(clean), spec(clean), hardened, "", http.StatusNoContent},
		{"allowed capability", manual, `{}`, spec(clean), spec(withContainer(`"CapabilityAdd":["NET_BIND_SERVICE"]`)), hardened, "", http.StatusNoContent},
		{"added capability", manual, `{}`, spec(clean), spec(withContainer(`"CapabilityAdd":["SYS_ADMIN"]`)), hardened, "", http.StatusForbidden},
		{"sysctls", manual, `{}`, spec(clean), spec(withContainer(`"Sysctls":{"net.ipv4.ip_forward":"1"}`)), hardened, "", http.StatusForbidden},
		{"root user", manual, `{}`, spec(clean), spec(strings.Replace(clean, `"User":"1000"`, `"User":"root"`, 1)), hardened, "", http.StatusForbidden},
		{"writable rootfs", manual, `{}`, spec(clean), spec(strings.Replace(clean, `"ReadOnly":true`, `"ReadOnly":false`, 1)), hardened, "", http.StatusForbidden},
		{"capabilities not dropped", manual, `{}`, spec(clean), spec(strings.Replace(clean, `"CapabilityDrop":["ALL"]`, `"CapabilityDrop":[]`, 1)), hardened, "", http.StatusForbidden},
		{"new privileges", manual, `{}`, spec(clean), spec(strings.Replace(clean, `"NoNewPrivileges":true`, `"NoNewPrivileges":false`, 1)), hardened, "", http.StatusForbidden},
		{"unconfined seccomp", manual, `{}`, spec(clean), spec(strings.Replace(clean, `"NoNewPrivileges":true`, `"NoNewPrivileges":true,"Seccomp":{"Mode":"unconfined"}`, 1)), hardened, "", http.StatusForbidden},
		{"disabled apparmor", manual, `{}`, spec(clean), spec(strings.Replace(clean, `"NoNewPrivileges":true`, `"NoNewPrivileges":true,"AppArmor":{"Mode":"disabled"}`, 1)), hardened, "", http.StatusForbidden},
		{"selinux disabled", manual, `{}`, spec(clean), spec(strings.Replace(clean, `"NoNewPrivileges":true`, `"NoNewPrivileges":true,"SELinuxContext":{"Disable":true}`, 1)), hardened, "", http.StatusForbidden},
		{"unlisted registry", manual, `{}`, spec(clean), spec(strings.Replace(clean, "nginx:1", "evil.example/app:1", 1)), hardened, "", http.StatusForbidden},
		{"unlisted log driver", manual, `{}`, spec(clean), `{"TaskTemplate":{"ContainerSpec":` + clean + `,"LogDriver":{"Name":"syslog"},"Resources":{"Limits":{"NanoCPUs":1}}}}`, hardened, "", http.StatusForbidden},
		{"image allowlist refuses stored rollback", manual, `{}`, spec(clean), spec(clean), ServiceOptions{AllowedImages: []string{"nginx:1"}}, "", http.StatusForbidden},
		{"image trust enforce refuses manual rollback", manual, `{}`, spec(clean), spec(clean), ServiceOptions{AllowOfficial: true, ImageTrust: ImageTrustOptions{Mode: "enforce"}}, "", http.StatusForbidden},
		{"image trust enforce refuses automatic rollback", auto, autoReq, spec(clean), spec(clean), ServiceOptions{AllowOfficial: true, ImageTrust: ImageTrustOptions{Mode: "enforce"}}, "", http.StatusForbidden},
		{"image trust enforce in warn rollout forwards", manual, `{}`, spec(clean), spec(clean), ServiceOptions{AllowOfficial: true, ImageTrust: ImageTrustOptions{Mode: "enforce"}}, "warn", http.StatusNoContent},
		{"image trust warn mode allows rollback", manual, `{}`, spec(clean), spec(clean), ServiceOptions{AllowOfficial: true, ImageTrust: ImageTrustOptions{Mode: "warn"}}, "", http.StatusNoContent},
		{"previous spec violation, current compliant, automatic rollback", auto, autoReq, spec(clean), spec(withContainer(`"CapabilityAdd":["SYS_ADMIN"]`)), hardened, "", http.StatusNoContent},
		{"current spec violation restored by automatic rollback", auto, autoReq, spec(withContainer(`"CapabilityAdd":["SYS_ADMIN"]`)), spec(clean), hardened, "", http.StatusForbidden},
		{"warn forwards the violation", manual, `{}`, spec(clean), spec(withContainer(`"CapabilityAdd":["SYS_ADMIN"]`)), hardened, "warn", http.StatusNoContent},
		{"policy with no workload rules", manual, `{}`, spec(clean), spec(withContainer(`"CapabilityAdd":["SYS_ADMIN"],"Sysctls":{"a":"b"}`)), ServiceOptions{AllowAllRegistries: true, AllowAllCapabilities: true, AllowSysctls: true}, "", http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inspector := NewDockerServiceInspectorWithRoundTripper(roundTripFunc(func(*http.Request) (*http.Response, error) {
				return dockerInspectResponse(http.StatusOK, fmt.Sprintf(`{"Version":{"Index":7},"Spec":%s,"PreviousSpec":%s}`, tc.current, tc.previous)), nil
			}))
			svc := tc.service
			svc.AllowHostNetwork = true
			h := ResourceLimitGuardWithOptions(testLogger(), ResourceLimitGuardOptions{
				PolicyConfig:             PolicyConfig{DenyResponseVerbosity: DenyResponseVerbosityVerbose, Service: svc},
				InspectService:           inspector,
				CheckStoredServiceMounts: true,
			})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			req := httptest.NewRequest(http.MethodPost, "/services/example/update"+tc.target, strings.NewReader(tc.body))
			meta := &logging.RequestMeta{RolloutMode: tc.rollout}
			req = req.WithContext(logging.WithMeta(req.Context(), meta))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d (body %q)", rec.Code, tc.status, rec.Body.String())
			}
			for _, leaked := range []string{"SYS_ADMIN", "evil.example", "syslog", "ip_forward"} {
				if strings.Contains(rec.Body.String(), leaked) || strings.Contains(meta.Reason, leaked) {
					t.Errorf("stored spec value %q exposed in denial diagnostics", leaked)
				}
			}
			if tc.rollout == "warn" && meta.Decision != logging.DecisionWouldDeny {
				t.Errorf("decision = %q, want would-deny", meta.Decision)
			}
		})
	}
}
