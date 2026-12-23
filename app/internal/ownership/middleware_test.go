package ownership

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type inspectResult struct {
	labels map[string]string
	found  bool
	err    error
}

type execResult struct {
	containerID string
	found       bool
	err         error
}

type fakeInspector struct {
	resources map[string]map[string]inspectResult
	execs     map[string]execResult
}

func (f fakeInspector) inspectResource(_ context.Context, kind dockerresource.Kind, id string) (map[string]string, bool, error) {
	if f.resources == nil {
		return nil, false, nil
	}
	result, ok := f.resources[string(kind)][id]
	if !ok {
		return nil, false, nil
	}
	return result.labels, result.found, result.err
}

func (f fakeInspector) inspectExec(_ context.Context, id string) (string, bool, error) {
	if f.execs == nil {
		return "", false, nil
	}
	result, ok := f.execs[id]
	if !ok {
		return "", false, nil
	}
	return result.containerID, result.found, result.err
}

type resourceInspectCall struct {
	kind dockerresource.Kind
	id   string
}

type recordingInspector struct {
	resources map[string]map[string]inspectResult
	calls     []resourceInspectCall
}

func (f *recordingInspector) inspectResource(_ context.Context, kind dockerresource.Kind, id string) (map[string]string, bool, error) {
	f.calls = append(f.calls, resourceInspectCall{kind: kind, id: id})
	if f.resources == nil {
		return nil, false, nil
	}
	result, ok := f.resources[string(kind)][id]
	if !ok {
		return nil, false, nil
	}
	return result.labels, result.found, result.err
}

func (f *recordingInspector) inspectExec(_ context.Context, _ string) (string, bool, error) {
	return "", false, nil
}

func TestMiddlewareAddsOwnerLabelToContainerCreate(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	handler := middlewareWithDeps(testLogger(), opts, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		labels, ok := body["Labels"].(map[string]any)
		if !ok {
			t.Fatalf("Labels = %#v, want object", body["Labels"])
		}
		if got := labels["com.sockguard.owner"]; got != "job-123" {
			t.Fatalf("owner label = %#v, want job-123", got)
		}
		if got := labels["existing"]; got != "value" {
			t.Fatalf("existing label = %#v, want value", got)
		}
		w.WriteHeader(http.StatusAccepted)
	}))

	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Labels":{"existing":"value"}}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusAccepted)
	}
}

func TestMiddlewareNormalizesSingleVariantContainerCreateLabels(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		body       string
		wantLabels map[string]string
	}{
		{
			name: "lowercase labels only canonicalized",
			body: `{"labels":{"existing":"value"}}`,
			wantLabels: map[string]string{
				"com.sockguard.owner": "job-123",
				"existing":            "value",
			},
		},
		{
			name: "label keys remain case sensitive",
			body: `{"Labels":{"MyApp":"1","myapp":"2"}}`,
			wantLabels: map[string]string{
				"com.sockguard.owner": "job-123",
				"MyApp":               "1",
				"myapp":               "2",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
			handler := middlewareWithDeps(testLogger(), opts, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatalf("read body: %v", err)
				}
				if strings.Contains(string(raw), `"labels":`) {
					t.Fatalf("rewritten body retained lowercase labels key: %s", raw)
				}

				var body map[string]any
				if err := json.Unmarshal(raw, &body); err != nil {
					t.Fatalf("decode body: %v", err)
				}
				var foldedLabelKeys []string
				for key := range body {
					if strings.EqualFold(key, "Labels") {
						foldedLabelKeys = append(foldedLabelKeys, key)
					}
				}
				if len(foldedLabelKeys) != 1 || foldedLabelKeys[0] != "Labels" {
					t.Fatalf("case-folded label keys = %#v, want exactly [Labels]", foldedLabelKeys)
				}

				labels := nestedMapAnyForTest(t, body, "Labels")
				for key, want := range tt.wantLabels {
					if got := labels[key]; got != want {
						t.Fatalf("%s label = %#v, want %s", key, got, want)
					}
				}
				w.WriteHeader(http.StatusAccepted)
			}))

			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusAccepted {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusAccepted)
			}
		})
	}
}

func TestMiddlewareRejectsDuplicateCaseVariantContainerCreateKeys(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
	}{
		{
			name: "top-level Labels shadow",
			body: `{"Image":"busybox:1.37","Labels":{"existing":"value"},"labels":{"com.sockguard.owner":"attacker"}}`,
		},
		{
			name: "top-level HostConfig shadow",
			body: `{"Image":"x","HostConfig":{"Privileged":false},"hostconfig":{"Privileged":true}}`,
		},
		{
			name: "nested Privileged shadow",
			body: `{"Image":"x","HostConfig":{"Privileged":false,"privileged":true}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
			forwarded := false
			handler := middlewareWithDeps(testLogger(), opts, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				forwarded = true
				t.Fatal("duplicate case-variant container create body was forwarded")
			}))

			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
			if forwarded {
				t.Fatal("duplicate case-variant body was forwarded")
			}
		})
	}
}

func TestMiddlewareNormalizesSingleVariantServiceLabels(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name                string
		path                string
		body                string
		wantStatus          int
		wantServiceLabels   map[string]string
		wantContainerLabels map[string]string
	}{
		{
			name:       "service create lowercase labels and parents",
			path:       "/services/create",
			body:       `{"Name":"web","labels":{"existing":"service"},"tasktemplate":{"containerspec":{"labels":{"workload":"api"}}}}`,
			wantStatus: http.StatusOK,
			wantServiceLabels: map[string]string{
				"com.sockguard.owner": "job-123",
				"existing":            "service",
			},
			wantContainerLabels: map[string]string{
				"com.sockguard.owner": "job-123",
				"workload":            "api",
			},
		},
		{
			name:       "service update lowercase labels and parents",
			path:       "/services/web/update",
			body:       `{"labels":{"existing":"service"},"tasktemplate":{"containerspec":{"labels":{"workload":"api"}}}}`,
			wantStatus: http.StatusAccepted,
			wantServiceLabels: map[string]string{
				"com.sockguard.owner": "job-123",
				"existing":            "service",
			},
			wantContainerLabels: map[string]string{
				"com.sockguard.owner": "job-123",
				"workload":            "api",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
			fi := fakeInspector{resources: map[string]map[string]inspectResult{
				string(dockerresource.KindService): {
					"web": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
				},
			}}
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatalf("read body: %v", err)
				}

				var body map[string]any
				if err := json.Unmarshal(raw, &body); err != nil {
					t.Fatalf("decode body: %v", err)
				}

				serviceLabels := assertSingleCanonicalObjectKeyForTest(t, body, "Labels")
				for key, want := range tt.wantServiceLabels {
					if got := serviceLabels[key]; got != want {
						t.Fatalf("service Labels[%q] = %#v, want %q; body=%s", key, got, want, raw)
					}
				}

				taskTemplate := assertSingleCanonicalObjectKeyForTest(t, body, "TaskTemplate")
				containerSpec := assertSingleCanonicalObjectKeyForTest(t, taskTemplate, "ContainerSpec")
				containerLabels := assertSingleCanonicalObjectKeyForTest(t, containerSpec, "Labels")
				for key, want := range tt.wantContainerLabels {
					if got := containerLabels[key]; got != want {
						t.Fatalf("container Labels[%q] = %#v, want %q; body=%s", key, got, want, raw)
					}
				}
				w.WriteHeader(tt.wantStatus)
			}))

			req := httptest.NewRequest(http.MethodPost, tt.path, strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, tt.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestMiddlewareRejectsDuplicateCaseVariantServiceKeys(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		path string
		body string
	}{
		{
			name: "service create top-level Labels shadow",
			path: "/services/create",
			body: `{"Labels":{"existing":"service"},"labels":{"com.sockguard.owner":"attacker"},"TaskTemplate":{"ContainerSpec":{"Labels":{"workload":"api"}}}}`,
		},
		{
			name: "service create TaskTemplate shadow",
			path: "/services/create",
			body: `{"TaskTemplate":{"ContainerSpec":{"Labels":{"workload":"api"}}},"tasktemplate":{"ContainerSpec":{"Labels":{"workload":"evil"}}}}`,
		},
		{
			name: "service update top-level Labels shadow",
			path: "/services/web/update",
			body: `{"Labels":{"existing":"service"},"labels":{"com.sockguard.owner":"attacker"},"TaskTemplate":{"ContainerSpec":{"Labels":{"workload":"api"}}}}`,
		},
		{
			name: "service update TaskTemplate shadow",
			path: "/services/web/update",
			body: `{"TaskTemplate":{"ContainerSpec":{"Labels":{"workload":"api"}}},"tasktemplate":{"ContainerSpec":{"Labels":{"workload":"evil"}}}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
			forwarded := false
			handler := middlewareWithDeps(testLogger(), opts, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				forwarded = true
				t.Fatal("duplicate case-variant service body was forwarded")
			}))

			req := httptest.NewRequest(http.MethodPost, tt.path, strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
			if forwarded {
				t.Fatal("duplicate case-variant body was forwarded")
			}
		})
	}
}

func TestMiddlewareRejectsDuplicateCaseVariantContainerCreateHostConfigKeys(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
	}{
		{
			name: "top-level HostConfig shadow",
			body: `{"Image":"x","HostConfig":{"Privileged":false},"hostconfig":{"Privileged":true}}`,
		},
		{
			name: "nested Privileged shadow",
			body: `{"Image":"x","HostConfig":{"Privileged":false,"privileged":true}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
			forwarded := false
			handler := middlewareWithDeps(testLogger(), opts, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				forwarded = true
				t.Fatal("duplicate case-variant container create body was forwarded")
			}))

			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
			if forwarded {
				t.Fatal("duplicate case-variant body was forwarded")
			}
		})
	}
}

func TestMiddlewareDeniesCrossOwnerContainerCreateNamespaceSharing(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	// dockerd only takes "private" and "host" for CgroupnsMode. Podman's
	// compat create parses it like the others, and "container:<ref>" joins
	// that container's cgroup namespace.
	fields := []string{"NetworkMode", "PidMode", "IpcMode", "UTSMode", "UsernsMode", "CgroupnsMode"}

	for _, field := range fields {
		t.Run(field, func(t *testing.T) {
			fi := fakeInspector{
				resources: map[string]map[string]inspectResult{
					"containers": {
						"target": {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true},
					},
				},
			}
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("expected cross-owner namespace-sharing create to be denied")
			}))

			body := fmt.Sprintf(`{"Image":"busybox","HostConfig":{%q:"container:target"}}`, field)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "namespace-sharing target container") || !strings.Contains(rec.Body.String(), "target") {
				t.Fatalf("deny body = %q, want namespace-sharing target denial", rec.Body.String())
			}
		})
	}
}

func TestMiddlewareDeniesCrossOwnerContainerCreateEmbeddedResources(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
		kind dockerresource.Kind
		id   string
	}{
		{
			name: "image",
			body: `{"Image":"registry.example/other/app:latest"}`,
			kind: dockerresource.KindImage,
			id:   "registry.example/other/app:latest",
		},
		{
			name: "bind string named volume",
			body: `{"HostConfig":{"Binds":["other-data:/data:ro"]}}`,
			kind: dockerresource.KindVolume,
			id:   "other-data",
		},
		{
			name: "structured named volume",
			body: `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"other-data","Target":"/data"}]}}`,
			kind: dockerresource.KindVolume,
			id:   "other-data",
		},
		{
			name: "network mode custom network",
			body: `{"HostConfig":{"NetworkMode":"other-net"}}`,
			kind: dockerresource.KindNetwork,
			id:   "other-net",
		},
		{
			name: "create-time network endpoint",
			body: `{"NetworkingConfig":{"EndpointsConfig":{"other-net":{}}}}`,
			kind: dockerresource.KindNetwork,
			id:   "other-net",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner", AllowUnownedImages: true}
			fi := &recordingInspector{
				resources: map[string]map[string]inspectResult{
					string(tt.kind): {
						tt.id: {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true},
					},
				},
			}
			forwarded := false
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				forwarded = true
			}))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body))
			handler.ServeHTTP(rec, req)

			if forwarded {
				t.Fatal("cross-owner embedded resource reference was forwarded")
			}
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
			}
			if !slices.Contains(fi.calls, resourceInspectCall{kind: tt.kind, id: tt.id}) {
				t.Fatalf("inspect calls = %#v, want %s %q", fi.calls, tt.kind, tt.id)
			}
		})
	}
}

func TestMiddlewareDeniesCrossOwnerServiceEmbeddedResources(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		path string
		body string
		kind dockerresource.Kind
		id   string
	}{
		{
			name: "image on create",
			path: "/services/create",
			body: `{"TaskTemplate":{"ContainerSpec":{"Image":"registry.example/other/app:latest"}}}`,
			kind: dockerresource.KindImage,
			id:   "registry.example/other/app:latest",
		},
		{
			name: "named volume on create",
			path: "/services/create",
			body: `{"TaskTemplate":{"ContainerSpec":{"Mounts":[{"Type":"volume","Source":"other-data","Target":"/data"}]}}}`,
			kind: dockerresource.KindVolume,
			id:   "other-data",
		},
		{
			name: "network on create",
			path: "/services/create",
			body: `{"TaskTemplate":{"ContainerSpec":{}},"Networks":[{"Target":"other-net"}]}`,
			kind: dockerresource.KindNetwork,
			id:   "other-net",
		},
		{
			name: "secret on create",
			path: "/services/create",
			body: `{"TaskTemplate":{"ContainerSpec":{"Secrets":[{"SecretID":"other-secret","SecretName":"db-password"}]}}}`,
			kind: dockerresource.KindSecret,
			id:   "other-secret",
		},
		{
			name: "config on update",
			path: "/services/current/update",
			body: `{"TaskTemplate":{"ContainerSpec":{"Configs":[{"ConfigID":"other-config","ConfigName":"app.conf"}]}}}`,
			kind: dockerresource.KindConfig,
			id:   "other-config",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner", AllowUnownedImages: true}
			fi := &recordingInspector{
				resources: map[string]map[string]inspectResult{
					string(tt.kind): {
						tt.id: {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true},
					},
					"services": {
						"current": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
					},
				},
			}
			forwarded := false
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				forwarded = true
			}))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, tt.path, strings.NewReader(tt.body))
			handler.ServeHTTP(rec, req)

			if forwarded {
				t.Fatal("cross-owner embedded service resource reference was forwarded")
			}
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
			}
			if !slices.Contains(fi.calls, resourceInspectCall{kind: tt.kind, id: tt.id}) {
				t.Fatalf("inspect calls = %#v, want %s %q", fi.calls, tt.kind, tt.id)
			}
		})
	}
}

func TestMiddlewareDeniesCrossOwnerServiceSecretByNameWhenIDEmpty(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	fi := &recordingInspector{
		resources: map[string]map[string]inspectResult{
			"secrets": {
				"other-secret": {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true},
			},
		},
	}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("service secret reference resolved by name was forwarded")
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(
		`{"TaskTemplate":{"ContainerSpec":{"Secrets":[{"SecretID":"","SecretName":"other-secret"}]}}}`,
	))
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	if !slices.Contains(fi.calls, resourceInspectCall{kind: dockerresource.KindSecret, id: "other-secret"}) {
		t.Fatalf("inspect calls = %#v, want secret other-secret", fi.calls)
	}
}

func TestMiddlewareAllowsSameOwnerContainerCreateEmbeddedResources(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner", AllowUnownedImages: true}
	fi := &recordingInspector{
		resources: map[string]map[string]inspectResult{
			"images": {
				"registry.example/team/app:latest": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
			},
			"volumes": {
				"team-data": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
			},
			"networks": {
				"team-net": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
			},
		},
	}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(
		`{"Image":"registry.example/team/app:latest","HostConfig":{"Binds":["team-data:/data"],"NetworkMode":"team-net"},"NetworkingConfig":{"EndpointsConfig":{"team-net":{}}}}`,
	))
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
	}
	wantCalls := []resourceInspectCall{
		{kind: dockerresource.KindImage, id: "registry.example/team/app:latest"},
		{kind: dockerresource.KindVolume, id: "team-data"},
		{kind: dockerresource.KindNetwork, id: "team-net"},
	}
	for _, want := range wantCalls {
		if !slices.Contains(fi.calls, want) {
			t.Fatalf("inspect calls = %#v, missing %#v", fi.calls, want)
		}
	}
	if len(fi.calls) != len(wantCalls) {
		t.Fatalf("inspect calls = %#v, want each embedded resource exactly once", fi.calls)
	}
}

func TestMiddlewareAppliesUnownedPolicyToEmbeddedResources(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name               string
		body               string
		kind               dockerresource.Kind
		id                 string
		allowUnownedImages bool
		wantStatus         int
	}{
		{
			name:               "unowned image allowed by compatibility option",
			body:               `{"Image":"busybox:latest"}`,
			kind:               dockerresource.KindImage,
			id:                 "busybox:latest",
			allowUnownedImages: true,
			wantStatus:         http.StatusNoContent,
		},
		{
			name:       "unowned image denied in strict mode",
			body:       `{"Image":"busybox:latest"}`,
			kind:       dockerresource.KindImage,
			id:         "busybox:latest",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "unowned named volume denied",
			body:       `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"shared-data"}]}}`,
			kind:       dockerresource.KindVolume,
			id:         "shared-data",
			wantStatus: http.StatusForbidden,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := Options{
				Owner:              "job-123",
				LabelKey:           "com.sockguard.owner",
				AllowUnownedImages: tt.allowUnownedImages,
			}
			fi := fakeInspector{
				resources: map[string]map[string]inspectResult{
					string(tt.kind): {
						tt.id: {labels: map[string]string{}, found: true},
					},
				},
			}
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body))
			handler.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, tt.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestMiddlewareDeniesUnresolvedEmbeddedResources(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
		kind dockerresource.Kind
		id   string
	}{
		{
			name: "missing image is not an unlabeled image",
			body: `{"Image":"missing:latest"}`,
			kind: dockerresource.KindImage,
			id:   "missing:latest",
		},
		{
			name: "missing named volume",
			body: `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"missing-data"}]}}`,
			kind: dockerresource.KindVolume,
			id:   "missing-data",
		},
		{
			name: "missing custom network",
			body: `{"NetworkingConfig":{"EndpointsConfig":{"missing-net":{}}}}`,
			kind: dockerresource.KindNetwork,
			id:   "missing-net",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fi := &recordingInspector{}
			handler := middlewareWithDeps(
				testLogger(),
				Options{Owner: "job-123", LabelKey: "com.sockguard.owner", AllowUnownedImages: true},
				fi.inspectResource,
				fi.inspectExec,
			)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("unresolved embedded resource reference was forwarded")
			}))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body))
			handler.ServeHTTP(rec, req)

			// 404, not 403: the reference named nothing the daemon could
			// resolve, and ownership reports an unresolvable target the same
			// way whether it is named by the URL or embedded in the body.
			if rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusNotFound, rec.Body.String())
			}
			if !slices.Contains(fi.calls, resourceInspectCall{kind: tt.kind, id: tt.id}) {
				t.Fatalf("inspect calls = %#v, want %s %q", fi.calls, tt.kind, tt.id)
			}
			if !strings.Contains(rec.Body.String(), "could not resolve") {
				t.Fatalf("deny body = %q, want unresolved reference reason", rec.Body.String())
			}
		})
	}
}

func TestMiddlewareDeniesCrossOwnerContainerCreateNamespaceSharingCaseInsensitiveKeys(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		body string
	}{
		{
			name: "exact-case HostConfig NetworkMode",
			body: `{"Image":"busybox","HostConfig":{"NetworkMode":"container:target"}}`,
		},
		{
			name: "exact-case HostConfig UTSMode",
			body: `{"Image":"busybox","HostConfig":{"UTSMode":"container:target"}}`,
		},
		{
			name: "lowercase hostconfig networkmode",
			body: `{"Image":"busybox","hostconfig":{"networkmode":"container:target"}}`,
		},
		{
			name: "lowercase hostconfig utsmode",
			body: `{"Image":"busybox","hostconfig":{"utsmode":"container:target"}}`,
		},
		{
			name: "exact-case HostConfig CgroupnsMode",
			body: `{"Image":"busybox","HostConfig":{"CgroupnsMode":"container:target"}}`,
		},
		{
			name: "lowercase hostconfig cgroupnsmode",
			body: `{"Image":"busybox","hostconfig":{"cgroupnsmode":"container:target"}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
			fi := fakeInspector{
				resources: map[string]map[string]inspectResult{
					"containers": {
						"target": {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true},
					},
				},
			}
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("expected cross-owner namespace-sharing create to be denied")
			}))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body))
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "namespace-sharing target container") || !strings.Contains(rec.Body.String(), "target") {
				t.Fatalf("deny body = %q, want namespace-sharing target denial", rec.Body.String())
			}
		})
	}
}

func TestMiddlewareAllowsSameOwnerContainerCreateNamespaceSharingAndInjectsLabel(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	fi := fakeInspector{
		resources: map[string]map[string]inspectResult{
			"containers": {
				"sidecar": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
			},
			"images": {
				"busybox": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
			},
		},
	}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		labels := nestedMapAnyForTest(t, body, "Labels")
		if got := labels["existing"]; got != "value" {
			t.Fatalf("existing label = %#v, want value", got)
		}
		if got := labels["com.sockguard.owner"]; got != "job-123" {
			t.Fatalf("owner label = %#v, want job-123", got)
		}
		hostConfig := nestedMapAnyForTest(t, body, "HostConfig")
		if got := hostConfig["NetworkMode"]; got != "container:sidecar" {
			t.Fatalf("NetworkMode = %#v, want container:sidecar", got)
		}
		w.WriteHeader(http.StatusAccepted)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Image":"busybox","Labels":{"existing":"value"},"HostConfig":{"NetworkMode":"container:sidecar"}}`))
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusAccepted, rec.Body.String())
	}
}

func TestMiddlewareAllowsSameOwnerContainerCreateUTSNamespaceSharingAndInjectsLabel(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	fi := fakeInspector{
		resources: map[string]map[string]inspectResult{
			"containers": {
				"sidecar": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
			},
			"images": {
				"busybox": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
			},
		},
	}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		labels := nestedMapAnyForTest(t, body, "Labels")
		if got := labels["existing"]; got != "value" {
			t.Fatalf("existing label = %#v, want value", got)
		}
		if got := labels["com.sockguard.owner"]; got != "job-123" {
			t.Fatalf("owner label = %#v, want job-123", got)
		}
		hostConfig := nestedMapAnyForTest(t, body, "HostConfig")
		if got := hostConfig["UTSMode"]; got != "container:sidecar" {
			t.Fatalf("UTSMode = %#v, want container:sidecar", got)
		}
		w.WriteHeader(http.StatusAccepted)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Image":"busybox","Labels":{"existing":"value"},"HostConfig":{"UTSMode":"container:sidecar"}}`))
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusAccepted, rec.Body.String())
	}
}

func TestMiddlewareContainerCreateNamespaceSharingLookupMisses(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	tests := []struct {
		name    string
		result  inspectResult
		reached bool
		code    int
	}{
		// A target that resolves to nothing sockguard can inspect fails closed:
		// the daemon must not get a chance to resolve a name that ownership
		// policy could not authorize.
		// 404 rather than 403 because nothing resolved; the request is still
		// refused without the daemon seeing it.
		{name: "not found fails closed", result: inspectResult{found: false}, reached: false, code: http.StatusNotFound},
		// An inspect *error* fails closed with 502, matching every other
		// ownership check: allowOwnershipRequest propagates the error and the
		// middleware maps it to reasonCodeOwnerPolicyLookupFailed. A lookup
		// failure must never silently bypass the cross-owner gate.
		{name: "inspect error fails closed", result: inspectResult{err: errors.New("inspect failed")}, reached: false, code: http.StatusBadGateway},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fi := fakeInspector{
				resources: map[string]map[string]inspectResult{
					"containers": {
						"target": tt.result,
					},
				},
			}
			reached := false
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached = true
				w.WriteHeader(http.StatusNoContent)
			}))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"HostConfig":{"NetworkMode":"container:target"}}`))
			handler.ServeHTTP(rec, req)

			if reached != tt.reached {
				t.Fatalf("handler reached = %v, want %v", reached, tt.reached)
			}
			if rec.Code != tt.code {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, tt.code, rec.Body.String())
			}
		})
	}
}

func TestMiddlewareDeniesUnlabeledContainerCreateNamespaceSharingTarget(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	fi := fakeInspector{
		resources: map[string]map[string]inspectResult{
			"containers": {
				"target": {labels: map[string]string{}, found: true},
			},
		},
	}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected unlabeled namespace-sharing target to be denied")
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"HostConfig":{"NetworkMode":"container:target"}}`))
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
}

func TestMiddlewareAllowCrossOwnerNamespaceSharingBypassesTargetLookup(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner", AllowCrossOwnerNamespaceSharing: true}
	fi := &recordingInspector{
		resources: map[string]map[string]inspectResult{
			"containers": {
				"target": {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true},
			},
		},
	}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		labels := nestedMapAnyForTest(t, body, "Labels")
		if got := labels["com.sockguard.owner"]; got != "job-123" {
			t.Fatalf("owner label = %#v, want job-123", got)
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"HostConfig":{"NetworkMode":"container:target"}}`))
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
	}
	if len(fi.calls) != 0 {
		t.Fatalf("namespace target lookups = %#v, want none when AllowCrossOwnerNamespaceSharing is true", fi.calls)
	}
}

func TestMiddlewareDeniesFirstCrossOwnerContainerCreateNamespaceSharingRef(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	fi := &recordingInspector{
		resources: map[string]map[string]inspectResult{
			"containers": {
				"cross": {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true},
				"same":  {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
			},
		},
	}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected first cross-owner namespace-sharing ref to be denied")
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"HostConfig":{"NetworkMode":"container:cross","PidMode":"container:same"}}`))
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "namespace-sharing target container") || !strings.Contains(rec.Body.String(), "cross") {
		t.Fatalf("deny body = %q, want first cross-owner ref", rec.Body.String())
	}
	if len(fi.calls) != 1 || fi.calls[0].id != "cross" {
		t.Fatalf("inspect calls = %#v, want exactly first ref cross", fi.calls)
	}
}

func TestMiddlewareDedupesContainerCreateNamespaceSharingRefs(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	fi := &recordingInspector{
		resources: map[string]map[string]inspectResult{
			"containers": {
				"same": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
			},
		},
	}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"HostConfig":{"NetworkMode":"container:same","PidMode":" container:same ","IpcMode":"Container:same"}}`))
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
	}
	if len(fi.calls) != 1 || fi.calls[0].kind != dockerresource.KindContainer || fi.calls[0].id != "same" {
		t.Fatalf("inspect calls = %#v, want one container lookup for same", fi.calls)

	}
}

func TestMiddlewareNoOpWhenOwnerEmpty(t *testing.T) {
	t.Parallel()
	reached := false
	handler := middlewareWithDeps(testLogger(), Options{}, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/info", nil)
	handler.ServeHTTP(rec, req)

	if !reached || rec.Code != http.StatusNoContent {
		t.Fatalf("reached=%v status=%d, want true/204", reached, rec.Code)
	}
}

func TestMiddlewareInjectsOwnerFilterIntoContainerList(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	handler := middlewareWithDeps(testLogger(), opts, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		filtersJSON := r.URL.Query().Get("filters")
		if filtersJSON == "" {
			t.Fatal("expected filters query")
		}
		var filters map[string]any
		if err := json.NewDecoder(strings.NewReader(filtersJSON)).Decode(&filters); err != nil {
			t.Fatalf("decode filters: %v", err)
		}
		values, ok := filters["label"].([]any)
		if !ok {
			t.Fatalf("label filters = %#v, want array", filters["label"])
		}
		got := make([]string, 0, len(values))
		for _, value := range values {
			got = append(got, value.(string))
		}
		// A client label whose key differs from the owner key is kept and ANDs
		// with the owner selector; the owner selector comes first.
		if len(got) != 2 || got[0] != "com.sockguard.owner=job-123" || got[1] != "existing=1" {
			t.Fatalf("label filters = %#v, want [com.sockguard.owner=job-123 existing=1]", got)
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/containers/json?filters=%7B%22label%22%3A%5B%22existing%3D1%22%5D%7D", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestMiddlewareOwnerLabelFilterOverwritesClientSuppliedOwnerLabel(t *testing.T) {
	t.Parallel()
	// Attack: client sends filters={"label":["com.sockguard.owner=victim"]} to
	// list another tenant's containers. The proxy must drop it rather than
	// forward it alongside the enforced label: Docker's Swarm list endpoints
	// collapse `label` into a map[string]string over a randomly-ordered
	// Args.Get, so the victim value could win the key.
	opts := Options{Owner: "attacker", LabelKey: "com.sockguard.owner"}
	handler := middlewareWithDeps(testLogger(), opts, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		filtersJSON := r.URL.Query().Get("filters")
		var filters map[string][]string
		if err := json.NewDecoder(strings.NewReader(filtersJSON)).Decode(&filters); err != nil {
			t.Fatalf("decode filters: %v", err)
		}
		labelFilters := filters["label"]
		if len(labelFilters) != 1 {
			t.Fatalf("label filter count = %d, want exactly 1; got %v", len(labelFilters), labelFilters)
		}
		if labelFilters[0] != "com.sockguard.owner=attacker" {
			t.Fatalf("label filter = %q, want com.sockguard.owner=attacker (victim label must not appear)", labelFilters[0])
		}
		for _, lf := range labelFilters {
			if strings.Contains(lf, "victim") {
				t.Fatalf("victim label leaked into upstream filter: %q", lf)
			}
		}
		w.WriteHeader(http.StatusOK)
	}))

	victimFilter := `{"label":["com.sockguard.owner=victim"]}`
	req := httptest.NewRequest(http.MethodGet, "/containers/json?filters="+victimFilter, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
}

func TestMiddlewareInjectsOwnerFilterIntoExpandedControlPlaneLists(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}

	tests := []struct {
		name          string
		target        string
		wantFilterKey string
	}{
		{name: "services", target: "/services", wantFilterKey: "label"},
		{name: "tasks", target: "/tasks", wantFilterKey: "label"},
		{name: "secrets", target: "/secrets", wantFilterKey: "label"},
		{name: "configs", target: "/configs", wantFilterKey: "label"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := middlewareWithDeps(testLogger(), opts, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				filtersJSON := r.URL.Query().Get("filters")
				if filtersJSON == "" {
					t.Fatal("expected filters query")
				}
				var filters map[string]any
				if err := json.NewDecoder(strings.NewReader(filtersJSON)).Decode(&filters); err != nil {
					t.Fatalf("decode filters: %v", err)
				}
				values, ok := filters[tt.wantFilterKey].([]any)
				if !ok {
					t.Fatalf("%s filters = %#v, want array", tt.wantFilterKey, filters[tt.wantFilterKey])
				}
				got := make([]string, 0, len(values))
				for _, value := range values {
					got = append(got, value.(string))
				}
				if !slices.Contains(got, "com.sockguard.owner=job-123") {
					t.Fatalf("%s filters = %#v, want owner label", tt.wantFilterKey, got)
				}
				w.WriteHeader(http.StatusOK)
			}))

			req := httptest.NewRequest(http.MethodGet, tt.target, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
			}
		})
	}
}

func TestMiddlewareInjectsOwnerFilterIntoNodesListWithNodeLabel(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}

	handler := middlewareWithDeps(testLogger(), opts, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		filtersJSON := r.URL.Query().Get("filters")
		if filtersJSON == "" {
			t.Fatal("expected filters query")
		}
		var filters map[string]any
		if err := json.NewDecoder(strings.NewReader(filtersJSON)).Decode(&filters); err != nil {
			t.Fatalf("decode filters: %v", err)
		}
		values, ok := filters["node.label"].([]any)
		if !ok {
			t.Fatalf("node.label filters = %#v, want array", filters["node.label"])
		}
		got := make([]string, 0, len(values))
		for _, value := range values {
			got = append(got, value.(string))
		}
		if !slices.Contains(got, "com.sockguard.owner=job-123") {
			t.Fatalf("node.label filters = %#v, want owner label", got)
		}
		if _, ok := filters["label"]; ok {
			t.Fatalf("unexpected generic label filter for /nodes: %#v", filters["label"])
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/nodes", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestMiddlewareReturnsBadRequestForInvalidMutationInput(t *testing.T) {
	t.Parallel()
	t.Run("invalid labels object", func(t *testing.T) {
		handler := middlewareWithDeps(testLogger(), Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("expected invalid create body to be denied")
		}))

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Labels":"bad"}`))
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
		}
	})

	t.Run("invalid filters", func(t *testing.T) {
		handler := middlewareWithDeps(testLogger(), Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("expected invalid filters to be denied")
		}))

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/containers/json?filters=%7B%22label%22%3A%22bad%22%7D", nil)
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
		}
	})
}

func TestMiddlewareDeniesCrossOwnerContainerAccess(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	fi := fakeInspector{
		resources: map[string]map[string]inspectResult{
			"containers": {
				"abc123": {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true},
			},
		},
	}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected cross-owner container access to be denied")
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/containers/abc123/attach", nil)
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "owner policy denied access") {
		t.Fatalf("deny body = %q, want owner policy denial", rec.Body.String())
	}
}

func TestMiddlewareDeniesCrossOwnerNetworkMembershipChanges(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		path string
		body string
	}{
		{
			name: "Docker-compatible connect",
			path: "/networks/team-net/connect",
			body: `{"Container":"foreign-container","EndpointConfig":{"Aliases":["keep-me"]}}`,
		},
		{
			name: "Docker-compatible disconnect",
			path: "/networks/team-net/disconnect",
			body: `{"Container":"foreign-container","Force":true}`,
		},
		{
			name: "native libpod connect",
			path: "/libpod/networks/team-net/connect",
			body: `{"container":"foreign-container","aliases":["keep-me"],"static_ips":["10.89.0.42"]}`,
		},
		{
			name: "native libpod disconnect",
			path: "/libpod/networks/team-net/disconnect",
			body: `{"Container":"foreign-container","Force":true}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			for _, foreign := range []dockerresource.Kind{dockerresource.KindNetwork, dockerresource.KindContainer} {
				t.Run("foreign "+string(foreign), func(t *testing.T) {
					t.Parallel()
					ownerFor := func(kind dockerresource.Kind) string {
						if kind == foreign {
							return "job-999"
						}
						return "job-123"
					}
					opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
					fi := &recordingInspector{
						resources: map[string]map[string]inspectResult{
							"networks": {
								"team-net": {labels: map[string]string{"com.sockguard.owner": ownerFor(dockerresource.KindNetwork)}, found: true},
							},
							"containers": {
								"foreign-container": {labels: map[string]string{"com.sockguard.owner": ownerFor(dockerresource.KindContainer)}, found: true},
							},
						},
					}
					forwarded := false
					handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						forwarded = true
						w.WriteHeader(http.StatusNoContent)
					}))

					rec := httptest.NewRecorder()
					req := httptest.NewRequest(http.MethodPost, tt.path, strings.NewReader(tt.body))
					handler.ServeHTTP(rec, req)

					if forwarded {
						t.Fatal("cross-owner network membership change was forwarded")
					}
					if rec.Code != http.StatusForbidden {
						t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
					}
					wantCall := resourceInspectCall{kind: foreign, id: "foreign-container"}
					if foreign == dockerresource.KindNetwork {
						wantCall.id = "team-net"
					}
					if !slices.Contains(fi.calls, wantCall) {
						t.Fatalf("inspect calls = %#v, want %#v", fi.calls, wantCall)
					}
				})
			}
		})
	}
}

func TestMiddlewareForwardsNetworkMembershipBodyUnchanged(t *testing.T) {
	t.Parallel()
	const body = `{"EndpointConfig": {"z":1,"a":2},  "Container": "web"}`
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	fi := &recordingInspector{
		resources: map[string]map[string]inspectResult{
			"networks": {
				"team-net": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
			},
			"containers": {
				"web": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
			},
		},
	}
	var gotBody string
	var gotLength int64
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		gotBody = string(raw)
		gotLength = r.ContentLength
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/networks/team-net/connect", strings.NewReader(body)))

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
	}
	if gotBody != body || gotLength != int64(len(body)) {
		t.Fatalf("upstream body = %q (len %d), want %q (len %d)", gotBody, gotLength, body, len(body))
	}
}

func TestMiddlewareFailsClosedWhenNetworkMembershipContainerIsUnresolved(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		path string
		body string
	}{
		{name: "Docker-compatible connect", path: "/networks/team-net/connect", body: `{"Container":"missing-container"}`},
		{name: "Docker-compatible disconnect", path: "/networks/team-net/disconnect", body: `{"Container":"missing-container"}`},
		{name: "native libpod connect", path: "/libpod/networks/team-net/connect", body: `{"container":"missing-container"}`},
		{name: "native libpod disconnect", path: "/libpod/networks/team-net/disconnect", body: `{"Container":"missing-container"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fi := &recordingInspector{resources: map[string]map[string]inspectResult{
				"networks": {
					"team-net": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
				},
			}}
			forwarded := false
			handler := middlewareWithDeps(testLogger(), Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				forwarded = true
				w.WriteHeader(http.StatusNoContent)
			}))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, tt.path, strings.NewReader(tt.body))
			handler.ServeHTTP(rec, req)

			if forwarded {
				t.Fatal("unresolved network membership change was forwarded")
			}
			if rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusNotFound, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "could not resolve") {
				t.Fatalf("deny body = %q, want unresolved-resource reason", rec.Body.String())
			}
		})
	}
}

func TestMiddlewareAuthorizesBothNetworkMembershipResourcesAndPreservesBody(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		path      string
		body      string
		preserved string
		wantValue any
	}{
		{
			name:      "Docker-compatible connect endpoint options",
			path:      "/networks/team-net/connect",
			body:      `{"Container":"owned-container","EndpointConfig":{"Aliases":["keep-me"]}}`,
			preserved: "EndpointConfig",
			wantValue: map[string]any{"Aliases": []any{"keep-me"}},
		},
		{
			name:      "Docker-compatible disconnect force",
			path:      "/networks/team-net/disconnect",
			body:      `{"Container":"owned-container","Force":true}`,
			preserved: "Force",
			wantValue: true,
		},
		{
			name:      "native libpod connect endpoint options",
			path:      "/libpod/networks/team-net/connect",
			body:      `{"container":"owned-container","aliases":["keep-me"],"static_ips":["10.89.0.42"]}`,
			preserved: "static_ips",
			wantValue: []any{"10.89.0.42"},
		},
		{
			name:      "native libpod disconnect force",
			path:      "/libpod/networks/team-net/disconnect",
			body:      `{"Container":"owned-container","Force":true}`,
			preserved: "Force",
			wantValue: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
			fi := &recordingInspector{
				resources: map[string]map[string]inspectResult{
					"networks": {
						"team-net": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
					},
					"containers": {
						"owned-container": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
					},
				},
			}
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Fatalf("decode forwarded body: %v", err)
				}
				if got := body[tt.preserved]; !reflect.DeepEqual(got, tt.wantValue) {
					t.Fatalf("forwarded %s = %#v, want %#v", tt.preserved, got, tt.wantValue)
				}
				w.WriteHeader(http.StatusNoContent)
			}))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, tt.path, strings.NewReader(tt.body))
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
			}
			wantCalls := []resourceInspectCall{
				{kind: dockerresource.KindContainer, id: "owned-container"},
				{kind: dockerresource.KindNetwork, id: "team-net"},
			}
			for _, want := range wantCalls {
				if !slices.Contains(fi.calls, want) {
					t.Fatalf("inspect calls = %#v, missing %#v", fi.calls, want)
				}
			}
		})
	}
}

func TestMiddlewareRolloutModePassesOwnershipDenyThrough(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"warn", "audit"} {
		t.Run("mode="+mode, func(t *testing.T) {
			opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
			fi := fakeInspector{
				resources: map[string]map[string]inspectResult{
					"containers": {
						"abc123": {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true},
					},
				},
			}
			reached := false
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reached = true
				w.WriteHeader(http.StatusNoContent)
			}))

			meta := &logging.RequestMeta{RolloutMode: mode}
			req := httptest.NewRequest(http.MethodPost, "/containers/abc123/attach", nil)
			req = req.WithContext(logging.WithMeta(req.Context(), meta))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if !reached {
				t.Fatalf("expected inner handler to be reached under mode=%s", mode)
			}
			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want 204 (inner write) under mode=%s", rec.Code, mode)
			}
			if meta.Decision != logging.DecisionWouldDeny {
				t.Fatalf("meta.Decision = %q, want would_deny", meta.Decision)
			}
			if meta.ReasonCode != reasonCodeOwnerPolicyDeniedAccess {
				t.Fatalf("meta.ReasonCode = %q, want %q", meta.ReasonCode, reasonCodeOwnerPolicyDeniedAccess)
			}
		})
	}
}

func TestMiddlewareAllowsOwnedContainerAccess(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	fi := fakeInspector{
		resources: map[string]map[string]inspectResult{
			"containers": {
				"abc123": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true},
			},
		},
	}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/containers/abc123/start", nil)
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
}

func TestMiddlewareDeniesCrossOwnerExpandedControlPlaneAccess(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}

	tests := []struct {
		name       string
		target     string
		kind       string
		identifier string
	}{
		{name: "service inspect", target: "/services/web", kind: "services", identifier: "web"},
		{name: "service logs", target: "/services/web/logs", kind: "services", identifier: "web"},
		{name: "task inspect", target: "/tasks/task-1", kind: "tasks", identifier: "task-1"},
		{name: "task logs", target: "/tasks/task-1/logs", kind: "tasks", identifier: "task-1"},
		{name: "secret inspect", target: "/secrets/secret-1", kind: "secrets", identifier: "secret-1"},
		{name: "config inspect", target: "/configs/config-1", kind: "configs", identifier: "config-1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fi := fakeInspector{
				resources: map[string]map[string]inspectResult{
					tt.kind: {
						tt.identifier: {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true},
					},
				},
			}
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("expected cross-owner access to be denied")
			}))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, tt.target, nil)
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "owner policy denied access") {
				t.Fatalf("deny body = %q, want owner policy denial", rec.Body.String())
			}
		})
	}
}

func TestMiddlewareDeniesCrossOwnerNodeAndSwarmReads(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}

	tests := []struct {
		name       string
		target     string
		kind       string
		identifier string
	}{
		{name: "node inspect", target: "/nodes/node-1", kind: "nodes", identifier: "node-1"},
		{name: "swarm inspect", target: "/swarm", kind: "swarm", identifier: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fi := fakeInspector{
				resources: map[string]map[string]inspectResult{
					tt.kind: {
						tt.identifier: {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true},
					},
				},
			}
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("expected cross-owner access to be denied")
			}))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, tt.target, nil)
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "owner policy denied access") {
				t.Fatalf("deny body = %q, want owner policy denial", rec.Body.String())
			}
		})
	}
}

func TestMiddlewareClaimsUnownedNodeAndSwarmUpdates(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}

	tests := []struct {
		name       string
		target     string
		kind       string
		identifier string
		body       string
	}{
		{name: "node update", target: "/nodes/node-1/update?version=42", kind: "nodes", identifier: "node-1", body: `{"Availability":"active"}`},
		{name: "swarm update", target: "/swarm/update?version=42", kind: "swarm", identifier: "", body: `{"Name":"cluster"}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fi := fakeInspector{
				resources: map[string]map[string]inspectResult{
					tt.kind: {
						tt.identifier: {labels: map[string]string{}, found: true},
					},
				},
			}
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Fatalf("decode body: %v", err)
				}
				labels := nestedMapAnyForTest(t, body, "Labels")
				if got := labels["com.sockguard.owner"]; got != "job-123" {
					t.Fatalf("owner label = %#v, want job-123", got)
				}
				w.WriteHeader(http.StatusNoContent)
			}))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, tt.target, strings.NewReader(tt.body))
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
			}
		})
	}
}

func TestMiddlewareDeniesCrossOwnerNodeAndSwarmUpdates(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}

	tests := []struct {
		name       string
		target     string
		kind       string
		identifier string
		body       string
	}{
		{name: "node update", target: "/nodes/node-1/update?version=42", kind: "nodes", identifier: "node-1", body: `{"Labels":{"com.sockguard.owner":"job-123"}}`},
		{name: "swarm update", target: "/swarm/update?version=42", kind: "swarm", identifier: "", body: `{"Labels":{"com.sockguard.owner":"job-123"}}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fi := fakeInspector{
				resources: map[string]map[string]inspectResult{
					tt.kind: {
						tt.identifier: {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true},
					},
				},
			}
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("expected cross-owner update to be denied")
			}))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, tt.target, strings.NewReader(tt.body))
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
			}
		})
	}
}

func TestMiddlewareAllowsUnownedImageAccessByDefault(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner", AllowUnownedImages: true}
	fi := fakeInspector{
		resources: map[string]map[string]inspectResult{
			"images": {
				"busybox:latest": {labels: map[string]string{}, found: true},
			},
		},
	}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/images/busybox:latest/json", nil)
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestMiddlewareAllowUnownedImagesDoesNotAllowMissingImage(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		path        string
		wantMessage string
	}{
		{
			name:        "docker compat",
			path:        "/images/missing:latest/json",
			wantMessage: "owner policy could not resolve image",
		},
		{
			name:        "libpod",
			path:        "/libpod/images/missing:latest/json",
			wantMessage: "libpod owner policy could not resolve image",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner", AllowUnownedImages: true}
			fi := fakeInspector{
				resources: map[string]map[string]inspectResult{
					"images": {
						"missing:latest": {found: false},
					},
				},
			}
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("missing image reached upstream through allow_unowned_images")
			}))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			handler.ServeHTTP(rec, req)

			// An image allow_unowned_images cannot rescue because it does not
			// exist is 404, the same answer any other unresolvable target
			// gets; the option only ever covered a resolved image with no
			// owner label.
			if rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusNotFound, rec.Body.String())
			}
			var response struct {
				Message string `json:"message"`
			}
			if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
				t.Fatalf("decode deny body: %v", err)
			}
			if response.Message != tt.wantMessage {
				t.Fatalf("deny message = %q, want %q", response.Message, tt.wantMessage)
			}
		})
	}
}

// TestMiddlewareDeniesImageAttestationsForCrossOwnerImage pins that the
// attestation path enforces its image's owner.
func TestMiddlewareDeniesImageAttestationsForCrossOwnerImage(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	fi := fakeInspector{
		resources: map[string]map[string]inspectResult{
			"images": {
				"busybox:latest": {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true},
			},
		},
	}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected image attestations access to be denied")
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/images/busybox:latest/attestations", nil)
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
}

func TestMiddlewareDeniesExecAccessForCrossOwnerContainer(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	fi := fakeInspector{
		execs: map[string]execResult{
			"exec-1": {containerID: "abc123", found: true},
		},
		resources: map[string]map[string]inspectResult{
			"containers": {
				"abc123": {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true},
			},
		},
	}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected exec access to be denied")
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/exec/exec-1/start", nil)
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
}

// TestMiddlewareDeniesWhenResourceMissing pins the two statuses ownership
// answers with, on the same fixture, so the pair cannot drift apart: a
// resource the daemon cannot resolve is a 404 and a resource that resolves to
// another owner is a 403. Both are refusals — neither reaches the upstream —
// and the difference exists so an idempotent client deleting something that
// is already gone gets the status it expects instead of a permissions error,
// and so a hidden resource reads the same as it does through the visibility
// layer.
func TestMiddlewareDeniesWhenResourceMissing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		method      string
		path        string
		wantStatus  int
		wantMessage string
	}{
		{
			name:        "inspect of an unknown id",
			method:      http.MethodGet,
			path:        "/containers/missing/json",
			wantStatus:  http.StatusNotFound,
			wantMessage: "No such container",
		},
		{
			name:        "delete of an unknown id",
			method:      http.MethodDelete,
			path:        "/containers/missing",
			wantStatus:  http.StatusNotFound,
			wantMessage: "No such container",
		},
		{
			name:        "stop of an unknown container",
			method:      http.MethodPost,
			path:        "/v1.45/containers/missing/stop",
			wantStatus:  http.StatusNotFound,
			wantMessage: "No such container",
		},
		{
			name:        "kill of an unknown container",
			method:      http.MethodPost,
			path:        "/containers/missing/kill",
			wantStatus:  http.StatusNotFound,
			wantMessage: "No such container",
		},
		{
			name:        "native Podman route keeps its message",
			method:      http.MethodGet,
			path:        "/libpod/containers/missing/json",
			wantStatus:  http.StatusNotFound,
			wantMessage: "libpod owner policy could not resolve container",
		},
		{
			name:        "inspect of a foreign container",
			method:      http.MethodGet,
			path:        "/containers/foreign/json",
			wantStatus:  http.StatusForbidden,
			wantMessage: "owner policy denied access to container",
		},
		{
			name:        "delete of a foreign container",
			method:      http.MethodDelete,
			path:        "/containers/foreign",
			wantStatus:  http.StatusForbidden,
			wantMessage: "owner policy denied access to container",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
			fi := fakeInspector{
				resources: map[string]map[string]inspectResult{
					"containers": {
						"missing": {found: false},
						"foreign": {labels: map[string]string{"com.sockguard.owner": "job-999"}, found: true},
					},
				},
			}
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("unauthorized resource reached upstream")
			}))

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))

			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, tt.wantStatus, rec.Body.String())
			}
			var response struct {
				Message string `json:"message"`
			}
			if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
				t.Fatalf("decode deny body: %v", err)
			}
			if response.Message != tt.wantMessage {
				t.Fatalf("deny message = %q, want %q", response.Message, tt.wantMessage)
			}
		})
	}
}

func TestMiddlewareDeniesWhenExecSessionMissing(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name             string
		path             string
		wantLibpodPrefix bool
	}{
		{name: "docker compat", path: "/exec/missing/start"},
		{name: "libpod", path: "/libpod/exec/missing/start", wantLibpodPrefix: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
			fi := fakeInspector{
				execs: map[string]execResult{
					"missing": {found: false},
				},
			}
			handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("missing exec session reached upstream")
			}))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, tt.path, nil)
			handler.ServeHTTP(rec, req)

			// An exec session that does not resolve is an unresolvable target
			// like any other, so it answers 404 and never reaches the daemon.
			if rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusNotFound, rec.Body.String())
			}
			var response struct {
				Message string `json:"message"`
			}
			if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
				t.Fatalf("decode deny body: %v", err)
			}
			if !strings.Contains(response.Message, "could not resolve exec session") {
				t.Fatalf("deny message = %q, want an unresolved exec session reason", response.Message)
			}
			if got := strings.HasPrefix(response.Message, "libpod owner policy "); got != tt.wantLibpodPrefix {
				t.Fatalf("deny message = %q, want libpod owner-policy prefix = %v", response.Message, tt.wantLibpodPrefix)
			}
		})
	}
}

func TestMiddlewareRolloutModesPassMissingTargetDenialsThrough(t *testing.T) {
	t.Parallel()
	targets := []struct {
		name       string
		method     string
		path       string
		resource   bool
		wantReason string
	}{
		{
			name:       "docker resource",
			method:     http.MethodGet,
			path:       "/containers/missing/json",
			resource:   true,
			wantReason: "owner policy could not resolve container",
		},
		{
			name:       "libpod resource",
			method:     http.MethodGet,
			path:       "/libpod/containers/missing/json",
			resource:   true,
			wantReason: "libpod owner policy could not resolve container",
		},
		{
			name:       "docker exec",
			method:     http.MethodPost,
			path:       "/exec/missing/start",
			wantReason: "owner policy could not resolve exec session",
		},
		{
			name:       "libpod exec",
			method:     http.MethodPost,
			path:       "/libpod/exec/missing/start",
			wantReason: "libpod owner policy could not resolve exec session",
		},
	}

	for _, mode := range []string{"warn", "audit"} {
		for _, target := range targets {
			t.Run(mode+"/"+target.name, func(t *testing.T) {
				t.Parallel()
				fi := fakeInspector{}
				if target.resource {
					fi.resources = map[string]map[string]inspectResult{
						"containers": {
							"missing": {found: false},
						},
					}
				} else {
					fi.execs = map[string]execResult{
						"missing": {found: false},
					}
				}

				reached := false
				handler := middlewareWithDeps(
					testLogger(),
					Options{Owner: "job-123", LabelKey: "com.sockguard.owner"},
					fi.inspectResource,
					fi.inspectExec,
				)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					reached = true
					w.WriteHeader(http.StatusNoContent)
				}))

				meta := &logging.RequestMeta{RolloutMode: mode}
				req := httptest.NewRequest(target.method, target.path, nil)
				req = req.WithContext(logging.WithMeta(req.Context(), meta))
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)

				if !reached {
					t.Fatalf("missing target did not reach upstream under mode=%s", mode)
				}
				if rec.Code != http.StatusNoContent {
					t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
				}
				if meta.Decision != logging.DecisionWouldDeny {
					t.Fatalf("decision = %q, want %q", meta.Decision, logging.DecisionWouldDeny)
				}
				if meta.ReasonCode != reasonCodeOwnerPolicyDeniedAccess {
					t.Fatalf("reason code = %q, want %q", meta.ReasonCode, reasonCodeOwnerPolicyDeniedAccess)
				}
				if meta.Reason != target.wantReason {
					t.Fatalf("reason = %q, want %q", meta.Reason, target.wantReason)
				}
			})
		}
	}
}

func TestMiddlewareReturnsBadGatewayWhenOwnerLookupFails(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	fi := fakeInspector{
		resources: map[string]map[string]inspectResult{
			"containers": {
				"abc123": {err: errors.New("dial boom"), found: true},
			},
		},
	}
	handler := middlewareWithDeps(testLogger(), opts, fi.inspectResource, fi.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("expected owner lookup failure to short-circuit request")
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/containers/abc123/json", nil)
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusBadGateway, rec.Body.String())
	}
}

func TestMiddlewareWrapperUsesUnixSocketInspector(t *testing.T) {
	t.Parallel()
	socketPath := startUnixHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/containers/abc123/json" {
			t.Errorf("path = %q, want /containers/abc123/json", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"Config":{"Labels":{"com.sockguard.owner":"job-123"}}}`))
	}))

	handler := Middleware(socketPath, testLogger(), Options{Owner: "job-123", LabelKey: "com.sockguard.owner"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/containers/abc123/json", nil)
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
	}
}

func TestMiddlewareRevalidatesMutableResourceNamesOnEveryRequest(t *testing.T) {
	t.Parallel()
	var inspectCalls atomic.Int32
	socketPath := startUnixHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/containers/shared/json" {
			t.Errorf("unexpected inspect path %q", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		owner := "job-123"
		if inspectCalls.Add(1) > 1 {
			owner = "job-999"
		}
		_, _ = fmt.Fprintf(w, `{"Config":{"Labels":{"com.sockguard.owner":%q}}}`, owner)
	}))

	handler := middlewareWithClient(
		newUnixHTTPClient(socketPath),
		testLogger(),
		Options{Owner: "job-123", LabelKey: "com.sockguard.owner"},
	)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	first := httptest.NewRecorder()
	handler.ServeHTTP(first, httptest.NewRequest(http.MethodPost, "/containers/shared/start", nil))
	if first.Code != http.StatusNoContent {
		t.Fatalf("first status = %d, want %d; body: %s", first.Code, http.StatusNoContent, first.Body.String())
	}

	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodPost, "/containers/shared/start", nil))
	if second.Code != http.StatusForbidden {
		t.Fatalf("second status = %d, want %d after name changes owner; body: %s", second.Code, http.StatusForbidden, second.Body.String())
	}
	if got := inspectCalls.Load(); got != 2 {
		t.Fatalf("inspect calls = %d, want 2 fresh ownership decisions", got)
	}
}

func TestOptionsNormalized(t *testing.T) {
	t.Parallel()
	opts := (Options{Owner: "job-123"}).normalized()
	if opts.LabelKey != DefaultLabelKey {
		t.Fatalf("LabelKey = %q, want %q", opts.LabelKey, DefaultLabelKey)
	}
}

func TestMutateOwnershipRequest(t *testing.T) {
	t.Parallel()
	t.Run("build", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/build?labels=%7B%22existing%22%3A%22value%22%7D", nil)
		if _, err := mutateOwnershipRequest(req, "/build", Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}); err != nil {
			t.Fatalf("mutateOwnershipRequest(build) error = %v", err)
		}
		var labels map[string]string
		if err := json.NewDecoder(strings.NewReader(req.URL.Query().Get("labels"))).Decode(&labels); err != nil {
			t.Fatalf("decode labels: %v", err)
		}
		if labels["com.sockguard.owner"] != "job-123" || labels["existing"] != "value" {
			t.Fatalf("labels = %#v, want owner and existing labels", labels)
		}
	})

	t.Run("noop", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/info", nil)
		if _, err := mutateOwnershipRequest(req, "/info", Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}); err != nil {
			t.Fatalf("mutateOwnershipRequest(noop) error = %v", err)
		}
	})

	t.Run("service create", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(`{"Name":"web"}`))
		if _, err := mutateOwnershipRequest(req, "/services/create", Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}); err != nil {
			t.Fatalf("mutateOwnershipRequest(service create) error = %v", err)
		}
		var body map[string]any
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		labels := nestedMapAnyForTest(t, body, "Labels")
		if got := labels["com.sockguard.owner"]; got != "job-123" {
			t.Fatalf("service Labels owner = %#v, want job-123", got)
		}
		containerLabels := nestedMapAnyForTest(t, body, "TaskTemplate", "ContainerSpec", "Labels")
		if got := containerLabels["com.sockguard.owner"]; got != "job-123" {
			t.Fatalf("service TaskTemplate.ContainerSpec.Labels owner = %#v, want job-123", got)
		}
	})

	t.Run("service update preserves existing labels", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/services/web/update", strings.NewReader(`{
			"Labels":{"existing":"value"},
			"TaskTemplate":{"ContainerSpec":{"Labels":{"workload":"api"}}}
		}`))
		if _, err := mutateOwnershipRequest(req, "/services/web/update", Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}); err != nil {
			t.Fatalf("mutateOwnershipRequest(service update) error = %v", err)
		}
		var body map[string]any
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		labels := nestedMapAnyForTest(t, body, "Labels")
		if got := labels["existing"]; got != "value" {
			t.Fatalf("service Labels existing = %#v, want value", got)
		}
		if got := labels["com.sockguard.owner"]; got != "job-123" {
			t.Fatalf("service Labels owner = %#v, want job-123", got)
		}
		containerLabels := nestedMapAnyForTest(t, body, "TaskTemplate", "ContainerSpec", "Labels")
		if got := containerLabels["workload"]; got != "api" {
			t.Fatalf("service TaskTemplate.ContainerSpec.Labels workload = %#v, want api", got)
		}
		if got := containerLabels["com.sockguard.owner"]; got != "job-123" {
			t.Fatalf("service TaskTemplate.ContainerSpec.Labels owner = %#v, want job-123", got)
		}
	})

	t.Run("node update", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/nodes/node-1/update?version=42", strings.NewReader(`{"Name":"node-1"}`))
		if _, err := mutateOwnershipRequest(req, "/nodes/node-1/update", Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}); err != nil {
			t.Fatalf("mutateOwnershipRequest(node update) error = %v", err)
		}
		var body map[string]any
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		labels := nestedMapAnyForTest(t, body, "Labels")
		if got := labels["com.sockguard.owner"]; got != "job-123" {
			t.Fatalf("node Labels owner = %#v, want job-123", got)
		}
		if got := body["Name"]; got != "node-1" {
			t.Fatalf("node Name = %#v, want node-1", got)
		}
	})

	t.Run("swarm update", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/swarm/update?version=42", strings.NewReader(`{"Name":"cluster-1"}`))
		if _, err := mutateOwnershipRequest(req, "/swarm/update", Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}); err != nil {
			t.Fatalf("mutateOwnershipRequest(swarm update) error = %v", err)
		}
		var body map[string]any
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		labels := nestedMapAnyForTest(t, body, "Labels")
		if got := labels["com.sockguard.owner"]; got != "job-123" {
			t.Fatalf("swarm Labels owner = %#v, want job-123", got)
		}
		if got := body["Name"]; got != "cluster-1" {
			t.Fatalf("swarm Name = %#v, want cluster-1", got)
		}
	})

	t.Run("secret create", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/secrets/create", strings.NewReader(`{"Name":"db-password"}`))
		if _, err := mutateOwnershipRequest(req, "/secrets/create", Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}); err != nil {
			t.Fatalf("mutateOwnershipRequest(secret create) error = %v", err)
		}
		var body map[string]any
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		labels := nestedMapAnyForTest(t, body, "Labels")
		if got := labels["com.sockguard.owner"]; got != "job-123" {
			t.Fatalf("secret Labels owner = %#v, want job-123", got)
		}
	})

	t.Run("config create", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/configs/create", strings.NewReader(`{"Name":"app-config"}`))
		if _, err := mutateOwnershipRequest(req, "/configs/create", Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}); err != nil {
			t.Fatalf("mutateOwnershipRequest(config create) error = %v", err)
		}
		var body map[string]any
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		labels := nestedMapAnyForTest(t, body, "Labels")
		if got := labels["com.sockguard.owner"]; got != "job-123" {
			t.Fatalf("config Labels owner = %#v, want job-123", got)
		}
	})
}

func TestContainerCreateNamespaceRefs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		decoded map[string]any
		want    []string
	}{
		{
			name:    "no HostConfig",
			decoded: map[string]any{"Image": "busybox"},
		},
		{
			name:    "HostConfig non object",
			decoded: map[string]any{"HostConfig": "bad"},
		},
		{
			name: "exact-case HostConfig NetworkMode",
			decoded: map[string]any{
				"HostConfig": map[string]any{
					"NetworkMode": "container:target",
				},
			},
			want: []string{"target"},
		},
		{
			name: "lowercase HostConfig NetworkMode",
			decoded: map[string]any{
				"hostconfig": map[string]any{
					"networkmode": "container:target",
				},
			},
			want: []string{"target"},
		},
		{
			name: "non string field values",
			decoded: map[string]any{
				"HostConfig": map[string]any{
					"NetworkMode": 123,
					"PidMode":     true,
					"IpcMode":     []any{"container:ipc"},
					"UsernsMode":  nil,
				},
			},
		},
		{
			name: "mixed valid and invalid",
			decoded: map[string]any{
				"HostConfig": map[string]any{
					"NetworkMode": "container:net",
					"PidMode":     "bridge",
					"IpcMode":     "container:ipc",
					"UsernsMode":  "container:   ",
				},
			},
			want: []string{"net", "ipc"},
		},
		{
			name: "dedup preserves first occurrence order",
			decoded: map[string]any{
				"HostConfig": map[string]any{
					"NetworkMode": "container:shared",
					"PidMode":     " container:shared ",
					"IpcMode":     "Container:other",
					"UsernsMode":  "CONTAINER:shared",
				},
			},
			want: []string{"shared", "other"},
		},
		{
			name: "every mode field, in the order they're checked",
			decoded: map[string]any{
				"HostConfig": map[string]any{
					"CgroupnsMode": "container:cgroup",
					"UsernsMode":   "container:user",
					"UTSMode":      "container:uts",
					"IpcMode":      "container:ipc",
					"PidMode":      "container:pid",
					"NetworkMode":  "container:net",
				},
			},
			want: []string{"net", "pid", "ipc", "uts", "user", "cgroup"},
		},
		{
			name: "CgroupnsMode values that join no container",
			decoded: map[string]any{
				"HostConfig": map[string]any{"CgroupnsMode": "private"},
				"hostconfig": map[string]any{"CgroupnsMode": "host"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := containerCreateNamespaceRefs(tt.decoded)
			if !slices.Equal(got, tt.want) {
				t.Fatalf("containerCreateNamespaceRefs() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestContainerCreateNamespaceRefsInspectsDuplicateCaseVariantModeKeys(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		decoded map[string]any
		want    []string
	}{
		{
			name: "NetworkMode case variants",
			decoded: map[string]any{
				"HostConfig": map[string]any{
					"NetworkMode": "container:A",
					"networkmode": "container:B",
				},
			},
			want: []string{"A", "B"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := containerCreateNamespaceRefs(tt.decoded)
			if len(got) != len(tt.want) {
				t.Fatalf("containerCreateNamespaceRefs() = %#v, want set %#v", got, tt.want)
			}
			for _, want := range tt.want {
				if !slices.Contains(got, want) {
					t.Fatalf("containerCreateNamespaceRefs() = %#v, want ref %q", got, want)
				}
			}
		})
	}
}

func TestAddOwnerLabelToContainerCreateBodyInjectsLabelAndExtractsNamespaceRefs(t *testing.T) {
	t.Parallel()
	const bodyIn = `{"Image":"busybox","Labels":{"existing":"value"},"HostConfig":{"NetworkMode":"container:sidecar","PidMode":"host","Memory":9007199254740993},"Cmd":["echo","hi"]}`
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(bodyIn))

	refs, err := addOwnerLabelToContainerCreateBody(req, "com.sockguard.owner", "job-123")
	if err != nil {
		t.Fatalf("addOwnerLabelToContainerCreateBody() error = %v", err)
	}
	if want := []string{"sidecar"}; !slices.Equal(refs, want) {
		t.Fatalf("refs = %#v, want %#v", refs, want)
	}

	var body map[string]any
	dec := json.NewDecoder(req.Body)
	dec.UseNumber()
	if err := dec.Decode(&body); err != nil {
		t.Fatalf("decode mutated body: %v", err)
	}
	if got := body["Image"]; got != "busybox" {
		t.Fatalf("Image = %#v, want busybox", got)
	}
	labels := nestedMapAnyForTest(t, body, "Labels")
	if got := labels["existing"]; got != "value" {
		t.Fatalf("existing label = %#v, want value", got)
	}
	if got := labels["com.sockguard.owner"]; got != "job-123" {
		t.Fatalf("owner label = %#v, want job-123", got)
	}
	hostConfig := nestedMapAnyForTest(t, body, "HostConfig")
	if got := hostConfig["NetworkMode"]; got != "container:sidecar" {
		t.Fatalf("NetworkMode = %#v, want container:sidecar", got)
	}
	if got := hostConfig["PidMode"]; got != "host" {
		t.Fatalf("PidMode = %#v, want host", got)
	}
	memory, ok := hostConfig["Memory"].(json.Number)
	if !ok || memory.String() != "9007199254740993" {
		t.Fatalf("Memory = %#v, want exact json number 9007199254740993", hostConfig["Memory"])
	}
	cmd, ok := body["Cmd"].([]any)
	if !ok || len(cmd) != 2 || cmd[0] != "echo" || cmd[1] != "hi" {
		t.Fatalf("Cmd = %#v, want [echo hi]", body["Cmd"])
	}
}

func TestAllowOwnershipRequest(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner", AllowUnownedImages: true}
	fi := fakeInspector{
		resources: map[string]map[string]inspectResult{
			"networks": {"net-1": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true}},
			"volumes":  {"vol-1": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true}},
			"images":   {"busybox:latest": {labels: map[string]string{}, found: true}},
			"services": {"svc-1": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true}},
			"tasks":    {"task-1": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true}},
			"secrets":  {"sec-1": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true}},
			"configs":  {"cfg-1": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true}},
		},
	}

	if verdict, _, err := allowOwnershipRequest(context.Background(), http.MethodGet, "/networks/net-1", opts, fi.inspectResource, fi.inspectExec, nil); err != nil || verdict != verdictAllow {
		t.Fatalf("allowOwnershipRequest(network) = (%v, %v), want verdictAllow/nil", verdict, err)
	}
	if verdict, _, err := allowOwnershipRequest(context.Background(), http.MethodGet, "/volumes/vol-1", opts, fi.inspectResource, fi.inspectExec, nil); err != nil || verdict != verdictAllow {
		t.Fatalf("allowOwnershipRequest(volume) = (%v, %v), want verdictAllow/nil", verdict, err)
	}
	if verdict, _, err := allowOwnershipRequest(context.Background(), http.MethodGet, "/images/busybox:latest/json", opts, fi.inspectResource, fi.inspectExec, nil); err != nil || verdict != verdictAllow {
		t.Fatalf("allowOwnershipRequest(image) = (%v, %v), want verdictAllow/nil", verdict, err)
	}
	if verdict, _, err := allowOwnershipRequest(context.Background(), http.MethodGet, "/services/svc-1", opts, fi.inspectResource, fi.inspectExec, nil); err != nil || verdict != verdictAllow {
		t.Fatalf("allowOwnershipRequest(service) = (%v, %v), want verdictAllow/nil", verdict, err)
	}
	if verdict, _, err := allowOwnershipRequest(context.Background(), http.MethodGet, "/services/svc-1/logs", opts, fi.inspectResource, fi.inspectExec, nil); err != nil || verdict != verdictAllow {
		t.Fatalf("allowOwnershipRequest(service logs) = (%v, %v), want verdictAllow/nil", verdict, err)
	}
	if verdict, _, err := allowOwnershipRequest(context.Background(), http.MethodGet, "/tasks/task-1", opts, fi.inspectResource, fi.inspectExec, nil); err != nil || verdict != verdictAllow {
		t.Fatalf("allowOwnershipRequest(task) = (%v, %v), want verdictAllow/nil", verdict, err)
	}
	if verdict, _, err := allowOwnershipRequest(context.Background(), http.MethodGet, "/tasks/task-1/logs", opts, fi.inspectResource, fi.inspectExec, nil); err != nil || verdict != verdictAllow {
		t.Fatalf("allowOwnershipRequest(task logs) = (%v, %v), want verdictAllow/nil", verdict, err)
	}
	if verdict, _, err := allowOwnershipRequest(context.Background(), http.MethodGet, "/secrets/sec-1", opts, fi.inspectResource, fi.inspectExec, nil); err != nil || verdict != verdictAllow {
		t.Fatalf("allowOwnershipRequest(secret) = (%v, %v), want verdictAllow/nil", verdict, err)
	}
	if verdict, _, err := allowOwnershipRequest(context.Background(), http.MethodGet, "/configs/cfg-1", opts, fi.inspectResource, fi.inspectExec, nil); err != nil || verdict != verdictAllow {
		t.Fatalf("allowOwnershipRequest(config) = (%v, %v), want verdictAllow/nil", verdict, err)
	}
	nodefi := fakeInspector{
		resources: map[string]map[string]inspectResult{
			"nodes": {"node-1": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true}},
		},
	}
	if verdict, _, err := allowOwnershipRequest(context.Background(), http.MethodGet, "/nodes/node-1", opts, nodefi.inspectResource, nodefi.inspectExec, nil); err != nil || verdict != verdictAllow {
		t.Fatalf("allowOwnershipRequest(node) = (%v, %v), want verdictAllow/nil", verdict, err)
	}
	swarmfi := fakeInspector{
		resources: map[string]map[string]inspectResult{
			"swarm": {"": {labels: map[string]string{"com.sockguard.owner": "job-123"}, found: true}},
		},
	}
	if verdict, _, err := allowOwnershipRequest(context.Background(), http.MethodGet, "/swarm", opts, swarmfi.inspectResource, swarmfi.inspectExec, nil); err != nil || verdict != verdictAllow {
		t.Fatalf("allowOwnershipRequest(swarm) = (%v, %v), want verdictAllow/nil", verdict, err)
	}
	if verdict, reason, err := allowOwnershipRequest(context.Background(), http.MethodGet, "/images/busybox:latest/json", Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}, fi.inspectResource, fi.inspectExec, nil); err != nil || verdict != verdictDeny || !strings.Contains(reason, "owner policy denied access to image") {
		t.Fatalf("allowOwnershipRequest(image deny) = (%v, %q, %v), want verdictDeny/image denial/nil", verdict, reason, err)
	}
	execfi := fakeInspector{
		execs: map[string]execResult{"missing": {found: false}},
	}
	for _, tt := range []struct {
		name             string
		path             string
		wantLibpodPrefix bool
	}{
		{name: "docker compat exec missing", path: "/exec/missing/start"},
		{name: "libpod exec missing", path: "/libpod/exec/missing/start", wantLibpodPrefix: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			verdict, reason, err := allowOwnershipRequest(context.Background(), http.MethodPost, tt.path, opts, execfi.inspectResource, execfi.inspectExec, nil)
			if err != nil || verdict != verdictDenyMissing || reason == "" {
				t.Fatalf("allowOwnershipRequest(exec missing) = (%v, %q, %v), want verdictDenyMissing/non-empty reason/nil", verdict, reason, err)
			}
			if got := strings.HasPrefix(reason, "libpod owner policy "); got != tt.wantLibpodPrefix {
				t.Fatalf("reason = %q, want libpod owner-policy prefix = %v", reason, tt.wantLibpodPrefix)
			}
		})
	}
	if verdict, _, err := allowOwnershipRequest(context.Background(), http.MethodGet, "/info", opts, fi.inspectResource, fi.inspectExec, nil); err != nil || verdict != verdictPassThrough {
		t.Fatalf("allowOwnershipRequest(no match) = (%v, %v), want verdictPassThrough/nil", verdict, err)
	}
}

func TestOwnerHelpers(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		labels       map[string]string
		allowUnowned bool
		want         bool
	}{
		{name: "nil labels allowed", labels: nil, allowUnowned: true, want: true},
		{name: "missing label denied", labels: map[string]string{}, allowUnowned: false, want: false},
		{name: "empty label allowed as unowned", labels: map[string]string{"com.sockguard.owner": ""}, allowUnowned: true, want: true},
		{name: "matching owner", labels: map[string]string{"com.sockguard.owner": "job-123"}, allowUnowned: false, want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ownerMatches(tt.labels, "com.sockguard.owner", "job-123", tt.allowUnowned); got != tt.want {
				t.Fatalf("ownerMatches() = %v, want %v", got, tt.want)
			}
		})
	}

	if got := singularResource(dockerresource.KindContainer); got != "container" {
		t.Fatalf("singularResource(container) = %q, want container", got)
	}
	if got := singularResource(dockerresource.KindImage); got != "image" {
		t.Fatalf("singularResource(image) = %q, want image", got)
	}
	if got := singularResource(dockerresource.KindNetwork); got != "network" {
		t.Fatalf("singularResource(network) = %q, want network", got)
	}
	if got := singularResource(dockerresource.KindVolume); got != "volume" {
		t.Fatalf("singularResource(volume) = %q, want volume", got)
	}
	if got := singularResource(dockerresource.Kind("services")); got != "service" {
		t.Fatalf("singularResource(services) = %q, want service", got)
	}
	if got := singularResource(dockerresource.Kind("tasks")); got != "task" {
		t.Fatalf("singularResource(tasks) = %q, want task", got)
	}
	if got := singularResource(dockerresource.Kind("secrets")); got != "secret" {
		t.Fatalf("singularResource(secrets) = %q, want secret", got)
	}
	if got := singularResource(dockerresource.Kind("configs")); got != "config" {
		t.Fatalf("singularResource(configs) = %q, want config", got)
	}
	if got := singularResource(dockerresource.Kind("nodes")); got != "node" {
		t.Fatalf("singularResource(nodes) = %q, want node", got)
	}
	if got := singularResource(dockerresource.Kind("swarm")); got != "swarm" {
		t.Fatalf("singularResource(swarm) = %q, want swarm", got)
	}
	if got := singularResource(dockerresource.Kind("other")); got != "other" {
		t.Fatalf("singularResource(other) = %q, want other", got)
	}
}

func TestOwnershipSetDenied(t *testing.T) {
	t.Parallel()
	// Ownership passes nil for the normalize callback because filter has
	// already stamped meta.NormPath by the time ownership fires.
	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(http.MethodGet, "/containers/abc123/json", nil)
	logging.SetDeniedWithCode(&metaWriter{meta: meta}, req, "", "nope", nil)
	if meta.Decision != "deny" || meta.Reason != "nope" {
		t.Fatalf("meta = %#v, want deny/nope", meta)
	}
	logging.SetDeniedWithCode(httptest.NewRecorder(), req, "", "ignored", nil)
}

func TestIdentifierHelpers(t *testing.T) {
	t.Parallel()
	if id, ok := networkIdentifier(http.MethodGet, "/networks/net-1"); !ok || id != "net-1" {
		t.Fatalf("networkIdentifier() = (%q, %v), want (net-1, true)", id, ok)
	}
	if _, ok := networkIdentifier(http.MethodPost, "/networks/create"); ok {
		t.Fatal("expected /networks/create to be excluded")
	}
	if id, ok := volumeIdentifier(http.MethodGet, "/volumes/vol-1"); !ok || id != "vol-1" {
		t.Fatalf("volumeIdentifier() = (%q, %v), want (vol-1, true)", id, ok)
	}
	if _, ok := volumeIdentifier(http.MethodPost, "/volumes/prune"); ok {
		t.Fatal("expected /volumes/prune to be excluded")
	}
	if id, ok := imageIdentifier(http.MethodGet, "/images/busybox:latest/json"); !ok || id != "busybox:latest" {
		t.Fatalf("imageIdentifier() = (%q, %v), want (busybox:latest, true)", id, ok)
	}
	if id, ok := imageIdentifier(http.MethodGet, "/images/custom/history"); !ok || id != "custom" {
		t.Fatalf("imageIdentifier(history) = (%q, %v), want (custom, true)", id, ok)
	}
	if id, ok := imageIdentifier(http.MethodDelete, "/images/custom"); !ok || id != "custom" {
		t.Fatalf("imageIdentifier(raw) = (%q, %v), want (custom, true)", id, ok)
	}
	// Single-image export (data exfiltration): /images/{name}/get must resolve
	// to {name} so the owner-isolation check applies to the exported image.
	if id, ok := imageIdentifier(http.MethodGet, "/images/busybox:latest/get"); !ok || id != "busybox:latest" {
		t.Fatalf("imageIdentifier(get) = (%q, %v), want (busybox:latest, true)", id, ok)
	}
	if id, ok := imageIdentifier(http.MethodGet, "/images/registry.io/team/app/get"); !ok || id != "registry.io/team/app" {
		t.Fatalf("imageIdentifier(namespaced get) = (%q, %v), want (registry.io/team/app, true)", id, ok)
	}
	// Attestation listing (Engine API 1.55+) must resolve to {name} so the
	// owner-isolation check applies to the referenced image. Without the
	// "/attestations" suffix, imageIdentifier returns the whole
	// "{name}/attestations" remainder and denies even an owned image because
	// that composite identifier cannot be resolved.
	if id, ok := imageIdentifier(http.MethodGet, "/images/busybox:latest/attestations"); !ok || id != "busybox:latest" {
		t.Fatalf("imageIdentifier(attestations) = (%q, %v), want (busybox:latest, true)", id, ok)
	}
	// Bare multi-image export (/images/get?names=) takes query params, not a
	// path identifier, and must stay excluded.
	if _, ok := imageIdentifier(http.MethodGet, "/images/get"); ok {
		t.Fatal("expected bare /images/get to be excluded")
	}
	if _, ok := imageIdentifier(http.MethodPost, "/images/prune"); ok {
		t.Fatal("expected /images/prune to be excluded")
	}
	if id, ok := execIdentifier("/exec/exec-1/start"); !ok || id != "exec-1" {
		t.Fatalf("execIdentifier() = (%q, %v), want (exec-1, true)", id, ok)
	}
	if _, ok := execIdentifier("/exec/"); ok {
		t.Fatal("expected empty exec identifier to be excluded")
	}
	if id, ok := serviceIdentifier(http.MethodGet, "/services/web"); !ok || id != "web" {
		t.Fatalf("serviceIdentifier() = (%q, %v), want (web, true)", id, ok)
	}
	if id, ok := serviceIdentifier(http.MethodGet, "/services/web/logs"); !ok || id != "web" {
		t.Fatalf("serviceIdentifier(logs) = (%q, %v), want (web, true)", id, ok)
	}
	if _, ok := serviceIdentifier(http.MethodPost, "/services/create"); ok {
		t.Fatal("expected /services/create to be excluded")
	}
	if id, ok := taskIdentifier("/tasks/task-1"); !ok || id != "task-1" {
		t.Fatalf("taskIdentifier() = (%q, %v), want (task-1, true)", id, ok)
	}
	if id, ok := taskIdentifier("/tasks/task-1/logs"); !ok || id != "task-1" {
		t.Fatalf("taskIdentifier(logs) = (%q, %v), want (task-1, true)", id, ok)
	}
	if id, ok := secretIdentifier(http.MethodGet, "/secrets/sec-1"); !ok || id != "sec-1" {
		t.Fatalf("secretIdentifier() = (%q, %v), want (sec-1, true)", id, ok)
	}
	if _, ok := secretIdentifier(http.MethodPost, "/secrets/create"); ok {
		t.Fatal("expected /secrets/create to be excluded")
	}
	if id, ok := configIdentifier(http.MethodGet, "/configs/cfg-1"); !ok || id != "cfg-1" {
		t.Fatalf("configIdentifier() = (%q, %v), want (cfg-1, true)", id, ok)
	}
	if _, ok := configIdentifier(http.MethodPost, "/configs/create"); ok {
		t.Fatal("expected /configs/create to be excluded")
	}
	if id, ok := nodeIdentifier("/nodes/node-1"); !ok || id != "node-1" {
		t.Fatalf("nodeIdentifier() = (%q, %v), want (node-1, true)", id, ok)
	}
	if _, ok := nodeIdentifier("/nodes"); ok {
		t.Fatal("expected /nodes to be excluded")
	}
	if !isSwarmPath("/swarm") {
		t.Fatal("expected /swarm to match swarm path")
	}
	if isSwarmPath("/swarm/update") {
		t.Fatal("expected /swarm/update to be excluded from swarm inspect path")
	}
}

func TestMiddlewareChecksOrRefusesKeywordNamedResourcesOutsideCollectionActions(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name                string
		method              string
		target              string
		kind                dockerresource.Kind
		identifier          string
		refuseBeforeInspect bool
	}{
		{name: "container create action", method: http.MethodPost, target: "/containers/create/start", kind: dockerresource.KindContainer, identifier: "create"},
		{name: "container json action", method: http.MethodPost, target: "/containers/json/start", kind: dockerresource.KindContainer, identifier: "json"},
		{name: "container prune action", method: http.MethodPost, target: "/containers/prune/start", kind: dockerresource.KindContainer, identifier: "prune"},
		{name: "network create inspect", method: http.MethodGet, target: "/networks/create", kind: dockerresource.KindNetwork, identifier: "create"},
		{name: "network prune inspect", method: http.MethodHead, target: "/networks/prune", kind: dockerresource.KindNetwork, identifier: "prune"},
		{name: "volume create inspect", method: http.MethodGet, target: "/volumes/create", kind: dockerresource.KindVolume, identifier: "create"},
		{name: "volume prune inspect", method: http.MethodHead, target: "/volumes/prune", kind: dockerresource.KindVolume, identifier: "prune"},
		{name: "image json delete", method: http.MethodDelete, target: "/images/json", refuseBeforeInspect: true},
		{name: "image create delete", method: http.MethodDelete, target: "/images/create", refuseBeforeInspect: true},
		{name: "image search delete", method: http.MethodDelete, target: "/images/search", refuseBeforeInspect: true},
		{name: "image get delete", method: http.MethodDelete, target: "/images/get", refuseBeforeInspect: true},
		{name: "image load delete", method: http.MethodDelete, target: "/images/load", refuseBeforeInspect: true},
		{name: "image prune delete", method: http.MethodDelete, target: "/images/prune", refuseBeforeInspect: true},
		{name: "service create inspect", method: http.MethodGet, target: "/services/create", kind: dockerresource.KindService, identifier: "create"},
		{name: "secret create inspect", method: http.MethodHead, target: "/secrets/create", kind: dockerresource.KindSecret, identifier: "create"},
		{name: "config create inspect", method: http.MethodGet, target: "/configs/create", kind: dockerresource.KindConfig, identifier: "create"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var gotKind dockerresource.Kind
			var gotIdentifier string
			nextCalled := false
			handler := middlewareWithDeps(testLogger(), Options{
				Owner:    "alice",
				LabelKey: "com.sockguard.owner",
			}, func(_ context.Context, kind dockerresource.Kind, identifier string) (map[string]string, bool, error) {
				gotKind = kind
				gotIdentifier = identifier
				return map[string]string{"com.sockguard.owner": "bob"}, true, nil
			}, func(context.Context, string) (string, bool, error) {
				return "", false, nil
			})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				nextCalled = true
			}))

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.target, nil))

			if nextCalled {
				t.Fatal("keyword-named cross-owner resource reached upstream")
			}
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
			}
			if tt.refuseBeforeInspect {
				if gotKind != "" || gotIdentifier != "" {
					t.Fatalf("inspect = %s/%q, want none before refusing image removal effects", gotKind, gotIdentifier)
				}
				return
			}
			if gotKind != tt.kind || gotIdentifier != tt.identifier {
				t.Fatalf("inspect = %s/%q, want %s/%q", gotKind, gotIdentifier, tt.kind, tt.identifier)
			}
		})
	}
}

func TestAddOwnerLabelToBuildQuery(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest(http.MethodPost, "/build", nil)
	if err := addOwnerLabelToBuildQuery(req, "com.sockguard.owner", "job-123"); err != nil {
		t.Fatalf("addOwnerLabelToBuildQuery() error = %v", err)
	}
	var labels map[string]string
	if err := json.NewDecoder(strings.NewReader(req.URL.Query().Get("labels"))).Decode(&labels); err != nil {
		t.Fatalf("decode labels: %v", err)
	}
	if labels["com.sockguard.owner"] != "job-123" {
		t.Fatalf("labels = %#v, want owner label", labels)
	}

	req = httptest.NewRequest(http.MethodPost, "/build?labels=not-json", nil)
	if err := addOwnerLabelToBuildQuery(req, "com.sockguard.owner", "job-123"); err == nil {
		t.Fatal("expected invalid build labels error")
	}

	// JSON null decodes into a nil map without an error.
	req = httptest.NewRequest(http.MethodPost, "/build?labels=null", nil)
	if err := addOwnerLabelToBuildQuery(req, "com.sockguard.owner", "job-123"); err != nil {
		t.Fatalf("addOwnerLabelToBuildQuery() with null labels error = %v", err)
	}
	if got := req.URL.Query().Get("labels"); got != `{"com.sockguard.owner":"job-123"}` {
		t.Fatalf("labels = %s, want only the owner label", got)
	}
}

// TestAddOwnerLabelToBuildQueryResistsOwnerStampStripping covers the two ways
// a Podman build could shed the owner stamp this function writes: unsetting
// the owner label, and racing the stamped `labels` with a case variant the
// proxy left in place.
func TestAddOwnerLabelToBuildQueryResistsOwnerStampStripping(t *testing.T) {
	t.Parallel()
	const key = "com.sockguard.owner"

	t.Run("unsetlabel of the owner key is refused", func(t *testing.T) {
		t.Parallel()
		for _, target := range []string{
			"/libpod/build?unsetlabel=com.sockguard.owner",
			"/build?unsetlabel=com.sockguard.owner",
			"/libpod/build?UnsetLabel=com.sockguard.owner",
			"/libpod/build?unsetlabel=keep&unsetlabel=com.sockguard.owner",
		} {
			req := httptest.NewRequest(http.MethodPost, target, nil)
			if err := addOwnerLabelToBuildQuery(req, key, "job-123"); err == nil {
				t.Fatalf("%s: expected owner-unset refusal", target)
			}
		}
	})

	t.Run("unsetlabel of another key is left alone", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/libpod/build?unsetlabel=org.opencontainers.image.vendor", nil)
		if err := addOwnerLabelToBuildQuery(req, key, "job-123"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := req.URL.Query().Get("unsetlabel"); got != "org.opencontainers.image.vendor" {
			t.Fatalf("unrelated unsetlabel = %q, want it preserved", got)
		}
	})

	t.Run("case-variant labels is collapsed to the stamped owner", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, `/libpod/build?Labels=%7B%22com.sockguard.owner%22%3A%22attacker%22%7D`, nil)
		if err := addOwnerLabelToBuildQuery(req, key, "job-123"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		q := req.URL.Query()
		if _, present := q["Labels"]; present {
			t.Fatal("case-variant Labels survived the stamp")
		}
		var labels map[string]string
		if err := json.Unmarshal([]byte(q.Get("labels")), &labels); err != nil {
			t.Fatalf("decode labels: %v", err)
		}
		if labels[key] != "job-123" {
			t.Fatalf("owner label = %q, want job-123", labels[key])
		}
	})

	t.Run("two label spellings are ambiguous and refused", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, `/libpod/build?labels=%7B%7D&Labels=%7B%7D`, nil)
		if err := addOwnerLabelToBuildQuery(req, key, "job-123"); err == nil {
			t.Fatal("expected ambiguous-labels refusal")
		}
	})

	t.Run("repeated labels key is ambiguous and refused", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, `/build?labels=%7B%7D&labels=%7B%7D`, nil)
		if err := addOwnerLabelToBuildQuery(req, key, "job-123"); err == nil {
			t.Fatal("expected ambiguous-labels refusal")
		}
	})
}

// TestMiddlewareRefusesOwnerStampStrippingBuild runs the two stamp-stripping
// shapes through the ownership middleware: an unsetlabel of the owner key is
// refused before the daemon sees it, and a case-variant Labels is collapsed so
// the forwarded query carries the owner once and no shadow key.
func TestMiddlewareRefusesOwnerStampStrippingBuild(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner", buildSourcesAuthorized: true}

	t.Run("unsetlabel owner is refused", func(t *testing.T) {
		t.Parallel()
		forwarded := false
		handler := middlewareWithDeps(testLogger(), opts, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			forwarded = true
		}))
		req := httptest.NewRequest(http.MethodPost, "/build?unsetlabel=com.sockguard.owner", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want %d; body: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
		}
		if forwarded {
			t.Fatal("owner-unset build was forwarded")
		}
	})

	t.Run("case-variant Labels is collapsed before forwarding", func(t *testing.T) {
		t.Parallel()
		var forwardedQuery string
		forwarded := false
		handler := middlewareWithDeps(testLogger(), opts, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			forwarded = true
			forwardedQuery = r.URL.RawQuery
		}))
		req := httptest.NewRequest(http.MethodPost, `/build?Labels=%7B%22com.sockguard.owner%22%3A%22attacker%22%7D`, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if !forwarded {
			t.Fatalf("build was not forwarded; status %d body %s", rec.Code, rec.Body.String())
		}
		values, err := url.ParseQuery(forwardedQuery)
		if err != nil {
			t.Fatalf("parse forwarded query: %v", err)
		}
		if _, present := values["Labels"]; present {
			t.Fatal("case-variant Labels was forwarded")
		}
		var labels map[string]string
		if err := json.Unmarshal([]byte(values.Get("labels")), &labels); err != nil {
			t.Fatalf("decode forwarded labels: %v", err)
		}
		if labels["com.sockguard.owner"] != "job-123" {
			t.Fatalf("forwarded owner label = %q, want job-123", labels["com.sockguard.owner"])
		}
	})
}

func TestAddOwnerLabelToBodyAndFilterHelpers(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Image":"busybox"}`))
	if err := addOwnerLabelToBody(req, "com.sockguard.owner", "job-123"); err != nil {
		t.Fatalf("addOwnerLabelToBody() error = %v", err)
	}
	var body map[string]any
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		t.Fatalf("decode mutated body: %v", err)
	}
	if body["Labels"].(map[string]any)["com.sockguard.owner"] != "job-123" {
		t.Fatalf("body labels = %#v, want owner label", body["Labels"])
	}

	if err := addOwnerLabelToBody(httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Labels":"bad"}`)), "com.sockguard.owner", "job-123"); err == nil {
		t.Fatal("expected invalid labels object error")
	}

	serviceReq := httptest.NewRequest(http.MethodPost, "/services/create", strings.NewReader(`{"Name":"web"}`))
	if err := addOwnerLabelToServiceBody(serviceReq, "com.sockguard.owner", "job-123"); err != nil {
		t.Fatalf("addOwnerLabelToServiceBody() error = %v", err)
	}
	var serviceBody map[string]any
	if err := json.NewDecoder(serviceReq.Body).Decode(&serviceBody); err != nil {
		t.Fatalf("decode mutated service body: %v", err)
	}
	if nestedMapAnyForTest(t, serviceBody, "Labels")["com.sockguard.owner"] != "job-123" {
		t.Fatalf("service Labels = %#v, want owner label", serviceBody["Labels"])
	}
	if nestedMapAnyForTest(t, serviceBody, "TaskTemplate", "ContainerSpec", "Labels")["com.sockguard.owner"] != "job-123" {
		t.Fatalf("service TaskTemplate.ContainerSpec.Labels = %#v, want owner label", nestedMapAnyForTest(t, serviceBody, "TaskTemplate", "ContainerSpec", "Labels"))
	}

	filterReq := httptest.NewRequest(http.MethodGet, "/containers/json?filters=%7B%22label%22%3A%5B%22com.sockguard.owner%3Djob-123%22%5D%7D", nil)
	if err := addOwnerLabelFilter(filterReq, filter.NormalizePath(filterReq.URL.Path), "com.sockguard.owner", "job-123", false); err != nil {
		t.Fatalf("addOwnerLabelFilter() error = %v", err)
	}
	var filters map[string][]string
	if err := json.NewDecoder(strings.NewReader(filterReq.URL.Query().Get("filters"))).Decode(&filters); err != nil {
		t.Fatalf("decode filters: %v", err)
	}
	if len(filters["label"]) != 1 {
		t.Fatalf("label filters = %#v, want one owner label without duplication", filters["label"])
	}

	badFilterReq := httptest.NewRequest(http.MethodGet, "/containers/json?filters=%7B%22label%22%3A%22bad%22%7D", nil)
	if err := addOwnerLabelFilter(badFilterReq, filter.NormalizePath(badFilterReq.URL.Path), "com.sockguard.owner", "job-123", false); err == nil {
		t.Fatal("expected invalid filters error")
	}

	taskFilterReq := httptest.NewRequest(http.MethodGet, "/tasks", nil)
	if err := addOwnerLabelFilter(taskFilterReq, filter.NormalizePath(taskFilterReq.URL.Path), "com.sockguard.owner", "job-123", false); err != nil {
		t.Fatalf("addOwnerLabelFilter(task) error = %v", err)
	}
	var taskFilters map[string][]string
	if err := json.NewDecoder(strings.NewReader(taskFilterReq.URL.Query().Get("filters"))).Decode(&taskFilters); err != nil {
		t.Fatalf("decode task filters: %v", err)
	}
	if len(taskFilters["label"]) != 1 || taskFilters["label"][0] != "com.sockguard.owner=job-123" {
		t.Fatalf("task label filters = %#v, want owner label", taskFilters["label"])
	}

	nodeFilterReq := httptest.NewRequest(http.MethodGet, "/nodes", nil)
	if err := addOwnerLabelFilter(nodeFilterReq, filter.NormalizePath(nodeFilterReq.URL.Path), "com.sockguard.owner", "job-123", false); err != nil {
		t.Fatalf("addOwnerLabelFilter(nodes) error = %v", err)
	}
	var nodeFilters map[string][]string
	if err := json.NewDecoder(strings.NewReader(nodeFilterReq.URL.Query().Get("filters"))).Decode(&nodeFilters); err != nil {
		t.Fatalf("decode node filters: %v", err)
	}
	if len(nodeFilters["node.label"]) != 1 || nodeFilters["node.label"][0] != "com.sockguard.owner=job-123" {
		t.Fatalf("node.label filters = %#v, want owner label", nodeFilters["node.label"])
	}
	if _, ok := nodeFilters["label"]; ok {
		t.Fatalf("unexpected generic label filters for nodes: %#v", nodeFilters["label"])
	}
}

// Direct decoder coverage lives in internal/dockerfilters; ownership tests
// exercise it through addOwnerLabelFilter.

func TestMutateJSONBody(t *testing.T) {
	t.Parallel()
	t.Run("nil body", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/containers/create", nil)
		req.Body = nil
		if err := mutateJSONBody(req, func(map[string]any) error { return nil }); err == nil {
			t.Fatal("expected nil body error")
		}
	})

	t.Run("empty body", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(""))
		if err := mutateJSONBody(req, func(map[string]any) error { return nil }); err == nil {
			t.Fatal("expected empty body error")
		}
	})

	t.Run("invalid json", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader("{"))
		if err := mutateJSONBody(req, func(map[string]any) error { return nil }); err == nil {
			t.Fatal("expected decode error")
		}
	})

	t.Run("mutate error", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Image":"busybox"}`))
		if err := mutateJSONBody(req, func(map[string]any) error { return errors.New("boom") }); err == nil {
			t.Fatal("expected mutate error")
		}
	})

	t.Run("encode error", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Image":"busybox"}`))
		err := mutateJSONBody(req, func(decoded map[string]any) error {
			decoded["bad"] = make(chan int)
			return nil
		})
		if err == nil {
			t.Fatal("expected encode error")
		}
	})

	t.Run("close error", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/containers/create", nil)
		req.Body = closeErrorReadCloser{Reader: strings.NewReader(`{"Image":"busybox"}`), closeErr: errors.New("close boom")}
		if err := mutateJSONBody(req, func(map[string]any) error { return nil }); err == nil {
			t.Fatal("expected close error")
		}
	})
}

func TestMutateJSONBodyPreservesLargeIntegers(t *testing.T) {
	t.Parallel()
	// Docker container create payloads routinely carry 53-bit+ integers —
	// MemorySwap, Memory, PidsLimit, NanoCpus — that float64 silently
	// truncates. UseNumber must round-trip these exactly through the
	// mutate-and-re-encode pass, even though ownership itself only writes
	// the Labels object.
	const (
		bigMemory int64 = 9007199254740993 // 2^53 + 1, smallest integer float64 loses
		bigSwap   int64 = 9223372036854775800
	)
	bodyIn := fmt.Sprintf(
		`{"Image":"busybox","HostConfig":{"Memory":%d,"MemorySwap":%d}}`,
		bigMemory, bigSwap,
	)
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(bodyIn))

	if err := mutateJSONBody(req, func(decoded map[string]any) error {
		labels, err := filter.NestedObject(decoded, "Labels")
		if err != nil {
			return err
		}
		labels["x"] = "y"
		return nil
	}); err != nil {
		t.Fatalf("mutateJSONBody: %v", err)
	}

	rewritten, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatalf("read rewritten body: %v", err)
	}
	got := string(rewritten)

	wantMemory := fmt.Sprintf(`"Memory":%d`, bigMemory)
	if !strings.Contains(got, wantMemory) {
		t.Fatalf("rewritten body missing exact Memory integer %d; got: %s", bigMemory, got)
	}
	wantSwap := fmt.Sprintf(`"MemorySwap":%d`, bigSwap)
	if !strings.Contains(got, wantSwap) {
		t.Fatalf("rewritten body missing exact MemorySwap integer %d; got: %s", bigSwap, got)
	}
	if !strings.Contains(got, `"x":"y"`) {
		t.Fatalf("rewritten body missing injected label: %s", got)
	}
}

func TestNestedObject(t *testing.T) {
	t.Parallel()
	decoded := map[string]any{}
	obj, err := filter.NestedObject(decoded, "Labels")
	if err != nil {
		t.Fatalf("filter.NestedObject() error = %v", err)
	}
	obj["k"] = "v"
	if got := decoded["Labels"].(map[string]any)["k"]; got != "v" {
		t.Fatalf("nested object = %#v, want value", decoded["Labels"])
	}

	if _, err := filter.NestedObject(map[string]any{"Labels": "bad"}, "Labels"); err == nil {
		t.Fatal("expected nested object type error")
	}
	obj, err = filter.NestedObject(map[string]any{"Labels": nil}, "Labels")
	if err != nil || obj == nil {
		t.Fatalf("filter.NestedObject(nil) = (%#v, %v), want object nil", obj, err)
	}
}

func TestUpstreamInspectorInspectResource(t *testing.T) {
	t.Parallel()
	socketPath := startUnixHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/abc/json", "/images/busybox:latest/json":
			_, _ = w.Write([]byte(`{"Config":{"Labels":{"com.sockguard.owner":"job-123"}}}`))
		case "/networks/net-1", "/volumes/vol-1":
			_, _ = w.Write([]byte(`{"Labels":{"com.sockguard.owner":"job-123"}}`))
		case "/services/svc-1", "/secrets/secret-1", "/configs/config-1":
			_, _ = w.Write([]byte(`{"Spec":{"Labels":{"com.sockguard.owner":"job-123"}}}`))
		case "/tasks/task-1":
			_, _ = w.Write([]byte(`{"Labels":{"com.sockguard.owner":"job-123"}}`))
		case "/nodes/node-1", "/swarm":
			_, _ = w.Write([]byte(`{"Spec":{"Labels":{"com.sockguard.owner":"job-123"}}}`))
		case "/containers/missing/json":
			http.NotFound(w, r)
		case "/containers/bad-status/json":
			http.Error(w, "boom", http.StatusBadGateway)
		case "/containers/bad-json/json":
			_, _ = w.Write([]byte(`{`))
		case "/networks/missing":
			http.NotFound(w, r)
		case "/volumes/bad-status":
			http.Error(w, "boom", http.StatusBadGateway)
		case "/networks/bad-json":
			_, _ = w.Write([]byte(`{`))
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
			http.NotFound(w, r)
		}
	}))

	inspector := upstreamInspector{client: newUnixHTTPClient(socketPath)}

	for _, kind := range []dockerresource.Kind{dockerresource.KindContainer, dockerresource.KindImage, dockerresource.KindNetwork, dockerresource.KindVolume} {
		identifier := map[dockerresource.Kind]string{
			dockerresource.KindContainer: "abc",
			dockerresource.KindImage:     "busybox:latest",
			dockerresource.KindNetwork:   "net-1",
			dockerresource.KindVolume:    "vol-1",
		}[kind]
		labels, found, err := inspector.inspectResource(context.Background(), kind, identifier)
		if err != nil || !found || labels["com.sockguard.owner"] != "job-123" {
			t.Fatalf("inspectResource(%s) = (%#v, %v, %v), want owner labels", kind, labels, found, err)
		}
	}

	for _, kind := range []dockerresource.Kind{dockerresource.Kind("services"), dockerresource.Kind("tasks"), dockerresource.Kind("secrets"), dockerresource.Kind("configs")} {
		identifier := map[dockerresource.Kind]string{
			dockerresource.Kind("services"): "svc-1",
			dockerresource.Kind("tasks"):    "task-1",
			dockerresource.Kind("secrets"):  "secret-1",
			dockerresource.Kind("configs"):  "config-1",
		}[kind]
		labels, found, err := inspector.inspectResource(context.Background(), kind, identifier)
		if err != nil || !found || labels["com.sockguard.owner"] != "job-123" {
			t.Fatalf("inspectResource(%s) = (%#v, %v, %v), want owner labels", kind, labels, found, err)
		}
	}
	for _, kind := range []dockerresource.Kind{dockerresource.Kind("nodes"), dockerresource.Kind("swarm")} {
		identifier := map[dockerresource.Kind]string{
			dockerresource.Kind("nodes"): "node-1",
			dockerresource.Kind("swarm"): "",
		}[kind]
		labels, found, err := inspector.inspectResource(context.Background(), kind, identifier)
		if err != nil || !found || labels["com.sockguard.owner"] != "job-123" {
			t.Fatalf("inspectResource(%s) = (%#v, %v, %v), want owner labels", kind, labels, found, err)
		}
	}

	if _, found, err := inspector.inspectResource(context.Background(), dockerresource.KindContainer, "missing"); err != nil || found {
		t.Fatalf("inspectResource(missing) = found %v err %v, want false nil", found, err)
	}
	if _, _, err := inspector.inspectResource(context.Background(), dockerresource.KindContainer, "bad-status"); err == nil {
		t.Fatal("expected upstream status error")
	}
	if _, _, err := inspector.inspectResource(context.Background(), dockerresource.KindContainer, "bad-json"); err == nil {
		t.Fatal("expected JSON decode error")
	}
	if _, found, err := inspector.inspectResource(context.Background(), dockerresource.KindNetwork, "missing"); err != nil || found {
		t.Fatalf("inspectResource(network missing) = found %v err %v, want false nil", found, err)
	}
	if _, _, err := inspector.inspectResource(context.Background(), dockerresource.KindVolume, "bad-status"); err == nil {
		t.Fatal("expected upstream status error for volume")
	}
	if _, _, err := inspector.inspectResource(context.Background(), dockerresource.KindNetwork, "bad-json"); err == nil {
		t.Fatal("expected network JSON decode error")
	}
	transportErrorInspector := upstreamInspector{client: newUnixHTTPClient(filepath.Join("/tmp", "sockguard-ownership-missing-"+time.Now().Format("150405000000000")+".sock"))}
	if _, _, err := transportErrorInspector.inspectResource(context.Background(), dockerresource.KindContainer, "abc"); err == nil {
		t.Fatal("expected transport error")
	}
	if _, _, err := inspector.inspectResource(context.Background(), dockerresource.Kind("other"), "id"); err == nil {
		t.Fatal("expected unsupported kind error")
	}
}

func nestedMapAnyForTest(t *testing.T, payload map[string]any, keys ...string) map[string]any {
	t.Helper()
	current := payload
	for _, key := range keys {
		value, ok := current[key]
		if !ok {
			t.Fatalf("missing key %q in %#v", key, current)
		}
		next, ok := value.(map[string]any)
		if !ok {
			t.Fatalf("%q = %#v, want object", key, value)
		}
		current = next
	}
	return current
}

func assertSingleCanonicalObjectKeyForTest(t *testing.T, payload map[string]any, key string) map[string]any {
	t.Helper()

	var variants []string
	for got := range payload {
		if strings.EqualFold(got, key) {
			variants = append(variants, got)
		}
	}
	if len(variants) != 1 || variants[0] != key {
		t.Fatalf("case-folded %s keys = %#v, want exactly [%s]", key, variants, key)
	}

	value, ok := payload[key]
	if !ok {
		t.Fatalf("missing key %q in %#v", key, payload)
	}
	obj, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("%q = %#v, want object", key, value)
	}
	return obj
}

func TestUpstreamInspectorInspectExec(t *testing.T) {
	t.Parallel()
	socketPath := startUnixHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exec/exec-1/json":
			_, _ = w.Write([]byte(`{"ContainerID":"abc123"}`))
		case "/exec/missing/json":
			http.NotFound(w, r)
		case "/exec/bad-status/json":
			http.Error(w, "boom", http.StatusBadGateway)
		case "/exec/bad-json/json":
			_, _ = w.Write([]byte(`{`))
		case "/exec/empty/json":
			_, _ = w.Write([]byte(`{"ContainerID":""}`))
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
			http.NotFound(w, r)
		}
	}))

	inspector := upstreamInspector{client: newUnixHTTPClient(socketPath)}

	containerID, found, err := inspector.inspectExec(context.Background(), "exec-1")
	if err != nil || !found || containerID != "abc123" {
		t.Fatalf("inspectExec() = (%q, %v, %v), want abc123/true/nil", containerID, found, err)
	}
	if _, found, err := inspector.inspectExec(context.Background(), "missing"); err != nil || found {
		t.Fatalf("inspectExec(missing) = found %v err %v, want false nil", found, err)
	}
	if _, _, err := inspector.inspectExec(context.Background(), "bad-status"); err == nil {
		t.Fatal("expected upstream status error")
	}
	if _, _, err := inspector.inspectExec(context.Background(), "bad-json"); err == nil {
		t.Fatal("expected JSON decode error")
	}
	if _, _, err := inspector.inspectExec(context.Background(), "empty"); err == nil {
		t.Fatal("expected empty container ID error")
	}

	transportErrorInspector := upstreamInspector{client: newUnixHTTPClient(filepath.Join("/tmp", "sockguard-ownership-missing-"+time.Now().Format("150405000000000")+".sock"))}
	if _, _, err := transportErrorInspector.inspectExec(context.Background(), "exec-1"); err == nil {
		t.Fatal("expected transport error")
	}
}

type closeErrorReadCloser struct {
	io.Reader
	closeErr error
}

func (r closeErrorReadCloser) Close() error { return r.closeErr }

type metaWriter struct {
	http.ResponseWriter
	meta *logging.RequestMeta
}

func (w *metaWriter) Header() http.Header               { return make(http.Header) }
func (w *metaWriter) Write([]byte) (int, error)         { return 0, nil }
func (w *metaWriter) WriteHeader(int)                   {}
func (w *metaWriter) RequestMeta() *logging.RequestMeta { return w.meta }

func startUnixHTTPServer(t *testing.T, handler http.Handler) string {
	t.Helper()

	// Unix-domain socket paths are short on several platforms (104 bytes on
	// macOS), so do not embed the full test name here. t.TempDir() is also out:
	// it derives the path from the test name and nests, which overruns that
	// limit. A UnixNano stamp is not unique enough on its own — two parallel
	// subtests collided on it during a full-suite run on 2026-08-29 and failed
	// with "bind: address already in use" — so take a kernel-unique directory
	// and use a fixed short name inside it.
	dir, err := os.MkdirTemp("/tmp", "sg-own")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socketPath := filepath.Join(dir, "s.sock")

	ln, listenErr := net.Listen("unix", socketPath)
	if listenErr != nil {
		t.Fatalf("listen unix: %v", listenErr)
	}

	srv := &http.Server{Handler: handler}
	go func() {
		_ = srv.Serve(ln)
	}()

	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
		_ = os.Remove(socketPath)
	})

	return socketPath
}

func newUnixHTTPClient(socketPath string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
			},
		},
	}
}

// TestMutateJSONBodyRejectsOversizedBody locks in the OOM guard on the
// ownership mutation path. A client posting a body larger than
// maxOwnershipBodyBytes to /containers/create /networks/create /volumes/create
// must short-circuit with an error and never invoke the mutate callback, so
// we don't hand a multi-GB byte slice to json.Unmarshal.
func TestMutateJSONBodyRejectsOversizedBody(t *testing.T) {
	t.Parallel()
	oversized := strings.Repeat("x", maxOwnershipBodyBytes+1)
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(oversized))

	err := mutateJSONBody(req, func(map[string]any) error {
		t.Fatal("mutate callback invoked despite oversized body")
		return nil
	})
	if err == nil {
		t.Fatal("mutateJSONBody() err = nil, want 'exceeds ... byte limit'")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("mutateJSONBody() err = %v, want contains 'exceeds'", err)
	}
}

func TestMiddlewareOverwritesClientSuppliedOwnerLabel(t *testing.T) {
	t.Parallel()
	opts := Options{Owner: "job-123", LabelKey: "com.sockguard.owner"}
	handler := middlewareWithDeps(testLogger(), opts, fakeInspector{}.inspectResource, fakeInspector{}.inspectExec)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		labels, ok := body["Labels"].(map[string]any)
		if !ok {
			t.Fatalf("Labels = %#v, want object", body["Labels"])
		}
		if got := labels["com.sockguard.owner"]; got != "job-123" {
			t.Fatalf("owner label = %#v, want job-123 (attacker-supplied value must be overwritten)", got)
		}
		if got := labels["com.example.team"]; got != "data" {
			t.Fatalf("unrelated label = %#v, want data (must be preserved untouched)", got)
		}
		w.WriteHeader(http.StatusCreated)
	}))

	body := `{"Labels":{"com.sockguard.owner":"attacker","com.example.team":"data"}}`
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusCreated)
	}
}

// TestMutateJSONBodyRejectsAmbiguousBodyBeforeMutating locks the fail-closed
// guard on duplicate case-variant keys. The mutate callback never sees an
// ambiguous body.
func TestMutateJSONBodyRejectsAmbiguousBodyBeforeMutating(t *testing.T) {
	t.Parallel()
	body := `{"HostConfig":{"NetworkMode":"bridge"},"hostconfig":{"NetworkMode":"container:victim"}}`
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))

	err := mutateJSONBody(req, func(map[string]any) error {
		t.Fatal("mutate callback invoked for an ambiguous body")
		return nil
	})
	if err == nil {
		t.Fatal("mutateJSONBody() err = nil, want an ambiguous-body error")
	}
	if !strings.Contains(err.Error(), "ambiguous request body") {
		t.Fatalf("mutateJSONBody() err = %v, want contains 'ambiguous request body'", err)
	}
}

// TestMutateJSONBodyReportsMalformedBodyAsADecodeFailure pins the error a
// client gets for JSON that does not parse. The decode now runs before the
// ambiguity check, so a syntax error is reported as one instead of being
// dressed up as an ambiguous body by the check that used to parse first.
func TestMutateJSONBodyReportsMalformedBodyAsADecodeFailure(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(`{"Image":`))

	err := mutateJSONBody(req, func(map[string]any) error {
		t.Fatal("mutate callback invoked for a malformed body")
		return nil
	})
	if err == nil {
		t.Fatal("mutateJSONBody() err = nil, want a decode error")
	}
	if !strings.Contains(err.Error(), "decode request body") {
		t.Fatalf("mutateJSONBody() err = %v, want contains 'decode request body'", err)
	}
}

// TestMutateJSONBodyRejectsNonObjectBodies keeps every non-object payload
// fail-closed. A JSON null decodes into a nil map without an error, so it
// needs its own rejection; the rest fail the decode into map[string]any.
func TestMutateJSONBodyRejectsNonObjectBodies(t *testing.T) {
	t.Parallel()
	bodies := []struct {
		name string
		body string
	}{
		{name: "null", body: `null`},
		{name: "array", body: `[{"Labels":{}}]`},
		{name: "string", body: `"Labels"`},
		{name: "number", body: `42`},
		{name: "bool", body: `true`},
	}

	for _, tt := range bodies {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(tt.body))
			err := mutateJSONBody(req, func(map[string]any) error {
				t.Fatalf("mutate callback invoked for a %s body", tt.name)
				return nil
			})
			if err == nil {
				t.Fatalf("mutateJSONBody(%s) err = nil, want an error", tt.body)
			}
		})
	}
}

func TestOwnershipJSONGuardsRetainRepeatedRawKeys(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"enforce", "warn", "audit"} {
		for _, body := range []string{
			`{"pidns":{"nsmode":"private"},"pidns":{"nsmode":"host"}}`,
			`{"HostConfig":{"Memory":4096},"HostConfig":{}}`,
			`{"spec":{"user":"1000","user":null}}`,
			"{\"\u0130\":0,\"pidns\":{},\"pidns\":{}}",
		} {
			t.Run(mode+"/"+body, func(t *testing.T) {
				t.Parallel()
				for _, guard := range []struct {
					name  string
					apply func(*http.Request, func(map[string]any) error) error
				}{{"mutate", mutateJSONBody}, {"inspect", inspectJSONBody}} {
					req := httptest.NewRequest(http.MethodPost, "/libpod/pods/create", strings.NewReader(body))
					req = req.WithContext(logging.WithMeta(req.Context(), &logging.RequestMeta{RolloutMode: mode}))
					called := false
					err := guard.apply(req, func(map[string]any) error { called = true; return nil })
					if err == nil || called || !strings.Contains(err.Error(), "ambiguous request body") {
						t.Errorf("%s: err=%v callback=%v, want raw-key refusal before callback", guard.name, err, called)
					}
				}
			})
		}
	}
}
