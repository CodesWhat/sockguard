package filter

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

// TestResourceLimitGuardLibpodPersistedUnified covers Podman's update merge:
// the request is unmarshalled into the stored resources, the stored `unified`
// map keeps every key the request doesn't name, and the runtime writes that map
// after the typed values. So the state the guard judges is the stored map with
// the request's keys over it, applied after the typed fields.
func TestResourceLimitGuardLibpodPersistedUnified(t *testing.T) {
	const path = "/v5.0.0/libpod/containers/legacy/update"
	on := ContainerUpdateOptions{AllowResourceUpdates: true, RequireMemoryLimit: true, RequireMemorySwapLimit: true}
	current := ContainerUpdateInspectResult{Memory: swapTestMemory}
	tests := []struct {
		name          string
		persisted     map[string]string
		lookupErr     error
		body          string
		wantStatus    int
		wantViolation string
	}{
		{name: "persisted max with an unrelated update is denied", persisted: map[string]string{"memory.swap.max": "max"}, body: `{"cpu":{"shares":512}}`, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
		{name: "persisted max with an empty update is denied", persisted: map[string]string{"memory.swap.max": "max"}, body: `{}`, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
		{name: "persisted max with a bounded typed swap is still denied", persisted: map[string]string{"memory.swap.max": "max"}, body: `{"memory":{"swap":1073741824}}`, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
		{name: "persisted max with a request that bounds it is allowed", persisted: map[string]string{"memory.swap.max": "max"}, body: `{"unified":{"memory.swap.max":"268435456"}}`, wantStatus: guardedRequestAllowedStatus},
		{name: "persisted max with a request that disables swap is allowed", persisted: map[string]string{"memory.swap.max": "max"}, body: `{"unified":{"memory.swap.max":"0"}}`, wantStatus: guardedRequestAllowedStatus},
		{name: "persisted bounded with an unrelated update is allowed", persisted: map[string]string{"memory.swap.max": "268435456"}, body: `{"cpu":{"shares":512}}`, wantStatus: guardedRequestAllowedStatus},
		{name: "persisted disabled swap with an unrelated update is allowed", persisted: map[string]string{"memory.swap.max": "0"}, body: `{"cpu":{"shares":512}}`, wantStatus: guardedRequestAllowedStatus},
		{name: "persisted bounded loosened to max by the request is denied", persisted: map[string]string{"memory.swap.max": "268435456"}, body: `{"unified":{"memory.swap.max":"max"}}`, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
		{name: "persisted unparsable value reads as unlimited", persisted: map[string]string{"memory.swap.max": "lots"}, body: `{}`, wantStatus: http.StatusForbidden, wantViolation: "memory_swap"},
		{name: "persisted keys unrelated to swap are allowed", persisted: map[string]string{"memory.high": "134217728"}, body: `{}`, wantStatus: guardedRequestAllowedStatus},
		{name: "no persisted overrides is allowed", body: `{}`, wantStatus: guardedRequestAllowedStatus},
		{name: "persisted memory.max max clears the required limit", persisted: map[string]string{"memory.max": "max"}, body: `{"memory":{"limit":536870912}}`, wantStatus: http.StatusForbidden, wantViolation: "memory"},
		{name: "lookup failure is denied", lookupErr: errors.New("boom"), body: `{}`, wantStatus: http.StatusBadGateway},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var lookedUp string
			out := runResourceGuardRequest(t, ResourceLimitGuardOptions{
				PolicyConfig: PolicyConfig{ContainerUpdate: on},
				InspectContainer: func(context.Context, string) (ContainerUpdateInspectResult, bool, error) {
					return current, true, nil
				},
				InspectLibpodCgroupConf: func(_ context.Context, id string) (map[string]string, error) {
					lookedUp = id
					return tt.persisted, tt.lookupErr
				},
			}, http.MethodPost, path, tt.body, "")
			if out.status != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", out.status, tt.wantStatus, out.body)
			}
			if lookedUp != testContainerID {
				t.Fatalf("persisted state read for %q, want the pinned ID %q", lookedUp, testContainerID)
			}
			if tt.wantStatus == http.StatusForbidden {
				if out.meta.ResourcePolicy == nil || out.meta.ResourcePolicy.Violation != tt.wantViolation {
					t.Fatalf("violation = %+v, want %q", out.meta.ResourcePolicy, tt.wantViolation)
				}
			}
			if tt.wantStatus != guardedRequestAllowedStatus && out.forwarded != 0 {
				t.Fatalf("denied update was forwarded %d times", out.forwarded)
			}
		})
	}
}

func TestResourceLimitGuardLibpodUpdateWithoutPersistedLookupFailsClosed(t *testing.T) {
	out := runResourceGuardRequestRaw(t, ResourceLimitGuardOptions{
		PolicyConfig: PolicyConfig{ContainerUpdate: ContainerUpdateOptions{AllowResourceUpdates: true, RequireMemoryLimit: true, RequireMemorySwapLimit: true}},
		InspectContainer: withTestContainerID(func(context.Context, string) (ContainerUpdateInspectResult, bool, error) {
			return ContainerUpdateInspectResult{Memory: swapTestMemory}, true, nil
		}),
	}, http.MethodPost, "/v5.0.0/libpod/containers/legacy/update", `{}`, "")
	if out.status != http.StatusBadGateway || out.forwarded != 0 {
		t.Fatalf("status = %d forwarded = %d, want 502 and none; body: %s", out.status, out.forwarded, out.body)
	}
}

func TestResourceLimitGuardDockerUpdateSkipsPersistedLookup(t *testing.T) {
	out := runResourceGuardRequest(t, ResourceLimitGuardOptions{
		PolicyConfig: PolicyConfig{ContainerUpdate: ContainerUpdateOptions{AllowResourceUpdates: true, RequireMemoryLimit: true, RequireMemorySwapLimit: true}},
		InspectContainer: func(context.Context, string) (ContainerUpdateInspectResult, bool, error) {
			return ContainerUpdateInspectResult{Memory: swapTestMemory}, true, nil
		},
		InspectLibpodCgroupConf: func(context.Context, string) (map[string]string, error) {
			t.Error("the Docker-compatible update spelling read libpod state")
			return nil, nil
		},
	}, http.MethodPost, "/v1.52/containers/legacy/update", `{"CpuShares":512}`, "")
	if out.status != guardedRequestAllowedStatus {
		t.Fatalf("status = %d, want forwarded; body: %s", out.status, out.body)
	}
}

func TestLibpodCgroupConfInspector(t *testing.T) {
	const id = testContainerID
	tests := []struct {
		name    string
		status  int
		body    string
		want    map[string]string
		wantErr bool
	}{
		{name: "stored map", status: http.StatusOK, body: `{"Id":"` + id + `","HostConfig":{"CgroupConf":{"memory.swap.max":"max","memory.high":"1"}}}`, want: map[string]string{"memory.swap.max": "max", "memory.high": "1"}},
		{name: "null means no overrides", status: http.StatusOK, body: `{"Id":"` + id + `","HostConfig":{"CgroupConf":null}}`},
		{name: "empty map", status: http.StatusOK, body: `{"Id":"` + id + `","HostConfig":{"CgroupConf":{}}}`, want: map[string]string{}},
		{name: "key missing", status: http.StatusOK, body: `{"Id":"` + id + `","HostConfig":{"Memory":1}}`, wantErr: true},
		{name: "host config missing", status: http.StatusOK, body: `{"Id":"` + id + `"}`, wantErr: true},
		{name: "non-string value", status: http.StatusOK, body: `{"Id":"` + id + `","HostConfig":{"CgroupConf":{"memory.swap.max":5}}}`, wantErr: true},
		{name: "wrong shape", status: http.StatusOK, body: `{"Id":"` + id + `","HostConfig":{"CgroupConf":["memory.swap.max"]}}`, wantErr: true},
		{name: "different container", status: http.StatusOK, body: `{"Id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","HostConfig":{"CgroupConf":null}}`, wantErr: true},
		{name: "no id", status: http.StatusOK, body: `{"HostConfig":{"CgroupConf":null}}`, wantErr: true},
		{name: "not json", status: http.StatusOK, body: `nope`, wantErr: true},
		{name: "not found", status: http.StatusNotFound, body: `{"message":"no such container"}`, wantErr: true},
		{name: "server error", status: http.StatusInternalServerError, body: `{}`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotPath string
			rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				gotPath = r.URL.EscapedPath()
				if r.Method != http.MethodGet {
					t.Errorf("method = %s, want GET", r.Method)
				}
				return dockerInspectResponse(tt.status, tt.body), nil
			})
			got, err := NewLibpodCgroupConfInspectorWithRoundTripper(rt)(context.Background(), id)
			if gotPath != "/libpod/containers/"+id+"/json" {
				t.Fatalf("inspect path = %q", gotPath)
			}
			if tt.wantErr {
				if err == nil {
					t.Fatalf("got %v, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("map = %v, want %v", got, tt.want)
			}
			for k, v := range tt.want {
				if got[k] != v {
					t.Fatalf("map = %v, want %v", got, tt.want)
				}
			}
		})
	}
}

func TestLibpodCgroupConfInspectorRejectsUnusableIDAndTransportError(t *testing.T) {
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Error("transport reached for an invalid ID")
		return nil, errors.New("unreachable")
	})
	if _, err := NewLibpodCgroupConfInspectorWithRoundTripper(rt)(context.Background(), "../x"); err == nil {
		t.Fatal("invalid ID accepted")
	}
	failing := roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("down") })
	if _, err := NewLibpodCgroupConfInspectorWithRoundTripper(failing)(context.Background(), testContainerID); err == nil {
		t.Fatal("transport error swallowed")
	}
}
