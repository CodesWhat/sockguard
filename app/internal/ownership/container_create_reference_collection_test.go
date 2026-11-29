package ownership

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

func TestContainerCreateReferenceCollectionPreservesSources(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		`{"Image":" image ","HostConfig":{"Binds":["data:/data","data:/again","/host:/host","no-colon",17],"Mounts":[{"Type":"volume","Source":"other"},{"Type":"bind","Source":"ignored"},{"Type":"volume","Source":"data"},null],"NetworkMode":"net"}}`,
		`{"image":" image ","hostconfig":{"binds":["data:/data","data:/again","/host:/host","no-colon",17],"mounts":[{"type":"VOLUME","source":"other"},{"type":"bind","source":"ignored"},{"type":"volume","source":"data"},null],"networkmode":"net"}}`,
	} {
		var decoded map[string]any
		if err := json.Unmarshal([]byte(body), &decoded); err != nil {
			t.Fatal(err)
		}
		want := []embeddedOwnershipReference{
			{dockerresource.KindImage, "image", "container Image"},
			{dockerresource.KindVolume, "data", "container HostConfig.Binds"},
			{dockerresource.KindVolume, "other", "container HostConfig.Mounts"},
			{dockerresource.KindNetwork, "net", "container HostConfig.NetworkMode"},
		}
		if got := containerCreateEmbeddedOwnershipReferences(decoded); !reflect.DeepEqual(got, want) {
			t.Fatalf("references = %#v, want %#v", got, want)
		}
	}
}

func TestContainerCreateEndpointReferencesStaySorted(t *testing.T) {
	t.Parallel()
	var decoded map[string]any
	if err := json.Unmarshal([]byte(`{"networkingconfig":{"endpointsconfig":{"z-net":{"networkid":"z-id"},"bridge":{"NetworkID":"bridge-id"},"a-net":{"NetworkID":"a-id"}}}}`), &decoded); err != nil {
		t.Fatal(err)
	}
	want := []embeddedOwnershipReference{
		{dockerresource.KindNetwork, "a-net", "container NetworkingConfig.EndpointsConfig"},
		{dockerresource.KindNetwork, "a-id", "container NetworkingConfig.EndpointsConfig.NetworkID"},
		{dockerresource.KindNetwork, "bridge-id", "container NetworkingConfig.EndpointsConfig.NetworkID"},
		{dockerresource.KindNetwork, "z-net", "container NetworkingConfig.EndpointsConfig"},
		{dockerresource.KindNetwork, "z-id", "container NetworkingConfig.EndpointsConfig.NetworkID"},
	}
	for range 20 {
		if got := containerCreateEmbeddedOwnershipReferences(decoded); !reflect.DeepEqual(got, want) {
			t.Fatalf("references = %#v, want %#v", got, want)
		}
	}
}

func TestContainerCreateReferenceCollectionChecksEveryCaseVariant(t *testing.T) {
	t.Parallel()
	var decoded map[string]any
	if err := json.Unmarshal([]byte(`{"HostConfig":{"Binds":["first:/one"]},"hostconfig":{"binds":["second:/two"],"mounts":[{"TYPE":"volume","source":"third"}]},"NetworkingConfig":{"EndpointsConfig":{"fourth":{}}},"networkingconfig":{"endpointsconfig":{"fifth":{}}}}`), &decoded); err != nil {
		t.Fatal(err)
	}
	got := make(map[string]dockerresource.Kind)
	for _, ref := range containerCreateEmbeddedOwnershipReferences(decoded) {
		got[ref.identifier] = ref.kind
	}
	want := map[string]dockerresource.Kind{
		"first": dockerresource.KindVolume, "second": dockerresource.KindVolume, "third": dockerresource.KindVolume,
		"fourth": dockerresource.KindNetwork, "fifth": dockerresource.KindNetwork,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("references = %#v, want %#v", got, want)
	}
}

// TestContainerCreateNetworkModeExemptsOnlyExactBuiltins pins dockerd's exact,
// case-sensitive mode semantics: "Host" or "BRIDGE" resolves as an ordinary
// network name, so it has to reach the owner check in both create fields.
func TestContainerCreateNetworkModeExemptsOnlyExactBuiltins(t *testing.T) {
	t.Parallel()
	exempt := []string{"default", "bridge", "host", "none", "ingress", "docker_gwbridge", "container:sidecar", "ns:/proc/1/ns/net", "", "  "}
	for _, mode := range exempt {
		decoded := map[string]any{
			"HostConfig":       map[string]any{"NetworkMode": mode},
			"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{mode: map[string]any{}}},
		}
		for _, ref := range containerCreateEmbeddedOwnershipReferences(decoded) {
			if ref.kind == dockerresource.KindNetwork {
				t.Errorf("mode %q produced network reference %+v, want none", mode, ref)
			}
		}
	}
	checked := []string{"Default", "BRIDGE", "Host", "None", "INGRESS", "Docker_gwbridge", "Container:sidecar", "NS:/x", " bridge", " container:sidecar"}
	for _, mode := range checked {
		decoded := map[string]any{
			"HostConfig":       map[string]any{"NetworkMode": mode},
			"NetworkingConfig": map[string]any{"EndpointsConfig": map[string]any{mode: map[string]any{}}},
		}
		var sources []string
		for _, ref := range containerCreateEmbeddedOwnershipReferences(decoded) {
			if ref.kind == dockerresource.KindNetwork {
				sources = append(sources, ref.source)
			}
		}
		// The identifier is deduplicated, so the endpoint key collapses into
		// the NetworkMode reference with the same name.
		if want := "container HostConfig.NetworkMode"; len(sources) != 1 || sources[0] != want {
			t.Errorf("mode %q network reference sources = %v, want [%s]", mode, sources, want)
		}
	}
}

func TestMiddlewareDeniesCaseVariantNetworkOwnedByAnotherOwner(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ network, body string }{
		{"Bridge", `{"Image":"busybox","HostConfig":{"NetworkMode":"Bridge"}}`},
		{"HOST", `{"Image":"busybox","NetworkingConfig":{"EndpointsConfig":{"HOST":{}}}}`},
	} {
		res := map[string]map[string]inspectResult{
			"networks": {tc.network: ownerLabel("job-999")},
			"images":   {"busybox": ownerLabel("job-123")},
		}
		code, forwarded, _ := embeddedTestRun(t, Options{}, res, http.MethodPost, "/containers/create", tc.body)
		if code != http.StatusForbidden || forwarded {
			t.Errorf("%s foreign: status = %d forwarded = %v, want 403 not forwarded", tc.network, code, forwarded)
		}
		res["networks"][tc.network] = ownerLabel("job-123")
		code, forwarded, _ = embeddedTestRun(t, Options{}, res, http.MethodPost, "/containers/create", tc.body)
		if code != http.StatusOK || !forwarded {
			t.Errorf("%s owned: status = %d forwarded = %v, want 200 forwarded", tc.network, code, forwarded)
		}
	}
}
