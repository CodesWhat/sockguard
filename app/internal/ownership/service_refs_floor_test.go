package ownership

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
)

func TestCollectServiceEmbeddedReferencesSkipsMalformedEntries(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		spec string
		want []embeddedOwnershipReference
	}{
		{
			name: "non-object array entries are skipped, well-formed siblings still collected",
			spec: `{
				"TaskTemplate": {
					"ContainerSpec": {
						"Image": "app:1",
						"Mounts": ["not-an-object", {"Type":"bind","Source":"/host"}, {"Type":"volume","Source":"data"}],
						"Secrets": [42, {"SecretID":"sec-1"}],
						"Configs": [null, {"ConfigName":"cfg-by-name"}]
					},
					"Networks": ["oops", {"Target":"overlay-b"}]
				},
				"Networks": [true, {"Target":"overlay-a"}, {"Target":"host"}]
			}`,
			want: []embeddedOwnershipReference{
				{dockerresource.KindImage, "app:1", "service TaskTemplate.ContainerSpec.Image"},
				{dockerresource.KindVolume, "data", "service TaskTemplate.ContainerSpec.Mounts"},
				{dockerresource.KindSecret, "sec-1", "service TaskTemplate.ContainerSpec.Secrets"},
				{dockerresource.KindConfig, "cfg-by-name", "service TaskTemplate.ContainerSpec.Configs"},
				{dockerresource.KindNetwork, "overlay-a", "service Networks.Target"},
				{dockerresource.KindNetwork, "overlay-b", "service TaskTemplate.Networks.Target"},
			},
		},
		{
			name: "only malformed entries yields no references",
			spec: `{"TaskTemplate":{"ContainerSpec":{"Mounts":[1],"Secrets":["x"],"Configs":[[]]},"Networks":[0]},"Networks":["y"]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var decoded map[string]any
			if err := json.Unmarshal([]byte(tt.spec), &decoded); err != nil {
				t.Fatalf("fixture: %v", err)
			}
			got, overflow := collectServiceEmbeddedReferences(decoded)
			if overflow {
				t.Fatal("overflow = true, want false")
			}
			key := func(r []embeddedOwnershipReference) {
				sort.Slice(r, func(i, j int) bool { return r[i].source+r[i].identifier < r[j].source+r[j].identifier })
			}
			key(got)
			key(tt.want)
			if len(got) == 0 && len(tt.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("references = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestAppendContainerEndpointMapReferencesSkipsNonObjectEndpoints(t *testing.T) {
	t.Parallel()

	refs := &embeddedRefCollector{}
	appendContainerEndpointMapReferences(refs, map[string]any{
		"custom-net": "not-an-object",
		"bridge":     map[string]any{"NetworkID": "net-id-1"},
	})

	var names []string
	for _, ref := range refs.list {
		if ref.kind != dockerresource.KindNetwork {
			t.Fatalf("unexpected kind %v in %#v", ref.kind, ref)
		}
		names = append(names, ref.identifier)
	}
	sort.Strings(names)
	want := []string{"custom-net", "net-id-1"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("network refs = %v, want %v", names, want)
	}
}
