package responsefilter

import (
	"net/http"
	"testing"
)

// MUT-1b: every volume in a /system/df answer is redacted, not just the first,
// in both response shapes the Engine API has used.
func TestSystemDFRedactsEveryVolume(t *testing.T) {
	t.Parallel()
	filter := New(Options{RedactMountPaths: true})

	t.Run("nested items", func(t *testing.T) {
		t.Parallel()
		resp := newResponseForTest(t, http.MethodGet, "/v1.53/system/df", `{
			"VolumeUsage":{"Items":[
				{"Mountpoint":"/var/lib/docker/volumes/a/_data"},
				{"Mountpoint":"/var/lib/docker/volumes/b/_data"},
				{"Mountpoint":"/var/lib/docker/volumes/c/_data"}
			]}
		}`)
		if err := filter.ModifyResponse(resp); err != nil {
			t.Fatal(err)
		}
		for i, v := range nestedSliceForTest(t, decodeBodyForTest(t, resp), "VolumeUsage", "Items") {
			if got, _ := v.(map[string]any)["Mountpoint"].(string); got != "<redacted>" {
				t.Errorf("Items[%d].Mountpoint = %q, want it redacted", i, got)
			}
		}
	})

	t.Run("legacy array", func(t *testing.T) {
		t.Parallel()
		resp := newResponseForTest(t, http.MethodGet, "/v1.45/system/df", `{
			"Volumes":[
				{"Mountpoint":"/var/lib/docker/volumes/a/_data"},
				{"Mountpoint":"/var/lib/docker/volumes/b/_data"}
			]
		}`)
		if err := filter.ModifyResponse(resp); err != nil {
			t.Fatal(err)
		}
		vols, _ := decodeBodyForTest(t, resp)["Volumes"].([]any)
		if len(vols) != 2 {
			t.Fatalf("Volumes = %v", vols)
		}
		for i, v := range vols {
			if got, _ := v.(map[string]any)["Mountpoint"].(string); got != "<redacted>" {
				t.Errorf("Volumes[%d].Mountpoint = %q, want it redacted", i, got)
			}
		}
	})
}
