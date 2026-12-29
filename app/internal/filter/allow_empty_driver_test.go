package filter

import (
	"fmt"
	"testing"
)

// gpusAllDeviceRequest is the DeviceRequests element inspect returns for
// docker run --gpus all.
const gpusAllDeviceRequest = `{"Driver":"","Count":-1,"DeviceIDs":null,"Capabilities":[["gpu"]],"Options":{}}`

func TestDockerDeviceRequestAllowEmptyDriver(t *testing.T) {
	const (
		noOptInReason = "container create denied: device request 0 has an empty Driver field"
		notPermitted  = `container create denied: device request 0 (driver "") is not permitted by the allowlist`
	)
	gpu := [][]string{{"gpu"}}
	optIn := AllowedDeviceRequestEntry{Driver: "nvidia", AllowEmptyDriver: true, AllowedCapabilities: gpu, MaxCount: intPtr(-1)}
	plain := AllowedDeviceRequestEntry{Driver: "nvidia", AllowedCapabilities: gpu, MaxCount: intPtr(-1)}
	bounded := AllowedDeviceRequestEntry{Driver: "nvidia", AllowEmptyDriver: true, AllowedCapabilities: gpu, MaxCount: intPtr(1)}
	exactCount := AllowedDeviceRequestEntry{Driver: "nvidia", AllowEmptyDriver: true, AllowedCapabilities: gpu, Count: intPtr(1)}
	pinned := AllowedDeviceRequestEntry{Driver: "nvidia", AllowEmptyDriver: true, AllowedCapabilities: gpu, DeviceIDs: []string{"0"}}

	tests := []struct {
		name    string
		entries []AllowedDeviceRequestEntry
		req     string
		want    string // deny reason; empty means allowed
	}{
		{"gpus all with opt-in", []AllowedDeviceRequestEntry{optIn}, gpusAllDeviceRequest, ""},
		{"gpus all without opt-in", []AllowedDeviceRequestEntry{plain}, gpusAllDeviceRequest, noOptInReason},
		{"whitespace driver with opt-in", []AllowedDeviceRequestEntry{optIn}, `{"Driver":"  ","Count":-1,"Capabilities":[["gpu"]]}`, noOptInReason},
		{"whitespace driver without opt-in", []AllowedDeviceRequestEntry{plain}, `{"Driver":"  ","Count":-1,"Capabilities":[["gpu"]]}`, noOptInReason},
		{"count within max_count", []AllowedDeviceRequestEntry{bounded}, `{"Count":1,"Capabilities":[["gpu"]]}`, ""},
		{"count over max_count", []AllowedDeviceRequestEntry{bounded}, `{"Count":2,"Capabilities":[["gpu"]]}`, notPermitted},
		{"all over max_count", []AllowedDeviceRequestEntry{bounded}, gpusAllDeviceRequest, notPermitted},
		{"exact count mismatch", []AllowedDeviceRequestEntry{exactCount}, gpusAllDeviceRequest, notPermitted},
		{"capability outside the set", []AllowedDeviceRequestEntry{optIn}, `{"Count":-1,"Capabilities":[["gpu","compute"]]}`, notPermitted},
		{"empty capabilities", []AllowedDeviceRequestEntry{optIn}, `{"Count":-1,"Capabilities":[]}`, notPermitted},
		{"listed device id", []AllowedDeviceRequestEntry{pinned}, `{"DeviceIDs":["0"],"Capabilities":[["gpu"]]}`, ""},
		{"unlisted device id", []AllowedDeviceRequestEntry{pinned}, `{"DeviceIDs":["1"],"Capabilities":[["gpu"]]}`, notPermitted},
		{"device ids against a count bound", []AllowedDeviceRequestEntry{bounded}, `{"DeviceIDs":["0"],"Capabilities":[["gpu"]]}`, notPermitted},
		{"extra option", []AllowedDeviceRequestEntry{{Driver: "nvidia", AllowEmptyDriver: true, AllowedCapabilities: gpu, Options: map[string]string{"visible": "0"}}}, `{"Count":-1,"Capabilities":[["gpu"]],"Options":{"other":"1"}}`, notPermitted},
		{"other named driver", []AllowedDeviceRequestEntry{optIn}, `{"Driver":"amd","Count":-1,"Capabilities":[["gpu"]]}`, `container create denied: device request 0 (driver "amd") is not permitted by the allowlist`},
		{"named driver still matches", []AllowedDeviceRequestEntry{optIn}, `{"Driver":"nvidia","Count":-1,"Capabilities":[["gpu"]]}`, ""},
		{"entry without opt-in never matches unnamed", []AllowedDeviceRequestEntry{plain, bounded}, gpusAllDeviceRequest, notPermitted},
		{"second entry opts in", []AllowedDeviceRequestEntry{plain, {Driver: "amd", AllowEmptyDriver: true, AllowedCapabilities: gpu}}, gpusAllDeviceRequest, ""},
		{"one of several requests fails", []AllowedDeviceRequestEntry{optIn}, gpusAllDeviceRequest + `,{"Driver":"","Count":-1,"Capabilities":[["tpu"]]}`, `container create denied: device request 1 (driver "") is not permitted by the allowlist`},
		{"several requests all pass", []AllowedDeviceRequestEntry{optIn}, gpusAllDeviceRequest + "," + gpusAllDeviceRequest, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := ContainerCreateOptions{AllowedDeviceRequests: tc.entries}
			body := fmt.Sprintf(`{"HostConfig":{"DeviceRequests":[%s]}}`, tc.req)
			reason, err := newContainerCreatePolicy(opts).inspect(nil, makeInspectRequest(t, body), "/containers/create")
			if err != nil {
				t.Fatalf("inspect: %v", err)
			}
			if reason != tc.want {
				t.Fatalf("reason = %q, want %q", reason, tc.want)
			}
		})
	}
}

// TestDockerDeviceRequestEmptyDriverIsStricter pins the limits an unnamed
// request gets on top of the entry's own, and that the same body naming the
// driver is judged as before.
func TestDockerDeviceRequestEmptyDriverIsStricter(t *testing.T) {
	const notPermitted = `container create denied: device request 0 (driver "") is not permitted by the allowlist`
	preset := AllowedDeviceRequestEntry{Driver: "nvidia", AllowEmptyDriver: true, AllowedCapabilities: [][]string{{"gpu"}}, MaxCount: intPtr(-1)}
	pinned := preset
	pinned.DeviceIDs = []string{"0"}
	nvidiaCaps := preset
	nvidiaCaps.AllowedCapabilities = [][]string{{"nvidia"}}

	tests := []struct {
		name    string
		entry   AllowedDeviceRequestEntry
		rest    string // the request's fields after Driver
		unnamed bool   // whether the request is allowed with an empty Driver
		named   bool   // and with Driver nvidia
	}{
		{"foreign cdi id", preset, `"Count":0,"DeviceIDs":["vendor.com/disk=all"],"Capabilities":[["gpu"]]`, false, true},
		{"unlisted plain id", preset, `"Count":0,"DeviceIDs":["0"],"Capabilities":[["gpu"]]`, false, true},
		{"listed id", pinned, `"Count":0,"DeviceIDs":["0"],"Capabilities":[["gpu"]]`, true, true},
		{"empty set first", nvidiaCaps, `"Count":-1,"Capabilities":[[],["nvidia"]]`, false, true},
		{"empty set last", nvidiaCaps, `"Count":-1,"Capabilities":[["nvidia"],[]]`, false, true},
		{"blank capability set", nvidiaCaps, `"Count":-1,"Capabilities":[[" "],["nvidia"]]`, false, true},
		{"gpus 2", preset, `"Count":2,"Capabilities":[["gpu"]]`, true, true},
	}
	for _, tc := range tests {
		for _, driver := range []string{"", "nvidia"} {
			t.Run(tc.name+"/driver="+driver, func(t *testing.T) {
				opts := ContainerCreateOptions{AllowedDeviceRequests: []AllowedDeviceRequestEntry{tc.entry}}
				body := fmt.Sprintf(`{"HostConfig":{"DeviceRequests":[{"Driver":%q,%s}]}}`, driver, tc.rest)
				reason, err := newContainerCreatePolicy(opts).inspect(nil, makeInspectRequest(t, body), "/containers/create")
				if err != nil {
					t.Fatalf("inspect: %v", err)
				}
				want := ""
				switch {
				case driver == "" && !tc.unnamed:
					want = notPermitted
				case driver != "" && !tc.named:
					want = `container create denied: device request 0 (driver "nvidia") is not permitted by the allowlist`
				}
				if reason != want {
					t.Fatalf("reason = %q, want %q", reason, want)
				}
			})
		}
	}
}
