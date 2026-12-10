package filter

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// libpodNestedSnapshot is the json-tag names of each nested object at Podman
// v6.2.0 (runtime-spec v1.3.0, go.podman.io/common v0.70.0), written out
// separately from libpodNestedFieldSets so a slip in either shows up as a
// diff. A path is the schema location: "[]" for an array entry, "*" for a map
// entry. Sources are listed in libpod_container_create_nested_fields.go.
var libpodNestedSnapshot = map[string][]string{
	"resource_limits":                                   {"blockIO", "cpu", "devices", "hugepageLimits", "memory", "network", "pids", "rdma", "unified"},
	"resource_limits.devices[]":                         {"access", "allow", "major", "minor", "type"},
	"resource_limits.memory":                            {"checkBeforeUpdate", "disableOOMKiller", "kernel", "kernelTCP", "limit", "reservation", "swap", "swappiness", "useHierarchy"},
	"resource_limits.cpu":                               {"burst", "cpus", "idle", "mems", "period", "quota", "realtimePeriod", "realtimeRuntime", "shares"},
	"resource_limits.pids":                              {"limit"},
	"resource_limits.blockIO":                           {"leafWeight", "throttleReadBpsDevice", "throttleReadIOPSDevice", "throttleWriteBpsDevice", "throttleWriteIOPSDevice", "weight", "weightDevice"},
	"resource_limits.blockIO.weightDevice[]":            {"leafWeight", "major", "minor", "weight"},
	"resource_limits.blockIO.throttleReadBpsDevice[]":   {"major", "minor", "rate"},
	"resource_limits.blockIO.throttleWriteBpsDevice[]":  {"major", "minor", "rate"},
	"resource_limits.blockIO.throttleReadIOPSDevice[]":  {"major", "minor", "rate"},
	"resource_limits.blockIO.throttleWriteIOPSDevice[]": {"major", "minor", "rate"},
	"resource_limits.hugepageLimits[]":                  {"limit", "pageSize"},
	"resource_limits.network":                           {"classID", "priorities"},
	"resource_limits.network.priorities[]":              {"name", "priority"},
	"resource_limits.rdma.*":                            {"hcaHandles", "hcaObjects"},
	"overlay_volumes[]":                                 {"destination", "options", "source"},
	"portmappings[]":                                    {"container_port", "host_ip", "host_port", "protocol", "range"},
	"Networks.*":                                        {"aliases", "interface_name", "options", "static_ips", "static_mac"},
	"image_volumes[]":                                   {"Destination", "ReadWrite", "Source", "subPath"},
	"artifact_volumes[]":                                {"destination", "digest", "name", "source", "title"},
	"secrets[]":                                         {"GID", "Mode", "Source", "Target", "UID"},
	"r_limits[]":                                        {"hard", "soft", "type"},
	"intelRdt":                                          {"closID", "enableMonitoring", "l3CacheSchema", "memBwSchema", "schemata"},
	"device_cgroup_rule[]":                              {"access", "allow", "major", "minor", "type"},
	"netns":                                             {"nsmode", "value"},
	"pidns":                                             {"nsmode", "value"},
	"ipcns":                                             {"nsmode", "value"},
	"userns":                                            {"nsmode", "value"},
	"utsns":                                             {"nsmode", "value"},
	"cgroupns":                                          {"nsmode", "value"},
	"weightDevice.*":                                    {"leafWeight", "major", "minor", "weight"},
	"throttleReadBpsDevice.*":                           {"major", "minor", "rate"},
	"throttleWriteBpsDevice.*":                          {"major", "minor", "rate"},
	"throttleReadIOPSDevice.*":                          {"major", "minor", "rate"},
	"throttleWriteIOPSDevice.*":                         {"major", "minor", "rate"},
}

func libpodSchemaAt(t *testing.T, path string) *containerCreateSchema {
	t.Helper()
	current := libpodContainerCreateSchema
	for _, segment := range strings.Split(path, ".") {
		name, isArray := strings.CutSuffix(segment, "[]")
		folded := canonicalFoldKey(name)
		switch {
		case segment == "*":
			continue
		case isArray:
			child, ok := current.arrays[folded]
			if !ok {
				t.Fatalf("%s: %q is not a walked array", path, segment)
			}
			current = child.schema
		default:
			if child, ok := current.objects[folded]; ok {
				current = child.schema
			} else if child, ok := current.maps[folded]; ok {
				current = child.schema
			} else {
				t.Fatalf("%s: %q is not a walked object or map", path, segment)
			}
		}
	}
	return current
}

func TestLibpodNestedFieldSetsMatchSnapshot(t *testing.T) {
	for path, names := range libpodNestedSnapshot {
		t.Run(path, func(t *testing.T) {
			schema := libpodSchemaAt(t, path)
			want := foldedNames(names...)
			if len(schema.known) != len(want) {
				t.Fatalf("known set has %d names, snapshot has %d", len(schema.known), len(want))
			}
			for name := range want {
				if _, ok := schema.known[name]; !ok {
					t.Errorf("snapshot name %q is not known", name)
				}
			}
		})
	}
}

func TestLibpodNestedUnknownFields(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{"resource_limits root", `{"resource_limits":{"mystery":1}}`, []string{"resource_limits.mystery"}},
		{"resource_limits cpu", `{"resource_limits":{"cpu":{"shares":1,"mystery":1}}}`, []string{"resource_limits.cpu.mystery"}},
		{"resource_limits memory", `{"resource_limits":{"memory":{"limit":1,"mystery":1}}}`, []string{"resource_limits.memory.mystery"}},
		{"resource_limits pids", `{"resource_limits":{"pids":{"mystery":1}}}`, []string{"resource_limits.pids.mystery"}},
		{"resource_limits devices", `{"resource_limits":{"devices":[{"allow":true,"mystery":1}]}}`, []string{"resource_limits.devices[].mystery"}},
		{"resource_limits blockIO", `{"resource_limits":{"blockIO":{"weight":1,"mystery":1}}}`, []string{"resource_limits.blockIO.mystery"}},
		{"resource_limits weightDevice", `{"resource_limits":{"blockIO":{"weightDevice":[{"major":1,"mystery":1}]}}}`, []string{"resource_limits.blockIO.weightDevice[].mystery"}},
		{"resource_limits throttle", `{"resource_limits":{"blockIO":{"throttleReadBpsDevice":[{"rate":1,"mystery":1}]}}}`, []string{"resource_limits.blockIO.throttleReadBpsDevice[].mystery"}},
		{"resource_limits hugepageLimits", `{"resource_limits":{"hugepageLimits":[{"pageSize":"2MB","limit":1,"mystery":1}]}}`, []string{"resource_limits.hugepageLimits[].mystery"}},
		{"resource_limits network", `{"resource_limits":{"network":{"classID":1,"mystery":1}}}`, []string{"resource_limits.network.mystery"}},
		{"resource_limits priorities", `{"resource_limits":{"network":{"priorities":[{"name":"eth0","mystery":1}]}}}`, []string{"resource_limits.network.priorities[].mystery"}},
		{"resource_limits rdma entry", `{"resource_limits":{"rdma":{"mlx5_0":{"hcaHandles":1,"mystery":1}}}}`, []string{"resource_limits.rdma.*.mystery"}},
		{"resource_limits rdma and unified keys are free-form", `{"resource_limits":{"rdma":{"mlx5_0":{"hcaHandles":1}},"unified":{"memory.high":"1","anything":"2"}}}`, nil},
		{"resource_limits names fold", `{"resource_limits":{"BlockIO":{"WEIGHT":1},"CPU":{"Shares":1}}}`, nil},
		{"overlay_volumes entry", `{"overlay_volumes":[{"destination":"/d","source":"/s","options":["O"],"mystery":1}]}`, []string{"overlay_volumes[].mystery"}},
		{"portmappings entry", `{"portmappings":[{"host_ip":"","container_port":80,"host_port":8080,"range":1,"protocol":"tcp","mystery":1}]}`, []string{"portmappings[].mystery"}},
		{"Networks entry", `{"Networks":{"net":{"static_ips":["1.2.3.4"],"mystery":1}}}`, []string{"Networks.*.mystery"}},
		{"image_volumes entry", `{"image_volumes":[{"Source":"i","Destination":"/d","ReadWrite":false,"subPath":"","mystery":1}]}`, []string{"image_volumes[].mystery"}},
		{"artifact_volumes entry", `{"artifact_volumes":[{"source":"a","destination":"/d","mystery":1}]}`, []string{"artifact_volumes[].mystery"}},
		{"secrets entry", `{"secrets":[{"Source":"s","Target":"t","UID":0,"GID":0,"Mode":292,"mystery":1}]}`, []string{"secrets[].mystery"}},
		{"r_limits entry", `{"r_limits":[{"type":"RLIMIT_NOFILE","hard":1,"soft":1,"mystery":1}]}`, []string{"r_limits[].mystery"}},
		{"intelRdt", `{"intelRdt":{"closID":"c","mystery":1}}`, []string{"intelRdt.mystery"}},
		{"device_cgroup_rule entry", `{"device_cgroup_rule":[{"type":"c","mystery":1}]}`, []string{"device_cgroup_rule[].mystery"}},
		{"namespace", `{"netns":{"nsmode":"host","mystery":1}}`, []string{"netns.mystery"}},
		{"root weightDevice entry", `{"weightDevice":{"/dev/sda":{"weight":1,"mystery":1}}}`, []string{"weightDevice.*.mystery"}},
		{"root throttle entry", `{"throttleWriteIOPSDevice":{"/dev/sda":{"rate":1,"mystery":1}}}`, []string{"throttleWriteIOPSDevice.*.mystery"}},
	}
	deny := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{DenyUnknownFields: true})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, field := range libpodContainerCreateSchema.unknownFields([]byte(tt.body)) {
				got = append(got, field.path)
			}
			if !slices.Equal(got, tt.want) {
				t.Fatalf("unknown fields = %v, want %v", got, tt.want)
			}
			err := deny.denyUnknownFields([]byte(tt.body))
			if len(tt.want) == 0 {
				if err != nil {
					t.Fatalf("denyUnknownFields() = %v, want pass", err)
				}
				return
			}
			rejection, ok := requestRejectionFromError(err)
			if !ok || rejection.reasonCode != reasonCodeContainerCreateUnknownField || !strings.Contains(rejection.reason, tt.want[0]) {
				t.Fatalf("denyUnknownFields() = %v, want a refusal naming %s", err, tt.want[0])
			}
		})
	}

	t.Run("zero-valued unknown nested keys pass", func(t *testing.T) {
		body := `{"resource_limits":{"mystery":0,"cpu":{"mystery":null},"blockIO":{"weightDevice":[{"mystery":""}]}},"overlay_volumes":[{"mystery":false}],"portmappings":[{"mystery":[]}],"Networks":{"n":{"mystery":{}}}}`
		if err := deny.denyUnknownFields([]byte(body)); err != nil {
			t.Fatalf("denyUnknownFields() = %v, want pass", err)
		}
	})

	t.Run("allowed_unknown_fields accepts the new paths", func(t *testing.T) {
		for _, path := range []string{"resource_limits.future", "resource_limits.cpu.future", "overlay_volumes[].future", "portmappings[].future", "Networks.*.future", "resource_limits.rdma.*.future"} {
			if err := CheckLibpodContainerCreateAllowedUnknownField(path); err != nil {
				t.Errorf("%s: %v", path, err)
			}
		}
	})
}

// Every container create fixture under testdata/libpod, at any depth, carries
// only names the walker knows, now that it descends into the nested objects.
func TestLibpodFixturesPassUnknownFieldsDenyAtAnyDepth(t *testing.T) {
	var files []string
	err := filepath.WalkDir("testdata/libpod", func(path string, d fs.DirEntry, err error) error {
		// pods/ holds pod create bodies, a different route and field set.
		if err == nil && d.IsDir() && d.Name() == "pods" {
			return fs.SkipDir
		}
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ".json") {
			files = append(files, path)
		}
		return err
	})
	if err != nil {
		t.Fatalf("walk fixtures: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("no libpod fixtures found")
	}
	for _, file := range files {
		t.Run(file, func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			if err := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{DenyUnknownFields: true}).denyUnknownFields(raw); err != nil {
				t.Fatalf("denyUnknownFields() = %v, want pass", err)
			}
		})
	}
}
