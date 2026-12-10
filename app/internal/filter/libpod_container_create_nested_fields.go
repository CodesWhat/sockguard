package filter

import "reflect"

// libpod_container_create_nested_fields.go holds the field-name sets of the
// nested SpecGenerator objects the libpod unknown_fields walk descends into
// beyond the ones in libpod_container_create_unknown_fields.go. Each list is
// the json tags of the upstream type, copied by hand and pinned by
// TestLibpodNestedFieldSetsMatchSnapshot. Podman decodes with json-iterator in
// its encoding/json-compatible mode, so the names fold the way the root does.
//
// Sources, all at Podman v6.2.0 (its go.mod pins runtime-spec v1.3.0 and
// go.podman.io/common v0.70.0):
//
//   - resource_limits: runtime-spec LinuxResources and the objects under it.
//     unified is map[string]string and rdma is map[string]LinuxRdma, both keyed
//     by arbitrary names, so those keys are never reported.
//   - overlay_volumes[]: pkg/specgen.OverlayVolume.
//   - portmappings[]: common/libnetwork/types.PortMapping.
//   - Networks.*: common/libnetwork/types.PerNetworkOptions. The SpecGenerator
//     field has no json tag, so the root key is the Go name.
//   - image_volumes[]: specgen.ImageVolume, untagged except SubPath.
//   - artifact_volumes[]: specgen.ArtifactVolume.
//   - secrets[]: specgen.Secret, no json tags.
//   - r_limits[]: runtime-spec POSIXRlimit.
//   - intelRdt: runtime-spec LinuxIntelRdt.
//   - device_cgroup_rule[]: runtime-spec LinuxDeviceCgroup.
//   - netns, pidns, ipcns, userns, utsns, cgroupns: specgen.Namespace.
//   - weightDevice.* and throttle*Device.*: runtime-spec LinuxWeightDevice and
//     LinuxThrottleDevice, whose embedded LinuxBlockIODevice adds major and minor.
//
// Not descended: selinux_opts and the other root fields that are scalars, lists
// of scalars or maps of scalars (sysctl, labels, annotations).
var libpodNestedFieldSets = map[string][]string{
	"resource_limits":            {"devices", "memory", "cpu", "pids", "blockIO", "hugepageLimits", "network", "rdma", "unified"},
	"resource_limits.devices":    {"allow", "type", "major", "minor", "access"},
	"resource_limits.memory":     {"limit", "reservation", "swap", "kernel", "kernelTCP", "swappiness", "disableOOMKiller", "useHierarchy", "checkBeforeUpdate"},
	"resource_limits.cpu":        {"shares", "quota", "burst", "period", "realtimeRuntime", "realtimePeriod", "cpus", "mems", "idle"},
	"resource_limits.pids":       {"limit"},
	"resource_limits.blockIO":    {"weight", "leafWeight", "weightDevice", "throttleReadBpsDevice", "throttleWriteBpsDevice", "throttleReadIOPSDevice", "throttleWriteIOPSDevice"},
	"blockIO.weightDevice":       {"major", "minor", "weight", "leafWeight"},
	"blockIO.throttleDevice":     {"major", "minor", "rate"},
	"resource_limits.hugepage":   {"pageSize", "limit"},
	"resource_limits.network":    {"classID", "priorities"},
	"resource_limits.priorities": {"name", "priority"},
	"resource_limits.rdma":       {"hcaHandles", "hcaObjects"},
	"overlay_volumes":            {"destination", "source", "options"},
	"portmappings":               {"host_ip", "container_port", "host_port", "range", "protocol"},
	"Networks":                   {"static_ips", "aliases", "static_mac", "interface_name", "options"},
	"image_volumes":              {"Source", "Destination", "ReadWrite", "subPath"},
	"artifact_volumes":           {"source", "destination", "title", "digest", "name"},
	"secrets":                    {"Source", "Target", "UID", "GID", "Mode"},
	"r_limits":                   {"type", "hard", "soft"},
	"intelRdt":                   {"closID", "schemata", "l3CacheSchema", "memBwSchema", "enableMonitoring"},
	"device_cgroup_rule":         {"allow", "type", "major", "minor", "access"},
	"namespace":                  {"nsmode", "value"},
}

// libpodNestedSchema builds the schema for one set. With a struct type it also
// takes that struct's json tags, so a field a gate reads can't go stale.
func libpodNestedSchema(key string, structType ...reflect.Type) *containerCreateSchema {
	if len(structType) > 0 {
		return namedSchema(structType[0], libpodNestedFieldSets[key]...)
	}
	return newContainerCreateSchema(foldedNames(libpodNestedFieldSets[key]...))
}

var libpodThrottleFields = []string{"throttleReadBpsDevice", "throttleWriteBpsDevice", "throttleReadIOPSDevice", "throttleWriteIOPSDevice"}

// addLibpodNestedSchemas hangs the nested objects above on the root schema.
func addLibpodNestedSchemas(root *containerCreateSchema) {
	throttle := func() *containerCreateSchema { return libpodNestedSchema("blockIO.throttleDevice") }

	blockIO := libpodNestedSchema("resource_limits.blockIO")
	blockIO.array("weightDevice", libpodNestedSchema("blockIO.weightDevice"))
	for _, name := range libpodThrottleFields {
		blockIO.array(name, throttle())
	}
	network := libpodNestedSchema("resource_limits.network")
	network.array("priorities", libpodNestedSchema("resource_limits.priorities"))

	limits := libpodNestedSchema("resource_limits", reflect.TypeFor[libpodResourceLimits]())
	limits.array("devices", libpodNestedSchema("resource_limits.devices", reflect.TypeFor[libpodResourceDeviceRule]()))
	limits.object("memory", libpodNestedSchema("resource_limits.memory", reflect.TypeFor[libpodMemoryResourceLimit]()))
	limits.object("cpu", libpodNestedSchema("resource_limits.cpu", reflect.TypeFor[libpodCPUResourceLimit]()))
	limits.object("pids", libpodNestedSchema("resource_limits.pids", reflect.TypeFor[libpodPidsResourceLimit]()))
	limits.object("blockIO", blockIO)
	limits.array("hugepageLimits", libpodNestedSchema("resource_limits.hugepage"))
	limits.object("network", network)
	limits.mapOf("rdma", libpodNestedSchema("resource_limits.rdma"))
	root.object("resource_limits", limits)

	root.array("overlay_volumes", libpodNestedSchema("overlay_volumes", reflect.TypeFor[libpodOverlayVolume]()))
	root.array("portmappings", libpodNestedSchema("portmappings"))
	root.mapOf("Networks", libpodNestedSchema("Networks"))
	root.array("image_volumes", libpodNestedSchema("image_volumes"))
	root.array("artifact_volumes", libpodNestedSchema("artifact_volumes"))
	root.array("secrets", libpodNestedSchema("secrets"))
	root.array("r_limits", libpodNestedSchema("r_limits"))
	root.object("intelRdt", libpodNestedSchema("intelRdt"))
	root.array("device_cgroup_rule", libpodNestedSchema("device_cgroup_rule", reflect.TypeFor[libpodDeviceCgroupRule]()))
	for _, name := range []string{"netns", "pidns", "ipcns", "userns", "utsns", "cgroupns"} {
		root.object(name, libpodNestedSchema("namespace", reflect.TypeFor[libpodNamespace]()))
	}
	root.mapOf("weightDevice", libpodNestedSchema("blockIO.weightDevice"))
	for _, name := range libpodThrottleFields {
		root.mapOf(name, throttle())
	}
}
