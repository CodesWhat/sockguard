package filter

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/imagetrust"
)

// create_policy.go is the shape-neutral evaluator for the create rules that
// have moved onto createIntent: launch (command, entrypoint, environment and
// health checks), the image allowlist, the user and read-only root
// requirements, sysctls, devices, CDI names, device requests, GPUs, device
// cgroup rules, capabilities, seccomp, AppArmor, SELinux, system
// paths, no-new-privileges, cap_drop ALL, privileged, the host namespaces, namespace path
// joins, namespace sharing and pod joins. Both create inspectors lower
// their decoded body once, build a createPolicy from their own options and
// call evaluate with the dimensions they run, in the order they run them.
//
// The two shapes still differ, and the differences are modeled here as
// createPolicy fields rather than fixed: that is recorded drift, owned by the
// parity harness (knownDrift), and each one is named where it is built.

// createDim names one dimension of the create rules.
type createDim uint8

const (
	// dimPrivileged is the privileged flag.
	dimPrivileged createDim = iota
	// dimHostNS holds each namespace to its host gate. Compat refuses only
	// "host" here and gates a path join separately, in dimNSPath. Libpod also
	// refuses a path join and an unrecognized mode here, per namespace.
	dimHostNS
	// dimNSPath refuses a namespace joined by path while that namespace's
	// host gate is closed. Podman's compat create parses NetworkMode,
	// PidMode, IpcMode, UTSMode, UsernsMode and CgroupnsMode with the same
	// parsers its own CLI flags use, and "ns:<path>" joins whatever
	// namespace the path names, the host's included (Podman 5.8.6
	// pkg/specgen/namespaces.go ParseNamespace and ParseNetworkFlag). dockerd
	// has no such mode. Host UTS has no gate to open, so a UTS path never
	// passes. Compat only: libpod folds it into dimHostNS.
	dimNSPath
	// dimNSSharing is restrict_namespace_sharing on container: and path joins
	// of every namespace field. UTS is included because Docker honors a
	// "container:<ref>" join for it, and the separate host UTS refusal is a
	// different attack surface. Cgroup is included for a Podman upstream, whose
	// compat create parses it with specgen.ParseNamespace (Podman 5.8.6
	// pkg/api/handlers/compat/containers_create.go:485,
	// pkg/specgenutil/specgen.go:218-223 and
	// pkg/specgen/generate/namespaces.go:299-310); dockerd refuses anything
	// but "private", "host" and "". Libpod resolves all six with
	// LookupContainer (pkg/specgen/generate/namespaces.go:146-310).
	dimNSSharing
	// dimNSPathMode is deny_namespace_path_mode: NetworkMode "ns:<path>" on
	// compat, netns {"nsmode":"path"} on libpod.
	dimNSPathMode
	// dimHostUTS refuses host UTS. Compat only, where it runs after the
	// sysctls and VolumesFrom checks. Libpod gates UTS in dimHostNS.
	dimHostUTS
	// dimPodJoin is restrict_namespace_sharing on libpod's "pod" field.
	dimPodJoin
	// dimLaunch is the command, entrypoint and environment allowlists, and
	// for libpod the env sources that bypass the env map.
	dimLaunch
	// dimHealthcheck holds the health check tests to the command allowlist.
	dimHealthcheck
	// dimImageAllowlist is allowed_images, matched on the exact reference.
	// Image trust and digest pinning are not part of it.
	dimImageAllowlist
	// dimUser is require_non_root_user and require_numeric_user.
	dimUser
	// dimReadonlyRoot is require_readonly_rootfs.
	dimReadonlyRoot
	// dimSysctls is allow_sysctls.
	dimSysctls
	// dimCapAdd is the capability add allowlist.
	dimCapAdd
	// dimSecurityOpt is compat's HostConfig.SecurityOpt: seccomp, apparmor,
	// label, systempaths and writable-cgroups, each entry in the order the
	// body lists them, then the profile-required checks. Compat only.
	dimSecurityOpt
	// dimSeccomp is libpod's seccomp_profile and seccomp_profile_path. Libpod
	// only; compat's are part of dimSecurityOpt.
	dimSeccomp
	// dimAppArmor is libpod's apparmor_profile. Libpod only.
	dimAppArmor
	// dimSELinux is libpod's selinux_opts and label_nested. Libpod only.
	dimSELinux
	// dimSystemPaths is deny_unconfined_system_paths on the fields that
	// replace the daemon's masked and read-only path sets: compat's
	// MaskedPaths and ReadonlyPaths and libpod's unmask. A systempaths
	// SecurityOpt entry is part of dimSecurityOpt.
	dimSystemPaths
	// dimProcOptions is the option list for /proc: compat's proc-opts
	// SecurityOpt entry and libpod's procfs_opts. It also refuses any other
	// kind of mount at /proc.
	dimProcOptions
	// dimNoNewPrivs is require_no_new_privileges.
	dimNoNewPrivs
	// dimDropAll is require_drop_all_capabilities.
	dimDropAll
	// dimDeviceRequests is compat's HostConfig.DeviceRequests, which also
	// carries CDI names as requests with driver cdi. Compat only.
	dimDeviceRequests
	// dimDevices is the host devices: compat's HostConfig.Devices and libpod's
	// devices[] with the CDI names it takes there, host_device_list[], and
	// the refusal of devices_from[]. allow_all_devices skips the path and CDI
	// checks, never the refusal.
	dimDevices
	// dimCgroupRules is the device cgroup rules: compat's DeviceCgroupRules
	// and libpod's device_cgroup_rule.
	dimCgroupRules
	// dimLimitRules is libpod's resource_limits.devices allow rules, held to
	// the same list as dimCgroupRules but reported on their own. Libpod only.
	dimLimitRules
	// dimGPUs is libpod's gpus[], held to allowed_gpus. Libpod only.
	dimGPUs
	// dimMountFields is the comma in a HostConfig.Mounts field a Podman
	// upstream would read as a mount field separator. Compat only.
	dimMountFields
	// dimBindMounts is the bind gate. Compat's covers HostConfig.Binds, each
	// Mounts entry and the Config.Volumes keys a Podman upstream reads as
	// binds. Libpod's covers mounts[].
	dimBindMounts
	// dimOverlayVolumes is libpod's overlay_volumes[]. Libpod only.
	dimOverlayVolumes
	// dimNamedVolumes is libpod's volumes[] options. Libpod only.
	dimNamedVolumes
	// dimRootfs, dimInitPath, dimHostFiles and dimLogPath are the host paths a
	// create names that are not mounts. Only dimLogPath is compat's too.
	dimRootfs
	dimInitPath
	dimHostFiles
	dimLogPath
	// dimBindPropagation is allowed_bind_propagation.
	dimBindPropagation
	// dimImageSources is the image mounts and volumes the image allowlist and
	// image trust enforce mode refuse.
	dimImageSources
	// dimMountTypes, dimMountSubpaths, dimTmpfsOptions and dimLegacyTmpfs are
	// compat's remaining mount gates.
	dimMountTypes
	dimMountSubpaths
	dimTmpfsOptions
	dimLegacyTmpfs
	// dimVolumesFrom, dimCgroupParent, dimGroups, dimExtraHosts and dimRuntime
	// are the fields both shapes hold to the same posture. dimLinks, dimOOMScore
	// and dimStorageOpts follow them, and dimVolumeDrivers is compat's.
	dimVolumesFrom
	dimCgroupParent
	dimGroups
	dimExtraHosts
	dimRuntime
	dimLinks
	dimOOMScore
	dimStorageOpts
	dimVolumeDrivers
	// dimAnnotations is the run.oci.* annotation gate. dimLogDriver is
	// allowed_log_drivers.
	dimAnnotations
	dimLogDriver
	// dimEndpointConfig is the per-network endpoint settings, and
	// dimRootMAC is compat's deprecated container-wide MacAddress.
	dimEndpointConfig
	dimRootMAC
	// dimResources is the require_*_limit options, and dimRequiredLabels is
	// required_labels.
	dimResources
	dimRequiredLabels
	// dimUnified, dimEnvHost and dimImageVolumeMode are libpod's.
	dimUnified
	dimEnvHost
	dimImageVolumeMode
	// dimSystemdMode and dimIDMappings are libpod's systemd and idmappings
	// fields.
	dimSystemdMode
	dimIDMappings
	// dimSecrets is libpod's allowed_secrets, over secrets[] and secret_env.
	dimSecrets

	// createDimCount is the number of dimensions, not a dimension.
	createDimCount
)

// The dimension groups below are what the pod inspector and the unit tests run
// on their own. The order the two container create inspectors walk them in is
// createDimOrder, not the order these lists were written in. The comments on
// each group describe the order its shape ran before the shared one, which the
// pod inspector and the legacy order in create_order_oracle_test.go still use.
var (
	compatHostAccessDims = []createDim{dimPrivileged, dimHostNS, dimNSPath, dimNSSharing, dimNSPathMode}
	compatHostUTSDims    = []createDim{dimHostUTS}
	libpodHostAccessDims = []createDim{dimPrivileged, dimHostNS, dimNSSharing, dimNSPathMode}
	libpodPodJoinDims    = []createDim{dimPodJoin}
	libpodSharingDims    = []createDim{dimNSSharing}
	// Both shapes run launch, health checks and the image allowlist together,
	// first after the body decodes. A body that decodes to nothing runs them
	// against an empty intent.
	launchImageDims = []createDim{dimLaunch, dimHealthcheck, dimImageAllowlist}
	// The image sources sit right after them. Before the shared order libpod
	// checked them ahead of the rest of its create rules and compat after the
	// mounts. Both now check them ahead of the bind gate.
	libpodImageSourceDims = []createDim{dimImageSources}
	// In compat's old order, the mount field injection came first, then the
	// annotations, and then its mounts, propagation, image mounts, types,
	// subpaths, tmpfs options and log path. Libpod's old order was mounts[],
	// then its host paths, then propagation. createDimOrder replaces both.
	compatMountFieldDims = []createDim{dimMountFields}
	// Compat's old order ran VolumesFrom ahead of the UTS gate, and the rest of
	// its scalars after it, with annotations between the devices and the
	// mounts, and the log driver and endpoint settings after them. Only the
	// legacy order in the test still walks these groups that way.
	compatVolumesFromDims = []createDim{dimVolumesFrom}
	// The scalars split where the first one that reads the mounts starts, so
	// the inspector lowers the mounts just before it.
	compatScalarDims      = slices.Concat(compatScalarHeadDims, compatScalarMountDims)
	compatScalarHeadDims  = []createDim{dimCgroupParent, dimGroups, dimOOMScore, dimStorageOpts}
	compatScalarMountDims = []createDim{dimVolumeDrivers, dimExtraHosts, dimLinks, dimRuntime}
	compatAnnotationDims  = []createDim{dimAnnotations}
	compatNetworkDims     = []createDim{dimLogDriver, dimEndpointConfig, dimRootMAC}
	compatResourceDims    = []createDim{dimResources, dimRequiredLabels}
	// Libpod's old order checked the log driver right after its mounts, the
	// fields it shares with compat after its devices, and its endpoints,
	// resources and labels around the confinement, with its residual gates
	// closing the list. These groups survive for the pod inspector and the
	// test's legacy order; createDimOrder is what the container create
	// inspectors walk.
	libpodLogDriverDims       = []createDim{dimLogDriver}
	libpodScalarDims          = []createDim{dimVolumesFrom, dimCgroupParent, dimGroups, dimExtraHosts, dimRuntime}
	libpodEndpointDims        = []createDim{dimEndpointConfig}
	libpodResourceDims        = []createDim{dimResources, dimRequiredLabels}
	libpodResidualDims        = []createDim{dimStorageOpts, dimOOMScore, dimAnnotations, dimEnvHost, dimSecrets}
	libpodUnifiedDims         = []createDim{dimUnified}
	libpodSystemdDims         = []createDim{dimSystemdMode, dimIDMappings}
	compatMountDims           = []createDim{dimBindMounts, dimBindPropagation, dimImageSources, dimMountTypes, dimMountSubpaths, dimTmpfsOptions, dimLegacyTmpfs, dimLogPath}
	libpodImageVolumeModeDims = []createDim{dimImageVolumeMode}
	libpodMountDims           = []createDim{dimBindMounts, dimRootfs, dimOverlayVolumes, dimNamedVolumes, dimInitPath, dimHostFiles, dimLogPath, dimBindPropagation}
	// require_non_root_user, require_numeric_user and require_readonly_rootfs
	// sit between no-new-privileges and cap_drop in both shapes.
	sysctlsDims = []createDim{dimSysctls}
	// What each shape checks once the host access and image rules have
	// passed: the capability add list, the security options, the system
	// paths, no-new-privileges, the user and read-only root requirements and
	// cap_drop ALL. The two shapes order them differently.
	compatConfinementDims = []createDim{dimSecurityOpt, dimSystemPaths, dimProcOptions, dimCapAdd, dimNoNewPrivs, dimUser, dimReadonlyRoot, dimDropAll}
	libpodConfinementDims = []createDim{dimCapAdd, dimSeccomp, dimAppArmor, dimSELinux, dimProcOptions, dimNoNewPrivs, dimUser, dimReadonlyRoot, dimDropAll}
	// Compat checks device requests, device cgroup rules and then the devices
	// after the runtime. Libpod checks its devices ahead of the Docker-parity
	// fields, and its cgroup rules, GPUs and unmask at the end of them.
	compatDeviceDims     = []createDim{dimDeviceRequests, dimCgroupRules, dimDevices}
	libpodDeviceDims     = []createDim{dimDevices}
	libpodDeviceRuleDims = []createDim{dimCgroupRules, dimLimitRules, dimGPUs, dimSystemPaths}
	libpodSeccompDims    = []createDim{dimSeccomp}
	libpodAppArmorDims   = []createDim{dimAppArmor}
	libpodSELinuxDims    = []createDim{dimSELinux}
)

// createDimOrder is the one order both inspectors walk the dimensions in, so a
// body that breaks several rules gets the same first deny whichever shape it
// arrived in. It is compat's historical order, with libpod's own dimensions
// slotted next to the compat dimension they sit beside. Compat's order is the
// one most configs already see: every Docker client, and the Compose and
// Traefik-style tooling in front of this proxy, speaks the compat shape, so
// keeping it means no compat reason changes. A shape skips the dimensions it
// has no field for (createDimShapes), so each shape's own order is this list
// with those removed.
//
// One compat dimension moved: image mounts and volumes are checked ahead of
// the bind gate. Libpod's bind gate refuses a mounts[] entry of type "image"
// as an unsupported type, which would hide the image allowlist or image trust
// reason that names the policy actually refusing it, so the image sources go
// first. Compat's bind gate never looks at an image mount, so a compat body
// only sees a different first reason when it also breaks the bind gate.
//
// The three segments are the points where an inspector lowers more of the body
// (the mounts, then the endpoint configs) so that a body an earlier segment
// denies never pays for sorting a large Config.Volumes or EndpointsConfig.
// Segment 0 reads nothing the mount lowering builds, segment 1 reads the
// mounts, and segment 2 reads the endpoints.
var createDimOrder = [createStageCount][]createDim{
	{
		dimLaunch, dimHealthcheck, dimImageAllowlist,
		dimPrivileged, dimHostNS, dimNSPath, dimNSSharing, dimNSPathMode,
		dimSysctls, dimVolumesFrom, dimHostUTS, dimPodJoin, dimImageVolumeMode,
		dimCgroupParent, dimGroups, dimOOMScore, dimStorageOpts, dimUnified,
		dimSystemdMode, dimIDMappings, dimEnvHost, dimSecrets,
	},
	{
		dimVolumeDrivers, dimExtraHosts, dimLinks, dimRuntime,
		dimDeviceRequests, dimCgroupRules, dimDevices, dimLimitRules, dimGPUs,
		dimMountFields, dimAnnotations,
		dimImageSources, dimBindMounts, dimRootfs, dimOverlayVolumes, dimNamedVolumes, dimInitPath, dimHostFiles,
		dimBindPropagation, dimMountTypes, dimMountSubpaths,
		dimTmpfsOptions, dimLegacyTmpfs, dimLogPath,
	},
	{
		dimLogDriver, dimEndpointConfig, dimRootMAC,
		dimSecurityOpt, dimSeccomp, dimAppArmor, dimSELinux,
		dimSystemPaths, dimProcOptions, dimCapAdd, dimNoNewPrivs, dimUser, dimReadonlyRoot, dimDropAll,
		dimResources, dimRequiredLabels,
	},
}

// createStageCount is the number of segments in createDimOrder.
const createStageCount = 3

// createDimShapes lists the dimensions only one shape has a field for. Every
// other dimension runs for both.
var createDimShapes = map[createDim]createShape{
	dimNSPath: createShapeCompat, dimHostUTS: createShapeCompat, dimVolumeDrivers: createShapeCompat,
	dimLinks: createShapeCompat, dimDeviceRequests: createShapeCompat, dimMountFields: createShapeCompat,
	dimMountTypes: createShapeCompat, dimMountSubpaths: createShapeCompat, dimTmpfsOptions: createShapeCompat,
	dimLegacyTmpfs: createShapeCompat, dimRootMAC: createShapeCompat, dimSecurityOpt: createShapeCompat,

	dimPodJoin: createShapeLibpod, dimImageVolumeMode: createShapeLibpod, dimUnified: createShapeLibpod,
	dimSystemdMode: createShapeLibpod, dimIDMappings: createShapeLibpod, dimEnvHost: createShapeLibpod,
	dimSecrets: createShapeLibpod, dimLimitRules: createShapeLibpod, dimGPUs: createShapeLibpod,
	dimRootfs: createShapeLibpod, dimOverlayVolumes: createShapeLibpod, dimNamedVolumes: createShapeLibpod,
	dimInitPath: createShapeLibpod, dimHostFiles: createShapeLibpod, dimSeccomp: createShapeLibpod,
	dimAppArmor: createShapeLibpod, dimSELinux: createShapeLibpod,
}

// shapeDimStages is createDimOrder with the dimensions the other shape owns
// removed, one stage per segment. The inspectors build theirs once.
func shapeDimStages(shape createShape) [][]createDim {
	stages := make([][]createDim, createStageCount)
	for i, segment := range createDimOrder {
		for _, dim := range segment {
			if owner, only := createDimShapes[dim]; !only || owner == shape {
				stages[i] = append(stages[i], dim)
			}
		}
	}
	return stages
}

// The order each shape walks the six namespaces in. The first deny wins, so
// the order is part of the reason a body gets.
var (
	compatHostOrder  = []int{createNSNet, createNSPID, createNSIPC, createNSUser, createNSCgroup}
	compatPathOrder  = []int{createNSNet, createNSPID, createNSIPC, createNSUser, createNSCgroup, createNSUTS}
	compatShareOrder = []int{createNSNet, createNSPID, createNSIPC, createNSUTS, createNSUser, createNSCgroup}
	libpodHostOrder  = []int{createNSNet, createNSPID, createNSIPC, createNSUser, createNSUTS, createNSCgroup}
	libpodShareOrder = libpodHostOrder
)

// createPolicy is one shape's compiled create rules, as evaluate reads them.
// It holds values only, so building one from a policy copies a few words and
// allocates nothing.
type createPolicy struct {
	shape createShape

	allowPrivileged bool
	// allowHost is each namespace's host gate. Compat's UTS has none, so it is
	// always false there.
	allowHost [createNSCount]bool
	// hostCgroupOnV1 opens the cgroup host gate while every upstream is
	// confirmed cgroup v1 defaulting to "host". docker inspect then reports
	// "host", so a recreate tool replaying it asks for nothing new. A daemon
	// defaulting to private stays closed, as does unknown. Compat only.
	hostCgroupOnV1       bool
	upstreamCgroupV1     bool
	upstreamCgroupV1Func func() bool

	restrictSharing bool
	sharingAllowed  []string
	denyNSPathMode  bool

	launch            *createLaunchPolicy
	allowedImages     createImageAllowlist
	requireNonRoot    bool
	requireNumeric    bool
	requireReadonlyFS bool
	allowSysctls      bool

	allowAllDevices          bool
	allowedDevices           []string
	allowedSecrets           []string
	allowedCDIDevices        []string
	allowDeviceRequests      bool
	allowedDeviceRequests    []allowedDeviceRequestEntry
	allowedGPUs              []string
	allowDeviceCgroupRules   bool
	allowedDeviceCgroupRules []string

	allowedBindMounts        []string
	allowMountSourceMutation bool
	allowTmpfsPrivileged     bool
	podmanUpstream           bool
	dockerUpstream           bool
	allowLogPath             bool
	imageTrustEnforce        bool
	bindPropagation          *bindPropagationPolicy

	// The resource limits a create must set, and the labels it must carry.
	requireMemory     bool
	requireMemorySwap bool
	requireCPU        bool
	requireCPUHard    bool
	requirePids       bool
	ceilings          resourceCeilings
	requiredLabels    []string

	// operatorCgroupParent is the one cgroup parent an operator's own
	// mutation rule sets. Empty refuses every custom parent.
	operatorCgroupParent    string
	allowedGroups           map[string]struct{}
	allowedExtraHosts       []extraHostEntry
	allowedRuntimes         []string
	denyNegativeOOM         bool
	denyStorageOpts         bool
	allowRuntimeAnnotations bool
	allowedVolumeDrivers    map[string]struct{}
	logDrivers              *logDriverPolicy
	allowEndpointConfig     bool
	endpointConfig          EndpointConfigOptions
	allowUnified            bool
	allowEnvHost            bool
	allowSystemd            bool
	allowIDMappings         bool

	allowAllCaps           bool
	allowedCaps            []string
	denyUnconfinedSeccomp  bool
	allowedSeccomp         []string
	denyUnconfinedAppArmor bool
	allowedAppArmor        []string
	denySELinuxDisable     bool
	denySELinuxOverride    bool
	denyUnconfinedPaths    bool
	requireNoNewPrivs      bool
	requireDropAll         bool

	hostOrder  []int
	pathOrder  []int
	shareOrder []int
}

// fromCompatPolicy compiles the compat inspector's rules. Compat refuses host
// UTS whatever is configured, a "ns:<path>" join is gated by the same switch
// as host for that namespace (never by the cgroup v1 opt-in), and a mode this
// package has no posture for goes to the daemon.
func fromCompatPolicy(p *containerCreatePolicy) createPolicy {
	cp := createPolicy{
		shape:                createShapeCompat,
		allowPrivileged:      p.allowPrivileged,
		hostCgroupOnV1:       p.allowHostCgroupNSOnCgroupV1,
		upstreamCgroupV1:     p.upstreamCgroupV1,
		upstreamCgroupV1Func: p.upstreamCgroupV1Func,
		restrictSharing:      p.restrictNamespaceSharing,
		sharingAllowed:       p.allowedNamespaceSharingContainers,
		denyNSPathMode:       p.denyNamespacePathMode,
		launch:               &p.launch,
		allowedImages:        p.allowedImages,
		requireNonRoot:       p.requireNonRootUser,
		requireNumeric:       p.requireNumericUser,
		requireReadonlyFS:    p.requireReadonlyRootfs,
		allowSysctls:         p.allowSysctls,
		hostOrder:            compatHostOrder,
		pathOrder:            compatPathOrder,
		shareOrder:           compatShareOrder,
	}
	cp.allowHost[createNSNet] = p.allowHostNetwork
	cp.allowHost[createNSPID] = p.allowHostPID
	cp.allowHost[createNSIPC] = p.allowHostIPC
	cp.allowHost[createNSUser] = p.allowHostUserNS
	cp.allowHost[createNSCgroup] = p.allowHostCgroupNS
	cp.allowAllCaps = p.allowAllCapabilities
	cp.allowedCaps = p.allowedCapabilities
	cp.denyUnconfinedSeccomp = p.denyUnconfinedSeccomp
	cp.allowedSeccomp = p.allowedSeccompProfiles
	cp.denyUnconfinedAppArmor = p.denyUnconfinedAppArmor
	cp.allowedAppArmor = p.allowedAppArmorProfiles
	cp.denySELinuxDisable = p.denySelinuxDisable
	cp.denySELinuxOverride = p.denySelinuxLabelOverride
	cp.denyUnconfinedPaths = p.denyUnconfinedSystemPaths
	cp.requireNoNewPrivs = p.requireNoNewPrivileges
	cp.requireDropAll = p.requireDropAllCapabilities
	// A CDI name reaches compat as a device request, so only the request
	// grants and the host-device list decide it, and there is no CDI list or
	// GPU list. See the device-cdi-name and device-gpu-request drift.
	cp.allowAllDevices = p.allowAllDevices
	cp.allowedDevices = p.allowedDevices
	cp.allowDeviceRequests = p.allowDeviceRequests
	cp.allowedDeviceRequests = p.allowedDeviceRequests
	cp.allowDeviceCgroupRules = p.allowDeviceCgroupRules
	cp.allowedDeviceCgroupRules = p.allowedDeviceCgroupRules
	// Compat reads the daemon root to decide the default propagation of a
	// bind that names none, and takes a Podman upstream's tmpfs and log path
	// handling from the upstream it was told about.
	cp.allowedBindMounts = p.allowedBindMounts
	cp.allowMountSourceMutation = p.allowMountSourceMutation
	cp.allowTmpfsPrivileged = p.allowTmpfsPrivilegedOptions
	cp.podmanUpstream = p.podmanUpstream
	cp.dockerUpstream = p.dockerUpstream
	cp.allowLogPath = p.allowLogPath
	cp.imageTrustEnforce = p.imageTrustCfg.Mode == imagetrust.ModeEnforce
	cp.bindPropagation = &p.bindPropagation
	cp.requireMemory = p.requireMemoryLimit
	cp.requireMemorySwap = p.requireMemorySwapLimit
	cp.requireCPU = p.requireCPULimit
	cp.requireCPUHard = p.requireCPULimitHard
	cp.requirePids = p.requirePidsLimit
	cp.ceilings = p.ceilings
	cp.requiredLabels = p.requiredLabels
	cp.allowedGroups = p.allowedGroupAdd
	cp.allowedExtraHosts = p.allowedExtraHosts
	cp.allowedRuntimes = p.allowedRuntimes
	cp.denyNegativeOOM = p.denyNegativeOomScoreAdj
	cp.allowRuntimeAnnotations = p.allowRuntimeAnnotations
	cp.logDrivers = &p.logDrivers
	cp.allowEndpointConfig = p.allowEndpointConfig
	cp.endpointConfig = p.endpointConfig
	cp.denyStorageOpts = p.denyStorageOpts
	cp.allowedVolumeDrivers = p.allowedVolumeDrivers
	cp.operatorCgroupParent = p.operatorCgroupParent
	return cp
}

// fromLibpodPolicy compiles the libpod inspector's rules. Libpod has an
// allow_host_uts switch, folds the path and unrecognized-mode checks into each
// host gate, and has no cgroup v1 opt-in.
func fromLibpodPolicy(p *libpodContainerCreatePolicy) createPolicy {
	cp := createPolicy{
		shape:             createShapeLibpod,
		allowPrivileged:   p.allowPrivileged,
		restrictSharing:   p.restrictNamespaceSharing,
		sharingAllowed:    p.allowedNamespaceSharingContainers,
		denyNSPathMode:    p.denyNamespacePathMode,
		launch:            &p.launch,
		allowedImages:     p.allowedImages,
		requireNonRoot:    p.requireNonRootUser,
		requireNumeric:    p.requireNumericUser,
		requireReadonlyFS: p.requireReadonlyRootfs,
		allowSysctls:      p.allowSysctls,
		hostOrder:         libpodHostOrder,
		shareOrder:        libpodShareOrder,
	}
	cp.allowHost[createNSNet] = p.allowHostNetwork
	cp.allowHost[createNSPID] = p.allowHostPID
	cp.allowHost[createNSIPC] = p.allowHostIPC
	cp.allowHost[createNSUser] = p.allowHostUserNS
	cp.allowHost[createNSUTS] = p.allowHostUTS
	cp.allowHost[createNSCgroup] = p.allowHostCgroupNS
	cp.allowAllCaps = p.allowAllCapabilities
	cp.allowedCaps = p.allowedCapabilities
	cp.denyUnconfinedSeccomp = p.denyUnconfinedSeccomp
	cp.allowedSeccomp = p.allowedSeccompProfiles
	cp.denyUnconfinedAppArmor = p.denyUnconfinedAppArmor
	cp.allowedAppArmor = p.allowedAppArmorProfiles
	cp.denySELinuxDisable = p.denySelinuxDisable
	cp.denySELinuxOverride = p.denySelinuxLabelOverride
	cp.denyUnconfinedPaths = p.denyUnconfinedSystemPaths
	cp.requireNoNewPrivs = p.requireNoNewPrivileges
	cp.requireDropAll = p.requireDropAllCapabilities
	// A CDI name reaches libpod as a devices[] path, opened by
	// allowed_cdi_devices or allow_all_devices, and allow_device_requests
	// opens only gpus[], which allowed_gpus narrows. There is no structured
	// device request list. See the device-cdi-name and device-gpu-request
	// drift.
	cp.allowAllDevices = p.allowAllDevices
	cp.allowedDevices = p.allowedDevices
	cp.allowedCDIDevices = p.allowedCDIDevices
	cp.allowedSecrets = p.allowedSecrets
	cp.allowDeviceRequests = p.allowDeviceRequests
	cp.allowedGPUs = p.allowedGPUs
	cp.allowDeviceCgroupRules = p.allowDeviceCgroupRules
	cp.allowedDeviceCgroupRules = p.allowedDeviceCgroupRules
	// Libpod reads every mount as Podman does, so its propagation default is
	// Podman's rprivate and needs no daemon root.
	cp.allowedBindMounts = p.allowedBindMounts
	cp.allowMountSourceMutation = p.allowMountSourceMutation
	cp.allowTmpfsPrivileged = p.allowTmpfsPrivilegedOptions
	cp.allowLogPath = p.allowLogPath
	cp.imageTrustEnforce = p.imageTrustCfg.Mode == imagetrust.ModeEnforce
	cp.bindPropagation = &p.bindPropagation
	cp.requireMemory = p.requireMemoryLimit
	cp.requireMemorySwap = p.requireMemorySwapLimit
	cp.requireCPU = p.requireCPULimit
	cp.requireCPUHard = p.requireCPULimitHard
	cp.requirePids = p.requirePidsLimit
	cp.ceilings = p.ceilings
	cp.requiredLabels = p.requiredLabels
	cp.allowedGroups = p.allowedGroupAdd
	cp.allowedExtraHosts = p.allowedExtraHosts
	cp.allowedRuntimes = p.allowedRuntimes
	cp.denyNegativeOOM = p.denyNegativeOomScoreAdj
	cp.allowRuntimeAnnotations = p.allowRuntimeAnnotations
	cp.logDrivers = &p.logDrivers
	cp.allowEndpointConfig = p.allowEndpointConfig
	cp.endpointConfig = p.endpointConfig
	cp.denyStorageOpts = !p.allowStorageOpts
	cp.allowUnified = p.allowUnifiedCgroupSettings
	cp.allowEnvHost = p.allowEnvHost
	cp.allowSystemd = p.allowSystemdMode
	cp.allowIDMappings = p.allowCustomIDMappings
	cp.operatorCgroupParent = p.operatorCgroupParent
	return cp
}

// hostGateOpen reports whether namespace ns may be the host's. Compat reads
// the cgroup v1 confirmation live, since the serve layer refreshes it.
func (p *createPolicy) hostGateOpen(ns int) bool {
	if p.allowHost[ns] {
		return true
	}
	if ns != createNSCgroup || !p.hostCgroupOnV1 {
		return false
	}
	if p.upstreamCgroupV1Func != nil {
		return p.upstreamCgroupV1Func()
	}
	return p.upstreamCgroupV1
}

// evaluate runs dims against it in order and returns the first deny reason and
// the dimension that produced it, or "" when every one passes.
func evaluate(it *createIntent, p *createPolicy, dims []createDim) (string, createDim) {
	reason, dim, _ := evaluateCtx(context.Background(), it, p, dims)
	return reason, dim
}

// evaluateCtx is evaluate for dims that may need the request's context, and
// can fail: bind propagation reads the daemon root on compat, and an error is
// returned instead of a verdict when it can't be read.
func evaluateCtx(ctx context.Context, it *createIntent, p *createPolicy, dims []createDim) (string, createDim, error) {
	for _, dim := range dims {
		var reason string
		switch dim {
		case dimPrivileged:
			reason = evalPrivileged(it, p)
		case dimHostNS:
			reason = evalHostNS(it, p)
		case dimNSPath:
			reason = evalNSPath(it, p)
		case dimNSSharing:
			reason = evalNSSharing(it, p)
		case dimNSPathMode:
			reason = evalNSPathMode(it, p)
		case dimHostUTS:
			reason = evalHostUTS(it, p)
		case dimPodJoin:
			reason = evalPodJoin(it, p)
		case dimLaunch:
			reason = evalLaunch(it, p)
		case dimHealthcheck:
			reason = evalHealthcheck(it, p)
		case dimImageAllowlist:
			reason = p.allowedImages.denyReason(it.Image, createTemplates(p).prefix)
		case dimUser:
			reason = evalUser(it, p)
		case dimReadonlyRoot:
			if p.requireReadonlyFS && !it.ReadonlyRootfs {
				reason = createReasonText(p, reasonReadonlyRoot, 0, "")
			}
		case dimSysctls:
			if !p.allowSysctls && len(it.Scalars.Sysctls) > 0 {
				reason = createReasonText(p, reasonSysctls, 0, "")
			}
		case dimCapAdd:
			reason = capabilityAddDenyReason(it.CapAdd, p.allowAllCaps, p.allowedCaps, createTemplates(p).prefix)
		case dimSecurityOpt:
			reason = evalSecurityOpt(it, p)
		case dimSeccomp:
			reason = evalLibpodSeccomp(it, p)
		case dimAppArmor:
			reason = evalLibpodAppArmor(it, p)
		case dimSELinux:
			reason = evalLibpodSELinux(it, p)
		case dimSystemPaths:
			reason = evalSystemPaths(it, p)
		case dimProcOptions:
			reason = evalProcOptions(it, p)
		case dimNoNewPrivs:
			if p.requireNoNewPrivs && it.Sec.NoNewPrivs != triTrue {
				reason = createReasonText(p, reasonNoNewPrivs, 0, "")
			}
		case dimDeviceRequests:
			if len(it.DeviceRequests) > 0 {
				reason = evalDeviceRequests(p, it.DeviceRequests)
			}
		case dimDevices:
			reason = evalDevices(it, p)
		case dimCgroupRules:
			reason = evalCgroupRules(p, it.CgroupRules[:it.LimitRulesFrom], reasonCgroupRule)
		case dimLimitRules:
			reason = evalCgroupRules(p, it.CgroupRules[it.LimitRulesFrom:], reasonLimitRule)
		case dimGPUs:
			reason = evalGPUs(it, p)
		case dimDropAll:
			if p.requireDropAll && !capDropContainsAll(it.CapDrop) {
				reason = createReasonText(p, reasonDropAll, 0, "")
			}
		case dimMountFields:
			reason = evalMountFields(it, p)
		case dimBindMounts:
			reason = evalBindMounts(it, p)
		case dimOverlayVolumes:
			reason = evalOverlayVolumes(it, p)
		case dimNamedVolumes:
			reason = evalNamedVolumes(it, p)
		case dimRootfs:
			reason = evalRootfs(it, p)
		case dimInitPath:
			reason = evalInitPath(it, p)
		case dimHostFiles:
			reason = evalHostFiles(it, p)
		case dimLogPath:
			reason = evalLogPath(it, p)
		case dimBindPropagation:
			var err error
			if reason, err = evalBindPropagation(ctx, it, p); err != nil {
				return "", dim, err
			}
		case dimImageSources:
			reason = evalImageSources(it, p)
		case dimMountTypes:
			reason = evalMountTypes(it, p)
		case dimMountSubpaths:
			reason = evalMountSubpaths(it, p)
		case dimTmpfsOptions:
			reason = evalTmpfsOptions(it, p)
		case dimLegacyTmpfs:
			reason = evalLegacyTmpfs(it, p)
		case dimVolumesFrom:
			reason = evalVolumesFrom(it, p)
		case dimCgroupParent:
			reason = evalCgroupParent(it, p)
		case dimGroups:
			reason = evalGroups(it, p)
		case dimExtraHosts:
			reason = evalExtraHosts(it, p)
		case dimRuntime:
			reason = evalRuntime(it, p)
		case dimLinks:
			reason = evalLinks(it, p)
		case dimOOMScore:
			reason = evalOOMScore(it, p)
		case dimStorageOpts:
			reason = evalStorageOpts(it, p)
		case dimVolumeDrivers:
			reason = evalVolumeDrivers(it, p)
		case dimAnnotations:
			reason = evalAnnotations(it, p)
		case dimLogDriver:
			reason = evalLogDriver(it, p)
		case dimEndpointConfig:
			reason = evalEndpointConfig(it, p)
		case dimRootMAC:
			reason = evalRootMAC(it, p)
		case dimResources:
			reason = evalResources(it, p)
		case dimRequiredLabels:
			reason = evalRequiredLabels(it, p)
		case dimUnified:
			reason = evalUnified(it, p)
		case dimEnvHost:
			reason = evalEnvHost(it, p)
		case dimImageVolumeMode:
			reason = evalImageVolumeMode(it, p)
		case dimSystemdMode:
			reason = evalSystemdMode(it, p)
		case dimIDMappings:
			reason = evalIDMappings(it, p)
		case dimSecrets:
			reason = evalSecrets(it, p)
		}
		if reason != "" {
			return reason, dim, nil
		}
	}
	return "", 0, nil
}

// evaluateEmptyCreate checks the launch and image allowlists and resource
// ceilings against a create body that carries nothing.
func evaluateEmptyCreate(p *createPolicy) string {
	it := acquireCreateIntent()
	defer releaseCreateIntent(it)
	it.Shape = p.shape
	reason, _ := evaluate(it, p, launchImageDims)
	if reason != "" {
		return reason
	}
	return evalResourceCeilings(it, p)
}

func evalPrivileged(it *createIntent, p *createPolicy) string {
	if !p.allowPrivileged && it.Privileged {
		return createReasonText(p, reasonPrivileged, 0, "")
	}
	return ""
}

func evalHostNS(it *createIntent, p *createPolicy) string {
	for _, ns := range p.hostOrder {
		if p.hostGateOpen(ns) {
			continue
		}
		n := &it.NS[ns]
		if n.Mode == nsHost {
			return createReasonText(p, reasonHost, ns, "")
		}
		if p.shape != createShapeLibpod {
			continue
		}
		// While a libpod gate is closed the namespace can't be joined by
		// path or use a mode this package doesn't know either. The mode is
		// matched as spelled, byte for byte, as Podman matches it.
		if n.Mode == nsPath {
			return createReasonText(p, reasonPath, ns, "")
		}
		if !libpodNamespaceKind(ns).knowsMode(n.Raw) {
			return createReasonText(p, reasonUnrecognized, ns, n.Raw)
		}
	}
	return ""
}

func evalNSPath(it *createIntent, p *createPolicy) string {
	for _, ns := range p.pathOrder {
		if !p.allowHost[ns] && it.NS[ns].Mode == nsPath {
			return createReasonText(p, reasonPath, ns, "")
		}
	}
	return ""
}

func evalNSSharing(it *createIntent, p *createPolicy) string {
	if !p.restrictSharing {
		return ""
	}
	for _, ns := range p.shareOrder {
		n := &it.NS[ns]
		// A path can name another container's namespace, and no list of
		// container names can vouch for it.
		if n.Mode == nsPath {
			return createReasonText(p, reasonSharePath, ns, "")
		}
		if n.Mode != nsContainer {
			continue
		}
		if len(p.sharingAllowed) == 0 {
			return createReasonText(p, reasonShareContainer, ns, "")
		}
		if !slices.Contains(p.sharingAllowed, n.Ref) {
			return createReasonText(p, reasonShareTarget, ns, n.Ref)
		}
	}
	return ""
}

func evalNSPathMode(it *createIntent, p *createPolicy) string {
	if p.denyNSPathMode && it.NS[createNSNet].Mode == nsPath {
		return createReasonText(p, reasonPathMode, createNSNet, "")
	}
	return ""
}

func evalHostUTS(it *createIntent, p *createPolicy) string {
	if !p.allowHost[createNSUTS] && it.NS[createNSUTS].Mode == nsHost {
		return createReasonText(p, reasonHost, createNSUTS, "")
	}
	return ""
}

func evalPodJoin(it *createIntent, p *createPolicy) string {
	if p.restrictSharing && strings.TrimSpace(it.PodJoin) != "" {
		return createReasonText(p, reasonPodJoin, 0, "")
	}
	return ""
}

func evalLaunch(it *createIntent, p *createPolicy) string {
	prefix := createTemplates(p).prefix
	// Env sources that don't pass through the env map: the daemon's own
	// environment, the proxy variables, secrets and envmerge. Only libpod has
	// them, so a compat intent never trips this.
	if p.launch.envRestricted() {
		src := &it.Launch.HostEnvSources
		var secrets map[string]string
		var secretErr error
		if len(src.Secrets) > 0 {
			secretErr = json.Unmarshal(src.Secrets, &secrets)
		}
		if src.EnvHost || src.HTTPProxy || secretErr != nil || len(secrets) > 0 || len(src.Merge) > 0 {
			return prefix + " denied: environment policy forbids env_host, httpproxy, secret_env and envmerge"
		}
	}
	return p.launch.denyReason(it.Launch.Cmd, it.Launch.Entrypoint, it.Launch.Env, prefix)
}

func evalHealthcheck(it *createIntent, p *createPolicy) string {
	t := createTemplates(p)
	for i, test := range it.Launch.Health {
		if reason := p.launch.healthcheckDenyReason(test, t.prefix, t.healthField[i]); reason != "" {
			return reason
		}
	}
	return ""
}

func evalUser(it *createIntent, p *createPolicy) string {
	if p.requireNonRoot && !isNonRootUser(it.User) {
		return createReasonText(p, reasonNonRoot, 0, "")
	}
	if p.requireNonRoot && p.requireNumeric && !IsNumericUserSpec(it.User) {
		return createReasonText(p, reasonNumericUser, 0, "")
	}
	return ""
}

// evalSecurityOpt walks compat's SecurityOpt entries in body order, so the
// first one that breaks a rule is the one reported, then holds the allowlists
// to an absent seccomp or apparmor entry, which the daemon reads as default.
func evalSecurityOpt(it *createIntent, p *createPolicy) string {
	sec := &it.Sec
	for _, ref := range sec.Order {
		switch ref.Kind {
		case secRefWritable:
			return createReasonText(p, reasonWritableCgroups, 0, "")
		case secRefSeccomp:
			e := sec.Seccomp.Entries[ref.Idx]
			// The deny-unconfined flag wins independently of the allowlist: an
			// admin who set deny_unconfined_seccomp must not be silently
			// overridden by an allowlist that happens to include "unconfined".
			if p.denyUnconfinedSeccomp && strings.EqualFold(e.Value, "unconfined") {
				return createReasonText(p, reasonSeccompUnconfined, 0, "")
			}
			// A value that is a JSON document is an inline profile, which
			// dockerd (and Podman 6.2) load as given, so "{}" or an allow-all
			// document disables seccomp without being spelled "unconfined".
			if p.denyUnconfinedSeccomp && e.Inline {
				return createReasonText(p, reasonSeccompInline, 0, "")
			}
			if len(p.allowedSeccomp) > 0 && !slices.Contains(p.allowedSeccomp, e.Value) {
				return createReasonText(p, reasonSeccompList, 0, e.Value)
			}
		case secRefAppArmor:
			e := sec.AppArmor.Entries[ref.Idx]
			if p.denyUnconfinedAppArmor && strings.EqualFold(e.Value, "unconfined") {
				return createReasonText(p, reasonAppArmorUnconfined, 0, "")
			}
			if len(p.allowedAppArmor) > 0 && !slices.Contains(p.allowedAppArmor, e.Value) {
				return createReasonText(p, reasonAppArmorList, 0, e.Value)
			}
		case secRefLabel:
			value := sec.SELinux[ref.Idx]
			if strings.ToLower(strings.TrimSpace(value)) == "disable" {
				// Without deny_selinux_disable it passes, as it always has.
				if p.denySELinuxDisable {
					return createReasonText(p, reasonSELinuxDisable, 0, "")
				}
			} else if p.denySELinuxOverride {
				// Any other label= entry (user:, role:, type:, level:) is a
				// SELinux context override.
				return createReasonText(p, reasonSELinuxOverride, 0, value)
			}
		case secRefSystemPaths:
			if p.denyUnconfinedPaths {
				return createReasonText(p, reasonSystemPathsEntry, 0, "")
			}
		}
	}
	if len(p.allowedSeccomp) > 0 && len(sec.Seccomp.Entries) == 0 && !slices.Contains(p.allowedSeccomp, "default") {
		return createReasonText(p, reasonSeccompRequired, 0, "")
	}
	if len(p.allowedAppArmor) > 0 && len(sec.AppArmor.Entries) == 0 &&
		!appArmorDefaultListed(p.allowedAppArmor) {
		return createReasonText(p, reasonAppArmorRequired, 0, "")
	}
	return ""
}

// evalLibpodSeccomp gates seccomp_profile, the inline profile Podman 6.2 reads
// ahead of seccomp_profile_path, and then the path. With the path omitted the
// allowlist would otherwise see the default sentinel while Podman loads the
// inline document, which can allow every syscall, so any inline profile is
// refused while deny_unconfined_seccomp is on, and while an allowlist is
// active unless it lists that exact content. Podman 5.x reads the field as a
// file name. An empty path is SpecGenerator's "default profile" sentinel
// (see basic_create.json), mapped onto the allowlist's "default" entry. An
// inline profile that got past its gate replaces the default an empty path
// would otherwise be read as, so the path gate has nothing to say about it.
//
// seccomp_policy "image" makes Podman read the profile from an image label,
// a source neither the allowlist nor deny_unconfined_seccomp can see, so it is
// refused while either is configured. The value is compared trimmed and
// case-folded. "default" and empty stay allowed.
func evalLibpodSeccomp(it *createIntent, p *createPolicy) string {
	if (p.denyUnconfinedSeccomp || len(p.allowedSeccomp) > 0) && strings.EqualFold(strings.TrimSpace(it.Sec.SeccompPolicy), "image") {
		return createReasonText(p, reasonSeccompPolicyImage, 0, "")
	}
	var inline *secProfile
	path := ""
	for i := range it.Sec.Seccomp.Entries {
		e := &it.Sec.Seccomp.Entries[i]
		if e.Inline {
			inline = e
		} else {
			path = e.Value
		}
	}
	if inline != nil {
		if p.denyUnconfinedSeccomp {
			return createReasonText(p, reasonSeccompInline, 0, "")
		}
		if len(p.allowedSeccomp) > 0 && !slices.Contains(p.allowedSeccomp, inline.Value) {
			return createReasonText(p, reasonSeccompInlineList, 0, "")
		}
		if path == "" {
			return ""
		}
	}
	if p.denyUnconfinedSeccomp && strings.EqualFold(path, "unconfined") {
		return createReasonText(p, reasonSeccompUnconfined, 0, "")
	}
	if len(p.allowedSeccomp) == 0 {
		return ""
	}
	if path == "" {
		path = "default"
	}
	if !slices.Contains(p.allowedSeccomp, path) {
		return createReasonText(p, reasonSeccompList, 0, path)
	}
	return ""
}

// appArmorDefaultListed reports whether an allowlist names the engine's
// default profile under any of its spellings. A body that sets no profile gets
// that default, on both shapes, so listing any spelling of it admits the body.
func appArmorDefaultListed(allowed []string) bool {
	return slices.Contains(allowed, "default") ||
		slices.Contains(allowed, "docker-default") ||
		slices.Contains(allowed, "runtime/default")
}

// evalLibpodAppArmor gates apparmor_profile. An empty profile is
// SpecGenerator's "container-default confinement" sentinel, matched against
// the same default spellings compat accepts for an unset profile.
func evalLibpodAppArmor(it *createIntent, p *createPolicy) string {
	profile := ""
	if len(it.Sec.AppArmor.Entries) > 0 {
		profile = it.Sec.AppArmor.Entries[0].Value
	}
	if p.denyUnconfinedAppArmor && strings.EqualFold(profile, "unconfined") {
		return createReasonText(p, reasonAppArmorUnconfined, 0, "")
	}
	if len(p.allowedAppArmor) == 0 {
		return ""
	}
	if profile == "" {
		if appArmorDefaultListed(p.allowedAppArmor) {
			return ""
		}
		profile = "default"
	}
	if !slices.Contains(p.allowedAppArmor, profile) {
		return createReasonText(p, reasonAppArmorList, 0, profile)
	}
	return ""
}

// evalLibpodSELinux gates selinux_opts. "disable" turns SELinux confinement
// off and is held by deny_selinux_disable. Any other entry (type:, level:,
// user:, role:, and the like) customizes the context the container runs in
// and is held by deny_selinux_label_override, which holds label_nested, the
// lowered "nested" entry, too. The two are independent.
func evalLibpodSELinux(it *createIntent, p *createPolicy) string {
	if !p.denySELinuxDisable && !p.denySELinuxOverride {
		return ""
	}
	for _, entry := range it.Sec.SELinux {
		if strings.EqualFold(entry, "disable") {
			if p.denySELinuxDisable {
				return createReasonText(p, reasonSELinuxDisable, 0, "")
			}
			continue
		}
		if entry != "" && p.denySELinuxOverride {
			return createReasonText(p, reasonSELinuxOverride, 0, entry)
		}
	}
	return ""
}

// evalSystemPaths holds the fields that replace the daemon's masked and
// read-only path sets to deny_unconfined_system_paths. A non-empty list
// replaces the default sets just as well as an empty one (a list naming only
// /x unmasks /proc/kcore and leaves /proc/sys writable), so each compat list is
// judged by package systempaths. Libpod's unmask is refused whenever it is set.
func evalSystemPaths(it *createIntent, p *createPolicy) string {
	if !p.denyUnconfinedPaths {
		return ""
	}
	if p.shape == createShapeLibpod {
		if it.Sec.SystemPathsUnconfined {
			return createReasonText(p, reasonSystemPathsUnmask, 0, "")
		}
		return ""
	}
	field, refusal := it.Sec.RefusedPathsField, it.Sec.RefusedPaths
	if field == "" {
		return ""
	}
	detail := field + " is missing the default path " + refusal.Path
	if refusal.Unknown {
		detail = field + " has an entry that isn't a Docker default: " + strconv.Quote(echoRefusedKey(refusal.Path))
	}
	return createReasonText(p, reasonSystemPathsOverride, 0, detail)
}

// evalDeviceRequests checks each DeviceRequest against the policy. CDI raw
// host paths always follow the host-device policy: Podman's compat API sends
// CDI DeviceIDs through its raw --device parser, so the request-driver grant
// alone must not grant host devices. Otherwise allowDeviceRequests skips the
// driver and capability checks. If allowedDeviceRequests is non-empty, every
// request must match an entry by driver (exact, lowercase) and capabilities
// (each request capability set must be a subset of at least one allowlisted
// set), and optionally by count (max_count). An empty Driver in the request
// is rejected as malformed unless it is exactly "" and some entry sets
// allow_empty_driver, and then only those entries can match it, under the
// stricter rules in deviceRequestAllowed. With neither a grant nor an
// allowlist, every request is denied.
func evalDeviceRequests(p *createPolicy, reqs []dockerDeviceRequest) string {
	if !p.allowAllDevices {
		for _, req := range reqs {
			if !strings.EqualFold(strings.TrimSpace(req.Driver), "cdi") {
				continue
			}
			for _, id := range req.DeviceIDs {
				if qualifiedCDIDevice.MatchString(id) {
					continue
				}
				raw, ok := splitLibpodDevicePath(id)
				host, normalized := normalizeContainerCreateDevicePath(raw)
				if !ok || !normalized || !bindPathAllowed(host, p.allowedDevices) {
					return createReasonText(p, reasonCDIRequest, 0, id)
				}
			}
		}
	}
	if p.allowDeviceRequests {
		return ""
	}
	if len(p.allowedDeviceRequests) == 0 {
		return createReasonText(p, reasonDeviceRequestsOff, 0, "")
	}
	for i, req := range reqs {
		driver := strings.ToLower(strings.TrimSpace(req.Driver))
		if driver == "" && (req.Driver != "" || !slices.ContainsFunc(p.allowedDeviceRequests, func(e allowedDeviceRequestEntry) bool { return e.allowEmptyDriver })) {
			return fmt.Sprintf("%s denied: device request %d has an empty Driver field", createTemplates(p).prefix, i)
		}
		if !deviceRequestAllowed(req, driver, p.allowedDeviceRequests) {
			return fmt.Sprintf("%s denied: device request %d (driver %q) is not permitted by the allowlist", createTemplates(p).prefix, i, req.Driver)
		}
	}
	return ""
}

// evalDevices holds each host device to allowed_devices. A fully qualified CDI
// name on libpod is matched whole against allowed_cdi_devices: it can carry a
// colon of its own, which the host-path split would cut in half. Compat trims
// the path and quotes what it trimmed, libpod quotes the whole spelling.
// devices_from is inert in Podman today and any value is refused.
func evalDevices(it *createIntent, p *createPolicy) string {
	for i := range it.Devices {
		d := &it.Devices[i]
		if d.Origin == createOriginDevicesFrom {
			return createReasonText(p, reasonDevicesFrom, 0, "")
		}
		if p.allowAllDevices {
			continue
		}
		noun := "device"
		if d.Origin == createOriginHostDeviceList {
			noun = "host_device_list entry"
		}
		if d.CDI {
			if !slices.Contains(p.allowedCDIDevices, d.HostPath) {
				return createReasonText(p, reasonDeviceNotAllowed, 0, "CDI "+noun+" "+strconv.Quote(d.Raw))
			}
			continue
		}
		raw := d.Raw
		path := d.HostPath
		if p.shape != createShapeLibpod {
			raw = strings.TrimSpace(d.HostPath)
			path = raw
		}
		host, ok := normalizeContainerCreateDevicePath(path)
		if !ok || !bindPathAllowed(host, p.allowedDevices) {
			return createReasonText(p, reasonDeviceNotAllowed, 0, noun+" "+strconv.Quote(raw))
		}
	}
	return ""
}

// evalCgroupRules checks each requested device cgroup rule against the
// policy. If allowDeviceCgroupRules is true, all rules are allowed without
// inspection. If allowedDeviceCgroupRules is non-empty, each rule must
// canonicalize successfully and match an entry in the allowlist. Otherwise all
// rules are denied.
func evalCgroupRules(p *createPolicy, rules []string, kind createReason) string {
	if len(rules) == 0 || p.allowDeviceCgroupRules {
		return ""
	}
	if len(p.allowedDeviceCgroupRules) == 0 {
		return createReasonText(p, kind, 0, "")
	}
	for _, raw := range rules {
		canonical, ok := canonicalizeDeviceCgroupRule(raw)
		if !ok {
			return createReasonText(p, kind, 1, raw)
		}
		if !deviceCgroupRuleAllowed(canonical, p.allowedDeviceCgroupRules) {
			return createReasonText(p, kind, 2, raw)
		}
	}
	return ""
}

// evalGPUs holds libpod's gpus[] to allowed_gpus unless allow_device_requests
// opens every device request.
func evalGPUs(it *createIntent, p *createPolicy) string {
	if len(it.GPUs) == 0 || p.allowDeviceRequests {
		return ""
	}
	if len(p.allowedGPUs) == 0 {
		return createReasonText(p, reasonDeviceRequestsOff, 0, "")
	}
	for _, gpu := range it.GPUs {
		if !slices.Contains(p.allowedGPUs, gpu) {
			return createReasonText(p, reasonGPUNotAllowed, 0, gpu)
		}
	}
	return ""
}

// createReasonTemplates is the per-shape wording. Each shape keeps its own
// spelling, so the strings stay what each inspector has always returned.
type createReasonTemplates struct {
	// prefix starts every reason: "<prefix> denied: ...".
	prefix string
	// host is the phrase for the host's namespace, by namespace.
	host [createNSCount]string
	// healthField names the health check field in a reason: the health check
	// and, for libpod, the startup health check.
	healthField [2]string
	// noNewPrivs and dropAll spell the field a hardening requirement reads.
	noNewPrivs string
	dropAll    string
	// seccompInline, seccompInlineList and selinuxDisable are worded for the
	// field each shape takes the setting from.
	seccompInline     string
	seccompInlineList string
	selinuxDisable    string
	// nonRoot, numericUser and readonlyRoot spell the field a user set.
	nonRoot      string
	numericUser  string
	readonlyRoot string
	// groupsField and hostsField name the list entry in a reason, and
	// storageOpts the field the storage options came from.
	groupsField string
	hostsField  string
	storageOpts string
	// memory, memorySwap, cpu, cpuHard and pids spell the limit a
	// require_*_limit option asks for.
	memory     string
	memorySwap string
	cpu        string
	cpuHard    string
	pids       string
}

var compatReasons = createReasonTemplates{
	prefix:         "container create",
	healthField:    [2]string{"Healthcheck"},
	noNewPrivs:     "no-new-privileges is required (set HostConfig.SecurityOpt to include \"no-new-privileges:true\")",
	dropAll:        "HostConfig.CapDrop must include \"ALL\"",
	seccompInline:  "an inline seccomp profile is not allowed while deny_unconfined_seccomp is set",
	selinuxDisable: "label=disable (SELinux disable) is not allowed",
	nonRoot:        "non-root user is required (set Config.User to a non-zero UID or non-root username)",
	numericUser:    "Config.User must be a numeric uid[:gid] when require_numeric_user is set",
	readonlyRoot:   "read-only root filesystem is required (set HostConfig.ReadonlyRootfs to true)",
	groupsField:    "GroupAdd entry",
	hostsField:     "ExtraHosts entry",
	storageOpts:    "StorageOpt is not allowed (set allow_storage_opts: true)",
	memory:         "a memory limit is required (set HostConfig.Memory)",
	memorySwap:     "unlimited swap is not allowed when a memory limit is required (set HostConfig.MemorySwap to 0 or a positive value, not -1)",
	cpu:            "a CPU limit is required (set HostConfig.NanoCpus, CpuQuota, CpuPeriod, or CpuShares)",
	cpuHard:        "a hard CPU cap is required (set HostConfig.NanoCpus or CpuQuota; CpuShares is a relative priority weight, not a cap, and does not satisfy this check)",
	pids:           "a PIDs limit is required (set HostConfig.PidsLimit to a positive value)",
	host: [createNSCount]string{
		createNSNet:    "host network mode",
		createNSPID:    "host PID mode",
		createNSIPC:    "host IPC mode",
		createNSUser:   "host user namespace mode",
		createNSUTS:    "host UTS mode",
		createNSCgroup: "host cgroup namespace mode",
	},
}

var libpodReasons = createReasonTemplates{
	prefix:            "libpod container create",
	healthField:       [2]string{"healthconfig", "startupHealthConfig"},
	noNewPrivs:        "no-new-privileges is required (set no_new_privileges to true)",
	dropAll:           "cap_drop must include \"ALL\"",
	seccompInline:     "an inline seccomp profile (seccomp_profile) is not allowed while deny_unconfined_seccomp is set",
	seccompInlineList: "an inline seccomp profile (seccomp_profile) is not in the allowed list",
	selinuxDisable:    "selinux disable is not allowed",
	nonRoot:           "non-root user is required (set User to a non-zero UID or non-root username)",
	numericUser:       "User must be a numeric uid[:gid] when require_numeric_user is set",
	readonlyRoot:      "read-only root filesystem is required (set read_only_filesystem to true)",
	groupsField:       "groups entry",
	hostsField:        "hostadd entry",
	storageOpts:       "storage_opts is not allowed (set allow_storage_opts: true)",
	memory:            "a memory limit is required (set resource_limits.memory.limit)",
	memorySwap:        "unlimited swap is not allowed when a memory limit is required (set resource_limits.memory.swap to 0 or a positive value, not -1)",
	cpu:               "a CPU limit is required (set resource_limits.cpu.quota, period, or shares)",
	cpuHard:           "a hard CPU cap is required (set resource_limits.cpu.quota; shares is a relative priority weight, not a cap, and does not satisfy this check)",
	pids:              "a PIDs limit is required (set resource_limits.pids.limit to a positive value)",
	host: [createNSCount]string{
		createNSNet:    "host network namespace",
		createNSPID:    "host PID namespace",
		createNSIPC:    "host IPC namespace",
		createNSUser:   "host user namespace",
		createNSUTS:    "host UTS namespace",
		createNSCgroup: "host cgroup namespace",
	},
}

// createNSLabels names a namespace in the reasons that don't spell the host
// phrase. Both shapes use the same words.
var createNSLabels = [createNSCount]string{
	createNSNet:    "network",
	createNSPID:    "PID",
	createNSIPC:    "IPC",
	createNSUser:   "user",
	createNSUTS:    "UTS",
	createNSCgroup: "cgroup",
}

// createReason names one wording a create deny reason can take.
type createReason uint8

const (
	reasonPrivileged createReason = iota
	reasonHost
	reasonPath
	reasonUnrecognized
	reasonSharePath
	reasonShareContainer
	reasonShareTarget
	reasonPathMode
	reasonPodJoin
	reasonNonRoot
	reasonNumericUser
	reasonReadonlyRoot
	reasonSysctls
	reasonNoNewPrivs
	reasonDropAll
	reasonWritableCgroups
	reasonSeccompUnconfined
	reasonSeccompInline
	reasonSeccompInlineList
	reasonSeccompList
	reasonSeccompPolicyImage
	reasonSeccompRequired
	reasonAppArmorUnconfined
	reasonAppArmorList
	reasonAppArmorRequired
	reasonSELinuxDisable
	reasonSELinuxOverride
	reasonSystemPathsEntry
	reasonSystemPathsOverride
	reasonSystemPathsUnmask
	reasonCDIRequest
	reasonDeviceRequestsOff
	reasonDevicesFrom
	reasonDeviceNotAllowed
	reasonGPUNotAllowed
	reasonCgroupRule
	reasonLimitRule
)

// cgroupRuleReason words a device cgroup rule deny. The wording is compat's
// ("container create denied: ..."), which libpod's rules carry under a
// "libpod " prefix, and its resource_limits.devices rules under their own.
// form is 0 for no allowlist, 1 for a malformed rule and 2 for one the list
// doesn't hold.
func cgroupRuleReason(t *createReasonTemplates, kind createReason, form int, rule string) string {
	var body string
	switch form {
	case 0:
		body = "device cgroup rules are not allowed"
	case 1:
		body = fmt.Sprintf("device cgroup rule %q is malformed", rule)
	default:
		body = fmt.Sprintf("device cgroup rule %q is not in the allowed list", rule)
	}
	if kind == reasonLimitRule {
		return "libpod resource_limits.devices: container create denied: " + body
	}
	return t.prefix + " denied: " + body
}

// createTemplates returns the wording for p's shape.
func createTemplates(p *createPolicy) *createReasonTemplates {
	if p.shape == createShapeLibpod {
		return &libpodReasons
	}
	return &compatReasons
}

// createReasonText renders one deny reason. arg is the unrecognized mode for
// reasonUnrecognized and the target that isn't allowed for reasonShareTarget.
func createReasonText(p *createPolicy, reason createReason, ns int, arg string) string {
	t := createTemplates(p)
	label := createNSLabels[ns]
	switch reason {
	case reasonPrivileged:
		return t.prefix + " denied: privileged containers are not allowed"
	case reasonHost:
		return t.prefix + " denied: " + t.host[ns] + " is not allowed"
	case reasonPath:
		return t.prefix + " denied: " + label + " namespace joined by path is not allowed"
	case reasonUnrecognized:
		return fmt.Sprintf("%s denied: %s namespace mode %q is not recognized", t.prefix, label, arg)
	case reasonSharePath:
		return t.prefix + " denied: " + label + " namespace joined by path is not allowed while namespace sharing is restricted"
	case reasonShareContainer:
		return t.prefix + " denied: " + label + " namespace sharing with another container is not allowed"
	case reasonShareTarget:
		return fmt.Sprintf("%s denied: namespace-sharing target %q is not in the allowed list", t.prefix, arg)
	case reasonPathMode:
		if p.shape == createShapeLibpod {
			return t.prefix + " denied: network namespace path mode is not allowed"
		}
		return t.prefix + " denied: ns: namespace path mode is not allowed"
	case reasonPodJoin:
		return t.prefix + " denied: joining a pod is not allowed while namespace sharing is restricted"
	case reasonNonRoot:
		return t.prefix + " denied: " + t.nonRoot
	case reasonNumericUser:
		return t.prefix + " denied: " + t.numericUser
	case reasonReadonlyRoot:
		return t.prefix + " denied: " + t.readonlyRoot
	case reasonSysctls:
		return t.prefix + " denied: setting sysctls is not allowed"
	case reasonNoNewPrivs:
		return t.prefix + " denied: " + t.noNewPrivs
	case reasonDropAll:
		return t.prefix + " denied: " + t.dropAll
	case reasonWritableCgroups:
		return t.prefix + " denied: writable-cgroups security option is not allowed"
	case reasonSeccompUnconfined:
		return t.prefix + " denied: unconfined seccomp profile is not allowed"
	case reasonSeccompInline:
		return t.prefix + " denied: " + t.seccompInline
	case reasonSeccompInlineList:
		return t.prefix + " denied: " + t.seccompInlineList
	case reasonSeccompList:
		return fmt.Sprintf("%s denied: seccomp profile %q is not in the allowed list", t.prefix, arg)
	case reasonSeccompPolicyImage:
		return t.prefix + " denied: seccomp_policy \"image\" takes the seccomp profile from an image label, which the seccomp profile restrictions cannot check (use \"default\")"
	case reasonSeccompRequired:
		return t.prefix + " denied: a seccomp profile is required (set HostConfig.SecurityOpt to include seccomp=<profile>)"
	case reasonAppArmorUnconfined:
		return t.prefix + " denied: unconfined apparmor profile is not allowed"
	case reasonAppArmorList:
		return fmt.Sprintf("%s denied: apparmor profile %q is not in the allowed list", t.prefix, arg)
	case reasonAppArmorRequired:
		return t.prefix + " denied: an apparmor profile is required (set HostConfig.SecurityOpt to include apparmor=<profile>)"
	case reasonSELinuxDisable:
		return t.prefix + " denied: " + t.selinuxDisable
	case reasonSELinuxOverride:
		return fmt.Sprintf("%s denied: selinux label override %q is not allowed (set deny_selinux_label_override: false to permit)", t.prefix, arg)
	case reasonSystemPathsEntry:
		return t.prefix + " denied: systempaths=unconfined is not allowed"
	case reasonSystemPathsOverride:
		// arg is the field and what is wrong with its list, already joined.
		return t.prefix + " denied: " + arg + " (systempaths=unconfined equivalent)"
	case reasonSystemPathsUnmask:
		return t.prefix + " denied: unmask (systempaths=unconfined equivalent) is not allowed"
	case reasonCDIRequest:
		return fmt.Sprintf("%s denied: CDI device %q is not allowlisted", t.prefix, arg)
	case reasonDeviceRequestsOff:
		return t.prefix + " denied: device requests are not allowed"
	case reasonDevicesFrom:
		return t.prefix + " denied: devices_from is not allowed"
	case reasonDeviceNotAllowed:
		// arg is the noun and the quoted spelling, already joined.
		return t.prefix + " denied: " + arg + " is not allowlisted"
	case reasonGPUNotAllowed:
		return fmt.Sprintf("%s denied: gpus entry %q is not allowlisted", t.prefix, arg)
	case reasonCgroupRule, reasonLimitRule:
		return cgroupRuleReason(t, reason, ns, arg)
	}
	return ""
}
