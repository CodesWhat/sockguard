package filter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/imagefetch"
	"github.com/codeswhat/sockguard/v3/app/internal/imagetrust"
)

// libpod_container_create.go implements the POST /libpod/containers/create
// inspector: Podman's native SpecGenerator-shaped create endpoint, distinct
// from the Docker-compat POST /containers/create this package already gates
// (container_create.go). Routing between the two is structural — the
// isLibpodContainerCreatePath / matchesContainerCreateInspection predicates
// are mutually exclusive by construction (see libpod_normalize.go and
// TestInspectorRoutingIsPathExclusive) — so a Docker-shaped body can never
// reach this inspector's gates and vice versa. See design doc #148 "Agreed
// core" item 2: fail-open body-shape confusion between the two families is
// the #1 risk this split guards against.
//
// Gate coverage is deliberately a SUBSET of container_create.go's: only the
// fields #148 PR2's scope calls out (see the design doc's "Scope of Tier-1
// inspectors" and "New libpod-only gates" sections). Fields SpecGenerator
// sends that have no gate here (DNS, health checks, working dir, ...) pass
// through unread, matching container_create.go's own posture for fields it
// has never modeled.

// LibpodContainerCreateOptions configures request-body policy checks for
// POST /libpod/containers/create. Field names mirror ContainerCreateOptions
// where the underlying semantics map onto a libpod equivalent, so operator
// knowledge transfers between the Docker-compat and native surfaces; two
// fields (AllowSystemdMode, AllowCustomIDMappings) have no Docker analog,
// and AllowHostUTS has no compat option to mirror, because the compat create
// refuses a host UTS namespace unconditionally.
type LibpodContainerCreateOptions struct {
	AllowedCommands    [][]string
	AllowedEntrypoints [][]string
	AllowedEnvVars     []string
	DeniedEnvVars      []string
	AllowedEnvValues   []string
	// AllowedImages is an opt-in exact image reference allowlist.
	AllowedImages   []string
	AllowPrivileged bool
	// AllowHostNetwork/PID/IPC/UserNS/UTS/CgroupNS each permit that
	// namespace object's nsmode "host" and "path", and while false refuse
	// any nsmode this package doesn't know (see libpod_namespace.go).
	AllowHostNetwork         bool
	AllowHostPID             bool
	AllowHostIPC             bool
	AllowHostUserNS          bool
	AllowHostUTS             bool
	AllowHostCgroupNS        bool
	AllowedBindMounts        []string
	AllowMountSourceMutation bool
	AllowAllDevices          bool
	AllowedDevices           []string
	// AllowedGroupAdd and AllowedExtraHosts gate groups and hostadd, same
	// grammar as container_create's. Empty denies the field outright.
	AllowedGroupAdd   []string
	AllowedExtraHosts []string

	// RestrictNamespaceSharing gates netns/pidns/ipcns/userns/utsns/cgroupns
	// objects of the form {"nsmode":"container","value":"<ref>"} (join another
	// container's namespace) against AllowedNamespaceSharingContainers.
	// Default false: such values pass through unchecked, mirroring
	// ContainerCreateOptions.RestrictNamespaceSharing's default exactly.
	// While true it also refuses nsmode "path" on the same fields.
	RestrictNamespaceSharing          bool
	AllowedNamespaceSharingContainers []string

	AllowAllCapabilities   bool
	AllowedCapabilities    []string
	AllowedSeccompProfiles []string
	DenyUnconfinedSeccomp  bool

	AllowedAppArmorProfiles []string
	DenyUnconfinedAppArmor  bool

	DenySelinuxDisable bool
	// DenySelinuxLabelOverride denies selinux_opts entries that customize the
	// SELinux context (type:, level:, user:, role: and the like), mirroring
	// ContainerCreateOptions.DenySelinuxLabelOverride. Independent of
	// DenySelinuxDisable. Default false.
	DenySelinuxLabelOverride bool

	// RequireNoNewPrivileges requires no_new_privileges: true, mirroring
	// ContainerCreateOptions.RequireNoNewPrivileges. Default false.
	RequireNoNewPrivileges bool
	// RequireDropAllCapabilities requires cap_drop to include "ALL", mirroring
	// ContainerCreateOptions.RequireDropAllCapabilities. Default false.
	RequireDropAllCapabilities bool
	// RequiredLabels lists label keys the labels map must carry with a
	// non-blank value, mirroring ContainerCreateOptions.RequiredLabels.
	RequiredLabels []string

	RequireNonRootUser bool
	// RequireNumericUser, under RequireNonRootUser, accepts only a numeric
	// uid[:gid] User and denies a name: the engine resolves a name through the
	// image's passwd file, which Sockguard can't read, so a non-root-looking
	// name may still be UID 0. Default false keeps names accepted.
	RequireNumericUser    bool
	RequireReadonlyRootfs bool
	RequireMemoryLimit    bool
	// RequireMemorySwapLimit, with RequireMemoryLimit, also denies
	// resource_limits.memory.swap of -1 (unlimited swap).
	RequireMemorySwapLimit bool
	RequireCPULimit        bool
	// RequireCPULimitHard narrows RequireCPULimit to accept only a genuine
	// CPU-time cap (resource_limits.cpu.quota); shares alone does not
	// satisfy it — mirrors ContainerCreateOptions.RequireCPULimitHard.
	RequireCPULimitHard bool
	RequirePidsLimit    bool

	AllowSysctls bool

	// ImageTrust configures cosign-backed signature verification, reusing
	// the identical machinery container_create.go uses against the "image"
	// field.
	ImageTrust ImageTrustOptions

	// AllowSystemdMode permits POST /libpod/containers/create with a
	// "systemd" value other than "false" (SpecGenerator's own default, sent
	// even when --systemd was never passed on the CLI — see
	// testdata/libpod/basic_create.json — is "true"). systemd=true/always
	// enables Podman's systemd-aware mount/cgroup elevation for the
	// container's init process; there is no Docker Engine API analog.
	// Default false: every create is denied unless the body explicitly
	// carries "false" or this is set.
	AllowSystemdMode bool

	// AllowCustomIDMappings permits a non-default idmappings.UIDMap/GIDMap
	// or AutoUserNs (podman --uidmap/--gidmap/--userns=auto). A blunt gate
	// for v1.6 — no range-overlap or host-UID-collision analysis; see the
	// design doc's "Deferred past v1.6" list. Default false.
	AllowCustomIDMappings bool

	// AllowLogPath permits log_configuration.path and a healthLogDestination
	// that names a directory, the two log destinations a create can put on
	// the daemon host. Default false. See denyLogPathReason.
	AllowLogPath bool

	// NetworkExposure holds the opt-in published-port and network gates. They
	// run in the resource-limit guard, which can ask the daemon what a network
	// reference resolves to. Zero value: unrestricted.
	NetworkExposure NetworkExposureOptions

	// AllowedLogDrivers and AllowedLogEndpointOptions are the libpod
	// spelling of the same-named ContainerCreateOptions fields, checked
	// against log_configuration.driver and .options. Default empty: off.
	AllowedLogDrivers         []string
	AllowedLogEndpointOptions []string

	// AllowedBindPropagation is the libpod spelling of the same-named
	// ContainerCreateOptions field, checked against the propagation options of
	// mounts[] and volumes[] entries and against rootfs_propagation. A bind
	// that names none gets Podman's default, rprivate. Default empty: off.
	AllowedBindPropagation []string

	// AllowTmpfsPrivilegedOptions permits mounts[] entries of type tmpfs whose
	// options end with exec, dev or suid enabled. Last option wins, as it does
	// for ContainerCreateOptions.AllowTmpfsPrivilegedOptions. Default false.
	AllowTmpfsPrivilegedOptions bool

	// AllowEndpointConfig permits per-network static_ips, static_mac and
	// options in the Networks map. It is the libpod spelling of
	// ContainerCreateOptions.AllowEndpointConfig and is cross-wired from
	// request_body.libpod_network.allow_endpoint_config, the knob already
	// governing POST /libpod/networks/*/connect, so one flag covers both
	// ways of attaching a container to a network. Default false.
	AllowEndpointConfig bool
	// EndpointConfig narrows AllowEndpointConfig into per-field gates (#186),
	// cross-wired from request_body.libpod_network.endpoint_config. Only
	// consulted when AllowEndpointConfig is false.
	EndpointConfig EndpointConfigOptions

	// AllowedRuntimes allowlists oci_runtime values, mirroring
	// ContainerCreateOptions.AllowedRuntimes: an empty oci_runtime selects
	// the daemon default and is always permitted.
	AllowedRuntimes []string

	// AllowDeviceCgroupRules/AllowedDeviceCgroupRules gate device_cgroup_rule,
	// and AllowDeviceRequests gates gpus, each mirroring the same-named
	// ContainerCreateOptions field. There is no structured form for gpus
	// (the body carries no driver, count or capability sets to match an
	// AllowedDeviceRequests entry against), so only the blanket opt-in
	// permits it.
	AllowDeviceCgroupRules   bool
	AllowedDeviceCgroupRules []string
	AllowDeviceRequests      bool
	// AllowedGPUs is the exact-match allowlist for gpus entries and
	// AllowedCDIDevices the one for fully qualified CDI names in the
	// top-level devices array. Both are compared byte for byte; AllowDeviceRequests
	// and AllowAllDevices remain the blanket opt-ins that skip them.
	AllowedGPUs       []string
	AllowedCDIDevices []string

	// DenyUnconfinedSystemPaths denies unmask, the libpod spelling of
	// systempaths=unconfined. Mirrors ContainerCreateOptions.
	DenyUnconfinedSystemPaths bool

	// AllowUnifiedCgroupSettings permits a non-empty "unified" map, raw
	// cgroup v2 knobs written straight into the container's cgroup. Default
	// false. See denyUnifiedCgroupReason.
	AllowUnifiedCgroupSettings bool

	// WarnUnknownFields logs one line per create naming the body keys outside
	// the SpecGenerator field set and still allows the request. It is the
	// config key unknown_fields: warn. Off (the zero value) runs no extra work.
	WarnUnknownFields bool
	// DenyUnknownFields refuses a create body carrying a key outside that set
	// whose value is not null, false, 0, "", [] or {}. unknown_fields: deny.
	DenyUnknownFields bool
	// AllowedUnknownFields lists dotted paths, in the form the unknown-field
	// walk reports, that count as known. Matching ignores letter case.
	AllowedUnknownFields []string

	// AllowEnvHost permits "env_host": true, which copies the Podman
	// daemon's own environment into the container. Default false. See
	// denyEnvHostReason.
	AllowEnvHost bool

	// AllowStorageOpts permits a non-empty "storage_opts" map. Default false.
	// See denyStorageOptsReason.
	AllowStorageOpts bool
	// DenyNegativeOomScoreAdj denies a negative "oom_score_adj", the native
	// spelling of container_create's HostConfig.OomScoreAdj gate. Default false.
	DenyNegativeOomScoreAdj bool

	// AllowRuntimeAnnotations permits "annotations" keys under run.oci.
	// Default false. See denyRuntimeAnnotationsReason.
	AllowRuntimeAnnotations bool
}

type libpodContainerCreatePolicy struct {
	allowEndpointConfig      bool
	endpointConfig           EndpointConfigOptions
	launch                   createLaunchPolicy
	allowedImages            createImageAllowlist
	allowPrivileged          bool
	allowHostNetwork         bool
	allowHostPID             bool
	allowHostIPC             bool
	allowHostUserNS          bool
	allowHostUTS             bool
	allowHostCgroupNS        bool
	allowedBindMounts        []string
	allowMountSourceMutation bool
	allowAllDevices          bool
	allowedDevices           []string
	allowedGroupAdd          map[string]struct{}
	allowedExtraHosts        []extraHostEntry

	allowTmpfsPrivilegedOptions bool

	restrictNamespaceSharing          bool
	allowedNamespaceSharingContainers []string

	allowAllCapabilities   bool
	allowedCapabilities    []string
	allowedSeccompProfiles []string
	denyUnconfinedSeccomp  bool

	allowedAppArmorProfiles []string
	denyUnconfinedAppArmor  bool

	denySelinuxDisable       bool
	denySelinuxLabelOverride bool

	requireNoNewPrivileges     bool
	requireDropAllCapabilities bool
	requiredLabels             []string

	requireNonRootUser     bool
	requireNumericUser     bool
	requireReadonlyRootfs  bool
	requireMemoryLimit     bool
	requireMemorySwapLimit bool
	requireCPULimit        bool
	requireCPULimitHard    bool
	requirePidsLimit       bool

	allowSysctls bool

	allowSystemdMode      bool
	allowCustomIDMappings bool
	allowLogPath          bool
	logDrivers            logDriverPolicy
	bindPropagation       bindPropagationPolicy

	allowedRuntimes           []string
	allowDeviceCgroupRules    bool
	allowedDeviceCgroupRules  []string
	allowDeviceRequests       bool
	allowedGPUs               []string
	allowedCDIDevices         []string
	denyUnconfinedSystemPaths bool

	allowUnifiedCgroupSettings bool
	warnUnknownFields          bool
	denyUnknownFieldsMode      bool
	allowedUnknownFields       map[string]struct{}
	allowEnvHost               bool
	allowStorageOpts           bool
	denyNegativeOomScoreAdj    bool
	allowRuntimeAnnotations    bool

	imageTrustVerifier imageVerifier
	imageFetcher       signatureFetcher
	imageTrustCfg      imagetrust.Config
	imageTrustTimeout  time.Duration
	imageTrustRegistry imagePullPolicy
	imageTrustInitErr  error
}

func newLibpodContainerCreatePolicy(opts LibpodContainerCreateOptions) libpodContainerCreatePolicy {
	allowedBindMounts := compileHostMountGrants(opts.AllowedBindMounts)

	allowedDevices := make([]string, 0, len(opts.AllowedDevices))
	for _, device := range opts.AllowedDevices {
		normalized, ok := normalizeContainerCreateDevicePath(device)
		if !ok || slices.Contains(allowedDevices, normalized) {
			continue
		}
		allowedDevices = append(allowedDevices, normalized)
	}

	p := libpodContainerCreatePolicy{
		allowedImages:                     newCreateImageAllowlist(opts.AllowedImages),
		launch:                            newCreateLaunchPolicy(opts.AllowedCommands, opts.AllowedEntrypoints, opts.AllowedEnvVars, opts.DeniedEnvVars, opts.AllowedEnvValues),
		allowPrivileged:                   opts.AllowPrivileged,
		allowHostNetwork:                  opts.AllowHostNetwork,
		allowHostPID:                      opts.AllowHostPID,
		allowHostIPC:                      opts.AllowHostIPC,
		allowHostUserNS:                   opts.AllowHostUserNS,
		allowHostUTS:                      opts.AllowHostUTS,
		allowHostCgroupNS:                 opts.AllowHostCgroupNS,
		allowedBindMounts:                 allowedBindMounts,
		allowMountSourceMutation:          opts.AllowMountSourceMutation,
		allowAllDevices:                   opts.AllowAllDevices,
		allowedDevices:                    allowedDevices,
		allowedGroupAdd:                   canonicalGIDAllowlist(opts.AllowedGroupAdd),
		allowedExtraHosts:                 extraHostAllowlist(opts.AllowedExtraHosts),
		restrictNamespaceSharing:          opts.RestrictNamespaceSharing,
		allowedNamespaceSharingContainers: normalizeStringList(opts.AllowedNamespaceSharingContainers),
		allowAllCapabilities:              opts.AllowAllCapabilities,
		allowedCapabilities:               normalizeCapabilityList(opts.AllowedCapabilities),
		allowedSeccompProfiles:            normalizeStringList(opts.AllowedSeccompProfiles),
		denyUnconfinedSeccomp:             opts.DenyUnconfinedSeccomp,
		allowedAppArmorProfiles:           normalizeStringList(opts.AllowedAppArmorProfiles),
		denyUnconfinedAppArmor:            opts.DenyUnconfinedAppArmor,
		denySelinuxDisable:                opts.DenySelinuxDisable,
		denySelinuxLabelOverride:          opts.DenySelinuxLabelOverride,
		requireNoNewPrivileges:            opts.RequireNoNewPrivileges,
		requireDropAllCapabilities:        opts.RequireDropAllCapabilities,
		requiredLabels:                    normalizeStringList(opts.RequiredLabels),
		requireNonRootUser:                opts.RequireNonRootUser,
		requireNumericUser:                opts.RequireNumericUser,
		requireReadonlyRootfs:             opts.RequireReadonlyRootfs,
		requireMemoryLimit:                opts.RequireMemoryLimit,
		requireMemorySwapLimit:            opts.RequireMemorySwapLimit,
		requireCPULimit:                   opts.RequireCPULimit,
		requireCPULimitHard:               opts.RequireCPULimitHard,
		requirePidsLimit:                  opts.RequirePidsLimit,
		allowSysctls:                      opts.AllowSysctls,
		allowSystemdMode:                  opts.AllowSystemdMode,
		allowCustomIDMappings:             opts.AllowCustomIDMappings,
		allowLogPath:                      opts.AllowLogPath,
		logDrivers:                        newLogDriverPolicy(opts.AllowedLogDrivers, opts.AllowedLogEndpointOptions),
		bindPropagation:                   newBindPropagationPolicy(opts.AllowedBindPropagation, nil),
		allowTmpfsPrivilegedOptions:       opts.AllowTmpfsPrivilegedOptions,
		allowedRuntimes:                   normalizeStringList(opts.AllowedRuntimes),
		allowEndpointConfig:               opts.AllowEndpointConfig,
		endpointConfig:                    opts.EndpointConfig,
		allowDeviceCgroupRules:            opts.AllowDeviceCgroupRules,
		allowedDeviceCgroupRules:          canonicalDeviceCgroupAllowlist(opts.AllowedDeviceCgroupRules),
		allowDeviceRequests:               opts.AllowDeviceRequests,
		allowedGPUs:                       slices.Clone(opts.AllowedGPUs),
		allowedCDIDevices:                 slices.Clone(opts.AllowedCDIDevices),
		denyUnconfinedSystemPaths:         opts.DenyUnconfinedSystemPaths,

		allowUnifiedCgroupSettings: opts.AllowUnifiedCgroupSettings,
		warnUnknownFields:          opts.WarnUnknownFields,
		denyUnknownFieldsMode:      opts.DenyUnknownFields,
		allowedUnknownFields:       foldedUnknownFieldPaths(opts.AllowedUnknownFields),
		allowEnvHost:               opts.AllowEnvHost,
		allowStorageOpts:           opts.AllowStorageOpts,
		denyNegativeOomScoreAdj:    opts.DenyNegativeOomScoreAdj,
		allowRuntimeAnnotations:    opts.AllowRuntimeAnnotations,
	}

	itf := buildImageTrustFields(opts.ImageTrust, opts.AllowedImages)
	p.imageTrustVerifier = itf.verifier
	p.imageFetcher = itf.fetcher
	p.imageTrustCfg = itf.cfg
	p.imageTrustTimeout = itf.timeout
	p.imageTrustRegistry = itf.registry
	p.imageTrustInitErr = itf.initErr

	return p
}

func (p libpodContainerCreatePolicy) inspect(logger *slog.Logger, r *http.Request, normalizedPath string) (string, error) {
	if r == nil || r.Method != http.MethodPost || !isLibpodContainerCreatePath(normalizedPath) {
		return "", nil
	}
	if r.Body == nil {
		if reason := p.launch.denyReason(nil, nil, nil, "libpod container create"); reason != "" {
			return reason, nil
		}
		return p.allowedImages.denyReason("", "libpod container create"), nil
	}
	if p.imageTrustInitErr != nil {
		return fmt.Sprintf("libpod container create denied: image trust policy initialization error: %s", p.imageTrustInitErr.Error()), nil
	}
	body, err := readBoundedBody(r, maxContainerCreateBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			return "", newRequestRejectionError(http.StatusRequestEntityTooLarge, fmt.Sprintf("libpod container create denied: request body exceeds %d byte limit", maxContainerCreateBodyBytes))
		}
		return "", fmt.Errorf("read body: %w", err)
	}

	if len(body) == 0 {
		if reason := p.launch.denyReason(nil, nil, nil, "libpod container create"); reason != "" {
			return reason, nil
		}
		return p.allowedImages.denyReason("", "libpod container create"), nil
	}

	var createReq libpodContainerCreateRequest
	if err := json.Unmarshal(body, &createReq); err != nil {
		if reason := libpodNamespaceKeyReason("libpod container create", err); reason != "" {
			return reason, nil
		}
		logRequestError(logger, r, slog.LevelDebug, "libpod container create request body is not valid JSON; denying", err)
		return "libpod container create denied: malformed JSON request body", nil
	}

	// Reported ahead of the gates: a body that also trips one is still
	// evidence of a field no gate reads. Only deny decides anything.
	p.reportUnknownFields(logger, r, body)
	if err := p.denyUnknownFields(body); err != nil {
		return "", err
	}

	if reason := p.launch.denyLibpodReason(createReq); reason != "" {
		return reason, nil
	}

	if reason := p.allowedImages.denyReason(createReq.Image, "libpod container create"); reason != "" {
		return reason, nil
	}

	if len(p.allowedImages) > 0 && (createReq.Rootfs != "" || len(createReq.ImageVolumes) > 0) {
		return "libpod container create denied: rootfs and image volumes are not supported with allowed_images", nil
	}
	if len(p.allowedImages) > 0 {
		for _, mount := range createReq.Mounts {
			if strings.EqualFold(mount.Type, "image") {
				return "libpod container create denied: image mounts are not supported with allowed_images", nil
			}
		}
	}

	if denyReason := p.denyImageSourceTrustReason(createReq); denyReason != "" {
		return denyReason, nil
	}

	if !p.allowPrivileged && createReq.Privileged {
		return "libpod container create denied: privileged containers are not allowed", nil
	}
	if denyReason := p.denyHostNamespaceReason(createReq); denyReason != "" {
		return denyReason, nil
	}
	if denyReason := p.denyNamespaceSharingReason(createReq); denyReason != "" {
		return denyReason, nil
	}
	if !p.allowTmpfsPrivilegedOptions && strings.EqualFold(strings.TrimSpace(createReq.ImageVolumeMode), "tmpfs") {
		return "libpod container create denied: image_volume_mode \"tmpfs\" mounts the image's volumes as executable tmpfs; use \"bind\" or \"ignore\", or set request_body.libpod_container_create.allow_tmpfs_privileged_options", nil
	}
	if denyReason := p.denyBindMountReason(createReq.Mounts); denyReason != "" {
		return denyReason, nil
	}
	if denyReason := p.denyHostPathReason(createReq); denyReason != "" {
		return denyReason, nil
	}
	if denyReason := p.denyBindPropagationReason(r.Context(), createReq); denyReason != "" {
		return denyReason, nil
	}
	if denyReason := p.logDrivers.denyMapReason("libpod container create", createReq.LogConfiguration.Driver, createReq.LogConfiguration.Options); denyReason != "" {
		return denyReason, nil
	}
	if denyReason := p.denyDeviceReason(createReq.Devices); denyReason != "" {
		return denyReason, nil
	}
	if denyReason := p.denyDeviceReason(createReq.HostDeviceList); denyReason != "" {
		return strings.Replace(denyReason, "device ", "host_device_list entry ", 1), nil
	}
	if len(createReq.DevicesFrom) > 0 {
		return "libpod container create denied: devices_from is not allowed", nil
	}
	if denyReason := p.denyDockerParityReason(createReq); denyReason != "" {
		return denyReason, nil
	}
	if denyReason := p.denyNetworksEndpointReason(createReq.Networks); denyReason != "" {
		return denyReason, nil
	}
	if denyReason := capabilityAddDenyReason(createReq.CapAdd, p.allowAllCapabilities, p.allowedCapabilities, "libpod container create"); denyReason != "" {
		return denyReason, nil
	}
	if denyReason := p.denySeccompInlineReason(createReq.SeccompProfile); denyReason != "" {
		return denyReason, nil
	}
	// An inline profile that got past the gate above replaces the default an
	// empty path would otherwise be read as, so the path gate has nothing to
	// say about it.
	inlineOnly := createReq.SeccompProfile != "" && strings.TrimSpace(createReq.SeccompProfilePath) == ""
	if !inlineOnly {
		if denyReason := p.denySeccompReason(createReq.SeccompProfilePath); denyReason != "" {
			return denyReason, nil
		}
	}
	if denyReason := p.denyAppArmorReason(createReq.ApparmorProfile); denyReason != "" {
		return denyReason, nil
	}
	if denyReason := p.denySelinuxReason(createReq.SelinuxOpts, createReq.LabelNested); denyReason != "" {
		return denyReason, nil
	}
	if p.requireNoNewPrivileges && !createReq.NoNewPrivileges {
		return "libpod container create denied: no-new-privileges is required (set no_new_privileges to true)", nil
	}
	if p.requireNonRootUser && !isNonRootUser(createReq.User) {
		return "libpod container create denied: non-root user is required (set User to a non-zero UID or non-root username)", nil
	}
	if p.requireNonRootUser && p.requireNumericUser && !IsNumericUserSpec(createReq.User) {
		return "libpod container create denied: User must be a numeric uid[:gid] when require_numeric_user is set", nil
	}
	if p.requireReadonlyRootfs && !createReq.ReadOnlyFilesystem {
		return "libpod container create denied: read-only root filesystem is required (set read_only_filesystem to true)", nil
	}
	if p.requireDropAllCapabilities && !capDropContainsAll(createReq.CapDrop) {
		return "libpod container create denied: cap_drop must include \"ALL\"", nil
	}
	if denyReason := p.denyResourceLimitReason(overlayLibpodCreateUnified(createReq.ResourceLimits, createReq.Unified)); denyReason != "" {
		return denyReason, nil
	}
	if denyReason := p.denyRequiredLabelsReason(createReq.Labels); denyReason != "" {
		return denyReason, nil
	}
	if !p.allowSysctls && len(createReq.Sysctl) > 0 {
		return "libpod container create denied: setting sysctls is not allowed", nil
	}
	if denyReason := p.denySystemdModeReason(createReq.Systemd); denyReason != "" {
		return denyReason, nil
	}
	if denyReason := p.denyIDMappingsReason(createReq.IDMapping); denyReason != "" {
		return denyReason, nil
	}
	if denyReason := p.denyResidualFieldsReason(createReq); denyReason != "" {
		return denyReason, nil
	}

	if p.imageTrustVerifier != nil {
		imageRef := strings.TrimSpace(createReq.Image)
		fields := imageTrustFields{
			verifier: p.imageTrustVerifier,
			fetcher:  p.imageFetcher,
			cfg:      p.imageTrustCfg,
			timeout:  p.imageTrustTimeout,
			registry: p.imageTrustRegistry,
		}
		denyReason, verifiedDigest := verifyImageTrust(r.Context(), logger, fields, imageRef, "libpod container create")
		if denyReason != "" {
			return denyReason, nil
		}
		if verifiedDigest != "" {
			pinned, perr := imagefetch.PinnedReference(imageRef, verifiedDigest)
			if perr != nil {
				return "", fmt.Errorf("pin verified image digest: %w", perr)
			}
			if pinned != imageRef {
				rewritten, rerr := rewriteLibpodJSONImageField(body, pinned)
				if rerr != nil {
					return "", fmt.Errorf("pin verified image digest: %w", rerr)
				}
				r.Body = io.NopCloser(bytes.NewReader(rewritten))
				r.ContentLength = int64(len(rewritten))
			}
		}
	}

	return "", nil
}

// denyDockerParityReason holds the libpod spellings of the fields
// container_create denies or gates to the same posture and, where Docker takes
// an opt-in, the same opt-in. The reasons are Docker's with the libpod prefix.
func (p libpodContainerCreatePolicy) denyDockerParityReason(req libpodContainerCreateRequest) string {
	if len(req.VolumesFrom) > 0 {
		return "libpod container create denied: VolumesFrom is not allowed"
	}
	if strings.TrimSpace(req.CgroupParent) != "" {
		return "libpod container create denied: custom cgroup parent is not allowed"
	}
	if len(req.Groups) > 0 {
		if len(p.allowedGroupAdd) == 0 {
			return "libpod container create denied: supplemental group IDs are not allowed"
		}
		if reason := denyListEntries("libpod container create", "groups entry", req.Groups, groupAddVerdict(p.allowedGroupAdd)); reason != "" {
			return reason
		}
	}
	if len(req.HostAdd) > 0 {
		if len(p.allowedExtraHosts) == 0 {
			return "libpod container create denied: ExtraHosts is not allowed"
		}
		if reason := denyListEntries("libpod container create", "hostadd entry", req.HostAdd, extraHostVerdict(p.allowedExtraHosts)); reason != "" {
			return reason
		}
	}
	if runtime := strings.TrimSpace(req.OCIRuntime); runtime != "" && !slices.Contains(p.allowedRuntimes, runtime) {
		return fmt.Sprintf("libpod container create denied: runtime %q is not allowlisted", runtime)
	}
	if len(req.DeviceCgroupRule) > 0 {
		rules := make([]string, 0, len(req.DeviceCgroupRule))
		for _, rule := range req.DeviceCgroupRule {
			rules = append(rules, rule.docker())
		}
		shared := containerCreatePolicy{
			allowDeviceCgroupRules:   p.allowDeviceCgroupRules,
			allowedDeviceCgroupRules: p.allowedDeviceCgroupRules,
		}
		if reason := shared.denyCgroupRulesReason(rules); reason != "" {
			return "libpod " + reason
		}
	}
	if len(req.ResourceLimits.Devices) > 0 {
		rules := make([]string, 0, len(req.ResourceLimits.Devices))
		for _, rule := range req.ResourceLimits.Devices {
			if rule.Allow {
				rules = append(rules, rule.docker())
			}
		}
		shared := containerCreatePolicy{
			allowDeviceCgroupRules:   p.allowDeviceCgroupRules,
			allowedDeviceCgroupRules: p.allowedDeviceCgroupRules,
		}
		if len(rules) > 0 {
			if reason := shared.denyCgroupRulesReason(rules); reason != "" {
				return "libpod resource_limits.devices: " + reason
			}
		}
	}
	if len(req.GPUs) > 0 && !p.allowDeviceRequests {
		if len(p.allowedGPUs) == 0 {
			return "libpod container create denied: device requests are not allowed"
		}
		for _, gpu := range req.GPUs {
			if !slices.Contains(p.allowedGPUs, gpu) {
				return fmt.Sprintf("libpod container create denied: gpus entry %q is not allowlisted", gpu)
			}
		}
	}
	if p.denyUnconfinedSystemPaths && len(req.Unmask) > 0 {
		return "libpod container create denied: unmask (systempaths=unconfined equivalent) is not allowed"
	}
	return ""
}

// denyHostNamespaceReason holds netns, pidns, ipcns, userns, utsns and
// cgroupns to their host gates. While a gate is off its namespace can't be
// the host's, can't be joined by path, and can't use a mode this package
// doesn't know (see libpod_namespace.go).
func (p libpodContainerCreatePolicy) denyHostNamespaceReason(req libpodContainerCreateRequest) string {
	gates := [...]struct {
		allowed bool
		kind    libpodNamespaceKind
		ns      libpodNamespace
	}{
		{p.allowHostNetwork, libpodNetNS, req.NetNS},
		{p.allowHostPID, libpodPidNS, req.PidNS},
		{p.allowHostIPC, libpodIpcNS, req.IpcNS},
		{p.allowHostUserNS, libpodUserNS, req.UserNS},
		{p.allowHostUTS, libpodUtsNS, req.UtsNS},
		{p.allowHostCgroupNS, libpodCgroupNS, req.CgroupNS},
	}
	for _, g := range gates {
		if g.allowed {
			continue
		}
		if denyReason := g.ns.hostGateDenyReason("libpod container create", g.kind); denyReason != "" {
			return denyReason
		}
	}
	return ""
}

// denyNamespaceSharingReason enforces restrictNamespaceSharing against every
// namespace field that can join another container's namespace via
// {"nsmode":"container","value":"<ref>"}: netns, pidns, ipcns, userns, utsns
// and cgroupns. Podman resolves all six with LookupContainer (Podman 5.8.6
// pkg/specgen/generate/namespaces.go:146-310). Mirrors
// containerCreatePolicy.denyNamespaceSharingReason's field coverage. A
// namespace joined by path is refused on the same fields: the path can name
// another container's namespace, and no list of container names can vouch for
// it.
func (p libpodContainerCreatePolicy) denyNamespaceSharingReason(req libpodContainerCreateRequest) string {
	if !p.restrictNamespaceSharing {
		return ""
	}
	fields := [...]struct {
		label string
		ns    libpodNamespace
	}{
		{"network", req.NetNS},
		{"PID", req.PidNS},
		{"IPC", req.IpcNS},
		{"user", req.UserNS},
		{"UTS", req.UtsNS},
		{"cgroup", req.CgroupNS},
	}
	for _, f := range fields {
		if f.ns.isPath() {
			return fmt.Sprintf("libpod container create denied: %s namespace joined by path is not allowed while namespace sharing is restricted", f.label)
		}
		ref, ok := f.ns.containerRef()
		if !ok {
			continue
		}
		if len(p.allowedNamespaceSharingContainers) == 0 {
			return fmt.Sprintf("libpod container create denied: %s namespace sharing with another container is not allowed", f.label)
		}
		if !slices.Contains(p.allowedNamespaceSharingContainers, ref) {
			return fmt.Sprintf("libpod container create denied: namespace-sharing target %q is not in the allowed list", ref)
		}
	}
	return ""
}

// denyImageSourceTrustReason is the native twin of denyImageMountReason on the
// Docker route. Image trust verifies and pins the one image in the create
// body's "image" field, but image_volumes[] and mounts[] of type image each
// mount the filesystem of a different image, which is never verified. In
// enforce mode that content would reach the workload under a policy that
// promises every image is signed, so the create is refused until each source
// can be verified and pinned. warn mode and mode off don't claim that, and are
// left alone.
func (p libpodContainerCreatePolicy) denyImageSourceTrustReason(req libpodContainerCreateRequest) string {
	if p.imageTrustCfg.Mode != imagetrust.ModeEnforce {
		return ""
	}
	if len(req.ImageVolumes) > 0 {
		return "libpod container create denied: image volumes are not covered by image trust verification"
	}
	for _, mount := range req.Mounts {
		if strings.EqualFold(mount.Type, "image") {
			return fmt.Sprintf("libpod container create denied: image mount source %q is not covered by image trust verification", mount.Source)
		}
	}
	return ""
}

// denyBindMountReason enforces allowedBindMounts against every "bind"-typed
// entry of the top-level "mounts" array. Named-volume mounts (the "volumes"
// array) reference a volume by name, not a host filesystem path, so the
// volume isn't checked here; the overlay directories its options can name are
// (denyNamedVolumeOverlayReason).
//
// A bind source that isn't an absolute path is refused rather than skipped.
// Podman 5.8.6 makes every bind source absolute with filepath.Abs before it
// builds the container (pkg/specgen/generate/storage.go:203-208), which
// resolves a relative source, and an empty one, against the daemon's own
// working directory. "../../../../etc" is /etc from anywhere on the host, and
// this proxy can't see where the daemon is standing, so no allowlist entry can
// vouch for a relative path. The kernel also treats bind/rbind options on
// other types as host binds. Unmodeled filesystem/device mounts are refused;
// virtual filesystems without bind options do not read a host source.
func (p libpodContainerCreatePolicy) denyBindMountReason(mounts []libpodMount) string {
	for _, mount := range mounts {
		if reason := denyMountSourceMutationReason(mount.Options, mount.Type == "tmpfs", p.allowMountSourceMutation, "libpod container create"); reason != "" {
			return reason
		}
		if strings.EqualFold(mount.Type, "tmpfs") && !p.allowTmpfsPrivilegedOptions {
			posture := tmpfsPostureOfList(mount.Options...)
			if posture.enablesPrivilege() {
				return "libpod container create denied: tmpfs mount enables exec, dev, or suid (set " + tmpfsOptionKeyLibpod + ": true)"
			}
			// Podman mounts a tmpfs executable, and gives /dev no default
			// options, so a tmpfs here is only safe when it says so itself.
			if !posture.podmanSafe(mount.Destination) {
				return "libpod container create denied: " + tmpfsPodmanRefusal(mount.Destination, "request_body.libpod_container_create.allow_tmpfs_privileged_options")
			}
		}
		bind := strings.EqualFold(mount.Type, "bind") || slices.Contains(mount.Options, "bind") || slices.Contains(mount.Options, "rbind")
		if !bind {
			switch mount.Type {
			case "tmpfs", "ramfs", "proc", "sysfs", "devpts", "mqueue", "cgroup", "cgroup2":
			default:
				return fmt.Sprintf("libpod container create denied: mount type %q is not supported; use a constrained bind or overlay_volumes mount", mount.Type)
			}
			continue
		}
		if _, ok := normalizeBindMount(mount.Source); !ok {
			return fmt.Sprintf("libpod container create denied: bind mount source %q is not an absolute path", mount.Source)
		}
		if hostMountPathAllowed(mount.Source, p.allowedBindMounts) {
			continue
		}
		return fmt.Sprintf("libpod container create denied: bind mount source %q is noncanonical or not allowlisted", mount.Source)
	}
	return ""
}

// denyDeviceReason enforces allowAllDevices/allowedDevices against every
// entry of the top-level "devices" array.
func (p libpodContainerCreatePolicy) denyDeviceReason(devices []libpodDevice) string {
	if p.allowAllDevices {
		return ""
	}
	for _, device := range devices {
		// A fully qualified CDI name is matched whole: it can carry a colon
		// of its own, which the host-path split below would cut in half.
		if qualifiedCDIDevice.MatchString(device.Path) {
			if !slices.Contains(p.allowedCDIDevices, device.Path) {
				return fmt.Sprintf("libpod container create denied: CDI device %q is not allowlisted", device.Path)
			}
			continue
		}
		rawHostPath, ok := splitLibpodDevicePath(device.Path)
		hostPath, normOK := normalizeContainerCreateDevicePath(rawHostPath)
		if !ok || !normOK || !bindPathAllowed(hostPath, p.allowedDevices) {
			return fmt.Sprintf("libpod container create denied: device %q is not allowlisted", device.Path)
		}
	}
	return ""
}

// denySeccompReason gates seccomp_profile_path. An empty path is
// SpecGenerator's "default profile" sentinel (see basic_create.json), mapped
// onto the allowlist's "default" entry the same way container_create.go's
// denySecurityOptReason treats an unset seccomp= SecurityOpt.
func (p libpodContainerCreatePolicy) denySeccompReason(profilePath string) string {
	profilePath = strings.TrimSpace(profilePath)
	if p.denyUnconfinedSeccomp && strings.EqualFold(profilePath, "unconfined") {
		return "libpod container create denied: unconfined seccomp profile is not allowed"
	}
	if len(p.allowedSeccompProfiles) == 0 {
		return ""
	}
	effective := profilePath
	if effective == "" {
		effective = "default"
	}
	if !slices.Contains(p.allowedSeccompProfiles, effective) {
		return fmt.Sprintf("libpod container create denied: seccomp profile %q is not in the allowed list", effective)
	}
	return ""
}

// denySeccompInlineReason gates seccomp_profile, the inline profile Podman 6.2
// reads ahead of seccomp_profile_path. With the path omitted the allowlist
// would otherwise see the default sentinel while Podman loads the inline
// document, which can allow every syscall. Any non-empty value is refused
// while deny_unconfined_seccomp is on, and while an allowlist is active unless
// it lists that exact content. Podman 5.x reads the field as a file name.
func (p libpodContainerCreatePolicy) denySeccompInlineReason(inline string) string {
	if inline == "" {
		return ""
	}
	if p.denyUnconfinedSeccomp {
		return "libpod container create denied: an inline seccomp profile (seccomp_profile) is not allowed while deny_unconfined_seccomp is set"
	}
	if len(p.allowedSeccompProfiles) > 0 && !slices.Contains(p.allowedSeccompProfiles, strings.TrimSpace(inline)) {
		return "libpod container create denied: an inline seccomp profile (seccomp_profile) is not in the allowed list"
	}
	return ""
}

// denyAppArmorReason gates apparmor_profile. An empty profile is
// SpecGenerator's "container-default confinement" sentinel, mapped onto the
// allowlist's "default" entry — mirrors container_create.go's
// denySecurityOptReason treatment of the analogous Docker default synonyms.
func (p libpodContainerCreatePolicy) denyAppArmorReason(profile string) string {
	profile = strings.TrimSpace(profile)
	if p.denyUnconfinedAppArmor && strings.EqualFold(profile, "unconfined") {
		return "libpod container create denied: unconfined apparmor profile is not allowed"
	}
	if len(p.allowedAppArmorProfiles) == 0 {
		return ""
	}
	effective := profile
	if effective == "" {
		effective = "default"
	}
	if !slices.Contains(p.allowedAppArmorProfiles, effective) {
		return fmt.Sprintf("libpod container create denied: apparmor profile %q is not in the allowed list", effective)
	}
	return ""
}

// denySelinuxReason gates selinux_opts. "disable" turns SELinux confinement
// off and is held by deny_selinux_disable. Any other entry (type:, level:,
// user:, role:, and the like) customizes the context the container runs in
// and is held by deny_selinux_label_override, the libpod spelling of
// container_create's gate of the same name. The two are independent.
// labelNested is the label_nested field, SELinux nested labeling, which is the
// spelling of container_create's SecurityOpt label=nested and is held by
// deny_selinux_label_override too.
func (p libpodContainerCreatePolicy) denySelinuxReason(opts []string, labelNested bool) string {
	if !p.denySelinuxDisable && !p.denySelinuxLabelOverride {
		return ""
	}
	for _, raw := range opts {
		entry := strings.TrimSpace(raw)
		if strings.EqualFold(entry, "disable") {
			if p.denySelinuxDisable {
				return "libpod container create denied: selinux disable is not allowed"
			}
			continue
		}
		if entry != "" && p.denySelinuxLabelOverride {
			return fmt.Sprintf("libpod container create denied: selinux label override %q is not allowed (set deny_selinux_label_override: false to permit)", entry)
		}
	}
	if labelNested && p.denySelinuxLabelOverride {
		return "libpod container create denied: selinux label override \"nested\" is not allowed (set deny_selinux_label_override: false to permit)"
	}
	return ""
}

// denyRequiredLabelsReason enforces required_labels against the labels map.
// A key must be present with a value that isn't blank, as on container_create.
func (p libpodContainerCreatePolicy) denyRequiredLabelsReason(labels map[string]string) string {
	for _, key := range p.requiredLabels {
		if value, ok := labels[key]; !ok || strings.TrimSpace(value) == "" {
			return fmt.Sprintf("libpod container create denied: required label %q is missing or empty", key)
		}
	}
	return ""
}

// overlayLibpodCreateUnified applies the cgroup v2 files of a create's
// `unified` map to its resource limits. With allow_unified_cgroup_settings on,
// Podman writes the map after the typed limits, so memory.max, cpu.max and
// pids.max here have the last word, and "max" clears the limit a
// require_* check would otherwise have counted. Without that option a
// non-empty map is already refused.
func overlayLibpodCreateUnified(limits libpodResourceLimits, unified map[string]string) libpodResourceLimits {
	if value, ok := unified["memory.max"]; ok {
		limits.Memory.Limit = parseCgroupLimit(value)
	}
	if value, ok := unified["memory.swap.max"]; ok {
		if limit, ok := parseCgroupSwapMax(value); ok {
			limits.Memory.Swap = limits.Memory.Limit + limit
		} else {
			limits.Memory.Swap = -1
		}
	}
	if value, ok := unified["pids.max"]; ok {
		limits.Pids.Limit = parseCgroupLimit(value)
	}
	if value, ok := unified["cpu.max"]; ok {
		quota, period, _ := strings.Cut(strings.TrimSpace(value), " ")
		limits.CPU.Quota = parseCgroupLimit(quota)
		if period = strings.TrimSpace(period); period != "" {
			limits.CPU.Period = uint64(max(parseCgroupLimit(period), 0)) // #nosec G115 -- parseCgroupLimit never returns a negative value
		}
	}
	return limits
}

// denyResourceLimitReason enforces requireMemoryLimit/requireCPULimit/
// requireCPULimitHard/requirePidsLimit against resource_limits. Mirrors
// container_create.go's resourceLimitDenyReason semantics: requireCPULimit
// accepts any of quota/period/shares as evidence of intent; requireCPULimitHard
// only accepts quota (a genuine CFS time cap — shares/period alone enforce
// nothing on an uncontended host).
func (p libpodContainerCreatePolicy) denyResourceLimitReason(limits libpodResourceLimits) string {
	if p.requireMemoryLimit && limits.Memory.Limit <= 0 {
		return "libpod container create denied: a memory limit is required (set resource_limits.memory.limit)"
	}
	if p.requireMemoryLimit && p.requireMemorySwapLimit && limits.Memory.Swap < 0 {
		return "libpod container create denied: unlimited swap is not allowed when a memory limit is required (set resource_limits.memory.swap to 0 or a positive value, not -1)"
	}
	if p.requireCPULimit && limits.CPU.Quota <= 0 && limits.CPU.Period == 0 && limits.CPU.Shares == 0 {
		return "libpod container create denied: a CPU limit is required (set resource_limits.cpu.quota, period, or shares)"
	}
	if p.requireCPULimitHard && limits.CPU.Quota <= 0 {
		return "libpod container create denied: a hard CPU cap is required (set resource_limits.cpu.quota; shares is a relative priority weight, not a cap, and does not satisfy this check)"
	}
	if p.requirePidsLimit && limits.Pids.Limit <= 0 {
		return "libpod container create denied: a PIDs limit is required (set resource_limits.pids.limit to a positive value)"
	}
	return ""
}

// denySystemdModeReason denies any "systemd" value other than the literal
// "false" unless allowSystemdMode is set. SpecGenerator sends a non-empty
// default ("true") even when --systemd was never passed on the CLI — see
// basic_create.json — so this gate denies the common case by default; that
// is the intended, deliberately strict posture for a libpod-only gate with
// no Docker Engine API analog (see LibpodContainerCreateOptions.AllowSystemdMode).
func (p libpodContainerCreatePolicy) denySystemdModeReason(systemd string) string {
	if p.allowSystemdMode {
		return ""
	}
	if strings.EqualFold(strings.TrimSpace(systemd), "false") {
		return ""
	}
	return fmt.Sprintf("libpod container create denied: systemd mode %q is not allowed (set allow_systemd_mode: true, or use systemd=false)", systemd)
}

// denyIDMappingsReason is the "blunt gate" (design doc term) on
// idmappings: any non-default UID/GID mapping or --userns=auto request is
// denied unless allowCustomIDMappings is set. No range-overlap or
// host-UID-collision analysis — see the design doc's "Deferred past v1.6"
// list.
func (p libpodContainerCreatePolicy) denyIDMappingsReason(idm libpodIDMappings) string {
	if p.allowCustomIDMappings {
		return ""
	}
	if len(idm.UIDMap) > 0 || len(idm.GIDMap) > 0 || idm.AutoUserNs {
		return "libpod container create denied: custom UID/GID mappings are not allowed (set allow_custom_id_mappings: true)"
	}
	return ""
}

// foldedRawKeysLibpod returns every key in m that case-folds to canonical.
// Podman's own client never emits case-variant keys, but a crafted body
// could — see rewriteLibpodJSONImageField's doc comment for why this must be
// checked before pinning a verified image reference into the forwarded body.
func foldedRawKeysLibpod(m map[string]json.RawMessage, canonical string) []string {
	var out []string
	for k := range m {
		if strings.EqualFold(k, canonical) {
			out = append(out, k)
		}
	}
	return out
}

// rewriteLibpodJSONImageField returns body with its (case-insensitive)
// "image" field replaced by pinned, closing the same verify->pull TOCTOU
// rewriteJSONImageField closes for Docker-shaped bodies (container_create.go)
// — here for libpod's lowercase "image" field instead of "Image". Other
// fields are preserved byte-for-byte (RawMessage).
func rewriteLibpodJSONImageField(body []byte, pinned string) ([]byte, error) {
	if err := RejectDuplicateCaseVariantJSONKeys(body); err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, err
	}
	variants := foldedRawKeysLibpod(fields, "image")
	if len(variants) > 1 {
		return nil, fmt.Errorf("ambiguous libpod container image: %d case-variant \"image\" keys", len(variants))
	}
	encoded, err := json.Marshal(pinned)
	if err != nil {
		return nil, err
	}
	for _, k := range variants {
		delete(fields, k)
	}
	fields["image"] = encoded
	return json.Marshal(fields)
}
