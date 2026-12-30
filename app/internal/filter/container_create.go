package filter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/codeswhat/sockguard/v3/app/internal/imagefetch"
	"github.com/codeswhat/sockguard/v3/app/internal/imagetrust"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// maxContainerCreateBodyBytes caps the request body Sockguard will read when
// inspecting POST /containers/create. Docker's own container-create payloads
// are at most a few KiB even for complex specs, so a 1 MiB ceiling is
// generous while still preventing a malicious or misbehaving client from
// OOMing the proxy with an unbounded body.
const maxContainerCreateBodyBytes = 1 << 20 // 1 MiB

// maxUnboundedDeviceCount limits the daemon's allocation for positive counts.
const maxUnboundedDeviceCount = 1024

// ImageTrustOptions configures cosign signature verification for images
// referenced in POST /containers/create.
type ImageTrustOptions struct {
	// Mode is "off" | "warn" | "enforce". Default: off.
	Mode string
	// AllowedSigningKeys lists PEM-encoded public keys trusted to sign images.
	AllowedSigningKeys []SigningKeyOptions
	// AllowedKeyless lists Fulcio-backed identity patterns.
	AllowedKeyless []KeylessOptions
	// RequireRekorInclusion requires a Rekor tlog entry for keyless bundles.
	RequireRekorInclusion bool
	// VerifyTimeout overrides the default end-to-end image-trust deadline.
	VerifyTimeout string
	// AllowAllRegistries permits signature discovery against any registry the
	// client names.
	AllowAllRegistries bool
	// AllowOfficial permits Docker Hub official images (docker.io/library/*).
	AllowOfficial bool
	// AllowedRegistries lists registry hosts signature discovery may contact.
	AllowedRegistries []string
}

// SigningKeyOptions is one allowed signing key entry.
type SigningKeyOptions struct {
	PEM string
}

// KeylessOptions is one allowed keyless identity entry.
type KeylessOptions struct {
	Issuer         string
	SubjectPattern string
}

// imageVerifier is the narrow interface used by containerCreatePolicy so tests
// can inject a stub without a real registry or Rekor connection.
type imageVerifier interface {
	Verify(ctx context.Context, imageRef, digestHex string, entity verify.SignedEntity) error
}

// signatureFetcher resolves an image reference to the set of cosign signature
// candidates attached to it in the registry. The production implementation is
// internal/imagefetch.Fetcher; tests inject a stub to avoid registry I/O.
type signatureFetcher interface {
	FetchCandidates(ctx context.Context, logger *slog.Logger, imageRef string) ([]imagetrust.Candidate, error)
}

// ContainerCreateOptions configures request-body policy checks for
// POST /containers/create.
type ContainerCreateOptions struct {
	AllowedCommands    [][]string
	AllowedEntrypoints [][]string
	AllowedEnvVars     []string
	DeniedEnvVars      []string
	AllowedEnvValues   []string
	// AllowedImages is an opt-in exact image reference allowlist.
	AllowedImages            []string
	AllowPrivileged          bool
	AllowHostNetwork         bool
	AllowHostPID             bool
	AllowHostIPC             bool
	AllowedBindMounts        []string
	AllowMountSourceMutation bool
	AllowAllDevices          bool
	AllowedDevices           []string
	AllowDeviceRequests      bool
	AllowedDeviceRequests    []AllowedDeviceRequestEntry
	AllowDeviceCgroupRules   bool
	AllowedDeviceCgroupRules []string

	// AllowedGroupAdd lists the canonical numeric gids HostConfig.GroupAdd may
	// carry; AllowedExtraHosts lists the host:address entries HostConfig.ExtraHosts
	// may carry (host may be a glob, address matched exactly). Empty denies the
	// field outright.
	AllowedGroupAdd   []string
	AllowedExtraHosts []string

	// DenyNegativeOomScoreAdj denies HostConfig.OomScoreAdj below zero. A
	// negative score makes the kernel's OOM killer less likely to pick the
	// container, so it can crowd out the host's own processes under memory
	// pressure. Default false (opt-in).
	DenyNegativeOomScoreAdj bool
	// DenyStorageOpts denies a non-empty HostConfig.StorageOpt (per-container
	// storage driver options such as a rootfs size quota). The config key is
	// allow_storage_opts, which defaults to true here so existing traffic
	// keeps working, so the zero value of this field allows it. Unlike the
	// native libpod knob, the Docker-compat default is allow.
	DenyStorageOpts bool
	// WarnUnknownFields logs the HostConfig and root keys of a create body that
	// no create struct field or inert-list entry classifies, one line per
	// request, and allows the request. It is the config key
	// unknown_fields: warn. Off (the zero value) runs no extra work.
	WarnUnknownFields bool
	// DenyUnknownFields refuses a create body carrying a key outside the
	// known sets whose value is not null, false, 0, "", [] or {}.
	DenyUnknownFields bool
	// AllowedUnknownFields lists dotted paths, in the form the unknown-field
	// walk reports, that count as known: no warn entry and no deny. Matching
	// ignores letter case. Config validation has already checked each entry.
	AllowedUnknownFields []string
	// AllowedVolumeDrivers, when non-empty, limits HostConfig.VolumeDriver and
	// every Mounts[].VolumeOptions.DriverConfig.Name to the listed names. An
	// empty name (the daemon's default driver) always passes. Empty means no
	// check.
	AllowedVolumeDrivers []string

	RequireNoNewPrivileges bool
	RequireNonRootUser     bool
	// RequireNumericUser, under RequireNonRootUser, accepts only a numeric
	// uid[:gid] User and denies a name: the engine resolves a name through the
	// image's passwd file, which Sockguard can't read, so a non-root-looking
	// name may still be UID 0. Default false keeps names accepted.
	RequireNumericUser         bool
	RequireReadonlyRootfs      bool
	RequireDropAllCapabilities bool
	AllowAllCapabilities       bool
	AllowedCapabilities        []string
	RequireMemoryLimit         bool
	// RequireMemorySwapLimit, with RequireMemoryLimit, also denies
	// HostConfig.MemorySwap of -1 (unlimited swap). 0 stays allowed: the daemon
	// sets it to twice Memory. Default false (opt-in).
	RequireMemorySwapLimit bool
	RequireCPULimit        bool
	// RequireCPULimitHard narrows RequireCPULimit to accept only a genuine
	// CPU-time cap (NanoCpus or CpuQuota); CpuShares alone does not satisfy
	// it. Independent of RequireCPULimit — see hasHardCPULimit.
	RequireCPULimitHard     bool
	RequirePidsLimit        bool
	MaxMemoryBytes          int64
	MaxMemorySwapBytes      int64
	MaxPids                 int64
	MaxNanoCPUs             int64
	MaxLogBufferBytes       int64
	AllowedSeccompProfiles  []string
	DenyUnconfinedSeccomp   bool
	AllowedAppArmorProfiles []string
	DenyUnconfinedAppArmor  bool
	AllowHostUserNS         bool
	AllowHostCgroupNS       bool
	// AllowHostCgroupNSOnCgroupV1 allows CgroupnsMode "host" (not ns:<path>)
	// only while UpstreamCgroupV1 is true. Ignored when AllowHostCgroupNS is
	// already set.
	AllowHostCgroupNSOnCgroupV1 bool
	// UpstreamCgroupV1 is set by the serve layer from its GET /info probe:
	// true only when every upstream endpoint reported CgroupVersion "1" with
	// "host" as the default cgroup namespace mode. A daemon defaulting to
	// private stays closed. It is not a config key.
	UpstreamCgroupV1 bool
	// UpstreamCgroupV1Func, when set, is read on every container create in
	// place of UpstreamCgroupV1 so the serve layer can refresh the probe result
	// (periodic re-probe, health change, hot reload) without rebuilding the
	// policy. It must be safe for concurrent use and cheap.
	UpstreamCgroupV1Func func() bool
	// RestrictNamespaceSharing gates HostConfig.NetworkMode/PidMode/IpcMode/
	// UTSMode/UsernsMode/CgroupnsMode values of the form "container:<ref>"
	// (join another container's namespace) against
	// AllowedNamespaceSharingContainers. Default false: container:<ref>
	// values continue to pass through unchecked, matching today's behavior
	// exactly — an independent, orthogonal gate from
	// AllowHostNetwork/PID/IPC/UserNS/CgroupNS, which gate "host" and
	// "ns:<path>". While true it also refuses "ns:<path>" on the same
	// fields, since a path can name another container's namespace.
	RestrictNamespaceSharing bool
	// AllowedNamespaceSharingContainers allowlists the container:<ref>
	// targets permitted when RestrictNamespaceSharing is true. Only
	// consulted when RestrictNamespaceSharing is true; empty denies every
	// container: ref. Mirrors the AllowDeviceRequests/AllowedDeviceRequests
	// bool-escape-hatch-plus-allowlist shape, not AllowedRuntimes (which
	// denies non-empty values by default) — this field defaults to
	// pass-through, not deny-by-default.
	AllowedNamespaceSharingContainers []string
	// DenyNamespacePathMode denies HostConfig.NetworkMode values with an
	// "ns:" prefix (case-insensitive) even when AllowHostNetwork is true.
	// With AllowHostNetwork false the value is already refused, as
	// "ns:<path>" is on every namespace mode whose host gate is off (see
	// dimNSPath). Scoped to NetworkMode only. Default false.
	DenyNamespacePathMode bool
	RequiredLabels        []string

	// AllowedRuntimes allowlists HostConfig.Runtime values. An empty Runtime
	// selects the daemon default and is always permitted; any other (non-empty)
	// runtime is denied unless listed here. This prevents a client from silently
	// selecting an alternate OCI runtime with different (or absent) seccomp/
	// AppArmor defaults to escape the profile policy enforced for the default
	// runtime. Runtime names are matched case-sensitively (as in daemon.json).
	AllowedRuntimes []string

	// AllowSysctls permits setting kernel parameters via HostConfig.Sysctls.
	// Default false: any non-empty Sysctls map is denied.
	AllowSysctls bool

	// DenySelinuxDisable prevents label=disable (and label:disable) which
	// turns off SELinux confinement for the container. Default false
	// (pass-through) for backward-compatibility.
	DenySelinuxDisable bool

	// DenySelinuxLabelOverride denies label=user:, label=role:, label=type:,
	// label=level: SecurityOpt entries that customize the SELinux context.
	// Default false (pass-through). Independent of DenySelinuxDisable.
	DenySelinuxLabelOverride bool

	// DenyUnconfinedSystemPaths prevents systempaths=unconfined in SecurityOpt
	// AND rejects a MaskedPaths or ReadonlyPaths list that leaves out a required
	// default path (the direct-API equivalent of systempaths=unconfined). Each
	// field is judged on its own, and absent or null takes the daemon's
	// defaults, so a recreate can replay inspect output. Either list may hold
	// only Docker's defaults: custom extra masked or read-only paths are
	// refused, so a container created with its own lists can't be recreated.
	// See package systempaths. Default false for backward-compatibility.
	DenyUnconfinedSystemPaths bool

	// ImageTrust configures cosign-backed signature verification.
	ImageTrust ImageTrustOptions

	// AllowTmpfsPrivilegedOptions permits tmpfs mount options that re-enable
	// exec/dev/suid semantics: "exec", "dev", "suid" in
	// HostConfig.Tmpfs or HostConfig.Mounts[].TmpfsOptions.Options (Engine
	// API 1.46+). Default false. Legacy comma-separated flags use Docker's
	// last-wins ordering, so "exec,noexec" remains allowed.
	AllowTmpfsPrivilegedOptions bool

	// PodmanUpstream is set from the resolved upstream flavor, not from
	// config. Podman leaves a tmpfs executable and gives /dev no default
	// options, so on a Podman upstream with AllowTmpfsPrivilegedOptions off a
	// tmpfs (HostConfig.Tmpfs) must carry the bare option noexec, and a /dev
	// tmpfs noexec,nosuid,nodev, since Podman adds nosuid,nodev itself
	// elsewhere. A Mounts tmpfs entry is refused outright, because Podman's
	// compat handler drops its TmpfsOptions.Options. dockerd already defaults
	// every tmpfs to noexec,nosuid,nodev.
	PodmanUpstream bool

	// AllowLogPath permits a HostConfig.LogConfig.Config key a Podman
	// upstream reads as the container's log path. Default false. See
	// denyLogPathReason.
	AllowLogPath bool

	// AllowRuntimeAnnotations permits HostConfig.Annotations keys under run.oci.
	// (refused on every upstream, since dockerd forwards them to the OCI
	// runtime) and the io.podman.annotations. keys Podman acts on (refused
	// unless the upstream is known to be dockerd). Default false. See
	// runtimeAnnotationsDenyReason.
	AllowRuntimeAnnotations bool

	// AllowedLogDrivers is an opt-in allowlist for HostConfig.LogConfig.Type
	// (and a "driver" entry in LogConfig.Config, which a Podman upstream reads
	// as the driver). Empty, the default, enforces nothing. An empty Type
	// selects the daemon default and is always allowed. While it is set, the
	// destination options in logEndpointOptionKeys (syslog-address and the
	// like) are refused unless AllowedLogEndpointOptions lists them. See
	// logDriverPolicy.
	AllowedLogDrivers         []string
	AllowedLogEndpointOptions []string

	// AllowedBindPropagation is an opt-in allowlist of the mount propagation
	// modes a bind may end up with, in HostConfig.Binds or HostConfig.Mounts.
	// Empty, the default, checks nothing. A bind that names no propagation is
	// held to the mode the daemon picks for it, which on dockerd depends on
	// whether its source is within the daemon root. See bindPropagationPolicy.
	AllowedBindPropagation []string
	// DaemonRootDir is set by the serve layer, not from config. It is called
	// only when a verdict depends on the daemon root, and a nil value or an
	// error then fails the request closed.
	DaemonRootDir DaemonRootDirFunc

	// DockerUpstream is set when the upstream is known to be dockerd, which
	// never rebuilds a mount into the comma-joined string a Podman upstream
	// re-splits. It turns off the Podman-only comma refusal on HostConfig.Mounts
	// fields (denyCompatMountFieldInjectionReason). The zero value keeps the
	// refusal on, so a construction site that doesn't know the engine stays
	// closed. The server sets it from the resolved upstream flavor.
	DockerUpstream bool

	// NetworkExposure holds the opt-in published-port and network gates. They
	// run in the resource-limit guard, which can ask the daemon what a network
	// reference resolves to. Zero value: unrestricted.
	NetworkExposure NetworkExposureOptions

	// AllowEndpointConfig permits static IP, MAC address, Links, and
	// DriverOpts in NetworkingConfig.EndpointsConfig entries carried on
	// POST /containers/create. Docker connects every entry here the same way
	// POST /networks/*/connect does, so without this the same fields
	// network.AllowEndpointConfig gates at connect time were an unchecked
	// bypass via create's NetworkingConfig — put the same config on the
	// primary network at create instead of a follow-up connect call, and it
	// sailed through. Shares a single config knob
	// (request_body.network.allow_endpoint_config) with the network
	// inspector; see config.RequestBodyConfig.ToFilterOptions. Aliases are
	// never gated regardless of this flag — see denyEndpointConfigReason.
	AllowEndpointConfig bool
	// EndpointConfig narrows AllowEndpointConfig into per-field gates (#186),
	// cross-wired from request_body.network.endpoint_config the same way
	// AllowEndpointConfig is cross-wired from request_body.network.allow_endpoint_config.
	// Only consulted when AllowEndpointConfig is false.
	EndpointConfig EndpointConfigOptions
}

type containerCreatePolicy struct {
	// wider is set on the copy that serves the first pass of a rule with
	// over_limit: a refusal over one of its keys is then reported as one.
	wider                    *createLimits
	launch                   createLaunchPolicy
	allowedImages            createImageAllowlist
	allowPrivileged          bool
	allowHostNetwork         bool
	allowHostPID             bool
	allowHostIPC             bool
	allowedBindMounts        []string
	allowMountSourceMutation bool
	allowAllDevices          bool
	allowedDevices           []string
	allowDeviceRequests      bool
	allowedDeviceRequests    []allowedDeviceRequestEntry
	allowDeviceCgroupRules   bool
	allowedGroupAdd          map[string]struct{}
	allowedExtraHosts        []extraHostEntry
	// operatorCgroupParent is set by compileRuntimePolicy from the mutation
	// rules, not from request_body.container_create.
	operatorCgroupParent     string
	allowedDeviceCgroupRules []string

	denyNegativeOomScoreAdj bool
	denyStorageOpts         bool
	allowedVolumeDrivers    map[string]struct{}

	requireNoNewPrivileges            bool
	requireNonRootUser                bool
	requireNumericUser                bool
	requireReadonlyRootfs             bool
	requireDropAllCapabilities        bool
	allowAllCapabilities              bool
	allowedCapabilities               []string
	requireMemoryLimit                bool
	requireMemorySwapLimit            bool
	requireCPULimit                   bool
	requireCPULimitHard               bool
	requirePidsLimit                  bool
	ceilings                          resourceCeilings
	allowedSeccompProfiles            []string
	denyUnconfinedSeccomp             bool
	allowedAppArmorProfiles           []string
	denyUnconfinedAppArmor            bool
	allowHostUserNS                   bool
	allowHostCgroupNS                 bool
	allowHostCgroupNSOnCgroupV1       bool
	upstreamCgroupV1                  bool
	upstreamCgroupV1Func              func() bool
	restrictNamespaceSharing          bool
	allowedNamespaceSharingContainers []string
	denyNamespacePathMode             bool
	requiredLabels                    []string
	allowSysctls                      bool
	allowedRuntimes                   []string

	denySelinuxDisable        bool
	denySelinuxLabelOverride  bool
	denyUnconfinedSystemPaths bool

	allowTmpfsPrivilegedOptions bool
	podmanUpstream              bool
	allowLogPath                bool
	allowRuntimeAnnotations     bool
	logDrivers                  logDriverPolicy
	bindPropagation             bindPropagationPolicy
	dockerUpstream              bool

	allowEndpointConfig bool
	endpointConfig      EndpointConfigOptions

	// warnUnknownFields reports create body keys no gate or inert-list entry
	// classifies. See container_create_unknown_fields.go.
	warnUnknownFields bool
	// denyUnknownFieldsMode refuses those keys when their value is non-zero.
	denyUnknownFieldsMode bool
	// allowedUnknownFields is the folded set of allowed_unknown_fields paths.
	allowedUnknownFields map[string]struct{}

	// Image trust — non-nil when mode != off.
	imageTrustVerifier imageVerifier
	imageFetcher       signatureFetcher
	imageTrustCfg      imagetrust.Config
	imageTrustTimeout  time.Duration
	imageTrustRegistry imagePullPolicy
	// imageTrustInitErr holds any error that occurred while building the image
	// trust verifier at policy construction time. When non-nil, inspect returns
	// a denial reason so that a misconfigured trust policy fails closed rather
	// than silently falling through to Docker.
	imageTrustInitErr error
}

func newContainerCreatePolicy(opts ContainerCreateOptions) containerCreatePolicy {
	allowed := compileHostMountGrants(opts.AllowedBindMounts)

	allowedDevices := make([]string, 0, len(opts.AllowedDevices))
	for _, device := range opts.AllowedDevices {
		normalized, ok := normalizeContainerCreateDevicePath(device)
		if !ok || slices.Contains(allowedDevices, normalized) {
			continue
		}
		allowedDevices = append(allowedDevices, normalized)
	}

	allowedDeviceCgroupRules := canonicalDeviceCgroupAllowlist(opts.AllowedDeviceCgroupRules)

	allowedDeviceRequests := make([]allowedDeviceRequestEntry, 0, len(opts.AllowedDeviceRequests))
	for _, entry := range opts.AllowedDeviceRequests {
		driver := strings.ToLower(strings.TrimSpace(entry.Driver))
		if driver == "" {
			continue
		}
		canonCaps := canonicalizeAllowedCapabilitySets(entry.AllowedCapabilities)
		allowedDeviceRequests = append(allowedDeviceRequests, allowedDeviceRequestEntry{
			driver:              driver,
			allowedCapabilities: canonCaps,
			maxCount:            entry.MaxCount,
			deviceIDs:           slices.Clone(entry.DeviceIDs),
			count:               entry.Count,
			options:             maps.Clone(entry.Options),
			allowEmptyDriver:    entry.AllowEmptyDriver,
		})
	}

	p := containerCreatePolicy{
		ceilings: resourceCeilings{
			memoryBytes: opts.MaxMemoryBytes, memorySwapBytes: opts.MaxMemorySwapBytes,
			pids: opts.MaxPids, nanoCPUs: opts.MaxNanoCPUs, logBufferBytes: opts.MaxLogBufferBytes,
		},
		allowedImages:                     newCreateImageAllowlist(opts.AllowedImages),
		launch:                            newCreateLaunchPolicy(opts.AllowedCommands, opts.AllowedEntrypoints, opts.AllowedEnvVars, opts.DeniedEnvVars, opts.AllowedEnvValues),
		allowPrivileged:                   opts.AllowPrivileged,
		allowHostNetwork:                  opts.AllowHostNetwork,
		allowHostPID:                      opts.AllowHostPID,
		allowHostIPC:                      opts.AllowHostIPC,
		allowedBindMounts:                 allowed,
		allowMountSourceMutation:          opts.AllowMountSourceMutation,
		allowAllDevices:                   opts.AllowAllDevices,
		allowedDevices:                    allowedDevices,
		allowedGroupAdd:                   canonicalGIDAllowlist(opts.AllowedGroupAdd),
		allowedExtraHosts:                 extraHostAllowlist(opts.AllowedExtraHosts),
		denyNegativeOomScoreAdj:           opts.DenyNegativeOomScoreAdj,
		denyStorageOpts:                   opts.DenyStorageOpts,
		warnUnknownFields:                 opts.WarnUnknownFields,
		denyUnknownFieldsMode:             opts.DenyUnknownFields,
		allowedUnknownFields:              foldedUnknownFieldPaths(opts.AllowedUnknownFields),
		allowedVolumeDrivers:              volumeDriverAllowlist(opts.AllowedVolumeDrivers),
		allowDeviceRequests:               opts.AllowDeviceRequests,
		allowedDeviceRequests:             allowedDeviceRequests,
		allowDeviceCgroupRules:            opts.AllowDeviceCgroupRules,
		allowedDeviceCgroupRules:          allowedDeviceCgroupRules,
		requireNoNewPrivileges:            opts.RequireNoNewPrivileges,
		requireNonRootUser:                opts.RequireNonRootUser,
		requireNumericUser:                opts.RequireNumericUser,
		requireReadonlyRootfs:             opts.RequireReadonlyRootfs,
		requireDropAllCapabilities:        opts.RequireDropAllCapabilities,
		allowAllCapabilities:              opts.AllowAllCapabilities,
		allowedCapabilities:               normalizeCapabilityList(opts.AllowedCapabilities),
		requireMemoryLimit:                opts.RequireMemoryLimit,
		requireMemorySwapLimit:            opts.RequireMemorySwapLimit,
		requireCPULimit:                   opts.RequireCPULimit,
		requireCPULimitHard:               opts.RequireCPULimitHard,
		requirePidsLimit:                  opts.RequirePidsLimit,
		allowedSeccompProfiles:            normalizeStringList(opts.AllowedSeccompProfiles),
		denyUnconfinedSeccomp:             opts.DenyUnconfinedSeccomp,
		allowedAppArmorProfiles:           normalizeStringList(opts.AllowedAppArmorProfiles),
		denyUnconfinedAppArmor:            opts.DenyUnconfinedAppArmor,
		allowHostUserNS:                   opts.AllowHostUserNS,
		allowHostCgroupNS:                 opts.AllowHostCgroupNS,
		allowHostCgroupNSOnCgroupV1:       opts.AllowHostCgroupNSOnCgroupV1,
		upstreamCgroupV1:                  opts.UpstreamCgroupV1,
		upstreamCgroupV1Func:              opts.UpstreamCgroupV1Func,
		restrictNamespaceSharing:          opts.RestrictNamespaceSharing,
		allowedNamespaceSharingContainers: normalizeStringList(opts.AllowedNamespaceSharingContainers),
		denyNamespacePathMode:             opts.DenyNamespacePathMode,
		requiredLabels:                    normalizeStringList(opts.RequiredLabels),
		allowSysctls:                      opts.AllowSysctls,
		allowedRuntimes:                   normalizeStringList(opts.AllowedRuntimes),
		denySelinuxDisable:                opts.DenySelinuxDisable,
		denySelinuxLabelOverride:          opts.DenySelinuxLabelOverride,
		denyUnconfinedSystemPaths:         opts.DenyUnconfinedSystemPaths,
		allowTmpfsPrivilegedOptions:       opts.AllowTmpfsPrivilegedOptions,
		podmanUpstream:                    opts.PodmanUpstream,
		allowLogPath:                      opts.AllowLogPath,
		allowRuntimeAnnotations:           opts.AllowRuntimeAnnotations,
		logDrivers:                        newLogDriverPolicy(opts.AllowedLogDrivers, opts.AllowedLogEndpointOptions),
		bindPropagation:                   newBindPropagationPolicy(opts.AllowedBindPropagation, opts.DaemonRootDir),
		dockerUpstream:                    opts.DockerUpstream,
		allowEndpointConfig:               opts.AllowEndpointConfig,
		endpointConfig:                    opts.EndpointConfig,
	}

	// Build image trust verifier. Errors are stored in imageTrustInitErr so
	// that inspect can return a denial reason instead of silently allowing
	// requests through (fail-closed rather than fail-open).
	itf := buildImageTrustFields(opts.ImageTrust, opts.AllowedImages)
	p.imageTrustVerifier = itf.verifier
	p.imageFetcher = itf.fetcher
	p.imageTrustCfg = itf.cfg
	p.imageTrustTimeout = itf.timeout
	p.imageTrustRegistry = itf.registry
	p.imageTrustInitErr = itf.initErr

	return p
}

// acceptingCgroupParent returns p accepting parent, the exact cgroup parent an
// enforce mutation rule writes.
func (p containerCreatePolicy) acceptingCgroupParent(parent string) containerCreatePolicy {
	p.operatorCgroupParent = parent
	return p
}

// imageTrustFields holds the constructed cosign verification machinery shared
// by the container-create and service inspectors.
type imageTrustFields struct {
	verifier imageVerifier
	fetcher  signatureFetcher
	cfg      imagetrust.Config
	timeout  time.Duration
	initErr  error
	// registry scopes which registries signature discovery may contact.
	registry imagePullPolicy
}

// loadLiveTrustedRoot fetches the TUF-backed Sigstore trust root for keyless
// verification. Production binds imagetrust.LoadLiveTrustedRoot; it is a
// package var, the same shape as internal/cmd's loadBundleTrustedMaterial, so
// a test can make the fetch fail without a network. The real one only fails on
// a TUF or network fault, which a unit test cannot arrange, and the branch it
// guards is the fail-closed one.
var loadLiveTrustedRoot = imagetrust.LoadLiveTrustedRoot

// buildImageTrustFields constructs the cosign verifier and signature fetcher for
// the given options. Any construction error is returned in initErr so callers
// fail closed (deny) rather than silently allowing unverified images. When the
// mode is off/empty the zero value is returned (inactive).
//
// Signature discovery contacts whatever registry the client's image reference
// names, so it is scoped by the registry allowlist fields. A non-empty
// allowedImages (the caller's exact image allowlist, already enforced before
// verification) pins every reference to an operator-named registry and
// stands in for the registry scope.
func buildImageTrustFields(opts ImageTrustOptions, allowedImages []string) imageTrustFields {
	var f imageTrustFields
	if mode := imagetrust.Mode(opts.Mode); mode == imagetrust.ModeOff || mode == "" {
		return f
	}
	cfg, err := imagetrust.BuildConfig(buildImageTrustRaw(opts))
	if err != nil {
		f.initErr = fmt.Errorf("image trust policy build failed: %w", err)
		return f
	}
	// Keyless verification needs a TUF-backed trust root for the Fulcio and
	// Rekor public keys. Fetch it once here; a network or download failure must
	// fail closed rather than allow unverified keyless images.
	// Keyed-only configs skip this entirely.
	if len(cfg.AllowedKeyless) > 0 {
		tm, tmErr := loadLiveTrustedRoot()
		if tmErr != nil {
			f.initErr = fmt.Errorf("image trust keyless trust root load failed: %w", tmErr)
			return f
		}
		cfg.TrustedMaterial = tm
	}
	v, verr := imagetrust.New(cfg)
	if verr != nil {
		f.initErr = fmt.Errorf("image trust verifier construction failed: %w", verr)
		return f
	}
	f.verifier = v
	f.scope(opts, allowedImages)
	f.cfg = cfg
	f.timeout = cfg.VerifyTimeout
	if f.timeout == 0 {
		f.timeout = imagetrust.VerifyTimeout
	}
	return f
}

// scope sets the registries signature discovery may contact for allowedImages.
func (f *imageTrustFields) scope(opts ImageTrustOptions, allowedImages []string) {
	f.registry = newImagePullPolicy(ImagePullOptions{
		AllowAllRegistries: opts.AllowAllRegistries,
		AllowOfficial:      opts.AllowOfficial,
		AllowedRegistries:  trustDialAllowlist(opts.AllowedRegistries, allowedImages),
	})
	f.fetcher = imagefetch.NewGuardedFetcher(trustDialAllowlist(opts.AllowedRegistries, allowedImages))
}

// verifyImageTrust fetches and verifies the cosign signatures for imageRef under
// the configured mode, returning a deny reason ("" when allowed) and the
// verified image manifest digest ("" when nothing was verified, e.g. an empty
// ref or warn-mode bypass). subject prefixes the deny reason.
func verifyImageTrust(ctx context.Context, logger *slog.Logger, f imageTrustFields, imageRef, subject string) (denyReason, verifiedDigest string) {
	imageRef = strings.TrimSpace(imageRef)
	if imageRef == "" {
		// Require an explicit image reference when trust verification is
		// configured. Docker itself rejects creates without an image, but the
		// explicit deny preserves fail-closed behavior at the Sockguard layer
		// and avoids skipping the verifier call entirely.
		return fmt.Sprintf("%s denied: image field is required when image trust is configured", subject), ""
	}
	// Signature discovery dials the registry named in the reference, so scope
	// it before any request leaves the proxy.
	if reason := f.registry.denyReasonForTrustReference(imageRef, subject); reason != "" {
		return reason, ""
	}
	if f.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, f.timeout)
		defer cancel()
	}
	// Fetch the cosign signatures attached to the image in the registry and
	// reconstruct a verifiable bundle for each, then verify under the configured
	// mode. A fetch failure (unsigned image, registry unreachable) is surfaced to
	// the verifier as a verification failure so enforce mode denies and warn mode
	// logs-and-allows.
	var (
		candidates []imagetrust.Candidate
		fetchErr   error
	)
	if f.fetcher != nil {
		candidates, fetchErr = f.fetcher.FetchCandidates(ctx, logger, imageRef)
	} else {
		fetchErr = imagetrust.ErrMissingSignatureFetcher
	}
	outcome := imagetrust.VerifyCandidatesWithMode(ctx, f.verifier, f.cfg, logger, imageRef, candidates, fetchErr)
	if !outcome.Allowed {
		return fmt.Sprintf("%s denied: image trust verification failed for %s: %s", subject, imageRef, outcome.FailureMsg), ""
	}
	return "", outcome.VerifiedDigest
}

// trustDialAllowlist is the set of hosts signature discovery may reach even if
// they resolve to a private address: the operator's allowed_registries plus the
// registry of every exact allowed_images entry, both of which the operator
// named. Everything else must resolve to a public address at dial time.
func trustDialAllowlist(allowedRegistries, allowedImages []string) []string {
	hosts := make([]string, 0, len(allowedRegistries)+len(allowedImages))
	for _, r := range allowedRegistries {
		if host, ok := normalizeRegistryHost(r); ok {
			hosts = append(hosts, host)
		}
	}
	for _, image := range allowedImages {
		if ref, err := name.ParseReference(strings.TrimSpace(image)); err == nil {
			hosts = append(hosts, strings.ToLower(ref.Context().RegistryStr()))
		}
	}
	return hosts
}

// rewriteJSONImageField returns body with its (case-insensitive) "Image" field
// replaced by pinned. Other fields are preserved byte-for-byte (RawMessage) so
// large integer fields such as Memory are not corrupted by a float round-trip.
func rewriteJSONImageField(body []byte, pinned string) ([]byte, error) {
	if err := RejectDuplicateCaseVariantJSONKeys(body); err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, err
	}
	if err := collapseImageKey(fields, pinned); err != nil {
		return nil, err
	}
	return json.Marshal(fields)
}

// foldedRawKeys returns every key in m that case-folds to canonical. Docker
// decodes JSON object keys case-insensitively, so a security-relevant rewrite
// must find "image"/"IMAGE" as well as the canonical "Image".
func foldedRawKeys(m map[string]json.RawMessage, canonical string) []string {
	var out []string
	for k := range m {
		if strings.EqualFold(k, canonical) {
			out = append(out, k)
		}
	}
	return out
}

// collapseImageKey rewrites the (case-insensitive) image field of fields to the
// pinned digest, leaving exactly one canonical "Image" key. Docker decodes
// object keys case-insensitively and, on duplicate case-variant keys, honors
// the last one after our re-marshal — and json.Marshal emits map keys sorted,
// so a client-supplied lowercase "image" would sort AFTER the pinned "Image"
// and win at the daemon, running an image the policy check never verified. A
// body carrying two case-variant image keys is therefore ambiguous and is
// rejected fail-closed; a single variant (canonical or lowercase) is collapsed
// to the canonical key so the forwarded body pins exactly the verified image.
func collapseImageKey(fields map[string]json.RawMessage, pinned string) error {
	variants := foldedRawKeys(fields, "Image")
	if len(variants) > 1 {
		return fmt.Errorf("ambiguous container image: %d case-variant \"Image\" keys", len(variants))
	}
	encoded, err := json.Marshal(pinned)
	if err != nil {
		return err
	}
	for _, k := range variants {
		delete(fields, k)
	}
	fields["Image"] = encoded
	return nil
}

// soleFoldedRawKey returns the single key in m that case-folds to canonical.
// It errors if the key is absent (nothing to navigate into) or if more than
// one case-variant is present — an ambiguous body the daemon would resolve by
// last-key order after our re-marshal, rejected fail-closed rather than risk
// forwarding a subtree the policy check never inspected.
func soleFoldedRawKey(m map[string]json.RawMessage, canonical string) (string, error) {
	variants := foldedRawKeys(m, canonical)
	switch len(variants) {
	case 0:
		return "", fmt.Errorf("missing %s", canonical)
	case 1:
		return variants[0], nil
	default:
		return "", fmt.Errorf("ambiguous body: %d case-variant %s keys", len(variants), canonical)
	}
}

// RejectDuplicateCaseVariantJSONKeys returns an error if body contains any JSON
// object with two sibling keys that case-fold to the same name (e.g.
// "HostConfig" and "hostconfig"). The daemon decodes object keys
// case-insensitively and lets the last duplicate win, whereas sockguard
// inspects a create/update body via a struct decode and then may re-marshal it
// (owner-label stamping, image-digest pinning) through a map whose keys
// json.Marshal re-sorts on the way out. That re-sort can move a shadow
// lowercase key into last position, so the daemon acts on a value the filter
// never checked — a bypass of every body-inspection rule. No legitimate Docker
// client emits duplicate case-variant keys, so any body that does is rejected
// fail-closed before it can be re-marshaled and forwarded.
//
// Two keys that are byte-identical are rejected on the same grounds, and are
// the reason this walks the raw bytes instead of a decoded tree. A decode
// collapses "X" and "X" into one map entry, so the old tree-walking form could
// not see them at all — yet Go's struct decode MERGES the two objects under a
// repeated key while a re-marshal through map[string]json.RawMessage keeps only
// the last. That is the same split view the case-variant check exists to close:
// sockguard validates the union, the daemon receives the last one, and a body
// like {"HostConfig":{"Memory":N},"HostConfig":{}} passes require_memory_limit
// here and arrives at the daemon with no limit at all.
//
// Every caller of this form (container-create and libpod-create image pinning,
// service image pinning, the resource-limit guard) decodes the same bytes again
// immediately afterwards into a shape this check cannot supply —
// map[string]json.RawMessage for the byte-preserving rewrites, a typed patch
// struct for the guard — so there is no decoded tree to share with them, and
// building a throwaway map[string]any here only to walk it doubles the parse.
// The scan below reads the body once and allocates nothing for a body without
// escaped object keys, up to the sibling count at which it swaps the pairwise
// duplicate check for a hashed one to stay linear — see
// caseVariantFoldFanoutLimit, which sits far above the widest object in the
// Docker API request types.
//
// It deliberately validates only what it must to locate object keys correctly:
// a malformed body may be reported as a syntax error or walked past, because
// every caller re-parses the same bytes with encoding/json on the next line and
// rejects there. What it may never do is miss a duplicate in a body that parses.
//
// It also refuses any object key, a data map's included, that holds a
// character the engines' JSON decoders don't all match to a field name the
// same way; see isDecoderDivergentKeyRune. And since readBoundedBody runs it
// through rejectAmbiguousBodyKeys, it now sees every body an inspector
// decodes, not only the ones about to be rewritten.
func RejectDuplicateCaseVariantJSONKeys(body []byte) error {
	s := caseVariantKeyScanner{body: body}
	return s.scanValue(0, false)
}

// RejectDuplicateCaseVariantJSONKeysStrict is RejectDuplicateCaseVariantJSONKeys
// with the data-map exemption withdrawn: a data map's sibling keys are weighed
// for repeats exactly as a struct level's are. The exemption exists for the
// inspectors, whose engines all read a map's keys the same way whatever the
// spelling; a body whose repeated keys sit only inside a data map forwards
// fine. The rule matcher promises something stricter — it will not guess at
// any body holding a repeated key — and weighs these bodies unread.
func RejectDuplicateCaseVariantJSONKeysStrict(body []byte) error {
	s := caseVariantKeyScanner{body: body, weighDataMaps: true}
	return s.scanValue(0, false)
}

// RejectDuplicateCaseVariantJSONValue is RejectDuplicateCaseVariantJSONKeys
// against a body that has already been decoded — same sibling fold-check, same
// data-map exemption, without parsing the same bytes a second time.
//
// A caller that has to decode a body for its own reasons (internal/ownership
// decodes every create body it stamps an owner label into) would otherwise pay
// for a second full parse per request whose result it throws away. Decode with
// json.Decoder.UseNumber so the value handed here is the same shape the walk
// expects.
//
// This form cannot see byte-identical duplicate keys, which the decode that
// produced v has already collapsed; only the byte-taking form above rejects
// those. It does refuse the same decoder-divergent key characters.
func RejectDuplicateCaseVariantJSONValue(v any) error {
	return checkDuplicateCaseVariantKeys(v, false)
}

// InspectJSONValueKeys is RejectDuplicateCaseVariantJSONValue with its two
// refusals reported apart, for a caller that doesn't treat them alike.
//
// repeated is a key an engine could read as given twice. A body re-marshaled
// through a map can't be forwarded with one, in any rollout mode:
// json.Marshal sorts the keys, and their order decides which of the two the
// engine honors. That is two sibling keys that case-fold together, which is
// the check this has always made, and two that lowercase together; see
// loweredSiblingKeys.
//
// divergent is a key holding a decoder-divergent character. Re-marshaling
// leaves such a key and its value as the client sent them, so once repeated
// is nil the body can be forwarded or refused as the rollout mode says. Of
// several such keys it names the one that sorts first.
func InspectJSONValueKeys(v any) (repeated, divergent error) {
	var walk decodedKeyWalk
	repeated = walk.check(v, false)
	if walk.found {
		divergent = decoderDivergentKeyError(walk.key, walk.char)
	}
	return repeated, divergent
}

// maxJSONNestingDepth mirrors encoding/json's own cap on simultaneously open
// containers, which json.Decoder.Decode enforces ("exceeded max depth"). The
// scan enforces it too, so a body the decoding form used to reject cannot slip
// past the guard, and so a hostile body cannot drive the scan's recursion
// deeper than the standard library would have allowed.
const maxJSONNestingDepth = 10000

var (
	errCaseVariantScanSyntax    = errors.New("malformed JSON body")
	errCaseVariantScanTruncated = errors.New("truncated JSON body")
	errCaseVariantScanTooDeep   = fmt.Errorf("JSON body exceeds %d nested containers", maxJSONNestingDepth)
)

// caseVariantKeySpan locates one object key inside the body being scanned:
// body[start:end] is its quoted JSON literal, quotes included. Keys are carried
// as spans rather than decoded strings because that is what keeps the scan
// allocation-free on the bodies real clients send; escaped reports whether the
// literal contains a backslash, the only case that needs materializing.
type caseVariantKeySpan struct {
	start   int
	end     int
	escaped bool
}

// caseVariantKeyScanner walks a JSON body's structure looking only for object
// keys. keyBufs holds one reusable key-span buffer per nesting depth: sibling
// objects at the same depth are never open at the same time, so they can share
// one backing array instead of allocating per object.
type caseVariantKeyScanner struct {
	body    []byte
	pos     int
	keyBufs [][]caseVariantKeySpan
	// deferDivergent makes the scan keep the first decoder-divergent key it
	// meets in divergent and carry on, where it otherwise returns it. See
	// scanBodyKeys.
	deferDivergent bool
	divergent      error
	// weighDataMaps withdraws the data-map sibling exemption: every object's
	// keys are weighed for repeats, not only a struct level's. See
	// RejectDuplicateCaseVariantJSONKeysStrict.
	weighDataMaps bool
}

// scanBodyKeys is RejectDuplicateCaseVariantJSONKeys with its two refusals
// reported apart. repeated is what that function returned before it knew of
// decoder-divergent characters: a repeated struct-level key, or the scan
// failing on a body it can't walk. divergent is the first key holding one of
// those characters. A body can have both, and a caller that has always
// refused the first has to see it whichever comes first in the body.
func scanBodyKeys(body []byte) (repeated, divergent error) {
	s := caseVariantKeyScanner{body: body, deferDivergent: true}
	repeated = s.scanValue(0, false)
	return repeated, s.divergent
}

// RejectRepeatedJSONKeys checks the original bytes for repeated struct-level
// keys while leaving decoder-divergent keys to the caller's rollout policy.
func RejectRepeatedJSONKeys(body []byte) error {
	repeated, _ := scanBodyKeys(body)
	return repeated
}

// scanValue consumes exactly one JSON value, as json.Decoder.Decode does,
// ignoring whatever follows it. depth counts the containers already open, and
// skip is checkDuplicateCaseVariantKeys' skipKeyCheck: set for the value of a
// case-sensitive data-map field, where the keys are user data rather than
// daemon-folded struct field names.
func (s *caseVariantKeyScanner) scanValue(depth int, skip bool) error {
	s.skipSpace()
	if s.pos >= len(s.body) {
		return errCaseVariantScanTruncated
	}
	switch s.body[s.pos] {
	case '{':
		return s.scanObject(depth, skip)
	case '[':
		return s.scanArray(depth)
	case '"':
		_, err := s.scanString()
		return err
	default:
		return s.skipPrimitive()
	}
}

func (s *caseVariantKeyScanner) scanObject(depth int, skip bool) error {
	if depth >= maxJSONNestingDepth {
		return errCaseVariantScanTooDeep
	}
	s.pos++ // the '{'
	keys := s.takeKeyBuf(depth)
	// folded stays nil until this object crosses caseVariantFoldFanoutLimit
	// siblings; see rejectFoldDuplicate for why the cheap form is the one
	// every real body gets.
	var folded map[string]caseVariantKeySpan
	for i := 0; ; i++ {
		s.skipSpace()
		if s.pos >= len(s.body) {
			return errCaseVariantScanTruncated
		}
		if s.body[s.pos] == '}' {
			s.pos++
			s.putKeyBuf(depth, keys)
			return nil
		}
		if i > 0 {
			if s.body[s.pos] != ',' {
				return errCaseVariantScanSyntax
			}
			s.pos++
			s.skipSpace()
			if s.pos >= len(s.body) {
				return errCaseVariantScanTruncated
			}
		}
		if s.body[s.pos] != '"' {
			return errCaseVariantScanSyntax
		}
		key, err := s.scanString()
		if err != nil {
			return err
		}
		// Every key, a data map's included: skip only spares a map's entries
		// the sibling fold-check, and a character the decoders disagree on is
		// refused wherever it sits.
		if err := s.rejectDecoderDivergentKey(key); err != nil {
			if !s.deferDivergent {
				return err
			}
			if s.divergent == nil {
				s.divergent = err
			}
		}
		if !skip {
			var err error
			if keys, folded, err = s.recordSiblingKey(keys, folded, key); err != nil {
				return err
			}
		}
		s.skipSpace()
		if s.pos >= len(s.body) || s.body[s.pos] != ':' {
			return errCaseVariantScanSyntax
		}
		s.pos++
		// Only a struct level classifies its children, so a field named like
		// an exempt one INSIDE a data map does not inherit the exemption —
		// see checkDuplicateCaseVariantKeys, whose childSkip this mirrors.
		// weighDataMaps withdraws the exemption entirely.
		childSkip := !skip && s.keyIsCaseSensitiveDataMapField(key)
		if s.weighDataMaps {
			childSkip = false
		}
		if err := s.scanValue(depth+1, childSkip); err != nil {
			return err
		}
	}
}

func (s *caseVariantKeyScanner) scanArray(depth int) error {
	if depth >= maxJSONNestingDepth {
		return errCaseVariantScanTooDeep
	}
	s.pos++ // the '['
	for i := 0; ; i++ {
		s.skipSpace()
		if s.pos >= len(s.body) {
			return errCaseVariantScanTruncated
		}
		if s.body[s.pos] == ']' {
			s.pos++
			return nil
		}
		if i > 0 {
			if s.body[s.pos] != ',' {
				return errCaseVariantScanSyntax
			}
			s.pos++
		}
		// Array elements always reset the exemption, matching the recursive
		// form's checkDuplicateCaseVariantKeys(item, false).
		if err := s.scanValue(depth+1, false); err != nil {
			return err
		}
	}
}

// scanString consumes the quoted literal at the cursor and returns its span. It
// does not validate escape sequences: an invalid one leaves a body that the
// caller's own json.Unmarshal rejects a moment later, and skipping the byte
// after a backslash is all it takes to find the closing quote correctly.
func (s *caseVariantKeyScanner) scanString() (caseVariantKeySpan, error) {
	start := s.pos
	s.pos++ // the opening quote
	escaped := false
	for s.pos < len(s.body) {
		switch s.body[s.pos] {
		case '\\':
			escaped = true
			s.pos += 2
		case '"':
			s.pos++
			return caseVariantKeySpan{start: start, end: s.pos, escaped: escaped}, nil
		default:
			s.pos++
		}
	}
	return caseVariantKeySpan{}, errCaseVariantScanTruncated
}

// skipPrimitive consumes a number, true, false or null. The literal is not
// validated — see RejectDuplicateCaseVariantJSONKeys — but it stops at any byte
// that cannot appear inside one, so a malformed value can never swallow the
// structure that follows it.
func (s *caseVariantKeyScanner) skipPrimitive() error {
	start := s.pos
	for s.pos < len(s.body) && isJSONPrimitiveByte(s.body[s.pos]) {
		s.pos++
	}
	if s.pos == start {
		return errCaseVariantScanSyntax
	}
	return nil
}

func isJSONPrimitiveByte(c byte) bool {
	switch {
	case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		return true
	default:
		return c == '-' || c == '+' || c == '.'
	}
}

func (s *caseVariantKeyScanner) skipSpace() {
	for s.pos < len(s.body) {
		switch s.body[s.pos] {
		case ' ', '\t', '\r', '\n':
			s.pos++
		default:
			return
		}
	}
}

// caseVariantFoldFanoutLimit is the sibling count at which one object stops
// being checked by comparing pairs and starts being checked by hashing.
//
// The pairwise form is the right one for every object a Docker client sends:
// it allocates nothing, needs no canonical form of a key, and compares raw
// bytes. But it is O(n^2) in the sibling count, and the sibling count is
// attacker-controlled up to maxContainerCreateBodyBytes. A 1 MiB create body
// carrying ~80k distinct short keys is 3.2 billion comparisons, measured at
// 13.5s of CPU on one core for a single request — a request-rate amplifier
// against a proxy whose whole job is to stay in front of the daemon.
//
// Past this many siblings the keys go into a map keyed by canonicalFoldKey,
// which makes the whole scan linear. 64 is chosen well above the widest
// object in the Docker API request types (HostConfig is the biggest at ~60
// fields, and a body has to exceed the WIDEST object, not the total field
// count, to pay for the map at all), so nothing a real client sends ever
// allocates it.
const caseVariantFoldFanoutLimit = 64

// recordSiblingKey rejects key if it case-folds to a sibling already seen in
// this object, then records it. It returns the updated key slice and fold map
// so the caller's locals stay in step with the switch from one to the other.
//
// Below caseVariantFoldFanoutLimit siblings this is the pairwise scan it has
// always been. At the limit the keys seen so far are hashed once and every key
// after that is a map lookup, so a wide object costs O(n) instead of O(n^2).
// The verdict is identical either way: canonicalFoldKey is a canonical form of
// the same equivalence relation keysFoldEqual tests, so two keys collide in
// the map exactly when the pairwise form would have called them equal.
func (s *caseVariantKeyScanner) recordSiblingKey(
	keys []caseVariantKeySpan,
	folded map[string]caseVariantKeySpan,
	key caseVariantKeySpan,
) ([]caseVariantKeySpan, map[string]caseVariantKeySpan, error) {
	if folded != nil {
		canonical := canonicalFoldKey(s.keyString(key))
		if prev, duplicate := folded[canonical]; duplicate {
			return keys, folded, s.duplicateKeyError(prev, key)
		}
		folded[canonical] = key
		return keys, folded, nil
	}

	for _, prev := range keys {
		if s.keysFoldEqual(prev, key) {
			return keys, folded, s.duplicateKeyError(prev, key)
		}
	}
	keys = append(keys, key)

	if len(keys) >= caseVariantFoldFanoutLimit {
		// Every key so far is distinct under the fold, so this cannot find a
		// collision; it is a straight transfer into the form the rest of the
		// object is checked in.
		folded = make(map[string]caseVariantKeySpan, 2*len(keys))
		for _, prev := range keys {
			folded[canonicalFoldKey(s.keyString(prev))] = prev
		}
	}
	return keys, folded, nil
}

func (s *caseVariantKeyScanner) duplicateKeyError(prev, key caseVariantKeySpan) error {
	return duplicateCaseVariantKeysError(s.keyString(prev), s.keyString(key))
}

func duplicateCaseVariantKeysError(prev, key string) error {
	return fmt.Errorf("duplicate case-variant JSON keys %q and %q", echoRefusedKey(prev), echoRefusedKey(key))
}

// canonicalFoldKey returns the representative of key under the same case-fold
// equivalence strings.EqualFold tests, so two keys have the same canonical
// form exactly when EqualFold reports them equal.
//
// unicode.SimpleFold walks a rune's equivalence class as a cycle, and
// EqualFold's general case is "is the other rune reachable in this cycle", so
// the class is the equivalence and any fixed member of it is a canonical form.
// The smallest is the one picked here. That covers the pairs a pure ASCII
// lowering would miss and that both daemons' decoders do fold: 'K' with the
// Kelvin sign U+212A, and 'S' with the long s U+017F.
//
// Ranging over the string decodes an invalid UTF-8 byte to U+FFFD, one byte at
// a time, which is exactly what bytes.EqualFold and encoding/json's own decode
// do with it, so an unescaped key holding invalid bytes canonicalizes the same
// way the pairwise comparison treats it.
func canonicalFoldKey(key string) string {
	var b strings.Builder
	b.Grow(len(key))
	for _, r := range key {
		b.WriteRune(foldClassMinimum(r))
	}
	return b.String()
}

// foldClassMinimum returns the smallest rune in r's simple-fold equivalence
// class. unicode.SimpleFold cycles through the class and wraps, so walking it
// until it returns to r visits every member exactly once.
func foldClassMinimum(r rune) rune {
	minimum := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		minimum = min(minimum, f)
	}
	return minimum
}

// rejectDecoderDivergentKey refuses a key holding a character
// isDecoderDivergentKeyRune names. An unescaped literal is checked in place;
// one carrying an escape is decoded first, so "pr\u0130vileged" is caught
// like the literal character.
func (s *caseVariantKeyScanner) rejectDecoderDivergentKey(k caseVariantKeySpan) error {
	if !k.escaped && keyBytesAreASCII(s.body[k.start+1:k.end-1]) {
		// Every key a real client sends as a field name, settled without
		// materializing it.
		return nil
	}
	key := s.keyString(k)
	if r, found := decoderDivergentKeyRune(key); found {
		return decoderDivergentKeyError(key, r)
	}
	return nil
}

func keyBytesAreASCII(b []byte) bool {
	for _, c := range b {
		if c >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// keysFoldEqual compares two key spans the way strings.EqualFold would compare
// the decoded keys. For an unescaped literal the raw UTF-8 between the quotes
// is already the decoded key byte-for-byte — encoding/json only substitutes
// U+FFFD for an invalid sequence, which is what bytes.EqualFold decodes an
// invalid byte to as well — so the common case needs no decode at all.
func (s *caseVariantKeyScanner) keysFoldEqual(a, b caseVariantKeySpan) bool {
	if a.escaped || b.escaped {
		return strings.EqualFold(s.keyString(a), s.keyString(b))
	}
	return bytes.EqualFold(s.body[a.start+1:a.end-1], s.body[b.start+1:b.end-1])
}

// keyString materializes a key. An escaped literal goes through the JSON
// unquote so "\u0049mage" folds against "Image"; if that unquote fails the body
// is malformed and the caller's own decode will reject it, so the raw literal
// is returned rather than inventing a verdict here.
func (s *caseVariantKeyScanner) keyString(k caseVariantKeySpan) string {
	raw := s.body[k.start:k.end]
	if !k.escaped {
		return string(raw[1 : len(raw)-1])
	}
	var decoded string
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return string(raw)
	}
	return decoded
}

// keyIsCaseSensitiveDataMapField classifies a key span with
// isCaseSensitiveDataMapField's exact semantics without materializing it. The
// field names are all ASCII, so lowering the key into a stack buffer either
// lands on an ASCII name or proves it cannot be one; a key carrying an escape
// is rare enough to decode the slow way.
func (s *caseVariantKeyScanner) keyIsCaseSensitiveDataMapField(k caseVariantKeySpan) bool {
	if k.escaped {
		return isCaseSensitiveDataMapField(s.keyString(k))
	}
	var lowered [caseSensitiveDataMapFieldMaxLen]byte
	n := 0
	for _, r := range string(s.body[k.start+1 : k.end-1]) {
		lr := unicode.ToLower(r)
		if (lr != '_' && (lr < 'a' || lr > 'z')) || n == len(lowered) {
			// Every name is lowercase ASCII letters and underscores, so a
			// rune that lowers to anything else, or a key longer than the
			// longest name, cannot be part of one.
			return false
		}
		lowered[n] = byte(lr) // #nosec G115 -- lr is '_' or within 'a'..'z' by the check above.
		n++
	}
	return isCaseSensitiveDataMapField(string(lowered[:n]))
}

func (s *caseVariantKeyScanner) takeKeyBuf(depth int) []caseVariantKeySpan {
	if depth < len(s.keyBufs) {
		return s.keyBufs[depth][:0]
	}
	return nil
}

func (s *caseVariantKeyScanner) putKeyBuf(depth int, keys []caseVariantKeySpan) {
	for len(s.keyBufs) <= depth {
		s.keyBufs = append(s.keyBufs, nil)
	}
	s.keyBufs[depth] = keys
}

// checkDuplicateCaseVariantKeys walks a decoded JSON value and rejects any object
// whose sibling keys case-fold to the same name. skipKeyCheck suppresses that
// sibling scan for exactly ONE level: it is set when recursing into the VALUE of
// a case-sensitive data-map field (Labels, Sysctls, LogConfig.Config, …), whose
// own keys are user-chosen case-sensitive data rather than daemon-folded struct
// fields — so two keys there differing only in case are two legitimate distinct
// entries, not a shadow-key. Crucially the walk still recurses INTO that value,
// so a struct nested inside a data map — an EndpointSettings under
// EndpointsConfig, or an IPAMConfig element under IPAM.Config (a []struct) —
// keeps its own struct-field fold check. That is what lets the exemption be keyed
// on a bare field name without opening a bypass: a duplicate of the data-map
// field's own name is still caught by the enclosing object's scan, and only the
// map's leaf keys are spared. Every non-exempt level is a struct whose fields the
// daemon folds, so it stays fully checked.
//
// It also refuses a key holding a decoder-divergent character, on every
// object and a data map's included. A repeated key is reported ahead of one
// of those when the value has both.
func checkDuplicateCaseVariantKeys(v any, skipKeyCheck bool) error {
	var walk decodedKeyWalk
	if err := walk.check(v, skipKeyCheck); err != nil {
		return err
	}
	if walk.found {
		return decoderDivergentKeyError(walk.key, walk.char)
	}
	return nil
}

// decodedKeyWalk is one walk of a decoded JSON value. check returns the
// repeated-key refusal, and the walk keeps the decoder-divergent key that
// sorts first, so the key an error names doesn't depend on map order.
type decodedKeyWalk struct {
	key   string
	char  rune
	found bool
}

func (w *decodedKeyWalk) check(v any, skipKeyCheck bool) error {
	switch t := v.(type) {
	case map[string]any:
		// Looked for on every object, a data map's included; see scanObject.
		divergentSibling := false
		for k := range t {
			r, found := decoderDivergentKeyRune(k)
			if !found {
				continue
			}
			divergentSibling = true
			if !w.found || k < w.key {
				w.key, w.char, w.found = k, r, true
			}
		}
		if !skipKeyCheck {
			keys := make([]string, 0, len(t))
			// A wide object is checked by hashing, not by comparing pairs:
			// the sibling count is client-controlled, and the pairwise form
			// is O(n^2). See caseVariantFoldFanoutLimit.
			var folded map[string]string
			if len(t) >= caseVariantFoldFanoutLimit {
				folded = make(map[string]string, len(t))
			}
			for k := range t {
				if folded != nil {
					canonical := canonicalFoldKey(k)
					if prev, duplicate := folded[canonical]; duplicate {
						return duplicateCaseVariantKeysError(prev, k)
					}
					folded[canonical] = k
				} else {
					for _, prev := range keys {
						if strings.EqualFold(prev, k) {
							return duplicateCaseVariantKeysError(prev, k)
						}
					}
				}
				keys = append(keys, k)
			}
			if divergentSibling {
				if first, second, found := loweredSiblingKeys(keys); found {
					return loweredSiblingKeysError(first, second)
				}
			}
		}
		for k, val := range t {
			// isCaseSensitiveDataMapField classifies a STRUCT's own field
			// names. When we are already inside a data map (skipKeyCheck), the
			// keys are user-controlled data — a network/label/sysctl name — so a
			// value that happens to be named like an exempt field ("config",
			// "options", ...) must NOT inherit the exemption: the struct nested
			// under it (e.g. an EndpointSettings under a network the client
			// named "config") still needs its fold check. Only a struct level
			// classifies its children.
			childSkip := !skipKeyCheck && isCaseSensitiveDataMapField(k)
			if err := w.check(val, childSkip); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range t {
			if err := w.check(item, false); err != nil {
				return err
			}
		}
	}
	return nil
}

// isCaseSensitiveDataMapField reports whether key names a Docker body field the
// daemon decodes as a case-sensitive map (map[string]V or map[nat.Port]V) rather
// than a struct. The daemon folds struct field names case-insensitively — so a
// case-variant sibling there is a genuine shadow-key hazard — but map keys are
// matched exactly, so two case-differing keys are two distinct valid entries and
// must not be rejected. Every field below is a plain data map in the Docker
// engine request types (container create Config/HostConfig/NetworkingConfig,
// swarm service, network create, volume create):
//
//	labels, annotations   Config.Labels, swarm Annotations.Labels
//	volumes               Config.Volumes            map[string]struct{}
//	exposedports          Config.ExposedPorts       map[nat.Port]struct{}
//	portbindings          HostConfig.PortBindings   map[nat.Port][]nat.PortBinding
//	sysctls               HostConfig.Sysctls        map[string]string
//	storageopt            HostConfig.StorageOpt     map[string]string
//	tmpfs                 HostConfig.Tmpfs          map[string]string
//	endpointsconfig       NetworkingConfig.EndpointsConfig map[string]*EndpointSettings
//	options               network create Options, IPAM Options   map[string]string
//	driveropts            volume DriverOpts, EndpointSettings.DriverOpts map[string]string
//	opts                  volume Opts (DriverOpts alias)         map[string]string
//	config                HostConfig.LogConfig.Config            map[string]string
//	auxiliaryaddresses    IPAMConfig.AuxAddress     map[string]string
//
// and in Podman's native request types (pkg/specgen's SpecGenerator and
// PodSpecGenerator, go.podman.io/common's libnetwork types, the runtime-spec
// resources they embed, and entities.VolumeCreateOptions):
//
//	env, secret_env       SpecGenerator.Env, EnvSecrets          map[string]string
//	sysctl                SpecGenerator/PodSpecGenerator.Sysctl  map[string]string
//	storage_opts          SpecGenerator.StorageOpts              map[string]string
//	expose                SpecGenerator.Expose                   map[uint16]string
//	network_options       SpecGenerator/PodSpecGenerator.NetworkOptions map[string][]string
//	networks              SpecGenerator.Networks, network connect map[string]PerNetworkOptions
//	ipam_options          libnetwork Network.IPAMOptions         map[string]string
//	unified               SpecGenerator.CgroupConf, LinuxResources.Unified map[string]string
//	weightdevice          SpecGenerator.WeightDevice             map[string]LinuxWeightDevice
//	throttle*device       SpecGenerator.Throttle{Read,Write}{Bps,IOPS}Device map[string]LinuxThrottleDevice
//	label                 VolumeCreateOptions.Label              map[string]string
//
// `env` is the one a real client trips: an environment that sets both
// `http_proxy` and `HTTP_PROXY` is two entries, not one key spelled twice.
//
// Bias is intentionally toward over-listing: a map field mistakenly omitted here
// only produces a spurious rejection (fail-closed, never a bypass). Listing a
// name that is elsewhere a struct is also safe — the exemption only suppresses
// the sibling key-scan at that field's own value and still recurses into it, so
// nested structs (e.g. the IPAMConfig elements under IPAM.Config, a []struct)
// keep their fold check; see checkDuplicateCaseVariantKeys.
// caseSensitiveDataMapFieldMaxLen is the length of the longest name
// isCaseSensitiveDataMapField accepts ("throttlewriteiopsdevice"), which
// bounds the stack buffer keyIsCaseSensitiveDataMapField lowers a key into.
const caseSensitiveDataMapFieldMaxLen = len("throttlewriteiopsdevice")

func isCaseSensitiveDataMapField(key string) bool {
	switch strings.ToLower(key) {
	case "labels",
		"annotations",
		"volumes",
		"exposedports",
		"portbindings",
		"sysctls",
		"storageopt",
		"tmpfs",
		"endpointsconfig",
		"options",
		"driveropts",
		"opts",
		"config",
		"auxiliaryaddresses",
		"env",
		"secret_env",
		"sysctl",
		"storage_opts",
		"expose",
		"network_options",
		"networks",
		"ipam_options",
		"unified",
		"weightdevice",
		"throttlereadbpsdevice",
		"throttlewritebpsdevice",
		"throttlereadiopsdevice",
		"throttlewriteiopsdevice",
		"label":
		return true
	default:
		return false
	}
}

func buildImageTrustRaw(opts ImageTrustOptions) imagetrust.RawConfig {
	keys := make([]imagetrust.SigningKeyConfig, 0, len(opts.AllowedSigningKeys))
	for _, k := range opts.AllowedSigningKeys {
		keys = append(keys, imagetrust.SigningKeyConfig{PEM: k.PEM})
	}
	kl := make([]imagetrust.KeylessConfig, 0, len(opts.AllowedKeyless))
	for _, k := range opts.AllowedKeyless {
		kl = append(kl, imagetrust.KeylessConfig{
			Issuer:         k.Issuer,
			SubjectPattern: k.SubjectPattern,
		})
	}
	return imagetrust.RawConfig{
		Mode:                  imagetrust.Mode(opts.Mode),
		AllowedSigningKeys:    keys,
		AllowedKeyless:        kl,
		RequireRekorInclusion: opts.RequireRekorInclusion,
		VerifyTimeoutStr:      opts.VerifyTimeout,
	}
}

// The compat inspector's dimensions, in createDimOrder. The mounts and the
// endpoint configs are lowered between the three stages, so a body an earlier
// check denies never pays for sorting a large Config.Volumes or EndpointsConfig.
var compatStages = shapeDimStages(createShapeCompat)

func (p containerCreatePolicy) inspect(logger *slog.Logger, r *http.Request, normalizedPath string) (string, error) {
	if r == nil || r.Method != http.MethodPost || hookOf(http.MethodPost, normalizedPath) != route.HookContainerCreate {
		return "", nil
	}
	policy := fromCompatPolicy(&p)
	if r.Body == nil {
		return evaluateEmptyCreate(&policy), nil
	}
	// Fail closed if the image trust policy failed to initialize: a
	// misconfigured trust config must not silently allow all images through.
	if p.imageTrustInitErr != nil {
		return fmt.Sprintf("container create denied: image trust policy initialization error: %s", p.imageTrustInitErr.Error()), nil
	}
	body, err := readCreateBody(r, "container create")
	if err != nil {
		return "", err
	}
	if len(body) == 0 {
		return evaluateEmptyCreate(&policy), nil
	}
	// Docker 24.x-26.x read HostConfig fields from the top level of the body
	// when the nested HostConfig is absent, so the nested object this
	// inspector reads is not the whole picture there. See
	// legacyRootHostConfigKeys.
	if reason := denyLegacyRootHostConfigReason(body); reason != "" {
		return denyUnreadBody("container create", reason, body)
	}
	createReq := acquireContainerCreateRequest()
	defer releaseContainerCreateRequest(createReq)
	if reason := decodeCompatCreate(logger, r, body, createReq); reason != "" {
		return denyUnreadBody("container create", reason, body)
	}
	if err := rejectImageStoreNames("container create", compatImageNames(createReq)...); err != nil {
		return "", err
	}
	if err := p.screenUnknownFields(logger, r, body); err != nil {
		return "", err
	}

	it := acquireCreateIntent()
	defer releaseCreateIntent(it)
	lowerCompatWorkload(createReq, it)
	lowerCompatHostAccess(createReq, it)
	lowerCompatConfinement(createReq, it)
	lowerCompatDevices(createReq, it)
	lowerCompatScalars(createReq, it)
	if reason, dim, err := evaluateStages(r.Context(), it, &policy, compatStages[0:1]); err != nil {
		return "", bindPropagationLookupFailure(logger, r, "container create", err)
	} else if reason != "" {
		return reason, overLimitRefusal(p.wider, it, &policy, dim)
	}
	lowerCompatMountAccess(createReq, it)
	if reason, dim, err := evaluateStages(r.Context(), it, &policy, compatStages[1:2]); err != nil {
		return "", bindPropagationLookupFailure(logger, r, "container create", err)
	} else if reason != "" {
		return reason, overLimitRefusal(p.wider, it, &policy, dim)
	}
	lowerCompatEndpoints(createReq, it)
	if reason, dim, err := evaluateStages(r.Context(), it, &policy, compatStages[2:3]); err != nil {
		return "", bindPropagationLookupFailure(logger, r, "container create", err)
	} else if reason != "" {
		return reason, overLimitRefusal(p.wider, it, &policy, dim)
	}
	return pinVerifiedImage(logger, r, p.imageTrust(), "container create", createReq.Image, body, rewriteJSONImageField)
}

// decodeCompatCreate decodes the body into dst and returns the deny reason for
// one that doesn't parse. A valid create request must be parseable, and letting
// an unparseable body reach Docker would silently skip all policy checks.
func decodeCompatCreate(logger *slog.Logger, r *http.Request, body []byte, dst *containerCreateRequest) string {
	err := json.Unmarshal(body, dst)
	if err == nil {
		for name, ep := range dst.NetworkingConfig.EndpointsConfig {
			if ep != nil && ep.Undecodable {
				err = fmt.Errorf("EndpointsConfig entry %q is not an object", name)
				break
			}
		}
	}
	if err != nil {
		logRequestError(logger, r, slog.LevelDebug, "container create request body is not valid JSON; denying", err)
		return "container create denied: malformed JSON request body"
	}
	return ""
}

// screenUnknownFields reports the body's unknown fields, then refuses them
// when deny_unknown_fields is on. The report comes first: a body that also
// trips a gate is still evidence of a field no gate reads.
func (p containerCreatePolicy) screenUnknownFields(logger *slog.Logger, r *http.Request, body []byte) error {
	p.reportUnknownFields(logger, r, body)
	return p.denyUnknownFields(body)
}

// imageTrust is the image trust configuration the inspector verifies with.
func (p containerCreatePolicy) imageTrust() imageTrustFields {
	return imageTrustFields{
		verifier: p.imageTrustVerifier,
		fetcher:  p.imageFetcher,
		cfg:      p.imageTrustCfg,
		timeout:  p.imageTrustTimeout,
		registry: p.imageTrustRegistry,
	}
}

// readCreateBody reads a create request body up to the size limit. subject
// names the route in the refusal for an oversized one.
func readCreateBody(r *http.Request, subject string) ([]byte, error) {
	body, err := readBoundedBody(r, maxContainerCreateBodyBytes)
	if err == nil {
		return body, nil
	}
	if isBodyTooLargeError(err) {
		return nil, newRequestRejectionError(http.StatusRequestEntityTooLarge, fmt.Sprintf("%s denied: request body exceeds %d byte limit", subject, maxContainerCreateBodyBytes))
	}
	return nil, fmt.Errorf("read body: %w", err)
}

// evaluateStages runs each dimension group in order and stops at the first
// verdict or error.
func evaluateStages(ctx context.Context, it *createIntent, p *createPolicy, stages [][]createDim) (string, createDim, error) {
	for _, dims := range stages {
		if reason, dim, err := evaluateCtx(ctx, it, p, dims); err != nil || reason != "" {
			return reason, dim, err
		}
	}
	return "", 0, nil
}

// pinVerifiedImage verifies the create's image against the trust policy when
// one is configured, and pins the forwarded body to the digest that was
// verified. rewrite swaps the image field of the shape's body. It returns the
// deny reason for an image that fails verification.
func pinVerifiedImage(logger *slog.Logger, r *http.Request, f imageTrustFields, subject, image string, body []byte, rewrite func([]byte, string) ([]byte, error)) (string, error) {
	if f.verifier == nil {
		return "", nil
	}
	imageRef := strings.TrimSpace(image)
	denyReason, verifiedDigest := verifyImageTrust(r.Context(), logger, f, imageRef, subject)
	if denyReason != "" || verifiedDigest == "" {
		return denyReason, nil
	}
	// Close the verify→pull TOCTOU: forward the digest-pinned reference that
	// was actually verified, so a registry that swaps the tag after
	// verification cannot make the daemon pull an unsigned image.
	pinned, err := imagefetch.PinnedReference(imageRef, verifiedDigest)
	if err != nil {
		// Verification succeeded but the verified reference cannot be
		// digest-pinned. Forwarding the original tag would reopen the
		// verify→pull TOCTOU this exists to close, so fail rather than
		// forward an unpinned reference.
		return "", fmt.Errorf("pin verified image digest: %w", err)
	}
	if pinned == imageRef {
		return "", nil
	}
	rewritten, err := rewrite(body, pinned)
	if err != nil {
		return "", fmt.Errorf("pin verified image digest: %w", err)
	}
	r.Body = io.NopCloser(bytes.NewReader(rewritten))
	r.ContentLength = int64(len(rewritten))
	return "", nil
}

func isHostNamespaceMode(value string) bool {
	return strings.EqualFold(strings.TrimSpace(value), "host")
}

// ContainerNamespaceRef reports whether mode has the form "container:<ref>"
// — Docker's syntax for joining another container's network/PID/IPC/user
// namespace — and, if so, returns the trimmed ref. The "container:" prefix
// is matched case-insensitively (as Docker itself does); the ref's case is
// preserved, since container IDs and names are case-sensitive. An empty ref
// ("container:" alone, or all-whitespace after the prefix) is rejected.
// Exported so the ownership package can reuse this exact parser instead of
// duplicating it.
func ContainerNamespaceRef(mode string) (ref string, ok bool) {
	trimmed := strings.TrimSpace(mode)
	const prefix = "container:"
	if len(trimmed) <= len(prefix) || !strings.EqualFold(trimmed[:len(prefix)], prefix) {
		return "", false
	}
	ref = strings.TrimSpace(trimmed[len(prefix):])
	if ref == "" {
		return "", false
	}
	return ref, true
}

// isNamespacePathMode reports whether mode has a case-insensitive "ns:"
// prefix — the syntax for joining the namespace at an arbitrary path on the
// daemon host, a form that bypasses the "host" literal check entirely.
// Podman reads it on every HostConfig namespace mode; see dimNSPath.
func isNamespacePathMode(mode string) bool {
	trimmed := strings.TrimSpace(mode)
	const prefix = "ns:"
	return len(trimmed) >= len(prefix) && strings.EqualFold(trimmed[:len(prefix)], prefix)
}

// denyDeviceRequestsReason runs the device request rules (evalDeviceRequests)
// against reqs alone, for the tests that exercise them without a whole body.
func (p containerCreatePolicy) denyDeviceRequestsReason(reqs []dockerDeviceRequest) string {
	policy := fromCompatPolicy(&p)
	return evalDeviceRequests(&policy, reqs)
}

// deviceRequestAllowed reports whether a single DeviceRequest is permitted by
// at least one allowlist entry. The caller already computed the lowercased
// driver string.
func deviceRequestAllowed(req dockerDeviceRequest, driver string, allowlist []allowedDeviceRequestEntry) bool {
	// The daemon picks the driver for an empty Driver by the first capability
	// set that matches, and an empty set matches every GPU driver.
	unnamed := driver == ""
	if unnamed && slices.ContainsFunc(req.Capabilities, func(set []string) bool { return len(canonicalizeCapabilitySet(set)) == 0 }) {
		return false
	}
	for _, entry := range allowlist {
		if entry.driver != driver && (!unnamed || !entry.allowEmptyDriver) {
			continue
		}
		// The daemon hands any ID containing "=" to CDI, whatever the vendor,
		// so an unnamed request may only name IDs an entry lists.
		if unnamed && len(req.DeviceIDs) > 0 && len(entry.deviceIDs) == 0 {
			continue
		}
		if entry.count != nil && req.Count != *entry.count {
			continue
		}
		hasMaxCount := entry.maxCount != nil && *entry.maxCount != -1
		if (entry.count == nil || hasMaxCount) && !countAllowed(req.Count, entry.maxCount) {
			continue
		}
		// A count bound says how many devices; DeviceIDs name them directly
		// and bypass Count in the daemon (Count 0 + IDs), so a count-bounded
		// entry without device_ids never matches a request that names IDs.
		// A single ID can name several devices ("all", "0,1,2",
		// "nvidia.com/gpu=all"), so bounding len(DeviceIDs) would not help.
		if len(entry.deviceIDs) == 0 && len(req.DeviceIDs) > 0 &&
			(hasMaxCount || (entry.count != nil && *entry.count != -1)) {
			continue
		}
		if !deviceIDsAllowed(req, entry.deviceIDs) {
			continue
		}
		if len(entry.deviceIDs) == 0 && !unnamed && driver != "cdi" && slices.ContainsFunc(req.DeviceIDs, func(id string) bool {
			return strings.Contains(id, "=") && (strings.Contains(id, ",") || !strings.HasPrefix(id, cdiVendorPrefix(driver)))
		}) {
			continue
		}
		if !deviceOptionsAllowed(req.Options, entry.options) {
			continue
		}
		if !capabilitySetsAllowed(req.Capabilities, entry.allowedCapabilities) {
			continue
		}
		return true
	}
	return false
}

// cdiVendorPrefix is the start of a CDI name that belongs to a named driver.
// moby's nvidia.cdi and nvidia.runtime-hook drivers serve nvidia.com/ devices.
func cdiVendorPrefix(driver string) string {
	if driver == "nvidia.cdi" || driver == "nvidia.runtime-hook" {
		driver = "nvidia"
	}
	return driver + ".com/"
}

// deviceIDsAllowed enforces an entry's exact device_ids list. An entry with no
// list places no constraint here. deviceRequestAllowed still limits it: an
// entry bounded by max_count or count (other than -1) refuses a request naming
// IDs, and a named driver other than cdi only accepts an ID containing "=" when
// it starts with that driver's cdiVendorPrefix and has no comma, because the
// daemon hands such IDs to CDI unchanged, whatever the vendor, and NVIDIA's
// runtime can split them on commas. With a list, the request must name at
// least one ID, every ID must equal a listed one exactly (no trimming, no case
// folding, no globbing), and Count must be zero: the Docker daemon rejects a
// request carrying both, and a leftover Count could widen what a runtime hands
// out, so the combination fails closed here.
func deviceIDsAllowed(req dockerDeviceRequest, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	if len(req.DeviceIDs) == 0 || req.Count != 0 {
		return false
	}
	for _, id := range req.DeviceIDs {
		if !slices.Contains(allowed, id) {
			return false
		}
	}
	return true
}

// deviceOptionsAllowed enforces an entry's exact options map. An entry with no
// map places no constraint on Options. With a map, every request key must be
// listed with an identical value (no trimming, no case folding), so an option
// the grant did not name is denied. A request with no Options always passes.
func deviceOptionsAllowed(reqOptions, allowed map[string]string) bool {
	if len(allowed) == 0 {
		return true
	}
	for k, v := range reqOptions {
		if want, ok := allowed[k]; !ok || want != v {
			return false
		}
	}
	return true
}

// countAllowed applies maxCount. A nil or -1 max allows all negative counts
// (all devices) and caps positive counts at maxUnboundedDeviceCount.
// A non-negative max only allows counts from zero through that max.
func countAllowed(reqCount int, maxCount *int) bool {
	if maxCount == nil || *maxCount == -1 {
		return reqCount <= maxUnboundedDeviceCount
	}
	if reqCount < 0 {
		return false
	}
	return reqCount <= *maxCount
}

// capabilitySetsAllowed reports whether all capability sets in the request are
// covered by the allowlist. Each request set must be a subset of at least one
// allowlisted set (OR-of-subsets).
//
// A request with no effective capabilities (empty Capabilities, or sets that
// canonicalize to empty) is NOT treated as "no privilege": device runtimes such
// as the NVIDIA container runtime expand an empty request to a default capability
// set (gpu, utility, …). Such a request must therefore not vacuously satisfy an
// allowlist that constrains capabilities — it is permitted only when the matching
// allowlist entry itself declares no capability constraint.
func capabilitySetsAllowed(reqSets [][]string, allowedSets [][]string) bool {
	hasEffectiveCapability := false
	for _, reqSet := range reqSets {
		canonReq := canonicalizeCapabilitySet(reqSet)
		if len(canonReq) == 0 {
			continue
		}
		hasEffectiveCapability = true
		if !capabilitySetCoveredByAny(canonReq, allowedSets) {
			return false
		}
	}
	if !hasEffectiveCapability {
		return len(allowedSets) == 0
	}
	return true
}

// capabilitySetCoveredByAny reports whether the request capability set is a
// subset of at least one entry in the allowlisted sets.
func capabilitySetCoveredByAny(reqSet []string, allowedSets [][]string) bool {
	for _, allowed := range allowedSets {
		if isSubset(reqSet, allowed) {
			return true
		}
	}
	return false
}

// isSubset reports whether every element of sub is present in super.
func isSubset(sub, super []string) bool {
	for _, s := range sub {
		if !slices.Contains(super, s) {
			return false
		}
	}
	return true
}

// canonicalizeCapabilitySet sorts and deduplicates a capability set in-place
// (returns a new slice). Capabilities are lowercased.
func canonicalizeCapabilitySet(caps []string) []string {
	out := make([]string, 0, len(caps))
	for _, c := range caps {
		lower := strings.ToLower(strings.TrimSpace(c))
		if lower == "" || slices.Contains(out, lower) {
			continue
		}
		out = append(out, lower)
	}
	sort.Strings(out)
	return out
}

// canonicalizeAllowedCapabilitySets canonicalizes each set in the allowlist.
func canonicalizeAllowedCapabilitySets(sets [][]string) [][]string {
	out := make([][]string, 0, len(sets))
	for _, set := range sets {
		canonical := canonicalizeCapabilitySet(set)
		out = append(out, canonical)
	}
	return out
}

// canonicalDeviceCgroupAllowlist canonicalizes and de-duplicates the configured
// allowed_device_cgroup_rules, dropping entries that do not parse.
func canonicalDeviceCgroupAllowlist(rules []string) []string {
	out := make([]string, 0, len(rules))
	for _, rule := range rules {
		canonical, ok := canonicalizeDeviceCgroupRule(rule)
		if !ok || slices.Contains(out, canonical) {
			continue
		}
		out = append(out, canonical)
	}
	return out
}

// deviceCgroupRuleAllowed reports whether the canonicalized request rule is
// permitted by at least one entry in the allowlist. Each allowlist entry is
// already in canonical form. Wildcards in the allowlist match any numeric
// value; wildcards in the request rule are only permitted when the matching
// allowlist entry also uses a wildcard at the same position.
func deviceCgroupRuleAllowed(canonical string, allowlist []string) bool {
	reqType, reqMajor, reqMinor, reqPerms, ok := splitDeviceCgroupRule(canonical)
	if !ok {
		return false
	}
	for _, allowEntry := range allowlist {
		alType, alMajor, alMinor, alPerms, alOK := splitDeviceCgroupRule(allowEntry)
		if !alOK {
			continue
		}
		if alType != reqType {
			continue
		}
		if alPerms != reqPerms {
			continue
		}
		// Major matching: allowlist wildcard accepts any request value (numeric
		// or wildcard). Request wildcard only allowed if allowlist is also wildcard.
		if !cgroupFieldMatches(alMajor, reqMajor) {
			continue
		}
		if !cgroupFieldMatches(alMinor, reqMinor) {
			continue
		}
		return true
	}
	return false
}

// cgroupFieldMatches reports whether a request field value is permitted by an
// allowlist field value. Allowlist "*" matches any request value. Request "*"
// is only accepted when the allowlist is also "*".
func cgroupFieldMatches(allowlistField, requestField string) bool {
	if allowlistField == "*" {
		return true // wildcard in allowlist matches anything
	}
	if requestField == "*" {
		return false // wildcard in request denied unless allowlist is also wildcard
	}
	return allowlistField == requestField
}

// canonicalizeDeviceCgroupRule parses and normalises a Docker cgroup device
// rule string. Docker's canonical form is "<type> <major>:<minor> <perms>"
// where type is one of 'a', 'b', or 'c'; major and minor are decimal numbers
// or '*'; and perms is a non-empty subset of 'r', 'w', 'm'. Canonicalization
// normalizes whitespace and sorts the permission characters so that "rwm",
// "mrw", etc. all produce the same canonical string.
func canonicalizeDeviceCgroupRule(raw string) (string, bool) {
	fields := strings.Fields(raw)
	if len(fields) != 3 {
		return "", false
	}
	devType := fields[0]
	if devType != "a" && devType != "b" && devType != "c" {
		return "", false
	}
	majorMinor := fields[1]
	major, minor, cut := strings.Cut(majorMinor, ":")
	if !cut {
		return "", false
	}
	if !isDeviceCgroupNumber(major) || !isDeviceCgroupNumber(minor) {
		return "", false
	}
	perms := fields[2]
	if !isValidDeviceCgroupPerms(perms) {
		return "", false
	}
	sortedPerms := sortDeviceCgroupPerms(perms)
	return fmt.Sprintf("%s %s:%s %s", devType, major, minor, sortedPerms), true
}

// splitDeviceCgroupRule splits a canonical cgroup rule into its components.
func splitDeviceCgroupRule(canonical string) (devType, major, minor, perms string, ok bool) {
	fields := strings.Fields(canonical)
	if len(fields) != 3 {
		return "", "", "", "", false
	}
	devType = fields[0]
	majorMinor := fields[1]
	var cut bool
	major, minor, cut = strings.Cut(majorMinor, ":")
	if !cut {
		return "", "", "", "", false
	}
	perms = fields[2]
	return devType, major, minor, perms, true
}

// isDeviceCgroupNumber reports whether s is a valid major/minor number: a
// sequence of decimal digits or the wildcard '*'.
func isDeviceCgroupNumber(s string) bool {
	if s == "*" {
		return true
	}
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// isValidDeviceCgroupPerms reports whether perms is a non-empty string
// consisting only of 'r', 'w', and 'm' characters.
func isValidDeviceCgroupPerms(perms string) bool {
	if perms == "" {
		return false
	}
	for _, c := range perms {
		if c != 'r' && c != 'w' && c != 'm' {
			return false
		}
	}
	return true
}

// sortDeviceCgroupPerms returns the permission characters in canonical order:
// r, w, m (deduplicated). This ensures "mrw" and "rwm" both produce "rwm".
func sortDeviceCgroupPerms(perms string) string {
	chars := []byte(perms)
	sort.Slice(chars, func(i, j int) bool {
		return cgroupPermOrder(chars[i]) < cgroupPermOrder(chars[j])
	})
	// deduplicate
	deduped := chars[:0]
	seen := make(map[byte]bool)
	for _, c := range chars {
		if !seen[c] {
			seen[c] = true
			deduped = append(deduped, c)
		}
	}
	return string(deduped)
}

func cgroupPermOrder(c byte) int {
	switch c {
	case 'r':
		return 0
	case 'w':
		return 1
	case 'm':
		return 2
	default:
		return 3
	}
}

// denyBindSpecReason runs bindSpecReason against one spec alone, for the
// tests that exercise it without a whole body.
func (p containerCreatePolicy) denyBindSpecReason(bind string) string {
	policy := fromCompatPolicy(&p)
	return bindSpecReason(&policy, bind)
}

// denyBindMountReason runs the bind gate over hostConfig's Binds and Mounts
// alone, for the tests that exercise it without a whole body.
func (p containerCreatePolicy) denyBindMountReason(hostConfig containerCreateHostConfig) string {
	return p.mountReason(hostConfig, []createDim{dimBindMounts})
}

// mountReason lowers hostConfig's mounts and runs dims over them.
func (p containerCreatePolicy) mountReason(hostConfig containerCreateHostConfig, dims []createDim) string {
	req := containerCreateRequest{HostConfig: hostConfig}
	it := acquireCreateIntent()
	defer releaseCreateIntent(it)
	lowerCompatMountAccess(&req, it)
	policy := fromCompatPolicy(&p)
	reason, _ := evaluate(it, &policy, dims)
	return reason
}

// denyImageMountReason denies any HostConfig.Mounts entry of Type "image"
// when image trust enforcement is active for this request. Docker API 1.48+
// added Type: "image" mounts, whose Source is an image reference mounted into
// the container's filesystem rather than a bind/volume path;
// extractAndValidateBindSource returns ok=false for any non-"bind" mount
// type, so an image-type mount is invisible to the bind-mount allowlist
// above. Under image_trust enforce mode that invisibility is a trust bypass:
// the create-body Image field is verified and pinned, but an image-type
// mount can smuggle in an arbitrary, entirely unverified image filesystem
// instead. Full verify+pin of mount image sources is out of scope for this
// patch; until then, enforce mode denies the request outright rather than
// silently admitting an unverified filesystem. warn mode and mode "off" are
// unaffected — this only gates the request when enforcement would otherwise
// apply. An active image allowlist also refuses image mounts, whose content
// is independent of the primary Image field checked at create time.
func (p containerCreatePolicy) denyImageMountReason(hostConfig containerCreateHostConfig) string {
	return p.mountReason(hostConfig, []createDim{dimImageSources})
}

// validMountSubpath reports whether subpath is safe to pass through to
// Docker as a Mount VolumeOptions/ImageOptions Subpath: empty (no subpath),
// or a relative path that, once cleaned, does not start with a ".." escape
// component and is not itself absolute.
func validMountSubpath(subpath string) bool {
	if subpath == "" {
		return true
	}
	if path.IsAbs(subpath) {
		return false
	}
	cleaned := path.Clean(subpath)
	return cleaned != ".." && !strings.HasPrefix(cleaned, "../")
}

// legacyTmpfsOptionsEnablePrivilege reports whether a comma-separated tmpfs
// option string ends with exec, dev, or suid enabled (last option wins). See
// tmpfsPosture for how a token is read, "suid=1" included.
func legacyTmpfsOptionsEnablePrivilege(options string) bool {
	return tmpfsPostureOfList(options).enablesPrivilege()
}

// logOptionNamesLogPath reports whether a Podman upstream reads the
// HostConfig.LogConfig.Config entry under key as the log path. Podman joins
// key and value with "=" and cuts the result at the first "=", so the name is
// the key up to its own first "=" when it has one: {"path=/var/log/x": "y"}
// is the argument "path=/var/log/x=y", which sets the path to "/var/log/x=y".
// Podman lowers the name and doesn't trim it. This trims it too, which
// refuses nothing a client has a use for.
func logOptionNamesLogPath(key string) bool {
	name, _, _ := strings.Cut(key, "=")
	return strings.ToLower(strings.TrimSpace(name)) == "path"
}

// denyNetworkingConfigReason applies the same endpoint-config policy
// network.inspectConnect enforces on POST /networks/*/connect to every entry
// of NetworkingConfig.EndpointsConfig carried on POST /containers/create.
// Docker attaches each entry here identically to a connect call, so without
// this check the connect-time gate was a bypassable illusion: the same
// static-IP/MAC/Links/DriverOpts configuration reached the daemon unchecked
// by putting it on the primary (or any) network at create time instead of a
// follow-up connect. Map keys (network names) are iterated in sorted order
// so a request with multiple networks produces a deterministic denial
// message regardless of Go's randomized map iteration order. The inspector
// runs the same gate through evaluate. This runs it over a NetworkingConfig
// alone, for the tests that exercise it without a whole body.
func (p containerCreatePolicy) denyNetworkingConfigReason(networkingConfig containerCreateNetworkingConfig) string {
	req := containerCreateRequest{NetworkingConfig: networkingConfig}
	it := acquireCreateIntent()
	defer releaseCreateIntent(it)
	lowerCompatEndpoints(&req, it)
	policy := fromCompatPolicy(&p)
	reason, _ := evaluate(it, &policy, []createDim{dimEndpointConfig})
	return reason
}

// capabilityAddDenyReason enforces a CapAdd-style allowlist against the
// requested capabilities, shared by the container-create and service
// inspectors. subject prefixes the deny reason; "" means allowed.
func capabilityAddDenyReason(requested []string, allowAll bool, allowed []string, subject string) string {
	if allowAll {
		return ""
	}
	for _, raw := range requested {
		capability := normalizeCapability(raw)
		if capability == "" {
			continue
		}
		if !slices.Contains(allowed, capability) {
			return fmt.Sprintf("%s denied: capability %q is not in the allowed list", subject, capability)
		}
	}
	return ""
}

// resourceLimitDenyReason is the shared resource-limit predicate for both
// /containers/create (via the thin wrapper above) and the post-ownership
// ResourceLimitGuard's container-update and effective-state checks
// (resource_limit_guard.go). Extracted so the update path can never drift
// from create's semantics — the CpuQuota-alone-counts-as-hard-cap reasoning,
// the "PidsLimit must be a positive pointer" rule, etc. all live in exactly
// one place. subject prefixes the deny reason ("container create", "container
// update", ...); violation is a stable machine-readable class
// ("memory"|"cpu"|"hard_cpu"|"pids"|"") for audit logging — never the actual
// values, which are not safe to log.
func resourceLimitDenyReason(hostConfig containerCreateHostConfig, requireMemory, requireMemorySwap, requireCPU, requireCPUHard, requirePids bool, subject string) (reason, violation string) {
	if requireMemory && hostConfig.Memory <= 0 {
		return fmt.Sprintf("%s denied: a memory limit is required (set HostConfig.Memory)", subject), "memory"
	}
	// MemorySwap is memory plus swap. -1 is unlimited swap, which makes the
	// memory bound meaningless. 0 means the daemon default of 2x Memory, and a
	// positive value below Memory is rejected by the daemon, so only -1 is
	// denied by this required-limit check. The ceiling policy checks the effective total.
	if requireMemory && requireMemorySwap && hostConfig.MemorySwap < 0 {
		return fmt.Sprintf("%s denied: unlimited swap is not allowed when a memory limit is required (set HostConfig.MemorySwap to 0 or a positive value, not -1)", subject), "memory_swap"
	}
	if requireCPU && !hasCPULimit(hostConfig) {
		return fmt.Sprintf("%s denied: a CPU limit is required (set HostConfig.NanoCpus, CpuQuota, CpuPeriod, or CpuShares)", subject), "cpu"
	}
	if requireCPUHard && !hasHardCPULimit(hostConfig) {
		return fmt.Sprintf("%s denied: a hard CPU cap is required (set HostConfig.NanoCpus or CpuQuota; CpuShares is a relative priority weight, not a cap, and does not satisfy this check)", subject), "hard_cpu"
	}
	if requirePids {
		if hostConfig.PidsLimit == nil || *hostConfig.PidsLimit <= 0 {
			return fmt.Sprintf("%s denied: a PIDs limit is required (set HostConfig.PidsLimit to a positive value)", subject), "pids"
		}
	}
	return "", ""
}

// isInlineSeccompProfile reports whether a seccomp= SecurityOpt value is
// profile content rather than a name or path: a JSON object or array, or the
// JSON null.
func isInlineSeccompProfile(value string) bool {
	value = strings.TrimSpace(value)
	return strings.HasPrefix(value, "{") || strings.HasPrefix(value, "[") || value == "null"
}

// denyWritableCgroupsReason refuses the writable-cgroups SecurityOpt (moby 28+),
// which removes the read-only flag from a non-privileged container's cgroup
// mount. dockerd accepts the bare word as true and parses a value with
// strconv.ParseBool, so every enabling spelling is refused, whatever later
// entries say. An explicit false passes. A value ParseBool can't read is
// refused too, since the daemon's reading of it is not ours to guess.
func denyWritableCgroupsReason(raw string) string {
	key, value, hasValue := splitSecurityOptKV(strings.TrimSpace(raw))
	if !strings.EqualFold(strings.TrimSpace(key), "writable-cgroups") {
		return ""
	}
	if hasValue {
		if enabled, err := strconv.ParseBool(strings.TrimSpace(value)); err == nil && !enabled {
			return ""
		}
	}
	return "container create denied: writable-cgroups security option is not allowed"
}

func bindPathAllowed(source string, allowedPaths []string) bool {
	for _, allowed := range allowedPaths {
		if allowed == "/" || source == allowed || strings.HasPrefix(source, allowed+"/") {
			return true
		}
	}
	return false
}

func extractHostBindSource(bind string) (string, bool) {
	source, _, hasTarget := strings.Cut(bind, ":")
	return source, hasTarget && strings.HasPrefix(source, "/")
}

func normalizeContainerCreateDevicePath(value string) (string, bool) {
	if value == "" || !strings.HasPrefix(value, "/") {
		return "", false
	}
	return path.Clean(value), true
}

// hasNoNewPrivileges returns true when SecurityOpt turns on Docker's
// no-new-privileges flag and nothing in the list turns it back off. Docker
// accepts both "no-new-privileges" (treated as true) and
// "no-new-privileges:true", and applies the entries in order, so a later
// "no-new-privileges:false" overrides an earlier affirmative one. Every
// no-new-privileges entry therefore has to be affirmative: an entry that is
// false, malformed or otherwise not exactly true makes the effective value
// unverifiable, and the request is treated as not requiring the flag.
func hasNoNewPrivileges(securityOpt []string) bool {
	affirmative := false
	for _, raw := range securityOpt {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		key, value, hasValue := splitSecurityOptKV(entry)
		if !strings.EqualFold(strings.TrimSpace(key), "no-new-privileges") {
			continue
		}
		if hasValue && !strings.EqualFold(strings.TrimSpace(value), "true") {
			return false
		}
		affirmative = true
	}
	return affirmative
}

// isNonRootUser returns true when the Config.User value clearly references a
// non-root identity. Empty values default to the image's user, which Sockguard
// treats as root for safety. Numeric "0" / "0:N" or the literal name "root"
// are also rejected.
func isNonRootUser(user string) bool {
	trimmed := strings.TrimSpace(user)
	if trimmed == "" {
		return false
	}
	userPart, _, _ := strings.Cut(trimmed, ":")
	userPart = strings.TrimSpace(userPart)
	if userPart == "" {
		return false
	}
	if strings.EqualFold(userPart, "root") {
		return false
	}
	if isNumericRootUID(userPart) {
		return false
	}
	return true
}

// IsNumericUserSpec reports whether user is a plain numeric uid or uid:gid,
// each part ASCII digits that fit an unsigned 32-bit id. It is stricter than
// the root check on purpose and does not trim: a padded " 1000", a signed
// "+1000", a name, an empty part, or a third ":" field is something the engine
// may resolve through the image's passwd or group file instead, so none of
// them count as numeric.
func IsNumericUserSpec(user string) bool {
	uid, gid, hasGID := strings.Cut(user, ":")
	if !isNumericID(uid) {
		return false
	}
	return !hasGID || isNumericID(gid)
}

func isNumericID(id string) bool {
	if id == "" || id[0] < '0' || id[0] > '9' {
		return false
	}
	_, err := strconv.ParseUint(id, 10, 32)
	return err == nil
}

// isNumericRootUID reports whether userPart is a number the non-root gates have
// to refuse: UID 0, or a value outside the signed 32-bit range. It parses signed
// decimal on purpose: dockerd and Podman resolve Config.User and exec User
// through moby/sys/user, whose parseNumeric is strconv.Atoi. That accepts a sign
// prefix and zero padding, so "+0", "-0", "00", and "+00" all run as root.
// ParseUint rejects the sign and let "+0" past require_non_root_user and
// allow_root_user:false.
//
// The parse is 64-bit, not Atoi: a 32-bit Sockguard can sit in front of a 64-bit
// daemon, and its Atoi would read a large UID as an ordinary non-root name. Both
// builds refuse a UID above 2^31-1. So do engines on moby/sys/user 0.4.1 and
// later. Those on 0.4.0 accept one when the image's passwd lists it, and
// 4294967296 then runs as UID 0.
//
// Anything else that isn't a number is a name to the engines and goes through
// the image's passwd lookup. Sockguard doesn't read that file, so a name other
// than "root" is accepted as non-root even though the image could map it to UID
// 0.
func isNumericRootUID(userPart string) bool {
	n, err := strconv.ParseInt(userPart, 10, 64)
	if errors.Is(err, strconv.ErrRange) {
		return true
	}
	return err == nil && (n == 0 || n < math.MinInt32 || n > math.MaxInt32)
}

// capDropContainsAll returns true when CapDrop includes the literal "ALL"
// token (case-insensitive). Docker treats "ALL" specially to drop every
// default capability.
func capDropContainsAll(capDrop []string) bool {
	for _, raw := range capDrop {
		if strings.EqualFold(strings.TrimSpace(raw), "ALL") {
			return true
		}
	}
	return false
}

// hasCPULimit returns true when at least one of Docker's CPU-budget knobs is
// set. NanoCpus, CpuQuota, and CpuPeriod each individually carve out a CFS
// budget; CpuShares only sets relative weight, but operators sometimes use
// it for the same purpose, so we accept it as evidence of intent.
func hasCPULimit(h containerCreateHostConfig) bool {
	return h.NanoCpus > 0 || h.CpuQuota > 0 || h.CpuPeriod > 0 || h.CpuShares > 0
}

// hasHardCPULimit returns true only when a genuine CPU-time cap is set:
// NanoCpus or CpuQuota. Unlike hasCPULimit, a lone CpuPeriod does not count
// (it is only the denominator for CpuQuota and enforces nothing without it),
// and CpuShares does not count (it sets relative scheduling priority under
// contention, not an absolute ceiling — a CpuShares-only container can still
// consume 100% of every CPU it can reach on an idle host).
//
// CpuQuota is accepted without a paired CpuPeriod: per Docker's own docs
// (docs.docker.com/engine/containers/resource_constraints — "--cpu-period
// ... Defaults to 100000 microseconds (100 milliseconds)"), the CFS period
// defaults to 100000us (the same value the kernel's CFS bandwidth
// controller already applies to a cgroup) whenever CpuPeriod is left at its
// zero value, so CpuQuota alone still yields a real, computable CPU-time
// ceiling (CpuQuota / 100000).
func hasHardCPULimit(h containerCreateHostConfig) bool {
	return h.NanoCpus > 0 || h.CpuQuota > 0
}

// parseSecurityOpt extracts the (key, value) tuple from a Docker SecurityOpt
// entry like "seccomp=unconfined" or "apparmor=docker-default". Returns ok=false
// for entries that don't follow the key=value shape (e.g. "no-new-privileges"),
// which the caller handles separately.
func parseSecurityOpt(raw string) (kind, value string, ok bool) {
	entry := strings.TrimSpace(raw)
	if entry == "" {
		return "", "", false
	}
	key, val, hasValue := splitSecurityOptKV(entry)
	if !hasValue {
		return "", "", false
	}
	return strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(val), true
}

// splitSecurityOptKV splits a SecurityOpt token on the first '=' or ':'
// character. Docker accepts both separators in practice.
func splitSecurityOptKV(entry string) (key, value string, hasValue bool) {
	if idx := strings.IndexAny(entry, "=:"); idx >= 0 {
		return entry[:idx], entry[idx+1:], true
	}
	return entry, "", false
}

// normalizeCapability canonicalizes a Linux capability name into the form
// HostConfig.CapAdd/CapDrop uses on the wire. Docker accepts both "NET_ADMIN"
// and "CAP_NET_ADMIN" and treats them identically; sockguard strips the
// "CAP_" prefix so a single allowlist entry covers both. Plugin manifest
// capabilities follow a different namespace — see normalizePluginCapability.
func normalizeCapability(value string) string {
	trimmed := strings.ToUpper(strings.TrimSpace(value))
	return strings.TrimPrefix(trimmed, "CAP_")
}

func normalizeCapabilityList(values []string) []string {
	allowed := make([]string, 0, len(values))
	for _, value := range values {
		normalized := normalizeCapability(value)
		if normalized == "" || slices.Contains(allowed, normalized) {
			continue
		}
		allowed = append(allowed, normalized)
	}
	return allowed
}

func normalizeStringList(values []string) []string {
	allowed := make([]string, 0, len(values))
	for _, value := range values {
		normalized := strings.TrimSpace(value)
		if normalized == "" || slices.Contains(allowed, normalized) {
			continue
		}
		allowed = append(allowed, normalized)
	}
	return allowed
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
