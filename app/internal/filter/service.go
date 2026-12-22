package filter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/imagefetch"
	"github.com/codeswhat/sockguard/v3/app/internal/imagetrust"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

const maxServiceBodyBytes = 1 << 20 // 1 MiB

// ServiceOptions configures request-body inspection for service create/update.
type ServiceOptions struct {
	// AllowedImages is an opt-in exact image reference allowlist.
	AllowedImages     []string
	AllowHostNetwork  bool
	AllowedBindMounts []string
	// AllowTmpfsPrivilegedOptions permits ContainerSpec tmpfs mounts whose
	// TmpfsOptions.Options turn on exec, dev or suid. It is not a key of its
	// own: ToFilterOptions cross-wires container_create's, since a service
	// mount carries the same flags. Default false.
	AllowTmpfsPrivilegedOptions bool
	// AllowedVolumeDrivers limits Mounts[].VolumeOptions.DriverConfig.Name, as
	// it does on container create. Cross-wired from container_create's
	// allowed_volume_drivers by ToFilterOptions. Empty means no check.
	AllowedVolumeDrivers []string
	AllowAllRegistries   bool
	AllowOfficial        bool
	AllowedRegistries    []string
	// AllowAllCapabilities / AllowedCapabilities mirror the container-create
	// CapabilityAdd allowlist for swarm task containers (ContainerSpec).
	AllowAllCapabilities bool
	AllowedCapabilities  []string
	// AllowSysctls permits ContainerSpec.Sysctls; default false denies any.
	AllowSysctls bool
	// RequireNonRootUser / RequireNoNewPrivileges / RequireReadonlyRootfs /
	// RequireDropAllCapabilities mirror the container-create hardening rails for
	// swarm task containers, enforced against ContainerSpec.User,
	// ContainerSpec.Privileges.NoNewPrivileges, ContainerSpec.ReadOnly, and
	// ContainerSpec.CapabilityDrop respectively.
	RequireNonRootUser bool
	// RequireNumericUser, under RequireNonRootUser, accepts only a numeric
	// uid[:gid] User and denies a name: the engine resolves a name through the
	// image's passwd file, which Sockguard can't read, so a non-root-looking
	// name may still be UID 0. Default false keeps names accepted.
	RequireNumericUser         bool
	RequireNoNewPrivileges     bool
	RequireReadonlyRootfs      bool
	RequireDropAllCapabilities bool
	// DenyUnconfinedSeccomp denies service create/update when
	// ContainerSpec.Privileges.Seccomp.Mode == "unconfined". Default false.
	// Note: does not automatically deny Mode=="custom" — see DenyCustomSeccompProfiles.
	DenyUnconfinedSeccomp bool
	// DenyCustomSeccompProfiles denies service create/update when
	// ContainerSpec.Privileges.Seccomp.Mode == "custom". Operators who use
	// carefully vetted custom seccomp profiles must leave this false.
	// When both DenyUnconfinedSeccomp and DenyCustomSeccompProfiles are true,
	// only Mode=="default" (or an absent Seccomp block) is permitted.
	DenyCustomSeccompProfiles bool
	// DenyUnconfinedAppArmor denies service create/update when
	// ContainerSpec.Privileges.AppArmor.Mode == "disabled". Swarm has no
	// "unconfined" AppArmor mode; "disabled" is the equivalent. Default false.
	DenyUnconfinedAppArmor bool
	// DenySelinuxDisable denies service create/update when
	// ContainerSpec.Privileges.SELinuxContext.Disable is true — the swarm
	// equivalent of the container-create SecurityOpt label=disable that turns off
	// SELinux confinement. Default false (opt-in).
	DenySelinuxDisable bool
	// DenySelinuxLabelOverride denies service create/update that customizes the
	// SELinux context via any of ContainerSpec.Privileges.SELinuxContext.{User,
	// Role,Type,Level} — the swarm equivalent of the container-create SecurityOpt
	// label=user:/role:/type:/level: override. Default false. Independent of
	// DenySelinuxDisable.
	DenySelinuxLabelOverride bool
	// ImageTrust applies cosign verification to ContainerSpec.Image, matching
	// the container-create path so swarm services cannot escape image trust.
	ImageTrust ImageTrustOptions

	// RequireCPULimit/RequireCPULimitHard are enforced by ResourceLimitGuard
	// (resource_limit_guard.go), not by servicePolicy.inspect below — service
	// create, ordinary update, and rollback all need the guard's post-ownership
	// placement (rollback validation requires a daemon lookup). Carried on this
	// struct only so config.ServiceRequestBodyConfig.ToFilterOptions has a
	// single destination field per config leaf; servicePolicy itself never
	// reads them.
	RequireCPULimit     bool
	RequireCPULimitHard bool

	// ResourceLimitGuard uses these per-task ceilings for the submitted spec
	// and any stored spec a rollback would reactivate. Zero disables a ceiling.
	MaxMemoryBytes    int64
	MaxPids           int64
	MaxNanoCPUs       int64
	MaxLogBufferBytes int64

	// NetworkExposure holds the opt-in published-port and network gates. They
	// run in the resource-limit guard, which can ask the daemon what a network
	// reference resolves to. Zero value: unrestricted.
	NetworkExposure NetworkExposureOptions

	// AllowedLogDrivers allowlists TaskTemplate.LogDriver.Name, and
	// AllowedLogEndpointOptions lists the destination options
	// (logEndpointOptionKeys) it may carry. Default empty: off. An empty
	// LogDriver selects the swarm default and is always allowed. See
	// logDriverPolicy.
	AllowedLogDrivers         []string
	AllowedLogEndpointOptions []string

	// AllowedBindPropagation and DaemonRootDir are container create's, applied
	// to ContainerSpec.Mounts. dockerd on the node that runs the task picks the
	// propagation of a bind that names none; the root it is judged against is
	// the one the daemon behind sockguard reports.
	AllowedBindPropagation []string
	DaemonRootDir          DaemonRootDirFunc
}

type servicePolicy struct {
	allowedImages               createImageAllowlist
	allowHostNetwork            bool
	allowedBindMounts           []string
	allowTmpfsPrivilegedOptions bool
	allowedVolumeDrivers        map[string]struct{}
	imagePolicy                 imagePullPolicy
	allowAllCapabilities        bool
	allowedCapabilities         []string
	allowSysctls                bool
	requireNonRootUser          bool
	requireNumericUser          bool
	requireNoNewPrivileges      bool
	requireReadonlyRootfs       bool
	requireDropAllCapabilities  bool
	denyUnconfinedSeccomp       bool
	denyCustomSeccompProfiles   bool
	denyUnconfinedAppArmor      bool
	denySelinuxDisable          bool
	denySelinuxLabelOverride    bool
	imageTrust                  imageTrustFields
	logDrivers                  logDriverPolicy
	bindPropagation             bindPropagationPolicy
}

type serviceRequest struct {
	UpdateConfig *struct {
		FailureAction string `json:"FailureAction"`
	} `json:"UpdateConfig"`
	TaskTemplate struct {
		ContainerSpec serviceContainerSpec `json:"ContainerSpec"`
		// Networks is the modern location for swarm network attachments
		// (moby TaskSpec.Networks), the CLI/API-preferred replacement for the
		// deprecated top-level ServiceSpec.Networks below. Both must be
		// checked for a "host" Target or the host-network deny can be
		// bypassed by using this field instead of the deprecated one.
		Networks []serviceNetwork `json:"Networks"`
		// LogDriver is the task's log driver (moby TaskSpec.LogDriver).
		LogDriver *serviceLogDriver `json:"LogDriver"`
	} `json:"TaskTemplate"`
	// Networks is the deprecated top-level ServiceSpec.Networks location.
	Networks []serviceNetwork `json:"Networks"`
}

// serviceContainerSpec mirrors the subset of Docker's swarm ContainerSpec that
// Sockguard inspects. Identity/privilege fields (User, ReadOnly, Privileges,
// CapabilityDrop) carry the swarm equivalents of the container-create hardening
// rails so service create/update cannot bypass them.
type serviceContainerSpec struct {
	Image          string                      `json:"Image"`
	User           string                      `json:"User"`
	Mounts         []serviceMount              `json:"Mounts"`
	CapabilityAdd  []string                    `json:"CapabilityAdd"`
	CapabilityDrop []string                    `json:"CapabilityDrop"`
	Sysctls        map[string]string           `json:"Sysctls"`
	ReadOnly       bool                        `json:"ReadOnly"`
	Privileges     *serviceContainerPrivileges `json:"Privileges"`
}

// serviceContainerPrivileges captures the swarm ContainerSpec.Privileges fields
// Sockguard enforces. NoNewPrivileges is a direct ContainerSpec.Privileges boolean rather than a
// SecurityOpt string; a nil Privileges block means the flag is unset (denied).
type serviceContainerPrivileges struct {
	NoNewPrivileges bool                   `json:"NoNewPrivileges"`
	Seccomp         *serviceSeccompOpts    `json:"Seccomp"`
	AppArmor        *serviceAppArmorOpts   `json:"AppArmor"`
	SELinuxContext  *serviceSELinuxContext `json:"SELinuxContext"`
}

// serviceSELinuxContext mirrors swarm ContainerSpec.Privileges.SELinuxContext.
// Disable turns off SELinux confinement (equivalent to the container-create
// SecurityOpt label=disable); User/Role/Type/Level customize the SELinux context
// (equivalent to label=user:/role:/type:/level:). A nil block means no explicit
// SELinux context was set and is always allowed.
type serviceSELinuxContext struct {
	Disable bool   `json:"Disable"`
	User    string `json:"User"`
	Role    string `json:"Role"`
	Type    string `json:"Type"`
	Level   string `json:"Level"`
}

// serviceSeccompOpts mirrors the subset of swarm SeccompOpts that Sockguard inspects.
// Profile []byte is intentionally omitted — the proxy cannot safely decode or
// evaluate the binary blob, and the presence of Mode=="custom" is sufficient to
// enforce deny_custom_seccomp_profiles without parsing the profile content.
// Exception: a non-nil Seccomp with empty Mode and non-empty Profile is treated
// as implicit "custom" (fail-closed) when deny_custom_seccomp_profiles is true.
type serviceSeccompOpts struct {
	Mode    string          `json:"Mode"`
	Profile json.RawMessage `json:"Profile,omitempty"`
}

// serviceAppArmorOpts mirrors the subset of swarm AppArmorOpts that Sockguard inspects.
type serviceAppArmorOpts struct {
	Mode string `json:"Mode"`
}

type serviceMount struct {
	Type   string `json:"Type"`
	Source string `json:"Source"`
	// BindOptions.Propagation is the bind's mount propagation, checked by
	// allowed_bind_propagation.
	BindOptions *containerCreateMountBindOptions `json:"BindOptions"`
	// VolumeOptions.DriverConfig creates the named volume with a driver and a
	// driver options map when it does not already exist. With the built-in
	// local driver those options are forwarded to mount(2), so a volume-type
	// mount carrying {"type":"none","o":"bind","device":"/host/path"} is a
	// bind mount of an arbitrary host path — see denyLocalVolumeBindDeviceReason,
	// which checks the device against the same allowlist a Type: "bind" mount
	// is checked against.
	VolumeOptions *serviceMountVolumeOptions `json:"VolumeOptions"`
	// TmpfsOptions.Options are the mount flags of a tmpfs mount, in the same
	// 1-or-2-element entry shape as container create's, and answer to the
	// same allow_tmpfs_privileged_options gate.
	TmpfsOptions *serviceMountTmpfsOptions `json:"TmpfsOptions"`
}

// serviceMountTmpfsOptions mirrors the swarm ContainerSpec Mount.TmpfsOptions
// object, narrowed to the field the policy inspects.
type serviceMountTmpfsOptions struct {
	Options [][]string `json:"Options"`
}

// serviceMountVolumeOptions mirrors the swarm ContainerSpec Mount.VolumeOptions
// object, narrowed to the field the policy inspects.
type serviceMountVolumeOptions struct {
	DriverConfig *serviceMountVolumeDriverConfig `json:"DriverConfig"`
}

// serviceMountVolumeDriverConfig mirrors the swarm ContainerSpec
// Mount.VolumeOptions.DriverConfig object. An empty Name selects the daemon's
// default driver, which is the local one.
type serviceMountVolumeDriverConfig struct {
	Name    string            `json:"Name"`
	Options map[string]string `json:"Options"`
}

// serviceLogDriver mirrors swarm TaskSpec.LogDriver (moby swarm.Driver).
type serviceLogDriver struct {
	Name    string            `json:"Name"`
	Options map[string]string `json:"Options"`
}

type serviceNetwork struct {
	Target string `json:"Target"`
}

func newServicePolicy(opts ServiceOptions) servicePolicy {
	allowed := compileHostMountGrants(opts.AllowedBindMounts)

	trustOpts := opts.ImageTrust
	trustOpts.AllowAllRegistries = opts.AllowAllRegistries
	trustOpts.AllowOfficial = opts.AllowOfficial
	trustOpts.AllowedRegistries = opts.AllowedRegistries

	return servicePolicy{
		allowedImages:               newCreateImageAllowlist(opts.AllowedImages),
		allowHostNetwork:            opts.AllowHostNetwork,
		allowedBindMounts:           allowed,
		allowTmpfsPrivilegedOptions: opts.AllowTmpfsPrivilegedOptions,
		allowedVolumeDrivers:        volumeDriverAllowlist(opts.AllowedVolumeDrivers),
		imagePolicy: newImagePullPolicy(ImagePullOptions{
			AllowAllRegistries: opts.AllowAllRegistries,
			AllowOfficial:      opts.AllowOfficial,
			AllowedRegistries:  opts.AllowedRegistries,
		}),
		allowAllCapabilities:       opts.AllowAllCapabilities,
		allowedCapabilities:        normalizeCapabilityList(opts.AllowedCapabilities),
		allowSysctls:               opts.AllowSysctls,
		requireNonRootUser:         opts.RequireNonRootUser,
		requireNumericUser:         opts.RequireNumericUser,
		requireNoNewPrivileges:     opts.RequireNoNewPrivileges,
		requireReadonlyRootfs:      opts.RequireReadonlyRootfs,
		requireDropAllCapabilities: opts.RequireDropAllCapabilities,
		denyUnconfinedSeccomp:      opts.DenyUnconfinedSeccomp,
		denyCustomSeccompProfiles:  opts.DenyCustomSeccompProfiles,
		denyUnconfinedAppArmor:     opts.DenyUnconfinedAppArmor,
		denySelinuxDisable:         opts.DenySelinuxDisable,
		denySelinuxLabelOverride:   opts.DenySelinuxLabelOverride,
		imageTrust:                 buildImageTrustFields(trustOpts, opts.AllowedImages),
		logDrivers:                 newLogDriverPolicy(opts.AllowedLogDrivers, opts.AllowedLogEndpointOptions),
		bindPropagation:            newBindPropagationPolicy(opts.AllowedBindPropagation, opts.DaemonRootDir),
	}
}

// serviceMountIsBind reports whether SwarmKit treats a mount of this Type as a
// bind. The daemon maps the Type string through an upper-cased enum lookup in
// which BIND is the zero value, so an empty or unrecognized Type is a bind.
func serviceMountIsBind(mountType string) bool {
	switch strings.ToLower(strings.TrimSpace(mountType)) {
	case "volume", "tmpfs", "image", "cluster", "npipe":
		return false
	default:
		return true
	}
}

// serviceTemplateMarker opens a Go template action. SwarmKit expands those in
// mount fields when it schedules a task, after sockguard has judged the
// request, so a templated bind source or local-driver option can name a host
// path the allowlist never saw. {{.Task.Slot}}-style expansions are harmless in
// a volume NAME (the daemon validates the expanded name) and stay allowed
// there; anything that reaches a host path is refused.
const serviceTemplateMarker = "{{"

// denyServiceMountTemplateReason denies a template action in a bind Source or
// in any key or value of VolumeOptions.DriverConfig.Options. The local driver
// forwards those options to mount(2), so {"o":"{{\"bind\"}}"} or a source
// of /srv/data/{{".."}}/{{".."}} reaches the host root after expansion.
func denyServiceMountTemplateReason(mount serviceMount) string {
	if serviceMountIsBind(mount.Type) && strings.Contains(mount.Source, serviceTemplateMarker) {
		return "service denied: template expressions are not allowed in a bind mount source"
	}
	if mount.VolumeOptions == nil || mount.VolumeOptions.DriverConfig == nil {
		return ""
	}
	for key, value := range mount.VolumeOptions.DriverConfig.Options {
		if strings.Contains(key, serviceTemplateMarker) || strings.Contains(value, serviceTemplateMarker) {
			return "service denied: template expressions are not allowed in volume driver options"
		}
	}
	return ""
}

// denyImageMountReason denies any ContainerSpec.Mounts entry of Type "image"
// when image trust enforcement is active for this request — the swarm
// equivalent of containerCreatePolicy.denyImageMountReason. Docker API 1.48+
// added Type: "image" mounts, whose Source is an image reference mounted into
// the task container's filesystem rather than a bind/volume path; the
// bind-mount loop above only inspects Type == "bind" entries, so an
// image-type mount is invisible to it. Under image_trust enforce mode that
// invisibility is a trust bypass: ContainerSpec.Image is verified and
// pinned, but an image-type mount can smuggle in an arbitrary, entirely
// unverified image filesystem instead. Image allowlists likewise refuse these
// mounts rather than treating the primary ContainerSpec.Image as sufficient.
func (p servicePolicy) denyImageMountReason(mounts []serviceMount) string {
	if len(p.allowedImages) > 0 {
		for _, mount := range mounts {
			if strings.EqualFold(mount.Type, "image") {
				return "service denied: image mounts are not supported with allowed_images"
			}
		}
	}
	if p.imageTrust.cfg.Mode != imagetrust.ModeEnforce {
		return ""
	}
	for _, mount := range mounts {
		if strings.EqualFold(mount.Type, "image") {
			return fmt.Sprintf("service denied: image mount source %q is not covered by image trust verification", mount.Source)
		}
	}
	return ""
}

// denyHardeningReason enforces the swarm equivalents of the container-create
// boolean rails against ContainerSpec. It reuses the same isNonRootUser and
// capDropContainsAll helpers so service and container policy stay in lockstep.
// NoNewPrivileges is a direct ContainerSpec.Privileges boolean rather than a
// SecurityOpt string; a nil Privileges block means the flag is unset (denied).
func (p servicePolicy) denyHardeningReason(spec serviceContainerSpec) string {
	if p.requireNoNewPrivileges && (spec.Privileges == nil || !spec.Privileges.NoNewPrivileges) {
		return "service denied: no-new-privileges is required (set ContainerSpec.Privileges.NoNewPrivileges to true)"
	}
	if p.requireNonRootUser && !isNonRootUser(spec.User) {
		return "service denied: non-root user is required (set ContainerSpec.User to a non-zero UID or non-root username)"
	}
	if p.requireNonRootUser && p.requireNumericUser && !IsNumericUserSpec(spec.User) {
		return "service denied: ContainerSpec.User must be a numeric uid[:gid] when require_numeric_user is set"
	}
	if p.requireReadonlyRootfs && !spec.ReadOnly {
		return "service denied: read-only root filesystem is required (set ContainerSpec.ReadOnly to true)"
	}
	if p.requireDropAllCapabilities && !capDropContainsAll(spec.CapabilityDrop) {
		return "service denied: ContainerSpec.CapabilityDrop must include \"ALL\""
	}
	if denyReason := p.denySeccompModeReason(spec.Privileges); denyReason != "" {
		return denyReason
	}
	if denyReason := p.denyAppArmorModeReason(spec.Privileges); denyReason != "" {
		return denyReason
	}
	if denyReason := p.denySelinuxContextReason(spec.Privileges); denyReason != "" {
		return denyReason
	}
	return ""
}

// denySelinuxContextReason enforces deny_selinux_disable and
// deny_selinux_label_override against ContainerSpec.Privileges.SELinuxContext,
// the swarm equivalents of the container-create SecurityOpt label=disable and
// label=user:/role:/type:/level: overrides. A nil Privileges or SELinuxContext
// block means no explicit context was set and is always allowed.
func (p servicePolicy) denySelinuxContextReason(priv *serviceContainerPrivileges) string {
	if priv == nil || priv.SELinuxContext == nil {
		return ""
	}
	sel := priv.SELinuxContext
	if p.denySelinuxDisable && sel.Disable {
		return "service denied: SELinux disable is not allowed (ContainerSpec.Privileges.SELinuxContext.Disable)"
	}
	if p.denySelinuxLabelOverride &&
		(strings.TrimSpace(sel.User) != "" || strings.TrimSpace(sel.Role) != "" ||
			strings.TrimSpace(sel.Type) != "" || strings.TrimSpace(sel.Level) != "") {
		return "service denied: SELinux context override is not allowed (ContainerSpec.Privileges.SELinuxContext.User/Role/Type/Level)"
	}
	return ""
}

// denySeccompModeReason enforces deny_unconfined_seccomp and
// deny_custom_seccomp_profiles against ContainerSpec.Privileges.Seccomp.Mode.
// A nil Seccomp block means no explicit mode was set (Docker uses its default)
// and is always allowed. Mode comparison is case-insensitive; moby emits
// lowercase constants but third-party clients may vary.
// Fail-closed: a non-nil Seccomp with empty Mode but non-empty Profile is
// treated as implicit "custom" when deny_custom_seccomp_profiles is true,
// because the proxy cannot determine confinement intent from a bare blob.
func (p servicePolicy) denySeccompModeReason(priv *serviceContainerPrivileges) string {
	if priv == nil || priv.Seccomp == nil {
		return ""
	}
	mode := strings.TrimSpace(priv.Seccomp.Mode)
	if p.denyUnconfinedSeccomp && strings.EqualFold(mode, "unconfined") {
		return "service denied: unconfined seccomp mode is not allowed (ContainerSpec.Privileges.Seccomp.Mode)"
	}
	if p.denyCustomSeccompProfiles {
		if strings.EqualFold(mode, "custom") {
			return "service denied: custom seccomp profiles are not allowed (ContainerSpec.Privileges.Seccomp.Mode)"
		}
		// A non-nil Seccomp with empty Mode and a non-empty Profile blob is an
		// unvettable custom profile; treat as implicit "custom" (fail-closed).
		// JSON "Profile": null decodes to the 4-byte literal RawMessage("null")
		// rather than nil, so guard against it explicitly to avoid a false deny.
		if mode == "" && hasSeccompProfileBlob(priv.Seccomp.Profile) {
			return "service denied: custom seccomp profiles are not allowed (ContainerSpec.Privileges.Seccomp.Mode)"
		}
	}
	return ""
}

// hasSeccompProfileBlob reports whether a raw Seccomp.Profile carries an actual
// inline profile. JSON null decodes to RawMessage("null") (len 4, non-nil), so a
// bare length check would misread "Profile": null as a custom profile.
func hasSeccompProfileBlob(profile json.RawMessage) bool {
	trimmed := bytes.TrimSpace(profile)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

// denyAppArmorModeReason enforces deny_unconfined_apparmor against
// ContainerSpec.Privileges.AppArmor.Mode. Swarm uses "disabled" where
// container-create uses "unconfined"; both mean "no AppArmor confinement".
// A nil AppArmor block means no explicit mode was set and is always allowed.
func (p servicePolicy) denyAppArmorModeReason(priv *serviceContainerPrivileges) string {
	if priv == nil || priv.AppArmor == nil {
		return ""
	}
	mode := strings.TrimSpace(priv.AppArmor.Mode)
	if p.denyUnconfinedAppArmor && strings.EqualFold(mode, "disabled") {
		return "service denied: disabled apparmor mode is not allowed (ContainerSpec.Privileges.AppArmor.Mode)"
	}
	return ""
}

// denyAPIVersionReason fails closed when a hardening rail needs a spec field
// the requested API version does not carry. Docker Engine's swarm
// compatibility code clears ContainerSpec.CapabilityDrop for API versions
// before 1.41 and Privileges.NoNewPrivileges before 1.44, so a body that
// satisfies the rail would still deploy without it. An unversioned path is
// served at the daemon's current version and needs no gate.
func (p servicePolicy) denyAPIVersionReason(rawPath string) string {
	if !p.requireDropAllCapabilities && !p.requireNoNewPrivileges {
		return ""
	}
	major, minor, present, ok := apipath.VersionPrefixMajorMinor(rawPath)
	if !present {
		return ""
	}
	if !ok {
		return "service denied: the API version could not be read, so the required hardening rails cannot be enforced"
	}
	atLeast := func(wantMajor, wantMinor int) bool {
		return major > wantMajor || (major == wantMajor && minor >= wantMinor)
	}
	if p.requireDropAllCapabilities && !atLeast(1, 41) {
		return "service denied: API version is too old to carry CapabilityDrop (Docker ignores it before 1.41); use API 1.41 or newer"
	}
	if p.requireNoNewPrivileges && !atLeast(1, 44) {
		return "service denied: API version is too old to carry NoNewPrivileges (Docker ignores it before 1.44); use API 1.44 or newer"
	}
	return ""
}

func (p servicePolicy) inspect(logger *slog.Logger, r *http.Request, normalizedPath string) (string, error) {
	if r == nil || r.Method != http.MethodPost || !isServiceWritePath(normalizedPath) {
		return "", nil
	}
	if len(p.allowedImages) > 0 {
		// A stored rollback can ignore ContainerSpec.Image in the request body.
		if _, present := r.URL.Query()["rollback"]; present {
			return "service denied: stored rollback is not supported with allowed_images", nil
		}
	}
	if reason := p.denyAPIVersionReason(r.URL.Path); reason != "" {
		return reason, nil
	}
	if r.Body == nil {
		return p.allowedImages.denyReason("", "service"), nil
	}

	body, err := readBoundedBody(r, maxServiceBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			return "", newRequestRejectionError(http.StatusRequestEntityTooLarge, fmt.Sprintf("service denied: request body exceeds %d byte limit", maxServiceBodyBytes))
		}
		return "", fmt.Errorf("read body: %w", err)
	}

	if len(body) == 0 {
		return p.allowedImages.denyReason("", "service"), nil
	}

	var req serviceRequest
	if err := decodePolicySubsetJSON(body, &req); err != nil {
		logRequestError(logger, r, slog.LevelDebug, "service request body could not be decoded for Sockguard policy inspection; deferring to Docker validation", err)
		return "service denied: request body could not be inspected", nil
	}

	if reason := p.allowedImages.denyReason(req.TaskTemplate.ContainerSpec.Image, "service"); reason != "" {
		return reason, nil
	}
	if len(p.allowedImages) > 0 && req.UpdateConfig != nil && strings.EqualFold(strings.TrimSpace(req.UpdateConfig.FailureAction), "rollback") {
		// Automatic rollback can restore the pre-update spec, also outside this body.
		return "service denied: automatic rollback is not supported with allowed_images", nil
	}

	if !p.allowHostNetwork {
		for _, network := range req.Networks {
			if strings.EqualFold(strings.TrimSpace(network.Target), "host") {
				return "service denied: host network is not allowed", nil
			}
		}
		for _, network := range req.TaskTemplate.Networks {
			if strings.EqualFold(strings.TrimSpace(network.Target), "host") {
				return "service denied: host network is not allowed", nil
			}
		}
	}

	if denyReason := p.denyContainerSpecReason(req.TaskTemplate.ContainerSpec, req.TaskTemplate.LogDriver); denyReason != "" {
		return denyReason, nil
	}
	if denyReason, err := p.denyBindPropagationReason(r.Context(), req.TaskTemplate.ContainerSpec.Mounts); err != nil {
		return "", bindPropagationLookupFailure(logger, r, "service", err)
	} else if denyReason != "" {
		return denyReason, nil
	}

	// Image trust: verify ContainerSpec.Image and pin it to the verified digest,
	// mirroring the container-create path. Without this, swarm services escape
	// cosign enforcement entirely.
	if p.imageTrust.initErr != nil {
		return fmt.Sprintf("service denied: image trust policy initialization error: %s", p.imageTrust.initErr.Error()), nil
	}
	if p.imageTrust.verifier != nil {
		imageRef := strings.TrimSpace(req.TaskTemplate.ContainerSpec.Image)
		// A service is scoped by its own registry policy (allow_all_registries,
		// allow_official, allowed_registries), the same one that gates the
		// image above, so signature discovery contacts only a registry that
		// policy already admits.
		trustFields := p.imageTrust
		trustFields.registry = p.imagePolicy
		denyReason, verifiedDigest := verifyImageTrust(r.Context(), logger, trustFields, imageRef, "service")
		if denyReason != "" {
			return denyReason, nil
		}
		if verifiedDigest != "" {
			pinned, perr := imagefetch.PinnedReference(imageRef, verifiedDigest)
			if perr != nil {
				// Verification succeeded but the verified reference cannot be
				// digest-pinned. Forwarding the original tag would reopen the
				// verify→pull TOCTOU this block exists to close, so deny rather
				// than fall through and forward an unpinned reference.
				return "", fmt.Errorf("pin verified image digest: %w", perr)
			}
			if pinned != imageRef {
				rewritten, rerr := rewriteServiceImage(body, pinned)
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

// denyContainerSpecReason applies every workload rule that reads only a
// ContainerSpec and its log driver: mounts, image mounts, log driver, the
// hardening rails, capabilities, sysctls and the registry gate. Service
// create and update judge the submitted spec with it, and a stored rollback
// judges the spec the daemon would re-apply with the same call, so the two
// can't drift apart. Host-network targets, the image allowlist and image trust
// need request or daemon state and stay with their callers.
func (p servicePolicy) denyContainerSpecReason(spec serviceContainerSpec, logDriver *serviceLogDriver) string {
	if reason := p.denyMountReason(spec.Mounts); reason != "" {
		return reason
	}

	if denyReason := p.denyImageMountReason(spec.Mounts); denyReason != "" {
		return denyReason
	}

	if logDriver != nil {
		if denyReason := p.logDrivers.denyMapReason("service", logDriver.Name, logDriver.Options); denyReason != "" {
			return denyReason
		}
	}

	// Identity/privilege rails: ContainerSpec carries swarm equivalents of the
	// container-create hardening knobs (User, Privileges.NoNewPrivileges,
	// ReadOnly, CapabilityDrop). Enforce them so service create/update is not a
	// bypass of require_non_root_user and friends.
	if denyReason := p.denyHardeningReason(spec); denyReason != "" {
		return denyReason
	}

	// Swarm task containers can grant Linux capabilities and set sysctls via
	// ContainerSpec, exactly like /containers/create — enforce the same rails so
	// service create/update is not a bypass of the container-create policy.
	if denyReason := capabilityAddDenyReason(spec.CapabilityAdd, p.allowAllCapabilities, p.allowedCapabilities, "service"); denyReason != "" {
		return denyReason
	}
	if !p.allowSysctls && len(spec.Sysctls) > 0 {
		return "service denied: setting sysctls is not allowed"
	}

	return p.imagePolicy.denyReasonForReference(strings.TrimSpace(spec.Image), "service")
}

func (p servicePolicy) denyMountReason(mounts []serviceMount) string {
	for _, mount := range mounts {
		if denyReason := denyServiceMountTemplateReason(mount); denyReason != "" {
			return denyReason
		}
		if mount.VolumeOptions != nil && mount.VolumeOptions.DriverConfig != nil {
			driverConfig := mount.VolumeOptions.DriverConfig
			if denyReason := volumeDriverDenyReason(p.allowedVolumeDrivers, driverConfig.Name, "service", "mount volume driver"); denyReason != "" {
				return denyReason
			}
			if denyReason := denyLocalVolumeBindDeviceReason(driverConfig.Name, driverConfig.Options, p.allowedBindMounts, "service"); denyReason != "" {
				return denyReason
			}
			if denyReason := denyLocalVolumeTmpfsPrivilegeReason(driverConfig.Name, driverConfig.Options, p.allowTmpfsPrivilegedOptions, "service", tmpfsOptionKeyCompat); denyReason != "" {
				return denyReason
			}
		}

		if mount.TmpfsOptions != nil {
			switch verdict, option := checkStructuredTmpfsOptions(mount.TmpfsOptions.Options); verdict {
			case tmpfsStructuredMalformed:
				return "service denied: malformed tmpfs mount option"
			case tmpfsStructuredPrivileged:
				if !p.allowTmpfsPrivilegedOptions {
					return fmt.Sprintf("service denied: tmpfs mount option %q is not allowed", option)
				}
			}
		}

		if !serviceMountIsBind(mount.Type) {
			continue
		}
		if _, ok := normalizeBindMount(mount.Source); !ok {
			// SwarmKit requires an absolute bind source, so a relative or empty
			// one is not a named volume here; the daemon will reject it, and
			// the policy must not read "cannot normalize" as "nothing to check".
			return fmt.Sprintf("service denied: bind mount source %q must be an absolute path", mount.Source)
		}
		if hostMountPathAllowed(mount.Source, p.allowedBindMounts) {
			continue
		}
		return fmt.Sprintf("service denied: bind mount source %q is noncanonical or not allowlisted", mount.Source)
	}
	return ""
}

// rewriteServiceImage replaces TaskTemplate.ContainerSpec.Image with pinned,
// preserving every other field byte-for-byte (RawMessage) so resource limits
// and other numeric fields are not corrupted by a float round-trip.
//
// Every level is navigated case-insensitively, and a duplicate case-variant
// key at any level (TaskTemplate, ContainerSpec, or the Image leaf) is rejected
// fail-closed: Docker decodes these keys case-insensitively and honors the last
// duplicate after our re-marshal, so a shadow lowercase "image"/"containerspec"
// key would otherwise let a client run an image the cosign policy check — which
// decodes the same body via a struct — never verified. Collapsing the leaf to a
// single canonical "Image" key pins exactly the verified image at the daemon.
func rewriteServiceImage(body []byte, pinned string) ([]byte, error) {
	if err := RejectDuplicateCaseVariantJSONKeys(body); err != nil {
		return nil, err
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, err
	}
	ttKey, err := soleFoldedRawKey(top, "TaskTemplate")
	if err != nil {
		return nil, fmt.Errorf("service body: %w", err)
	}
	var taskTemplate map[string]json.RawMessage
	if err := json.Unmarshal(top[ttKey], &taskTemplate); err != nil {
		return nil, fmt.Errorf("decode TaskTemplate: %w", err)
	}
	csKey, err := soleFoldedRawKey(taskTemplate, "ContainerSpec")
	if err != nil {
		return nil, fmt.Errorf("service body: %w", err)
	}
	var containerSpec map[string]json.RawMessage
	if err := json.Unmarshal(taskTemplate[csKey], &containerSpec); err != nil {
		return nil, fmt.Errorf("decode ContainerSpec: %w", err)
	}
	if err := collapseImageKey(containerSpec, pinned); err != nil {
		return nil, err
	}
	// Collapse the parent keys to canonical case as well, matching collapseImageKey's
	// treatment of the Image leaf. The reject guard above already forbids duplicate
	// case-variant keys, so soleFoldedRawKey found exactly one variant at each level;
	// rewriting it to the canonical name keeps the pinned body unambiguous instead of
	// leaving a lowercase "tasktemplate"/"containerspec" the daemon only reads by fold.
	csRaw, err := json.Marshal(containerSpec)
	if err != nil {
		return nil, err
	}
	delete(taskTemplate, csKey)
	taskTemplate["ContainerSpec"] = csRaw
	ttRaw, err := json.Marshal(taskTemplate)
	if err != nil {
		return nil, err
	}
	delete(top, ttKey)
	top["TaskTemplate"] = ttRaw
	return json.Marshal(top)
}

func isServiceWritePath(normalizedPath string) bool {
	_, e, ok := postRoute(normalizedPath)
	return ok && e.Hook == route.HookService
}
