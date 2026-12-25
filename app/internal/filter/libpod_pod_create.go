package filter

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
)

const maxLibpodPodCreateBodyBytes = 1 << 20 // 1 MiB

// LibpodPodCreateOptions configures request-body policy checks for
// POST /libpod/pods/create — Podman's native pod-create endpoint. Pods have
// no Docker-compat equivalent, so this is its own inspector rather than an
// extension of container_create. See #148 and the design doc's C6 note on
// what is deliberately NOT covered here yet.
type LibpodPodCreateOptions struct {
	// AllowHostNetwork permits a pod-level NetNS of {"nsmode":"host"} — the
	// pod (and every container that joins it) shares the host network
	// namespace — or of {"nsmode":"path"}, which joins whatever network
	// namespace the path names. While false, an nsmode this package doesn't
	// know is refused too. Mirrors container_create.AllowHostNetwork's
	// posture for the pod-wide equivalent. Default false.
	AllowHostNetwork bool
	// AllowHostPID/IPC/UserNS/UTS each permit that namespace object's nsmode
	// "host" and "path" on the pod, and while false refuse any nsmode this
	// package doesn't know (see libpod_namespace.go). The pod's pidns, ipcns,
	// userns and utsns are the infra container's, and a container that
	// joins the pod can end up in them. PodSpecGenerator has no cgroupns
	// field, so there is no cgroup gate here. Default false.
	AllowHostPID    bool
	AllowHostIPC    bool
	AllowHostUserNS bool
	AllowHostUTS    bool
	// AllowSharedPIDNamespace permits "pid" in the pod's SharedNamespaces
	// list, letting every container in the pod see (and signal) every other
	// container's processes — the pod-wide analog of container_create's
	// PidMode: host, scoped to the pod rather than the host. Default false.
	AllowSharedPIDNamespace bool
	// AllowedInfraImageRegistries allowlists the registry the pod's
	// infra_image reference resolves to, reusing the same host-allowlist
	// shape as ImagePullOptions.AllowedRegistries (see normalizeRegistryHost
	// / parseImageReference in image_pull.go). An empty infra_image
	// (Podman's built-in default pause image) is always allowed regardless
	// of this list. Default empty: any explicit infra_image is denied.
	AllowedInfraImageRegistries []string
	// Container is the libpod_container_create policy the pod's inherited
	// host-affecting fields (mounts, pod_devices, security_opt, sysctl, and
	// a container-joined namespace) are held to. The infra container and
	// every member inherit them, so they get the container create gates, not
	// a second set of lists. Its ImageTrust is not read here.
	Container LibpodContainerCreateOptions
}

type libpodPodCreatePolicy struct {
	allowHostNetwork            bool
	allowHostPID                bool
	allowHostIPC                bool
	allowHostUserNS             bool
	allowHostUTS                bool
	allowSharedPIDNamespace     bool
	allowedInfraImageRegistries []string
	// container supplies the container create gates the pod's inherited
	// fields are checked with. See LibpodPodCreateOptions.Container.
	container libpodContainerCreatePolicy
}

// The pod-create decode reuses libpodNamespace from
// libpod_container_create_types.go — both mirror the same specgen.Namespace
// wire shape ({"nsmode":"...","value":"..."}, pkg/specgen/namespaces.go,
// pinned to Podman v5.8.1).

// libpodPodCreateRequest decodes the subset of Podman's PodSpecGenerator
// (pkg/specgen/podspecgen.go, v5.8.1) this inspector gates. PodSpecGenerator
// embeds PodBasicConfig/PodNetworkConfig/etc. as anonymous Go struct fields,
// which encoding/json flattens to the top level on the wire — so "netns",
// "shared_namespaces", and "infra_image" all appear directly in the request
// body, not nested under a sub-object.
//
// The five namespace fields are every one PodSpecGenerator has (Podman 5.8.6
// pkg/specgen/podspecgen.go:58, 89, 93, 95 and 111). The handler marshals
// the pod spec and unmarshals it over the infra container's SpecGenerator,
// so each becomes the infra container's namespace of the same name
// (pkg/api/handlers/libpod/pods.go:60-65). A `cgroupns` key in the body has
// no field to land in and is dropped by that decode.
//
// InfraConmonPidFile is the pod's name for a container create's
// conmon_pid_file: a host path conmon writes its PID to. See
// denyInfraConmonPidFileReason.
type libpodPodCreateRequest struct {
	NetNS              libpodNamespace `json:"netns"`
	PidNS              libpodNamespace `json:"pidns"`
	IpcNS              libpodNamespace `json:"ipcns"`
	UserNS             libpodNamespace `json:"userns"`
	UtsNS              libpodNamespace `json:"utsns"`
	SharedNamespaces   []string        `json:"shared_namespaces"`
	InfraImage         string          `json:"infra_image"`
	InfraConmonPidFile string          `json:"infra_conmon_pid_file"`
	// Pod, PortMappings, PublishImagePorts, Networks and NetworkOptions are
	// read only by the network exposure gates, from the lowered intent, so they
	// stay raw and a body that spells one oddly still decodes here.
	Pod               json.RawMessage `json:"pod"`
	PortMappings      json.RawMessage `json:"portmappings"`
	PublishImagePorts json.RawMessage `json:"publish_image_ports"`
	Networks          json.RawMessage `json:"networks"`
	NetworkOptions    json.RawMessage `json:"network_options"`
	HostsFile         string          `json:"hostsFile"`
	// NoInfra is PodBasicConfig.NoInfra. A pod without an infra container
	// has no container to confine, see denySecurityOptReason.
	NoInfra bool `json:"no_infra"`

	// Mounts, Devices, SecurityOpt and Sysctl land on the infra container
	// and are inherited by the pod's members. See
	// libpod_pod_create_inherited.go.
	Mounts      []libpodMount     `json:"mounts"`
	Devices     []string          `json:"pod_devices"`
	SecurityOpt []string          `json:"security_opt"`
	Sysctl      map[string]string `json:"sysctl"`
	IDMappings  libpodIDMappings  `json:"idmappings"`

	// OverlayVolumes, Volumes, ImageVolumes, VolumesFrom, CgroupParent and
	// ResourceLimits are copied onto the infra container the same way.
	OverlayVolumes []libpodOverlayVolume `json:"overlay_volumes"`
	Volumes        []libpodVolume        `json:"volumes"`
	ImageVolumes   []json.RawMessage     `json:"image_volumes"`
	VolumesFrom    []string              `json:"volumes_from"`
	CgroupParent   string                `json:"cgroup_parent"`
	ResourceLimits libpodResourceLimits  `json:"resource_limits"`
}

func newLibpodPodCreatePolicy(opts LibpodPodCreateOptions) libpodPodCreatePolicy {
	allowed := make([]string, 0, len(opts.AllowedInfraImageRegistries))
	for _, registry := range opts.AllowedInfraImageRegistries {
		normalized, ok := normalizeRegistryHost(registry)
		if !ok || slices.Contains(allowed, normalized) {
			continue
		}
		allowed = append(allowed, normalized)
	}

	containerOpts := opts.Container
	containerOpts.ImageTrust = ImageTrustOptions{}

	return libpodPodCreatePolicy{
		allowHostNetwork:            opts.AllowHostNetwork,
		allowHostPID:                opts.AllowHostPID,
		allowHostIPC:                opts.AllowHostIPC,
		allowHostUserNS:             opts.AllowHostUserNS,
		allowHostUTS:                opts.AllowHostUTS,
		allowSharedPIDNamespace:     opts.AllowSharedPIDNamespace,
		allowedInfraImageRegistries: allowed,
		container:                   newLibpodContainerCreatePolicy(containerOpts),
	}
}

func (p libpodPodCreatePolicy) inspect(logger *slog.Logger, r *http.Request, normalizedPath string) (string, error) {
	if r == nil || r.Method != http.MethodPost || !isLibpodPodCreatePath(normalizedPath) || r.Body == nil {
		return "", nil
	}

	body, err := readBoundedBody(r, maxLibpodPodCreateBodyBytes)
	if err != nil {
		if isBodyTooLargeError(err) {
			return "", newRequestRejectionError(http.StatusRequestEntityTooLarge, fmt.Sprintf("libpod pod create denied: request body exceeds %d byte limit", maxLibpodPodCreateBodyBytes))
		}
		return "", fmt.Errorf("read body: %w", err)
	}

	if len(body) == 0 {
		return "", nil
	}

	var req libpodPodCreateRequest
	if err := decodePolicySubsetJSON(body, &req); err != nil {
		if reason := libpodNamespaceKeyReason("libpod pod create", err); reason != "" {
			return denyUnreadBody("libpod pod create", reason, body)
		}
		logRequestError(logger, r, slog.LevelDebug, "libpod pod create request body could not be decoded for Sockguard policy inspection; deferring to Podman validation", err)
		return denyUnreadBody("libpod pod create", "libpod pod create denied: request body could not be inspected", body)
	}

	if err := rejectImageStoreNames("libpod pod create", append(imageVolumeSources(req.ImageVolumes), req.InfraImage)...); err != nil {
		return "", err
	}
	// Podman pulls the infra image, and a pull takes any transport.
	if namesHostImage(req.InfraImage) {
		return "libpod pod create denied: an image on the daemon host is not allowed", nil
	}
	if denyReason := p.denyHostNamespaceReason(req); denyReason != "" {
		return denyReason, nil
	}
	if denyReason := p.denyInheritedFieldsReason(r.Context(), req); denyReason != "" {
		return denyReason, nil
	}
	if !p.allowSharedPIDNamespace && slices.ContainsFunc(req.SharedNamespaces, isSharedPIDNamespaceEntry) {
		return "libpod pod create denied: shared PID namespace is not allowed", nil
	}
	if denyReason := p.denyInfraImageReason(req.InfraImage); denyReason != "" {
		return denyReason, nil
	}
	if denyReason := p.denyInfraConmonPidFileReason(req.InfraConmonPidFile); denyReason != "" {
		return denyReason, nil
	}
	if !isLibpodHostsFileSelector(req.HostsFile) {
		return "libpod pod create denied: setting hostsFile to a host path is not allowed", nil
	}

	// Cross-owner namespace-sharing checks and owner-label injection (design
	// doc C6) are implemented in internal/ownership (see
	// mutateLibpodPodCreateOwnershipBody and libpodNamespaceRefs), not here —
	// this inspector only gates the raw request-body fields above against the
	// static policy knobs, independent of any configured ownership.owner.

	return "", nil
}

// denyHostNamespaceReason holds the pod's netns, pidns, ipcns, userns and
// utsns to their host gates, the way the container create inspector holds a
// container's. They are the infra container's namespaces, and a container
// in the pod inherits one of them when the pod shares it (ipc, net and uts
// by default) or when the container asks for the pod's with nsmode "pod",
// which Podman grants whether or not the pod shares it (Podman 5.8.6
// pkg/specgen/generate/namespaces.go:42-93 and 146-264). They are checked
// on a no_infra pod too, where Podman reads none of pidns, ipcns, userns
// and utsns: a body that asks for the host's namespace is refused whether
// or not Podman would act on it.
func (p libpodPodCreatePolicy) denyHostNamespaceReason(req libpodPodCreateRequest) string {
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
	}
	for _, g := range gates {
		if g.allowed {
			continue
		}
		if denyReason := g.ns.hostGateDenyReason("libpod pod create", g.kind); denyReason != "" {
			return denyReason
		}
	}
	return ""
}

func (p libpodPodCreatePolicy) denyInfraImageReason(infraImage string) string {
	ref := strings.TrimSpace(infraImage)
	if ref == "" {
		return ""
	}
	parsed, ok := parseImageReference(ref)
	if !ok {
		return ""
	}
	if slices.Contains(p.allowedInfraImageRegistries, parsed.registry) {
		return ""
	}
	return fmt.Sprintf("libpod pod create denied: infra image registry %q is not allowlisted", parsed.registry)
}

// denyInfraConmonPidFileReason refuses a non-empty infra_conmon_pid_file, the
// way the container create inspector refuses conmon_pid_file
// (denyConmonPidFileReason in libpod_container_create_rootfs.go). It's the
// same host write under the pod's name for it, and no option opens it.
//
// What Podman does with it, read from 5.8.6 and 6.1.3:
//
//   - PodBasicConfig.InfraConmonPidFile (pkg/specgen/podspecgen.go:36) is the
//     only key in a pod create body that reaches the infra container's
//     ConmonPidFile. The handler assigns it there by hand because the two
//     JSON tags differ (pkg/api/handlers/libpod/pods.go:72), and a
//     `conmon_pid_file` key in the body has no PodSpecGenerator field to land
//     in. InfraContainerSpec is tagged `json:"-"` (podspecgen.go:242 in
//     5.8.6, 234 in 6.1.3), so the body can't fill the infra spec directly
//     either.
//   - MakePod hands the infra spec to MakeContainer
//     (pkg/specgen/generate/pod_create.go:91), which keeps any non-empty
//     ConmonPidFile (container_create.go:601-602 in 5.8.6, 617-618 in 6.1.3).
//     conmon then gets it as --conmon-pidfile when the infra container starts
//     (libpod/oci_conmon_common.go:1044-1045 in 5.8.6, 1054-1055 in 6.1.3) and
//     writes its PID there as the daemon's user.
//   - A pod created with no_infra true has no infra container, so nothing
//     uses the field (pod_create.go:76). It's refused on such a pod too, like
//     a host namespace is: what the body asks for is refused whether or not
//     Podman would act on it.
//
// Podman acts on any non-empty value (len > 0), a relative path included, so
// that's the test here too.
func (p libpodPodCreatePolicy) denyInfraConmonPidFileReason(pidFile string) string {
	if pidFile == "" {
		return ""
	}
	return "libpod pod create denied: setting infra_conmon_pid_file is not allowed"
}

func isSharedPIDNamespaceEntry(ns string) bool {
	return strings.EqualFold(strings.TrimSpace(ns), "pid")
}
