package filter

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// create_policy.go is the shape-neutral evaluator for the create rules that
// have moved onto createIntent: launch (command, entrypoint, environment and
// health checks), the image allowlist, the user and read-only root
// requirements, sysctls, privileged, the host namespaces, namespace path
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
	// dimNSPathMode is deny_namespace_path_mode on NetworkMode. Compat only.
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
)

// The dimension lists each inspector runs. Compat's host UTS and libpod's pod
// join sit apart from the rest because other checks run between them today.
var (
	compatHostAccessDims = []createDim{dimPrivileged, dimHostNS, dimNSPath, dimNSSharing, dimNSPathMode}
	compatHostUTSDims    = []createDim{dimHostUTS}
	libpodHostAccessDims = []createDim{dimPrivileged, dimHostNS, dimNSSharing}
	libpodPodJoinDims    = []createDim{dimPodJoin}
	libpodSharingDims    = []createDim{dimNSSharing}
	// Both shapes run launch, health checks and the image allowlist together,
	// first after the body decodes. A body that decodes to nothing runs them
	// against an empty intent.
	launchImageDims = []createDim{dimLaunch, dimHealthcheck, dimImageAllowlist}
	// require_non_root_user, require_numeric_user and require_readonly_rootfs
	// sit between no-new-privileges and cap_drop in both shapes.
	userRootfsDims = []createDim{dimUser, dimReadonlyRoot}
	sysctlsDims    = []createDim{dimSysctls}
)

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
	// confirmed cgroup v1. On a cgroup v1 daemon "host" is the default cgroup
	// namespace mode and docker inspect reports it, so a recreate tool
	// replaying it asks for nothing new. It only opens while every upstream
	// endpoint is confirmed; unknown stays denied. Compat only.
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
	return cp
}

// fromLibpodPolicy compiles the libpod inspector's rules. Libpod has an
// allow_host_uts switch, folds the path and unrecognized-mode checks into each
// host gate, and has neither the cgroup v1 opt-in nor deny_namespace_path_mode.
func fromLibpodPolicy(p *libpodContainerCreatePolicy) createPolicy {
	cp := createPolicy{
		shape:             createShapeLibpod,
		allowPrivileged:   p.allowPrivileged,
		restrictSharing:   p.restrictNamespaceSharing,
		sharingAllowed:    p.allowedNamespaceSharingContainers,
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
		}
		if reason != "" {
			return reason, dim
		}
	}
	return "", 0
}

// evaluateEmptyCreate runs the launch and image allowlists against a create
// body that carries nothing, so a profile that pins either still refuses it.
func evaluateEmptyCreate(p *createPolicy) string {
	it := acquireCreateIntent()
	defer releaseCreateIntent(it)
	it.Shape = p.shape
	reason, _ := evaluate(it, p, launchImageDims)
	return reason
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
	// nonRoot, numericUser and readonlyRoot spell the field a user set.
	nonRoot      string
	numericUser  string
	readonlyRoot string
}

var compatReasons = createReasonTemplates{
	prefix:       "container create",
	healthField:  [2]string{"Healthcheck"},
	nonRoot:      "non-root user is required (set Config.User to a non-zero UID or non-root username)",
	numericUser:  "Config.User must be a numeric uid[:gid] when require_numeric_user is set",
	readonlyRoot: "read-only root filesystem is required (set HostConfig.ReadonlyRootfs to true)",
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
	prefix:       "libpod container create",
	healthField:  [2]string{"healthconfig", "startupHealthConfig"},
	nonRoot:      "non-root user is required (set User to a non-zero UID or non-root username)",
	numericUser:  "User must be a numeric uid[:gid] when require_numeric_user is set",
	readonlyRoot: "read-only root filesystem is required (set read_only_filesystem to true)",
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
)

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
	}
	return ""
}
