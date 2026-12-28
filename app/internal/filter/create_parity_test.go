package filter

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// create_parity_test.go is the differential harness for the two container
// create inspectors: POST /containers/create (containerCreatePolicy) and
// POST /libpod/containers/create (libpodContainerCreatePolicy). Each decodes
// its own body shape and runs its own deny functions, so nothing but a test
// stops the two from drifting apart on a policy dimension.
//
// The corpus (create_parity_corpus_test.go) holds pairs of equivalent bodies.
// Every pair is run against a policy matrix that both options types are built
// from through one parityPolicy, and the two decisions are normalised to
// (allow or deny, dimension). A disagreement has to be listed in knownDrift
// with a reason. The ratchet fails on a new disagreement, on a listed row that
// no longer disagrees, and on a row with an empty reason, so the list only
// shrinks.
//
// The reason strings every case produces are pinned in
// testdata/create_reasons.golden. Run this package's tests with -update to
// regenerate it.

var updateCreateGolden = flag.Bool("update", false, "rewrite testdata/create_reasons.golden")

const createReasonsGoldenPath = "testdata/create_reasons.golden"

// parityPolicy is the one knob set both options types are built from. A field
// the other shape has no spelling for is marked "compat only" or "libpod only"
// and is ignored by the other builder, which is what the operator sees: the
// two config sections are separate and not every key has a twin.
type parityPolicy struct {
	AllowedImages []string

	AllowedCommands    [][]string
	AllowedEntrypoints [][]string
	AllowedEnvVars     []string

	AllowPrivileged   bool
	AllowHostNetwork  bool
	AllowHostPID      bool
	AllowHostIPC      bool
	AllowHostUserNS   bool
	AllowHostCgroupNS bool
	// AllowHostUTS is libpod only: compat always denies host UTS mode.
	AllowHostUTS bool
	// AllowHostCgroupNSOnCgroupV1 is the cgroup v1 opt-in. Compat only.
	AllowHostCgroupNSOnCgroupV1 bool
	// DenyNamespacePathMode denies NetworkMode "ns:<path>" (libpod netns path)
	// even with the host network gate open.
	DenyNamespacePathMode bool

	RestrictNamespaceSharing          bool
	AllowedNamespaceSharingContainers []string

	AllowSysctls bool

	AllowedGroupAdd   []string
	AllowedExtraHosts []string
	AllowedRuntimes   []string

	DenyNegativeOomScoreAdj bool
	// AllowStorageOpts is a tri-state: nil leaves each shape at its own zero
	// value, which differs on purpose (compat allows, libpod denies).
	AllowStorageOpts        *bool
	AllowRuntimeAnnotations bool

	AllowAllDevices          bool
	AllowedDevices           []string
	AllowDeviceRequests      bool
	AllowDeviceCgroupRules   bool
	AllowedDeviceCgroupRules []string
	// AllowedDeviceRequests is the structured GPU allowlist. Compat only.
	AllowedDeviceRequests []AllowedDeviceRequestEntry
	// AllowedGPUs and AllowedCDIDevices are exact-match lists. Libpod only.
	AllowedGPUs       []string
	AllowedCDIDevices []string

	AllowedBindMounts           []string
	AllowMountSourceMutation    bool
	AllowTmpfsPrivilegedOptions bool
	AllowedBindPropagation      []string

	AllowedLogDrivers         []string
	AllowedLogEndpointOptions []string
	AllowLogPath              bool

	AllowAllCapabilities       bool
	AllowedCapabilities        []string
	RequireDropAllCapabilities bool
	RequireNoNewPrivileges     bool

	AllowedSeccompProfiles    []string
	DenyUnconfinedSeccomp     bool
	AllowedAppArmorProfiles   []string
	DenyUnconfinedAppArmor    bool
	DenySelinuxDisable        bool
	DenyUnconfinedSystemPaths bool
	DenySelinuxLabelOverride  bool

	RequireNonRootUser     bool
	RequireNumericUser     bool
	RequireReadonlyRootfs  bool
	RequireMemoryLimit     bool
	RequireMemorySwapLimit bool
	RequireCPULimit        bool
	RequireCPULimitHard    bool
	RequirePidsLimit       bool

	RequiredLabels []string

	// AllowEndpointConfig, AllowStaticAddressing, AllowMACPinning and
	// DenyAliases are the create-time endpoint gates, read by both shapes.
	AllowEndpointConfig   bool
	AllowStaticAddressing bool
	AllowMACPinning       bool
	DenyAliases           bool

	DenyPublishedPorts bool
	AllowedPortHostIPs []string
	AllowedNetworks    []string
	// RequireInternalNetworks is a compat-section key. The libpod section has
	// none, but it still reaches the libpod route, which is refused outright.
	RequireInternalNetworks bool
}

func (p parityPolicy) exposureActive() bool {
	return p.DenyPublishedPorts || len(p.AllowedPortHostIPs) > 0 || len(p.AllowedNetworks) > 0 || p.RequireInternalNetworks
}

func (p parityPolicy) compatOptions() ContainerCreateOptions {
	o := ContainerCreateOptions{
		AllowedImages:      p.AllowedImages,
		AllowedCommands:    p.AllowedCommands,
		AllowedEntrypoints: p.AllowedEntrypoints,
		AllowedEnvVars:     p.AllowedEnvVars,

		AllowPrivileged:             p.AllowPrivileged,
		AllowHostNetwork:            p.AllowHostNetwork,
		AllowHostPID:                p.AllowHostPID,
		AllowHostIPC:                p.AllowHostIPC,
		AllowHostUserNS:             p.AllowHostUserNS,
		AllowHostCgroupNS:           p.AllowHostCgroupNS,
		AllowHostCgroupNSOnCgroupV1: p.AllowHostCgroupNSOnCgroupV1,
		UpstreamCgroupV1:            p.AllowHostCgroupNSOnCgroupV1,
		DenyNamespacePathMode:       p.DenyNamespacePathMode,

		RestrictNamespaceSharing:          p.RestrictNamespaceSharing,
		AllowedNamespaceSharingContainers: p.AllowedNamespaceSharingContainers,

		AllowSysctls: p.AllowSysctls,

		AllowedGroupAdd:   p.AllowedGroupAdd,
		AllowedExtraHosts: p.AllowedExtraHosts,
		AllowedRuntimes:   p.AllowedRuntimes,

		DenyNegativeOomScoreAdj: p.DenyNegativeOomScoreAdj,
		AllowRuntimeAnnotations: p.AllowRuntimeAnnotations,

		AllowAllDevices:          p.AllowAllDevices,
		AllowedDevices:           p.AllowedDevices,
		AllowDeviceRequests:      p.AllowDeviceRequests,
		AllowDeviceCgroupRules:   p.AllowDeviceCgroupRules,
		AllowedDeviceCgroupRules: p.AllowedDeviceCgroupRules,
		AllowedDeviceRequests:    p.AllowedDeviceRequests,

		AllowedBindMounts:           p.AllowedBindMounts,
		AllowMountSourceMutation:    p.AllowMountSourceMutation,
		AllowTmpfsPrivilegedOptions: p.AllowTmpfsPrivilegedOptions,
		AllowedBindPropagation:      p.AllowedBindPropagation,

		AllowedLogDrivers:         p.AllowedLogDrivers,
		AllowedLogEndpointOptions: p.AllowedLogEndpointOptions,
		AllowLogPath:              p.AllowLogPath,

		AllowedCapabilities:        p.AllowedCapabilities,
		AllowAllCapabilities:       p.AllowAllCapabilities,
		RequireDropAllCapabilities: p.RequireDropAllCapabilities,
		RequireNoNewPrivileges:     p.RequireNoNewPrivileges,

		AllowedSeccompProfiles:    p.AllowedSeccompProfiles,
		DenyUnconfinedSeccomp:     p.DenyUnconfinedSeccomp,
		AllowedAppArmorProfiles:   p.AllowedAppArmorProfiles,
		DenyUnconfinedAppArmor:    p.DenyUnconfinedAppArmor,
		DenySelinuxDisable:        p.DenySelinuxDisable,
		DenySelinuxLabelOverride:  p.DenySelinuxLabelOverride,
		DenyUnconfinedSystemPaths: p.DenyUnconfinedSystemPaths,

		RequireNonRootUser:     p.RequireNonRootUser,
		RequireNumericUser:     p.RequireNumericUser,
		RequireReadonlyRootfs:  p.RequireReadonlyRootfs,
		RequireMemoryLimit:     p.RequireMemoryLimit,
		RequireMemorySwapLimit: p.RequireMemorySwapLimit,
		RequireCPULimit:        p.RequireCPULimit,
		RequireCPULimitHard:    p.RequireCPULimitHard,
		RequirePidsLimit:       p.RequirePidsLimit,

		RequiredLabels: p.RequiredLabels,

		AllowEndpointConfig: p.AllowEndpointConfig,
		EndpointConfig: EndpointConfigOptions{
			AllowStaticAddressing: p.AllowStaticAddressing,
			AllowMACPinning:       p.AllowMACPinning,
			DenyAliases:           p.DenyAliases,
		},

		// Both shapes are held to the Podman posture: the libpod endpoint is
		// Podman by definition, and a Podman upstream is the case where the
		// compat inspector has to match it.
		PodmanUpstream: true,

		NetworkExposure: NetworkExposureOptions{
			DenyPublishedPorts:      p.DenyPublishedPorts,
			AllowedPortHostIPs:      p.AllowedPortHostIPs,
			AllowedNetworks:         p.AllowedNetworks,
			RequireInternalNetworks: p.RequireInternalNetworks,
		},
	}
	if p.AllowStorageOpts != nil {
		o.DenyStorageOpts = !*p.AllowStorageOpts
	}
	return o
}

func (p parityPolicy) libpodOptions() LibpodContainerCreateOptions {
	o := LibpodContainerCreateOptions{
		AllowedImages:      p.AllowedImages,
		AllowedCommands:    p.AllowedCommands,
		AllowedEntrypoints: p.AllowedEntrypoints,
		AllowedEnvVars:     p.AllowedEnvVars,

		AllowPrivileged:       p.AllowPrivileged,
		AllowHostNetwork:      p.AllowHostNetwork,
		AllowHostPID:          p.AllowHostPID,
		AllowHostIPC:          p.AllowHostIPC,
		AllowHostUserNS:       p.AllowHostUserNS,
		AllowHostUTS:          p.AllowHostUTS,
		AllowHostCgroupNS:     p.AllowHostCgroupNS,
		DenyNamespacePathMode: p.DenyNamespacePathMode,

		RestrictNamespaceSharing:          p.RestrictNamespaceSharing,
		AllowedNamespaceSharingContainers: p.AllowedNamespaceSharingContainers,

		AllowSysctls: p.AllowSysctls,

		AllowedGroupAdd:   p.AllowedGroupAdd,
		AllowedExtraHosts: p.AllowedExtraHosts,
		AllowedRuntimes:   p.AllowedRuntimes,

		DenyNegativeOomScoreAdj: p.DenyNegativeOomScoreAdj,
		AllowRuntimeAnnotations: p.AllowRuntimeAnnotations,

		AllowAllDevices:          p.AllowAllDevices,
		AllowedDevices:           p.AllowedDevices,
		AllowDeviceRequests:      p.AllowDeviceRequests,
		AllowDeviceCgroupRules:   p.AllowDeviceCgroupRules,
		AllowedDeviceCgroupRules: p.AllowedDeviceCgroupRules,
		AllowedGPUs:              p.AllowedGPUs,
		AllowedCDIDevices:        p.AllowedCDIDevices,

		AllowedBindMounts:           p.AllowedBindMounts,
		AllowMountSourceMutation:    p.AllowMountSourceMutation,
		AllowTmpfsPrivilegedOptions: p.AllowTmpfsPrivilegedOptions,
		AllowedBindPropagation:      p.AllowedBindPropagation,

		AllowedLogDrivers:         p.AllowedLogDrivers,
		AllowedLogEndpointOptions: p.AllowedLogEndpointOptions,
		AllowLogPath:              p.AllowLogPath,

		AllowEndpointConfig: p.AllowEndpointConfig,
		EndpointConfig: EndpointConfigOptions{
			AllowStaticAddressing: p.AllowStaticAddressing,
			AllowMACPinning:       p.AllowMACPinning,
			DenyAliases:           p.DenyAliases,
		},

		AllowedCapabilities:        p.AllowedCapabilities,
		AllowAllCapabilities:       p.AllowAllCapabilities,
		RequireDropAllCapabilities: p.RequireDropAllCapabilities,
		RequireNoNewPrivileges:     p.RequireNoNewPrivileges,

		AllowedSeccompProfiles:    p.AllowedSeccompProfiles,
		DenyUnconfinedSeccomp:     p.DenyUnconfinedSeccomp,
		AllowedAppArmorProfiles:   p.AllowedAppArmorProfiles,
		DenyUnconfinedAppArmor:    p.DenyUnconfinedAppArmor,
		DenySelinuxDisable:        p.DenySelinuxDisable,
		DenySelinuxLabelOverride:  p.DenySelinuxLabelOverride,
		DenyUnconfinedSystemPaths: p.DenyUnconfinedSystemPaths,
		RequiredLabels:            p.RequiredLabels,

		RequireNonRootUser:     p.RequireNonRootUser,
		RequireNumericUser:     p.RequireNumericUser,
		RequireReadonlyRootfs:  p.RequireReadonlyRootfs,
		RequireMemoryLimit:     p.RequireMemoryLimit,
		RequireMemorySwapLimit: p.RequireMemorySwapLimit,
		RequireCPULimit:        p.RequireCPULimit,
		RequireCPULimitHard:    p.RequireCPULimitHard,
		RequirePidsLimit:       p.RequirePidsLimit,

		NetworkExposure: NetworkExposureOptions{
			DenyPublishedPorts: p.DenyPublishedPorts,
			AllowedPortHostIPs: p.AllowedPortHostIPs,
			AllowedNetworks:    p.AllowedNetworks,
		},
	}
	if p.AllowStorageOpts != nil {
		o.AllowStorageOpts = *p.AllowStorageOpts
	}
	return o
}

// guardOptions carries both option sets into the resource-limit guard, which
// is where the published-port, allowed_networks and require_internal_networks
// gates run for both shapes.
func (p parityPolicy) guardOptions() ResourceLimitGuardOptions {
	opts := ResourceLimitGuardOptions{InspectNetwork: parityInspectNetwork}
	opts.ContainerCreate = p.compatOptions()
	opts.LibpodContainerCreate = p.libpodOptions()
	return opts
}

// parityInspectNetwork is the daemon the exposure gates ask about a network
// reference: two ordinary networks and one internal one.
func parityInspectNetwork(_ context.Context, ref string) (NetworkInspectResult, bool, error) {
	switch ref {
	case "proxy", "backend", "bridge", "podman":
		return NetworkInspectResult{Name: ref, Driver: "bridge"}, true, nil
	case "internal-net":
		return NetworkInspectResult{Name: ref, Driver: "bridge", Internal: true}, true, nil
	}
	return NetworkInspectResult{}, false, nil
}

type parityShape string

const (
	shapeCompat parityShape = "compat"
	shapeLibpod parityShape = "libpod"
)

func (s parityShape) path() string {
	if s == shapeLibpod {
		return "/libpod/containers/create"
	}
	return "/containers/create"
}

// parityDecision is one inspector's verdict on one body.
type parityDecision struct {
	Reason string
}

func (d parityDecision) denied() bool { return d.Reason != "" }

// normalized is the comparable form: "allow", or "deny:<dimension>".
func (d parityDecision) normalized() string {
	if !d.denied() {
		return "allow"
	}
	return "deny:" + classifyCreateReason(d.Reason)
}

// evalParity runs one body through the inspector for its shape and, when that
// allows it, through the resource-limit guard for the exposure gates.
func evalParity(t *testing.T, shape parityShape, pol parityPolicy, body string) parityDecision {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, shape.path(), strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	var (
		reason string
		err    error
	)
	if shape == shapeLibpod {
		reason, err = newLibpodContainerCreatePolicy(pol.libpodOptions()).inspect(nil, req, shape.path())
	} else {
		reason, err = newContainerCreatePolicy(pol.compatOptions()).inspect(nil, req, shape.path())
	}
	reason = inspectorDenyReason(t, reason, err)
	if reason != "" || !pol.exposureActive() {
		return parityDecision{Reason: reason}
	}
	out := runResourceGuardRequest(t, pol.guardOptions(), http.MethodPost, shape.path(), body, "")
	if out.status == guardedRequestAllowedStatus {
		return parityDecision{}
	}
	var payload struct {
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal([]byte(out.body), &payload); err != nil || payload.Reason == "" {
		t.Fatalf("%s guard answered %d with an unreadable body %q", shape, out.status, out.body)
	}
	return parityDecision{Reason: payload.Reason}
}

// reasonDimensions maps a deny reason, once its subject prefix is cut, to the
// policy dimension it enforces. The first entry whose substring is in the
// reason wins, so the narrow phrases come before the broad ones.
var reasonDimensions = []struct{ contains, dim string }{
	{"malformed JSON", "body"},
	{"request body exceeds", "body"},
	{"image trust", "image-trust"},
	{"allowed_images", "image-allowlist"},
	{"rootfs and image volumes", "image-allowlist"},
	{"image mounts are not supported", "image-allowlist"},
	{"image is not allowlisted", "image-allowlist"},
	{"image \"", "image-allowlist"},
	{"image reference", "image-allowlist"},
	{"require_internal_networks", "network-internal"},
	{"is not internal", "network-internal"},
	{"internal network", "network-internal"},
	{"published ports", "ports"},
	{"port binding", "ports"},
	{"allowed_networks", "networks"},
	{"host network is not allowed", "networks"},
	{"endpoint static IP", "endpoint-static-ip"},
	{"endpoint link-local", "endpoint-static-ip"},
	{"endpoint MAC", "endpoint-mac"},
	{"container MAC", "endpoint-mac"},
	{"endpoint aliases", "endpoint-aliases"},
	{"endpoint links", "endpoint-config"},
	{"endpoint driver options", "endpoint-config"},
	{"endpoint gateway", "endpoint-config"},
	{"privileged containers", "privileged"},
	{"namespace joined by path is not allowed while namespace sharing is restricted", "namespace-sharing"},
	{"namespace sharing with another container", "namespace-sharing"},
	{"namespace-sharing target", "namespace-sharing"},
	{"joining a pod", "namespace-sharing"},
	{"namespace joined by path", "namespace-path"},
	{"ns: namespace path mode", "namespace-path"},
	{"network namespace path mode", "namespace-path"},
	{"is not recognized", "namespace-unknown-mode"},
	{"host UTS", "namespace-host-uts"},
	{"host user namespace", "namespace-host-user"},
	{"host cgroup namespace", "namespace-host-cgroup"},
	{"host network", "namespace-host-net"},
	{"host PID", "namespace-host-pid"},
	{"host IPC", "namespace-host-ipc"},
	{"sysctls", "sysctl"},
	{"VolumesFrom", "volumes-from"},
	{"cgroup parent", "cgroup-parent"},
	{"supplemental group", "groups"},
	{"GroupAdd", "groups"},
	{"groups entry", "groups"},
	{"ExtraHosts", "extra-hosts"},
	{"hostadd", "extra-hosts"},
	{"runtime annotation", "annotations"},
	{"proc option", "proc-options"},
	{"only a proc mount", "proc-options"},
	{"runtime \"", "runtime"},
	{"oom_score_adj", "oom-score"},
	{"OomScoreAdj", "oom-score"},
	{"storage_opts", "storage-opts"},
	{"StorageOpt", "storage-opts"},
	{"device cgroup rule", "device-cgroup-rule"},
	{"resource_limits.devices", "device-cgroup-rule"},
	{"device requests", "device-request"},
	{"gpus entry", "device-request"},
	{"DeviceRequest", "device-request"},
	{"device request", "device-request"},
	{"CDI device", "device"},
	{"host_device_list", "device"},
	{"devices_from", "device"},
	{"device \"", "device"},
	{"propagation", "bind-propagation"},
	{"bind mount", "bind-mount"},
	{"mount type", "bind-mount"},
	{"mount source", "bind-mount"},
	{"Mounts", "bind-mount"},
	{"tmpfs", "tmpfs"},
	{"log path", "log-path"},
	{"log_configuration.path", "log-path"},
	{"mutates its source", "mount-source-mutation"},
	{"log driver", "log-driver"},
	{"log option", "log-driver"},
	{"log endpoint", "log-driver"},
	{"LogConfig", "log-driver"},
	{"unconfined seccomp", "seccomp"},
	{"seccomp", "seccomp"},
	{"unconfined apparmor", "apparmor"},
	{"apparmor", "apparmor"},
	{"SELinux", "selinux"},
	{"selinux", "selinux"},
	{"systempaths", "system-paths"},
	{"MaskedPaths", "system-paths"},
	{"unmask", "system-paths"},
	{"writable-cgroups", "system-paths"},
	{"capability", "capabilities-add"},
	{"CapDrop", "capabilities-drop"},
	{"cap_drop", "capabilities-drop"},
	{"no-new-privileges", "no-new-privileges"},
	{"numeric", "user"},
	{"non-root user", "user"},
	{"read-only root", "readonly-rootfs"},
	{"unlimited swap", "resource-memory-swap"},
	{"memory limit", "resource-memory"},
	{"hard CPU", "resource-cpu"},
	{"CPU limit", "resource-cpu"},
	{"PIDs limit", "resource-pids"},
	{"required label", "labels"},
	{"command", "launch"},
	{"entrypoint", "launch"},
	{"Entrypoint", "launch"},
	{"environment", "launch"},
	{"env ", "launch"},
	{"healthcheck", "launch"},
	{"Healthcheck", "launch"},
	{"health check", "launch"},
}

var createReasonSubjects = []string{
	"libpod resource_limits.devices: container create denied: ",
	"libpod container create denied: ",
	"libpod container create denied ",
	"container create denied: ",
	"container create denied ",
}

// classifyCreateReason names the policy dimension a deny reason enforces. A
// reason no entry claims comes back as "unclassified:<text>", which the
// corpus test refuses, so a new deny string can't slip past the harness.
func classifyCreateReason(reason string) string {
	rest := reason
	for _, subject := range createReasonSubjects {
		if cut, ok := strings.CutPrefix(reason, subject); ok {
			rest = cut
			break
		}
	}
	if strings.HasPrefix(reason, "libpod resource_limits.devices:") {
		return "device-cgroup-rule"
	}
	for _, entry := range reasonDimensions {
		if strings.Contains(rest, entry.contains) {
			return entry.dim
		}
	}
	return "unclassified:" + reason
}

// ---------------------------------------------------------------------------
// Corpus and matrix runner
// ---------------------------------------------------------------------------

// parityPair is one equivalent body pair. compat and libpod are JSON object
// fragments deep-merged over the shape's compliant base body, so a pair only
// states what it changes. knobs name the extra policies the pair runs under,
// on top of "default" and "strict", which every pair runs under.
type parityPair struct {
	name   string
	compat string
	libpod string
	knobs  []string
}

type parityRun struct {
	pair   string
	policy string
	compat parityDecision
	libpod parityDecision
}

func (r parityRun) agrees() bool {
	return r.compat.normalized() == r.libpod.normalized()
}

func (r parityRun) key() driftKey { return driftKey{Pair: r.pair, Policy: r.policy} }

// driftKey names one (pair, policy) case. knownDrift is keyed by it.
type driftKey struct {
	Pair   string
	Policy string
}

func (k driftKey) String() string { return k.Pair + " @ " + k.Policy }

// mergeParityJSON deep-merges the object fragment over the base. Objects
// merge key by key, everything else (arrays, scalars, null) replaces.
func mergeParityJSON(t *testing.T, base, fragment string) string {
	t.Helper()
	var dst map[string]any
	if err := json.Unmarshal([]byte(base), &dst); err != nil {
		t.Fatalf("base body is not a JSON object: %v", err)
	}
	var src map[string]any
	if err := json.Unmarshal([]byte(fragment), &src); err != nil {
		t.Fatalf("fragment %q is not a JSON object: %v", fragment, err)
	}
	out, err := json.Marshal(mergeParityMaps(dst, src))
	if err != nil {
		t.Fatalf("marshal merged body: %v", err)
	}
	return string(out)
}

func mergeParityMaps(dst, src map[string]any) map[string]any {
	for key, value := range src {
		srcMap, srcIsMap := value.(map[string]any)
		dstMap, dstIsMap := dst[key].(map[string]any)
		if srcIsMap && dstIsMap {
			dst[key] = mergeParityMaps(dstMap, srcMap)
			continue
		}
		dst[key] = value
	}
	return dst
}

// parityPolicyNames lists the policies a pair runs under, in a stable order.
func parityPolicyNames(pair parityPair) []string {
	names := []string{"default", "strict"}
	for _, knob := range pair.knobs {
		if !slices.Contains(names, knob) {
			names = append(names, knob)
		}
	}
	return names
}

func parityPolicyByName(t *testing.T, name string) parityPolicy {
	t.Helper()
	switch name {
	case "default":
		return parityPolicy{}
	case "strict":
		return parityStrictPolicy()
	}
	apply, ok := parityKnobs[name]
	if !ok {
		t.Fatalf("corpus names the unknown policy %q", name)
	}
	var pol parityPolicy
	apply(&pol)
	return pol
}

// runParityCorpus runs every pair under every policy it names and returns the
// runs in corpus order.
func runParityCorpus(t *testing.T, corpus []parityPair) []parityRun {
	t.Helper()
	var runs []parityRun
	for _, pair := range corpus {
		compatBody := mergeParityJSON(t, parityCompatBase, pair.compat)
		libpodBody := mergeParityJSON(t, parityLibpodBase, pair.libpod)
		for _, name := range parityPolicyNames(pair) {
			pol := parityPolicyByName(t, name)
			runs = append(runs, parityRun{
				pair:   pair.name,
				policy: name,
				compat: evalParity(t, shapeCompat, pol, compatBody),
				libpod: evalParity(t, shapeLibpod, pol, libpodBody),
			})
		}
	}
	return runs
}

// disagreements picks the runs whose two decisions differ after
// normalisation.
func disagreements(runs []parityRun) map[driftKey]parityRun {
	out := map[driftKey]parityRun{}
	for _, run := range runs {
		if !run.agrees() {
			out[run.key()] = run
		}
	}
	return out
}

// parityRatchetProblems compares the disagreements a run observed with the
// recorded drift. It reports a disagreement with no row, a row with no
// disagreement, and a row with an empty reason. An empty result means the
// ratchet holds.
func parityRatchetProblems(observed map[driftKey]parityRun, known map[driftKey]string) []string {
	var problems []string
	for key, run := range observed {
		if _, ok := known[key]; !ok {
			problems = append(problems, fmt.Sprintf("new disagreement %s: compat=%s libpod=%s (compat reason %q, libpod reason %q)",
				key, run.compat.normalized(), run.libpod.normalized(), run.compat.Reason, run.libpod.Reason))
		}
	}
	for key, reason := range known {
		if _, ok := observed[key]; !ok {
			problems = append(problems, fmt.Sprintf("stale knownDrift row %s: the two shapes agree now, so delete the row", key))
		}
		if strings.TrimSpace(reason) == "" {
			problems = append(problems, fmt.Sprintf("knownDrift row %s has an empty reason", key))
		}
	}
	sort.Strings(problems)
	return problems
}

func cloneDrift(m map[driftKey]string) map[driftKey]string {
	out := make(map[driftKey]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneObserved(m map[driftKey]parityRun) map[driftKey]parityRun {
	out := make(map[driftKey]parityRun, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestCreateShapeParity(t *testing.T) {
	runs := runParityCorpus(t, parityCorpus)
	if len(runs) == 0 {
		t.Fatal("parity corpus ran no cases")
	}
	for _, run := range runs {
		for shape, decision := range map[parityShape]parityDecision{shapeCompat: run.compat, shapeLibpod: run.libpod} {
			if strings.HasPrefix(classifyCreateReason(decision.Reason), "unclassified:") && decision.denied() {
				t.Errorf("%s @ %s (%s): deny reason has no dimension, add it to reasonDimensions: %q", run.pair, run.policy, shape, decision.Reason)
			}
		}
	}
	for _, problem := range parityRatchetProblems(disagreements(runs), knownDrift) {
		t.Error(problem)
	}
}

// TestCreateParityCorpusShape checks the corpus itself: names are unique and
// every pair is exercised under the baseline, so a pair with a typo in its
// body can't pass by being denied for the wrong reason on both sides.
func TestCreateParityCorpusShape(t *testing.T) {
	seen := map[string]bool{}
	for _, pair := range parityCorpus {
		if pair.name == "" || seen[pair.name] {
			t.Errorf("pair name %q is empty or duplicated", pair.name)
		}
		seen[pair.name] = true
		for _, knob := range pair.knobs {
			if _, ok := parityKnobs[knob]; !ok {
				t.Errorf("pair %q names the unknown policy %q", pair.name, knob)
			}
		}
	}
	// The untouched bases are compliant under strict on both sides.
	strict := parityStrictPolicy()
	if got := evalParity(t, shapeCompat, strict, parityCompatBase); got.denied() {
		t.Errorf("compat base denied under strict: %q", got.Reason)
	}
	if got := evalParity(t, shapeLibpod, strict, parityLibpodBase); got.denied() {
		t.Errorf("libpod base denied under strict: %q", got.Reason)
	}
	// A real corpus is wide: at least one pair per dimension the design lists.
	if len(parityCorpus) < 80 {
		t.Errorf("corpus has %d pairs, want at least 80", len(parityCorpus))
	}
}

// TestCreateParityRatchetBites proves the ratchet fails, by running the
// comparison on modified copies of the drift map and the observed
// disagreements. The real knownDrift is never edited.
func TestCreateParityRatchetBites(t *testing.T) {
	runs := runParityCorpus(t, parityCorpus)
	observed := disagreements(runs)
	if len(knownDrift) == 0 {
		t.Fatal("knownDrift is empty; the corpus is expected to record the verified drift")
	}
	if problems := parityRatchetProblems(observed, knownDrift); len(problems) != 0 {
		t.Fatalf("ratchet is not green on the real map, so the bite checks below mean nothing: %v", problems)
	}

	t.Run("deleting any row fails", func(t *testing.T) {
		for key := range knownDrift {
			trimmed := cloneDrift(knownDrift)
			delete(trimmed, key)
			problems := parityRatchetProblems(observed, trimmed)
			if len(problems) != 1 || !strings.Contains(problems[0], "new disagreement "+key.String()) {
				t.Errorf("deleting row %s: problems = %v, want one new-disagreement failure", key, problems)
			}
		}
	})

	t.Run("a synthetic disagreement fails", func(t *testing.T) {
		injected := cloneObserved(observed)
		fake := parityRun{
			pair:   "synthetic-pair",
			policy: "default",
			compat: parityDecision{Reason: "container create denied: privileged containers are not allowed"},
			libpod: parityDecision{},
		}
		injected[fake.key()] = fake
		problems := parityRatchetProblems(injected, knownDrift)
		if len(problems) != 1 || !strings.Contains(problems[0], "new disagreement synthetic-pair @ default") {
			t.Errorf("problems = %v, want one new-disagreement failure", problems)
		}
	})

	t.Run("a stale row fails", func(t *testing.T) {
		padded := cloneDrift(knownDrift)
		padded[driftKey{Pair: "synthetic-pair", Policy: "default"}] = "no longer disagrees"
		problems := parityRatchetProblems(observed, padded)
		if len(problems) != 1 || !strings.Contains(problems[0], "stale knownDrift row synthetic-pair @ default") {
			t.Errorf("problems = %v, want one stale-row failure", problems)
		}
	})

	t.Run("an empty reason fails", func(t *testing.T) {
		for key := range knownDrift {
			blanked := cloneDrift(knownDrift)
			blanked[key] = "  "
			problems := parityRatchetProblems(observed, blanked)
			if len(problems) != 1 || !strings.Contains(problems[0], "row "+key.String()+" has an empty reason") {
				t.Errorf("blanking row %s: problems = %v, want one empty-reason failure", key, problems)
			}
		}
	})

	t.Run("a flipped decision makes an agreeing run disagree", func(t *testing.T) {
		var agreeing parityRun
		for _, run := range runs {
			if run.agrees() {
				agreeing = run
				break
			}
		}
		if agreeing.pair == "" {
			t.Fatal("corpus has no agreeing run")
		}
		flipped := cloneObserved(observed)
		agreeing.libpod = parityDecision{Reason: "libpod container create denied: privileged containers are not allowed"}
		if agreeing.compat.denied() {
			agreeing.libpod = parityDecision{}
		}
		flipped[agreeing.key()] = agreeing
		if problems := parityRatchetProblems(flipped, knownDrift); len(problems) != 1 {
			t.Errorf("problems = %v, want exactly one", problems)
		}
	})
}

// TestCreateParityReasonClassifier pins the reason-prefix classifier on the
// strings that matter most: the subject prefix is stripped, and the same
// dimension comes out of both shapes' spelling.
func TestCreateParityReasonClassifier(t *testing.T) {
	tests := []struct {
		reason string
		want   string
	}{
		{"container create denied: privileged containers are not allowed", "privileged"},
		{"libpod container create denied: privileged containers are not allowed", "privileged"},
		{"container create denied: host network mode is not allowed", "namespace-host-net"},
		{"libpod container create denied: host network namespace is not allowed", "namespace-host-net"},
		{"container create denied: PID namespace joined by path is not allowed", "namespace-path"},
		{"libpod container create denied: PID namespace joined by path is not allowed while namespace sharing is restricted", "namespace-sharing"},
		{"libpod resource_limits.devices: container create denied: device cgroup rules are not allowed", "device-cgroup-rule"},
		{"container create denied: device cgroup rules are not allowed", "device-cgroup-rule"},
		{"something nobody classified", "unclassified:something nobody classified"},
	}
	for _, tt := range tests {
		if got := classifyCreateReason(tt.reason); got != tt.want {
			t.Errorf("classifyCreateReason(%q) = %q, want %q", tt.reason, got, tt.want)
		}
	}
}

// TestCreateReasonGolden pins every deny reason either inspector produces over
// the corpus. A reason that changes, appears or disappears fails the diff;
// rerun with -update to accept it on purpose.
func TestCreateReasonGolden(t *testing.T) {
	runs := runParityCorpus(t, parityCorpus)
	var lines []string
	for _, run := range runs {
		if run.compat.denied() {
			lines = append(lines, goldenLine(shapeCompat, run, run.compat.Reason))
		}
		if run.libpod.denied() {
			lines = append(lines, goldenLine(shapeLibpod, run, run.libpod.Reason))
		}
	}
	sort.Strings(lines)
	got := "# Deny reasons of the compat and libpod create inspectors over the parity corpus.\n" +
		"# pair <TAB> policy <TAB> shape <TAB> reason. Regenerate: go test -run TestCreateReasonGolden ./internal/filter/ -update\n" +
		strings.Join(lines, "\n") + "\n"

	if *updateCreateGolden {
		if err := os.WriteFile(createReasonsGoldenPath, []byte(got), 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
		return
	}
	want, err := os.ReadFile(filepath.Clean(createReasonsGoldenPath))
	if err != nil {
		t.Fatalf("read golden (run with -update to create it): %v", err)
	}
	if string(want) == got {
		return
	}
	wantLines := strings.Split(string(want), "\n")
	gotLines := strings.Split(got, "\n")
	var diff bytes.Buffer
	shown := 0
	for _, line := range symmetricLineDiff(wantLines, gotLines) {
		if shown == 40 {
			diff.WriteString("  ... more differences elided\n")
			break
		}
		diff.WriteString("  " + line + "\n")
		shown++
	}
	t.Fatalf("deny reasons differ from %s (- golden, + now); rerun with -update if intended:\n%s", createReasonsGoldenPath, diff.String())
}

// TestCreateParityMatrixDump prints every case of the corpus, for reading the
// matrix by eye when a pair is added. It runs only with CREATE_PARITY_DUMP=1
// and -v.
func TestCreateParityMatrixDump(t *testing.T) {
	if os.Getenv("CREATE_PARITY_DUMP") == "" {
		t.Skip("set CREATE_PARITY_DUMP=1 to print the parity matrix")
	}
	for _, run := range runParityCorpus(t, parityCorpus) {
		mark := "  "
		if !run.agrees() {
			mark = "!!"
		}
		t.Logf("%s %s @ %s\n      compat: %s %q\n      libpod: %s %q", mark, run.pair, run.policy,
			run.compat.normalized(), run.compat.Reason, run.libpod.normalized(), run.libpod.Reason)
	}
}

func goldenLine(shape parityShape, run parityRun, reason string) string {
	return run.pair + "\t" + run.policy + "\t" + string(shape) + "\t" + reason
}

// symmetricLineDiff lists the lines only in want as "- line" and the lines
// only in got as "+ line".
func symmetricLineDiff(want, got []string) []string {
	inWant := map[string]int{}
	for _, line := range want {
		inWant[line]++
	}
	inGot := map[string]int{}
	for _, line := range got {
		inGot[line]++
	}
	var out []string
	for _, line := range want {
		if inGot[line] == 0 {
			out = append(out, "- "+line)
		}
	}
	for _, line := range got {
		if inWant[line] == 0 {
			out = append(out, "+ "+line)
		}
	}
	return out
}
