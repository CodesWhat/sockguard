package filter

import (
	"cmp"
	"encoding/json"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"

	"github.com/codeswhat/sockguard/v3/app/internal/systempaths"
)

// create_intent.go holds createIntent, the shape-neutral form of a container
// create body, and the two lowerers that fill it: lowerCompat for
// POST /containers/create and lowerLibpod for POST /libpod/containers/create.
// See DR1211-ARCH-CREATE (design slice 3). Nothing calls either lowerer from
// production code yet. The inspectors still run their own deny functions, and
// the parity harness (create_parity_test.go) plus the round-trip test in
// create_intent_test.go are what keep the two lowerers honest until the
// dimensions move over one group at a time.
//
// A lowerer only assigns. Strings and slices alias the decoded request, so an
// intent is valid only while its request is, and nothing here copies a body
// field. The few values a shape has to compute (the compat bind and tmpfs
// strings split into options, the libpod env map joined into "k=v", a libpod
// device cgroup rule rendered in Docker's form) are built into buffers the
// intent owns and keeps between requests, so the compat lowerer allocates
// nothing once the pooled intent has grown to fit a body.
//
// Two kinds of slice live in createIntent and the difference matters:
//
//   - Aliased slices (Cmd, CapAdd, DeviceRequests, ...) are assigned straight
//     from the decoded request. They are set to nil on reset and never
//     appended to, because an append could write into the request's backing
//     array.
//   - Owned slices (Mounts, HostPaths, Devices, Endpoints, Nets, Ports and the
//     Sec profile and SELinux lists) and the unexported scratch buffer are
//     built by the lowerers. They are cleared and truncated to [:0] on reset so
//     their capacity survives.

// createShape names the body shape an intent was lowered from.
type createShape uint8

const (
	createShapeCompat createShape = iota + 1
	createShapeLibpod
)

func (s createShape) String() string {
	switch s {
	case createShapeCompat:
		return "compat"
	case createShapeLibpod:
		return "libpod"
	}
	return "unset"
}

// nsMode is the normalised mode of one namespace field. The same six values
// cover both spellings: Docker's single "host" / "container:<ref>" / "ns:<path>"
// string and libpod's {"nsmode", "value"} object.
type nsMode uint8

const (
	// nsDefault is the daemon's own default: an empty mode, or "default".
	nsDefault nsMode = iota
	// nsHost is the host's namespace.
	nsHost
	// nsPath joins the namespace at Ref, a path on the daemon host.
	nsPath
	// nsContainer joins the namespace of the container named by Ref.
	nsContainer
	// nsPrivate is any other mode the daemon accepts for that field that
	// keeps the container out of the host's namespace and out of another
	// container's: "private", Docker's network name or "none", libpod's
	// "bridge", "pasta", "shareable", "keep-id" and "pod", and the like. Raw
	// keeps the spelling.
	nsPrivate
	// nsUnknown is a mode this package has no posture for. Compat passes such
	// a string to the daemon and libpod refuses it, which is recorded drift.
	nsUnknown
)

func (m nsMode) String() string {
	switch m {
	case nsDefault:
		return "default"
	case nsHost:
		return "host"
	case nsPath:
		return "path"
	case nsContainer:
		return "container"
	case nsPrivate:
		return "private"
	}
	return "unknown"
}

// The six namespace fields, in the order libpodNamespaceKind numbers them.
const (
	createNSNet = iota
	createNSPID
	createNSIPC
	createNSUser
	createNSUTS
	createNSCgroup
	createNSCount
)

// nsIntent is one namespace field. Ref is the container name or ID for
// nsContainer and the host path for nsPath, trimmed. Raw is the mode exactly
// as the body spelled it, kept for deny reasons, and is shape-specific.
type nsIntent struct {
	Mode nsMode
	Ref  string
	Raw  string
}

// createOrigin records which body field an entry came from. The two shapes
// spell the same intent in different places and a deny reason names the
// spelling, so the evaluator needs it. It is never part of a cross-shape
// comparison.
type createOrigin uint8

const (
	// Zero is unset.
	_ createOrigin = iota
	// Compat: HostConfig.Binds, HostConfig.Mounts, HostConfig.Tmpfs and
	// Config.Volumes.
	createOriginBinds
	createOriginMounts
	createOriginTmpfs
	createOriginConfigVolumes
	// Libpod: mounts[] shares createOriginMounts. The others are libpod only.
	createOriginVolumes
	createOriginOverlay
	createOriginImageVolumes
	// Devices.
	createOriginDevices
	createOriginHostDeviceList
	createOriginDevicesFrom
)

type mountKind uint8

const (
	mountBind mountKind = iota + 1
	mountVolume
	mountTmpfs
	mountImage
	mountOverlay
	// mountOther is a type with no posture of its own: a libpod ramfs, proc
	// or sysfs mount, or a compat Mount.Type this package doesn't know. Type
	// carries the spelling.
	mountOther
)

func (k mountKind) String() string {
	switch k {
	case mountBind:
		return "bind"
	case mountVolume:
		return "volume"
	case mountTmpfs:
		return "tmpfs"
	case mountImage:
		return "image"
	case mountOverlay:
		return "overlay"
	case mountOther:
		return "other"
	}
	return "unset"
}

// mountIntent is one mount of any kind. Options is the mount's option list as
// the daemon would split it. Compat spells it as one comma-joined string
// ("ro,rshared") or a BindOptions.Propagation field, libpod as an array, so
// both land here as the same list. libpod adds "rbind" to every bind mount and
// compat doesn't, which is shape-only.
type mountIntent struct {
	Kind mountKind
	// Type is Mount.Type or mounts[].type as the body spelled it. Empty for
	// the compat string forms, which carry no type.
	Type    string
	Source  string
	Dest    string
	Options []string
	Subpath string
	Origin  createOrigin

	// Compat Mounts only. DriverName and DriverOpts are
	// VolumeOptions.DriverConfig, TmpfsOpts is TmpfsOptions.Options and
	// Consistency is Mount.Consistency, all of which a gate reads.
	DriverName  string
	DriverOpts  map[string]string
	TmpfsOpts   [][]string
	Consistency string
	// HasDriver is VolumeOptions.DriverConfig being present, which the driver
	// gates read only then. VolumeSubpath and ImageSubpath are each option
	// block's Subpath, which are refused with different reasons, so Subpath
	// alone can't stand for both.
	HasDriver     bool
	VolumeSubpath string
	ImageSubpath  string

	// Raw is the string a compat form came from: the whole
	// "source:dest[:options]" spec of a Binds entry or Config.Volumes key, and
	// a HostConfig.Tmpfs option string. The bind gates read the spec as the
	// daemon would split it, which Options can't stand for.
	Raw string
}

type hostPathKind uint8

const (
	hostPathRootfs hostPathKind = iota + 1
	hostPathInit
	hostPathConmonPid
	hostPathBaseHosts
	hostPathLogPath
	hostPathHealthLog
)

func (k hostPathKind) String() string {
	switch k {
	case hostPathRootfs:
		return "rootfs"
	case hostPathInit:
		return "init"
	case hostPathConmonPid:
		return "conmonPid"
	case hostPathBaseHosts:
		return "baseHosts"
	case hostPathLogPath:
		return "logPath"
	case hostPathHealthLog:
		return "healthLog"
	}
	return "unset"
}

// hostPathIntent is a host path a create names that is not a mount: a path
// the daemon reads, runs or writes to. Overlay is rootfs_overlay, which makes
// the rootfs an overlay lowerdir.
type hostPathIntent struct {
	Kind    hostPathKind
	Path    string
	Overlay bool
}

// deviceIntent is one host device. A libpod CDI name is flagged CDI and keeps
// its whole spelling in HostPath. Otherwise HostPath is the host side of the
// device, which libpod has to cut out of "host[:container[:perms]]".
type deviceIntent struct {
	HostPath string
	CDI      bool
	Origin   createOrigin
	// Raw is the whole spelling libpod's deny reason quotes, which can carry
	// the container side and permissions HostPath leaves out. Compat quotes
	// HostPath and leaves it empty.
	Raw string
}

// triState is a boolean a body can leave unset.
type triState uint8

const (
	triUnset triState = iota
	triTrue
	triFalse
)

func (t triState) String() string {
	switch t {
	case triTrue:
		return "true"
	case triFalse:
		return "false"
	}
	return "unset"
}

// secProfile is one seccomp or AppArmor profile a body names. Inline marks
// profile content, a JSON document, as opposed to a name or path.
type secProfile struct {
	Value  string
	Inline bool
}

// optProfile is every profile a body names for one security module. An empty
// list is the daemon default, which is what an absent compat SecurityOpt entry
// and an empty libpod path both mean. Compat takes any number of entries and
// gates each, so the list keeps them all rather than the one the daemon
// honors.
type optProfile struct {
	Entries []secProfile
}

// Set reports whether the body named a profile at all.
func (p optProfile) Set() bool { return len(p.Entries) > 0 }

// secIntent holds the security options. SELinux is every label option with
// its value ("disable", "type:spc_t", "nested"), and NoNewPrivs is
// no-new-privileges. SystemPathsUnconfined is systempaths=unconfined however
// the shape spells it, and WritableCgroups is compat's writable-cgroups
// SecurityOpt.
type secIntent struct {
	Seccomp               optProfile
	AppArmor              optProfile
	SELinux               []string
	NoNewPrivs            triState
	SystemPathsUnconfined bool
	// ProcOptRefused is set when an option for the container's /proc mount
	// isn't an allowed one, and RefusedProcOpt is the first of those.
	ProcOptRefused bool
	RefusedProcOpt string
	// SeccompPolicy is libpod's seccomp_policy. Compat has none.
	SeccompPolicy   string
	WritableCgroups bool
	// RefusedPathsField and RefusedPaths are compat's MaskedPaths or
	// ReadonlyPaths list that package systempaths refuses: the field name and
	// why. The field is empty otherwise. That is part of SystemPathsUnconfined,
	// kept apart because compat refuses it with its own reason, after the
	// SecurityOpt entries.
	RefusedPathsField string
	RefusedPaths      systempaths.Refusal
	// Order is compat's SecurityOpt entries the gates act on, in the order the
	// body lists them. The gates deny the first entry that breaks a rule, so
	// the order across seccomp, apparmor, label, systempaths and
	// writable-cgroups is part of the reason a body gets. Each entry points
	// into the per-module list it was appended to. Libpod has separate
	// fields and leaves this empty.
	Order []secRef
}

// secRefKind names the SecurityOpt directive a secRef came from.
type secRefKind uint8

const (
	// secRefWritable is writable-cgroups.
	secRefWritable secRefKind = iota
	// secRefSeccomp indexes Sec.Seccomp.Entries.
	secRefSeccomp
	// secRefAppArmor indexes Sec.AppArmor.Entries.
	secRefAppArmor
	// secRefLabel indexes Sec.SELinux.
	secRefLabel
	// secRefSystemPaths is systempaths=unconfined.
	secRefSystemPaths
)

// secRef is one SecurityOpt entry, by kind and index into its module's list.
type secRef struct {
	Kind secRefKind
	Idx  int
}

// hostEnvSources is what libpod can add to the container's environment beyond
// the env map: the daemon's own environment, the proxy variables, secrets and
// envmerge.
type hostEnvSources struct {
	EnvHost   bool
	HTTPProxy bool
	Secrets   json.RawMessage
	Merge     []string
}

// launchIntent is what the container runs. Env is "KEY=value" entries. Health
// is the healthcheck test and, for libpod, the startup healthcheck test.
type launchIntent struct {
	Cmd            []string
	Entrypoint     []string
	Env            []string
	Health         [2][]string
	HostEnvSources hostEnvSources
}

// resIntent is the resource limits. Pids is nil when the body set none. Libpod
// has no absent value for it, so a lowered libpod body always points it at the
// limit, 0 when unset, and every gate reads nil and 0 alike.
type resIntent struct {
	Mem       int64
	Swap      int64
	CPUQuota  int64
	CPUPeriod int64
	CPUShares int64
	NanoCPUs  int64
	Pids      *int64
	// CgroupsMode is libpod's cgroups_mode. Compat has none.
	CgroupsMode string
}

// scalarsIntent is the remaining one-value and key-value fields. LogDriver and
// LogOpts are the log driver and its options, which the design's list leaves
// out although allowed_log_drivers reads them.
type scalarsIntent struct {
	Sysctls      map[string]string
	VolumesFrom  []string
	CgroupParent string
	Groups       []string
	ExtraHosts   []string
	Runtime      string
	OOMScoreAdj  *int
	StorageOpts  map[string]string
	Annotations  map[string]string
	Labels       map[string]string
	LogDriver    string
	LogOpts      map[string]string

	// Links is compat's legacy HostConfig.Links ("container:alias") and
	// VolumeDriver its HostConfig.VolumeDriver. Libpod has neither.
	Links        []string
	VolumeDriver string

	// Unified, ImageVolumeMode, Secrets and DependsOn are libpod's unified
	// cgroup v2 map, image_volume_mode, the Source of each secrets[] entry
	// and dependencyContainers. Secrets and DependsOn are windows into the
	// scratch buffer, and only lowerLibpodReferences fills them, since no rule
	// reads either.
	Unified         map[string]string
	ImageVolumeMode string
	// SecretSources is the source of each secrets[] entry and SecretEnvSources
	// the secret each secret_env variable names, read strictly for
	// allowed_secrets: an empty source stands for a null entry or a missing
	// Source. SecretsMalformed and SecretEnvMalformed mark a field that isn't
	// the shape Podman decodes. Both windows are in the scratch buffer.
	SecretSources      []string
	SecretEnvSources   []string
	SecretsMalformed   bool
	SecretEnvMalformed bool
	// Systemd is libpod's raw systemd value, and CustomIDMappings whether its
	// idmappings carry a UID or GID map or ask for an automatic user
	// namespace.
	Systemd          string
	CustomIDMappings bool
	Secrets          []string
	DependsOn        []string
}

// endpointIntent is the per-network settings of one create-time network
// attachment. An empty Network is the deprecated container-wide MacAddress,
// which the daemon applies to the primary endpoint. StaticIPs is every static
// address field the body sets and StaticPrefix is compat's address prefix
// lengths, which count as static addressing on their own. HasMAC is presence
// only: libpod carries the address as bytes and no gate reads its value.
// DriverOpts is the option count, for the same reason.
type endpointIntent struct {
	Network      string
	StaticIPs    []string
	StaticPrefix bool
	LinkLocalIPs []string
	HasMAC       bool
	HasDNSNames  bool
	Aliases      []string
	Links        []string
	DriverOpts   int
	GwPriority   int
	// NetworkID is compat's EndpointSettings.NetworkID, a network the
	// endpoint names by ID.
	NetworkID string
	// NetworkIDNotString marks a NetworkID that wasn't a JSON string. It reads
	// as empty in NetworkID; only the network exposure gates refuse it.
	NetworkIDNotString bool
	// Undecodable marks an endpoint whose value wasn't an object. Only the
	// network exposure gates see one: the inspectors refuse the body first.
	Undecodable bool
	// Legacy marks the unnamed endpoint the deprecated container-wide
	// MacAddress stands for, which compat refuses with a reason of its own. A
	// real endpoint can have the empty name too.
	Legacy bool
}

// portIntent is one published port, read by the network exposure gates. A
// publish-all flag lowers to one with an empty HostIP, the engine's default
// address. UnknownKey is the first key of the entry's own object that the
// host IP decoder doesn't know, so a host IP it may have missed can be refused.
type portIntent struct {
	HostIP     string
	UnknownKey string
}

// createIntent is one container create body, in the form every policy
// dimension reads, whichever shape it arrived in.
type createIntent struct {
	Shape      createShape
	Image      string
	Launch     launchIntent
	Privileged bool

	NS      [createNSCount]nsIntent
	PodJoin string

	Mounts    []mountIntent
	HostPaths []hostPathIntent
	// RootfsPropagation is libpod's rootfs_propagation, the propagation mode
	// of the root filesystem.
	RootfsPropagation string
	Devices           []deviceIntent

	DeviceRequests []dockerDeviceRequest
	GPUs           []string
	CgroupRules    []string
	// LimitRulesFrom is where libpod's resource_limits.devices rules start in
	// CgroupRules, after device_cgroup_rule's. They are refused with a reason
	// of their own. Compat has only the first kind, so it is len(CgroupRules).
	LimitRulesFrom int

	CapAdd  []string
	CapDrop []string
	Sec     secIntent

	User             string
	ReadonlyRootfs   bool
	Res              resIntent
	ceilingResources []resIntent
	Scalars          scalarsIntent

	Endpoints []endpointIntent
	// ModeEndpoint holds the endpoint settings a compat NetworkMode carries
	// after the network name. It stays out of Endpoints, whose names are unique.
	ModeEndpoint endpointIntent
	Ports        []portIntent
	Nets         []string

	// NetCNI is libpod's cni_networks, which the typed request doesn't carry
	// (naming it would make it a known root field), so the exposure guard sets
	// it from the body. HostStackReason is the refusal for options handed to
	// Podman's pasta or slirp4netns, which can forward host ports the Ports
	// never list. DecodeErr is the first error reading a field the typed
	// request holds raw: the port, publish and network option fields.
	NetCNI          []string
	HostStackReason string
	DecodeErr       error

	// scratch backs the slices a lowerer builds out of strings it only has in
	// one piece: option lists, static addresses, the libpod env and device
	// cgroup rules. A slice handed out of it is a window with its capacity
	// capped, so a later append can never write into it. When scratch grows,
	// earlier windows keep pointing at the array they were cut from, which is
	// still correct and never written again.
	scratch []string
	// pidsBuf is what Res.Pids points at for a libpod body, and oomBuf is what
	// Scalars.OOMScoreAdj points at for a compat one.
	pidsBuf int64
	oomBuf  int
}

// createIntentPool recycles intents the way containerCreateRequestPool
// recycles decode targets, so a lowered body costs no allocation once the
// pooled intent has grown to fit.
var createIntentPool = sync.Pool{
	New: func() any { return new(createIntent) },
}

// createIntentReuseCap bounds what a recycled intent may hold on to, as
// containerCreateReuseCap does for the decode target. createIntentScratchCap
// is the same bound for the scratch buffer, which holds one entry per option
// and address of the whole body.
const (
	createIntentReuseCap   = 64
	createIntentScratchCap = 256
)

// acquireCreateIntent returns an intent with every field at its zero value.
// The reset happens here, not on release, so whatever comes out of the pool
// can't show a previous request's mounts, which would be a policy decision
// made against another client's body.
func acquireCreateIntent() *createIntent {
	it, _ := createIntentPool.Get().(*createIntent)
	if it == nil {
		return new(createIntent)
	}
	it.resetForReuse()
	return it
}

// releaseCreateIntent returns it to the pool unless it holds more memory than
// it is worth recycling.
func releaseCreateIntent(it *createIntent) {
	if it == nil || it.oversizedForReuse() {
		return
	}
	createIntentPool.Put(it)
}

// resetForReuse puts every field back to the value a new createIntent has,
// keeping the capacity of the owned slices. Aliased fields are dropped rather
// than truncated: they point into a decoded request that is no longer this
// intent's to write to. The owned elements are cleared before truncation so
// the pool doesn't keep the last body's strings alive.
func (it *createIntent) resetForReuse() {
	mounts := resetOwned(it.Mounts)
	hostPaths := resetOwned(it.HostPaths)
	devices := resetOwned(it.Devices)
	endpoints := resetOwned(it.Endpoints)
	ports := resetOwned(it.Ports)
	nets := resetOwned(it.Nets)
	seccomp := resetOwned(it.Sec.Seccomp.Entries)
	apparmor := resetOwned(it.Sec.AppArmor.Entries)
	selinux := resetOwned(it.Sec.SELinux)
	order := resetOwned(it.Sec.Order)
	scratch := resetOwned(it.scratch)

	*it = createIntent{}

	it.Mounts = mounts
	it.HostPaths = hostPaths
	it.Devices = devices
	it.Endpoints = endpoints
	it.Ports = ports
	it.Nets = nets
	it.Sec.Seccomp.Entries = seccomp
	it.Sec.AppArmor.Entries = apparmor
	it.Sec.SELinux = selinux
	it.Sec.Order = order
	it.scratch = scratch
}

func resetOwned[T any](s []T) []T {
	clear(s)
	return s[:0]
}

// oversizedForReuse reports whether it grew past the reuse caps in any owned
// slice.
func (it *createIntent) oversizedForReuse() bool {
	return cap(it.Mounts) > createIntentReuseCap ||
		cap(it.HostPaths) > createIntentReuseCap ||
		cap(it.Devices) > createIntentReuseCap ||
		cap(it.Endpoints) > createIntentReuseCap ||
		cap(it.Ports) > createIntentReuseCap ||
		cap(it.Nets) > createIntentReuseCap ||
		cap(it.Sec.Seccomp.Entries) > createIntentReuseCap ||
		cap(it.Sec.AppArmor.Entries) > createIntentReuseCap ||
		cap(it.Sec.SELinux) > createIntentReuseCap ||
		cap(it.Sec.Order) > createIntentReuseCap ||
		cap(it.scratch) > createIntentScratchCap
}

// window is the scratch entries appended since start, with their capacity
// capped. It is nil when there are none.
func (it *createIntent) window(start int) []string {
	n := len(it.scratch)
	if n == start {
		return nil
	}
	return it.scratch[start:n:n]
}

// splitOptions splits a comma-joined option string the way the daemon does,
// keeping empty entries. The parts alias csv.
func (it *createIntent) splitOptions(csv string) []string {
	if csv == "" {
		return nil
	}
	start := len(it.scratch)
	for {
		part, rest, found := strings.Cut(csv, ",")
		it.scratch = append(it.scratch, part)
		if !found {
			break
		}
		csv = rest
	}
	return it.window(start)
}

// ---------------------------------------------------------------------------
// Compat
// ---------------------------------------------------------------------------

// lowerCompat fills it from a decoded POST /containers/create body. it must be
// freshly acquired or reset.
func lowerCompat(req *containerCreateRequest, it *createIntent) {
	lowerCompatHostAccess(req, it)
	lowerCompatWorkload(req, it)
	lowerCompatConfinement(req, it)
	lowerCompatDevices(req, it)

	lowerCompatMountAccess(req, it)

	lowerCompatScalars(req, it)
	lowerCompatNetworks(req, it)
}

// lowerCompatScalars lowers the resource limits and the one-value and
// key-value fields the resource and scalar rules read. See
// lowerCompatHostAccess.
func lowerCompatScalars(req *containerCreateRequest, it *createIntent) {
	h := &req.HostConfig
	it.Res = resIntent{
		Mem:       h.Memory,
		Swap:      h.MemorySwap,
		CPUQuota:  h.CpuQuota,
		CPUPeriod: h.CpuPeriod,
		CPUShares: h.CpuShares,
		NanoCPUs:  h.NanoCpus,
		Pids:      h.PidsLimit,
	}

	it.Scalars.VolumesFrom = h.VolumesFrom
	it.Scalars.CgroupParent = h.CgroupParent
	it.Scalars.Groups = h.GroupAdd
	it.Scalars.ExtraHosts = h.ExtraHosts
	it.Scalars.Runtime = h.Runtime
	if h.OomScoreAdj != 0 {
		it.oomBuf = h.OomScoreAdj
		it.Scalars.OOMScoreAdj = &it.oomBuf
	}
	it.Scalars.StorageOpts = h.StorageOpt
	it.Scalars.Annotations = h.Annotations
	it.Scalars.Labels = req.Labels
	it.Scalars.Links = h.Links
	it.Scalars.VolumeDriver = h.VolumeDriver
}

// lowerCompatHostAccess lowers the privileged flag and the six namespace
// modes, the fields the host-access rules read. The inspector calls it alone
// until the rest of its rules move onto the intent, so lowerCompat starts with
// it and the rest follow.
func lowerCompatHostAccess(req *containerCreateRequest, it *createIntent) {
	h := &req.HostConfig
	it.Shape = createShapeCompat
	it.Privileged = h.Privileged
	it.NS[createNSNet] = lowerCompatNS(createNSNet, h.NetworkMode)
	it.NS[createNSPID] = lowerCompatNS(createNSPID, h.PidMode)
	it.NS[createNSIPC] = lowerCompatNS(createNSIPC, h.IpcMode)
	it.NS[createNSUser] = lowerCompatNS(createNSUser, h.UsernsMode)
	it.NS[createNSUTS] = lowerCompatNS(createNSUTS, h.UTSMode)
	it.NS[createNSCgroup] = lowerCompatNS(createNSCgroup, h.CgroupnsMode)
}

// lowerCompatWorkload lowers what the container is and runs: the image, user,
// read-only root, command, entrypoint, environment, health check and sysctls.
// See lowerCompatHostAccess.
func lowerCompatWorkload(req *containerCreateRequest, it *createIntent) {
	it.Image = req.Image
	it.User = req.User
	it.ReadonlyRootfs = req.HostConfig.ReadonlyRootfs
	it.Launch.Cmd = req.Cmd
	it.Launch.Entrypoint = req.Entrypoint
	it.Launch.Env = req.Env
	if req.Healthcheck != nil {
		it.Launch.Health[0] = req.Healthcheck.Test
	}
	it.Scalars.Sysctls = req.HostConfig.Sysctls
}

// lowerCompatNS normalises one HostConfig namespace mode. Compat takes
// "host", "container:<ref>" and, for a Podman upstream, "ns:<path>". NetworkMode
// is also a network name, so anything it holds that isn't one of the keywords
// below is a private network.
func lowerCompatNS(kind int, mode string) nsIntent {
	n := nsIntent{Raw: mode}
	trimmed := strings.TrimSpace(mode)
	switch {
	case trimmed == "" || strings.EqualFold(trimmed, "default"):
		n.Mode = nsDefault
	case strings.EqualFold(trimmed, "host"):
		n.Mode = nsHost
	case isNamespacePathMode(mode):
		n.Mode = nsPath
		n.Ref = strings.TrimSpace(trimmed[len("ns:"):])
	default:
		if ref, ok := ContainerNamespaceRef(mode); ok {
			n.Mode = nsContainer
			n.Ref = ref
			return n
		}
		n.Mode = compatPrivateNS(kind, trimmed)
	}
	return n
}

// compatPrivateNS classifies a compat mode that is none of default, host, path
// or a container join. A container: join with no ref is unknown, like any
// prefix the daemon would reject.
func compatPrivateNS(kind int, trimmed string) nsMode {
	if hasFoldPrefix(trimmed, "container:") || hasFoldPrefix(trimmed, "service:") {
		return nsUnknown
	}
	if strings.EqualFold(trimmed, "private") {
		return nsPrivate
	}
	switch kind {
	case createNSNet:
		// "bridge", "none", "pasta", "slirp4netns" and a user network name.
		return nsPrivate
	case createNSIPC:
		if strings.EqualFold(trimmed, "shareable") || strings.EqualFold(trimmed, "none") {
			return nsPrivate
		}
	}
	return nsUnknown
}

func hasFoldPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// lowerCompatMounts lowers every compat mount spelling: Binds, Mounts, Tmpfs
// and the Config.Volumes keys. Tmpfs and Config.Volumes are maps, so their
// entries are sorted by destination to keep the intent deterministic.
func lowerCompatMounts(req *containerCreateRequest, it *createIntent) {
	h := &req.HostConfig
	for _, bind := range h.Binds {
		it.lowerCompatBindString(bind, createOriginBinds)
	}
	for i := range h.Mounts {
		m := &h.Mounts[i]
		mount := mountIntent{
			Type:        m.Type,
			Source:      m.Source,
			Dest:        m.Target,
			Consistency: m.Consistency,
			Origin:      createOriginMounts,
		}
		switch {
		case strings.EqualFold(m.Type, "bind"):
			mount.Kind = mountBind
		case strings.EqualFold(m.Type, "volume"):
			mount.Kind = mountVolume
		case strings.EqualFold(m.Type, "tmpfs"):
			mount.Kind = mountTmpfs
		case strings.EqualFold(m.Type, "image"):
			mount.Kind = mountImage
		default:
			mount.Kind = mountOther
		}
		if m.BindOptions != nil && m.BindOptions.Propagation != "" {
			start := len(it.scratch)
			it.scratch = append(it.scratch, m.BindOptions.Propagation)
			mount.Options = it.window(start)
		}
		if m.VolumeOptions != nil {
			mount.Subpath = m.VolumeOptions.Subpath
			mount.VolumeSubpath = m.VolumeOptions.Subpath
			if dc := m.VolumeOptions.DriverConfig; dc != nil {
				mount.HasDriver = true
				mount.DriverName = dc.Name
				mount.DriverOpts = dc.Options
			}
		}
		if m.ImageOptions != nil {
			mount.ImageSubpath = m.ImageOptions.Subpath
			if mount.Subpath == "" {
				mount.Subpath = m.ImageOptions.Subpath
			}
		}
		if m.TmpfsOptions != nil {
			mount.TmpfsOpts = m.TmpfsOptions.Options
		}
		it.Mounts = append(it.Mounts, mount)
	}

	start := len(it.Mounts)
	for dest, options := range h.Tmpfs {
		it.Mounts = append(it.Mounts, mountIntent{
			Kind:    mountTmpfs,
			Dest:    dest,
			Options: it.splitOptions(options),
			Origin:  createOriginTmpfs,
			Raw:     options,
		})
	}
	sortMountsByDest(it.Mounts[start:])

	start = len(it.Mounts)
	for spec := range req.Volumes {
		it.lowerCompatBindString(spec, createOriginConfigVolumes)
	}
	// The gates visit the keys in spec order, so a body with two bad keys
	// always names the same one.
	slices.SortFunc(it.Mounts[start:], func(a, b mountIntent) int {
		return strings.Compare(a.Raw, b.Raw)
	})
}

func sortMountsByDest(mounts []mountIntent) {
	slices.SortFunc(mounts, func(a, b mountIntent) int {
		return cmp.Or(strings.Compare(a.Dest, b.Dest), strings.Compare(a.Source, b.Source), slices.Compare(a.Options, b.Options))
	})
}

// lowerCompatBindString lowers one "source:dest[:options]" string, or a bare
// container path, which is an anonymous volume. A source is a host path when
// it starts the way Podman reads a host path: "/", "./", "../" or "~".
// Anything else is a volume name.
func (it *createIntent) lowerCompatBindString(spec string, origin createOrigin) {
	source, rest, hasDest := strings.Cut(spec, ":")
	if !hasDest {
		it.Mounts = append(it.Mounts, mountIntent{Kind: mountVolume, Dest: spec, Origin: origin, Raw: spec})
		return
	}
	dest, options, _ := strings.Cut(rest, ":")
	kind := mountVolume
	if isHostPathSource(source) {
		kind = mountBind
	}
	it.Mounts = append(it.Mounts, mountIntent{
		Kind:    kind,
		Source:  source,
		Dest:    dest,
		Options: it.splitOptions(options),
		Origin:  origin,
		Raw:     spec,
	})
}

func isHostPathSource(source string) bool {
	return strings.HasPrefix(source, "/") ||
		strings.HasPrefix(source, "./") ||
		strings.HasPrefix(source, "../") ||
		strings.HasPrefix(source, "~") ||
		source == "." || source == ".."
}

// lowerCompatLog lowers HostConfig.LogConfig. A log option named "path" is the
// file the daemon writes the log to, so it is also a host path.
func lowerCompatLog(h *containerCreateHostConfig, it *createIntent) {
	it.Scalars.LogDriver = h.LogConfig.Type
	it.Scalars.LogOpts = h.LogConfig.Config
	start := len(it.HostPaths)
	for key, value := range h.LogConfig.Config {
		if logOptionNamesLogPath(key) {
			it.HostPaths = append(it.HostPaths, hostPathIntent{Kind: hostPathLogPath, Path: value})
		}
	}
	slices.SortFunc(it.HostPaths[start:], func(a, b hostPathIntent) int {
		return strings.Compare(a.Path, b.Path)
	})
}

// lowerCompatMountAccess lowers the mounts and the log path, the fields the
// mount and host path rules read. See lowerCompatHostAccess.
func lowerCompatMountAccess(req *containerCreateRequest, it *createIntent) {
	lowerCompatMounts(req, it)
	lowerCompatLog(&req.HostConfig, it)
}

// lowerCompatDevices lowers the devices, device requests and device cgroup
// rules. See lowerCompatHostAccess.
func lowerCompatDevices(req *containerCreateRequest, it *createIntent) {
	h := &req.HostConfig
	for _, device := range h.Devices {
		it.Devices = append(it.Devices, deviceIntent{HostPath: device.PathOnHost, Origin: createOriginDevices})
	}
	it.DeviceRequests = h.DeviceRequests
	it.CgroupRules = h.DeviceCgroupRules
	it.LimitRulesFrom = len(it.CgroupRules)
}

// lowerCompatConfinement lowers the capabilities and the security options. See
// lowerCompatHostAccess.
func lowerCompatConfinement(req *containerCreateRequest, it *createIntent) {
	it.CapAdd = req.HostConfig.CapAdd
	it.CapDrop = req.HostConfig.CapDrop
	lowerCompatSecurity(&req.HostConfig, it)
}

// lowerCompatSystemPaths records the first of MaskedPaths and ReadonlyPaths
// that replaces a daemon default set with a list compat refuses. A nil field was
// absent or JSON null, which the daemon fills with its own defaults.
func lowerCompatSystemPaths(h *containerCreateHostConfig, sec *secIntent) {
	if h.MaskedPaths != nil {
		if refusal, refused := systempaths.CheckMasked(*h.MaskedPaths); refused {
			sec.RefusedPathsField, sec.RefusedPaths = "MaskedPaths", refusal
		}
	}
	if sec.RefusedPathsField == "" && h.ReadonlyPaths != nil {
		if refusal, refused := systempaths.CheckReadonly(*h.ReadonlyPaths); refused {
			sec.RefusedPathsField, sec.RefusedPaths = "ReadonlyPaths", refusal
		}
	}
	if sec.RefusedPathsField != "" {
		sec.SystemPathsUnconfined = true
	}
}

// lowerCompatSecurity folds HostConfig.SecurityOpt, MaskedPaths and
// ReadonlyPaths into Sec. A seccomp= or apparmor= entry is a profile, label=
// is an SELinux option, and no-new-privileges follows the same reading
// hasNoNewPrivileges gives it: any entry that isn't true makes it false.
func lowerCompatSecurity(h *containerCreateHostConfig, it *createIntent) {
	sec := &it.Sec
	for _, raw := range h.SecurityOpt {
		if denyWritableCgroupsReason(raw) != "" {
			sec.WritableCgroups = true
			sec.Order = append(sec.Order, secRef{Kind: secRefWritable})
		}
		kind, value, ok := parseSecurityOpt(raw)
		if !ok {
			continue
		}
		switch kind {
		case "seccomp":
			sec.Order = append(sec.Order, secRef{Kind: secRefSeccomp, Idx: len(sec.Seccomp.Entries)})
			sec.Seccomp.Entries = append(sec.Seccomp.Entries, secProfile{Value: value, Inline: isInlineSeccompProfile(value)})
		case "apparmor":
			sec.Order = append(sec.Order, secRef{Kind: secRefAppArmor, Idx: len(sec.AppArmor.Entries)})
			sec.AppArmor.Entries = append(sec.AppArmor.Entries, secProfile{Value: value})
		case "label":
			sec.Order = append(sec.Order, secRef{Kind: secRefLabel, Idx: len(sec.SELinux)})
			sec.SELinux = append(sec.SELinux, value)
		case "proc-opts":
			for option := range strings.SplitSeq(value, ",") {
				sec.addProcOption(option)
			}
		case "systempaths":
			// Lowered, not folded: ToLower maps U+0130 to "i", which EqualFold
			// doesn't, and the gate has always matched on the lowered value.
			if strings.ToLower(strings.TrimSpace(value)) == "unconfined" {
				sec.SystemPathsUnconfined = true
				sec.Order = append(sec.Order, secRef{Kind: secRefSystemPaths})
			}
		}
	}
	lowerCompatSystemPaths(h, sec)
	sec.NoNewPrivs = compatNoNewPrivs(h.SecurityOpt)
}

// compatNoNewPrivs is hasNoNewPrivileges as a tri-state. An absent entry is
// unset, as libpod's false is, since a libpod bool can't say "set to false".
func compatNoNewPrivs(securityOpt []string) triState {
	state := triUnset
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
			return triFalse
		}
		state = triTrue
	}
	return state
}

// lowerCompatEndpoints lowers the endpoint configs and the container-wide
// MacAddress, which is all the endpoint and MAC dimensions read. Endpoints are
// sorted by network name, as denyNetworkingConfigReason visits them. The
// inspector calls it ahead of those dimensions only, so a body that an earlier
// check denies doesn't pay for a large EndpointsConfig.
func lowerCompatEndpoints(req *containerCreateRequest, it *createIntent) {
	if strings.TrimSpace(req.MacAddress) != "" {
		it.Endpoints = append(it.Endpoints, endpointIntent{HasMAC: true, Legacy: true})
	}
	for name, ep := range req.NetworkingConfig.EndpointsConfig {
		endpoint := endpointIntent{Network: name}
		if ep != nil {
			it.lowerCompatEndpoint(ep, &endpoint)
			endpoint.Undecodable = ep.Undecodable
		}
		it.Endpoints = append(it.Endpoints, endpoint)
	}
	slices.SortFunc(it.Endpoints, compareEndpoints)
	lowerNetworkModeOptions(req.HostConfig.NetworkMode, &it.ModeEndpoint)
}

// lowerNetworkModeOptions reads the endpoint settings Podman's compat create
// takes after a network name, such as "net:ip=10.0.0.5,alias=web" (Podman
// 6.2.1, pkg/specgen/namespaces.go parseBridgeNetworkOptions). A key it doesn't
// know becomes a driver option there, so one does here too. pasta and
// slirp4netns options are something else, see HostStackReason.
func lowerNetworkModeOptions(mode string, out *endpointIntent) {
	name, options, _ := strings.Cut(mode, ":")
	// A namespace path in any case needs the host gate, which is wider.
	if options == "" || isNamespacePathMode(mode) {
		return
	}
	// Podman compares these exactly, so "Pasta" is a network's name.
	switch name {
	case "container", "pasta", "slirp4netns":
		return
	}
	for option := range strings.SplitSeq(options, ",") {
		key, value, _ := strings.Cut(option, "=")
		switch key {
		case "ip", "ip6":
			out.StaticIPs = append(out.StaticIPs, value)
		case "mac":
			out.HasMAC = true
		case "alias":
			out.Aliases = append(out.Aliases, value)
		default:
			out.DriverOpts++
		}
	}
}

// lowerCompatNetworks lowers NetworkMode's network name and the endpoint
// configs. Nets is the sorted union of the names. No create dimension reads it,
// so the inspector uses lowerCompatEndpoints instead. The network exposure
// guard adds the ports through lowerCompatExposure.
func lowerCompatNetworks(req *containerCreateRequest, it *createIntent) {
	it.NS[createNSNet] = lowerCompatNS(createNSNet, req.HostConfig.NetworkMode)
	lowerCompatEndpoints(req, it)
	for i := range it.Endpoints {
		if !it.Endpoints[i].Legacy {
			it.Nets = append(it.Nets, it.Endpoints[i].Network)
		}
	}
	// The endpoints are sorted and their names are map keys, so Nets is sorted
	// and unique already. The mode's own network joins it in place.
	if name, ok := compatNetworkName(req.HostConfig.NetworkMode); ok {
		if i, found := slices.BinarySearch(it.Nets, name); !found {
			it.Nets = slices.Insert(it.Nets, i, name)
		}
	}
}

// compareEndpoints orders endpoints by network name, the legacy unnamed one
// first.
func compareEndpoints(a, b endpointIntent) int {
	if a.Legacy != b.Legacy {
		if a.Legacy {
			return -1
		}
		return 1
	}
	return strings.Compare(a.Network, b.Network)
}

// compatNetworkName is the network a NetworkMode names, as
// dockerNetworkModeRefs reads it: every mode that isn't a keyword or a
// namespace join is a network name.
func compatNetworkName(mode string) (string, bool) {
	lower := strings.ToLower(strings.TrimSpace(mode))
	switch {
	case mode == "" || mode == "default" || mode == "none" || mode == "host":
		return "", false
	case strings.HasPrefix(lower, "container:"), strings.HasPrefix(lower, "ns:"), strings.HasPrefix(lower, "service:"),
		lower == "slirp4netns", lower == "pasta":
		return "", false
	}
	return mode, true
}

func (it *createIntent) lowerCompatEndpoint(ep *networkEndpointConfig, out *endpointIntent) {
	start := len(it.scratch)
	if ep.IPAMConfig != nil {
		it.appendNonBlank(ep.IPAMConfig.IPv4Address)
		it.appendNonBlank(ep.IPAMConfig.IPv6Address)
		out.LinkLocalIPs = ep.IPAMConfig.LinkLocalIPs
	}
	it.appendNonBlank(ep.IPAddress)
	it.appendNonBlank(ep.Gateway)
	it.appendNonBlank(ep.IPv6Gateway)
	it.appendNonBlank(ep.GlobalIPv6Address)
	out.StaticIPs = it.window(start)
	out.StaticPrefix = ep.IPPrefixLen != 0 || ep.GlobalIPv6PrefixLen != 0
	out.HasMAC = strings.TrimSpace(ep.MacAddress) != ""
	out.Aliases = ep.Aliases
	out.HasDNSNames = len(ep.DNSNames) > 0
	out.Links = ep.Links
	out.DriverOpts = len(ep.DriverOpts)
	out.GwPriority = ep.GwPriority
	out.NetworkID = ep.NetworkID.Value
	out.NetworkIDNotString = ep.NetworkID.NotString
}

func (it *createIntent) appendNonBlank(value string) {
	if strings.TrimSpace(value) != "" {
		it.scratch = append(it.scratch, value)
	}
}

// ---------------------------------------------------------------------------
// Libpod
// ---------------------------------------------------------------------------

// lowerLibpod fills it from a decoded POST /libpod/containers/create body. it
// must be freshly acquired or reset. Unlike compat it allocates: the env map is
// joined into "k=v" strings and each device cgroup rule is rendered in Docker's
// form.
func lowerLibpod(req *libpodContainerCreateRequest, it *createIntent) {
	lowerLibpodHostAccess(req, it)
	lowerLibpodWorkload(req, it)
	lowerLibpodConfinement(req, it)
	lowerLibpodDeviceAccess(req, it)

	lowerLibpodMountAccess(req, it)

	lowerLibpodScalars(req, it)
	lowerLibpodNetworks(req, it)
	lowerLibpodReferences(req, it)
	lowerLibpodSecrets(req, it)
}

// lowerLibpodScalars lowers the resource limits and the one-value and
// key-value fields the resource and scalar rules read, the log driver
// included. See lowerLibpodHostAccess.
func lowerLibpodScalars(req *libpodContainerCreateRequest, it *createIntent) {
	lowerLibpodResources(req, it)
	lowerLibpodNames(req, it)
	it.Scalars.OOMScoreAdj = req.OOMScoreAdj
	it.Scalars.StorageOpts = req.StorageOpts
	it.Scalars.Annotations = req.Annotations
	it.Scalars.Labels = req.Labels
	it.Scalars.LogDriver = req.LogConfiguration.Driver
	it.Scalars.LogOpts = req.LogConfiguration.Options
	it.Scalars.Unified = req.Unified
	it.Scalars.ImageVolumeMode = req.ImageVolumeMode
	it.Scalars.Systemd = req.Systemd
	lowerLibpodIDMappings(req, it)
}

// lowerLibpodIDMappings lowers whether idmappings ask for anything but the
// default mapping. A pod create carries the same field.
func lowerLibpodIDMappings(req *libpodContainerCreateRequest, it *createIntent) {
	idm := &req.IDMapping
	it.Scalars.CustomIDMappings = len(idm.UIDMap) > 0 || len(idm.GIDMap) > 0 || idm.AutoUserNs
}

// lowerLibpodNames lowers the fields the container-parity rules read:
// volumes_from, cgroup_parent, groups, hostadd and oci_runtime. A pod create
// carries the first two.
func lowerLibpodNames(req *libpodContainerCreateRequest, it *createIntent) {
	it.Scalars.VolumesFrom = req.VolumesFrom
	it.Scalars.CgroupParent = req.CgroupParent
	it.Scalars.Groups = req.Groups
	it.Scalars.ExtraHosts = req.HostAdd
	it.Scalars.Runtime = req.OCIRuntime
}

// lowerLibpodResources lowers the limits Podman ends up with, so the unified
// cgroup v2 overlay is applied here.
func lowerLibpodResources(req *libpodContainerCreateRequest, it *createIntent) {
	limits := overlayLibpodCreateUnified(req.ResourceLimits, req.Unified)
	it.pidsBuf = limits.Pids.Limit
	it.Res = libpodResourceIntent(limits, req.CgroupsMode, &it.pidsBuf)
}

func libpodResourceIntent(limits libpodResourceLimits, cgroupsMode string, pids *int64) resIntent {
	return resIntent{
		Mem:       limits.Memory.Limit,
		Swap:      limits.Memory.Swap,
		CPUQuota:  limits.CPU.Quota,
		CPUPeriod: clampUint64(limits.CPU.Period),
		CPUShares: clampUint64(limits.CPU.Shares),
		Pids:      pids,

		CgroupsMode: cgroupsMode,
	}
}

func lowerLibpodCeilingResources(req *libpodContainerCreateRequest, it *createIntent) {
	base := req.ResourceLimits
	native := normalizeLibpodCeilingResources(base, base.Unified)
	it.ceilingResources = append(it.ceilingResources, libpodResourceIntent(native, req.CgroupsMode, &native.Pids.Limit))
	if len(req.Unified) == 0 {
		return
	}

	// The native API forwards resource_limits.unified to the runtime. Bound
	// the historical top-level form as well, without relying on it for a limit
	// that is absent from the runtime's resource payload.
	unified := make(map[string]string, len(base.Unified)+len(req.Unified))
	maps.Copy(unified, base.Unified)
	maps.Copy(unified, req.Unified)
	withTopLevel := normalizeLibpodCeilingResources(base, unified)
	it.ceilingResources = append(it.ceilingResources, libpodResourceIntent(withTopLevel, req.CgroupsMode, &withTopLevel.Pids.Limit))
}

func normalizeLibpodCeilingResources(base libpodResourceLimits, unified map[string]string) libpodResourceLimits {
	limits := overlayLibpodCreateUnified(base, unified)
	limits.Memory.Swap = nativeCombinedLimit(base.Memory, limits.Memory.Limit, unified)
	if value, ok := unified["cpu.max"]; ok {
		quota, period := nativeCPUCeiling(value, clampUint64(base.CPU.Period))
		limits.CPU.Quota = quota
		limits.CPU.Period = uint64(max(period, 0)) // #nosec G115 -- period is nonnegative.
	}
	return limits
}

// lenientString decodes a JSON string and leaves anything else empty, so a
// field a gate doesn't read can be typed without turning a body the daemon
// would answer for itself into a malformed one here.
type lenientString string

func (s *lenientString) UnmarshalJSON(data []byte) error {
	var value string
	if json.Unmarshal(data, &value) == nil {
		*s = lenientString(value)
	}
	return nil
}

// lowerLibpodReferences lowers the references no rule reads yet: the Source
// of each image volume and of each secrets[] entry, and dependencyContainers.
// They are read the way the owner-isolation collectors read them, and an entry
// of another type counts as none. cni_networks is not lowered: the typed request
// has no field for it, because a field would make it a known root field. The golden reference file is
// what looks at them, so the inspector doesn't pay for them.
func lowerLibpodReferences(req *libpodContainerCreateRequest, it *createIntent) {
	imageVolume := 0
	for i := range it.Mounts {
		if it.Mounts[i].Origin != createOriginImageVolumes || imageVolume >= len(req.ImageVolumes) {
			continue
		}
		var volume struct {
			Source lenientString `json:"Source"`
		}
		if json.Unmarshal(req.ImageVolumes[imageVolume], &volume) == nil {
			it.Mounts[i].Source = string(volume.Source)
		}
		imageVolume++
	}

	if len(req.Secrets) > 0 {
		var secrets []*struct {
			Source lenientString `json:"Source"`
		}
		start := len(it.scratch)
		if json.Unmarshal(req.Secrets, &secrets) == nil {
			for _, secret := range secrets {
				if secret != nil {
					it.scratch = append(it.scratch, string(secret.Source))
				}
			}
		}
		it.Scalars.Secrets = it.window(start)
	}

	if len(req.DependencyContainers) > 0 {
		start := len(it.scratch)
		it.scratch = appendLenientStrings(it.scratch, req.DependencyContainers)
		it.Scalars.DependsOn = it.window(start)
	}
}

func appendLenientStrings(dst []string, raw json.RawMessage) []string {
	var names []lenientString
	if json.Unmarshal(raw, &names) != nil {
		return dst
	}
	for _, name := range names {
		dst = append(dst, string(name))
	}
	return dst
}

func clampUint64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// lowerLibpodWorkload lowers the libpod counterpart of lowerCompatWorkload.
func lowerLibpodWorkload(req *libpodContainerCreateRequest, it *createIntent) {
	it.Image = req.Image
	it.User = req.User
	it.ReadonlyRootfs = req.ReadOnlyFilesystem
	it.Scalars.Sysctls = req.Sysctl
	lowerLibpodLaunch(req, it)
}

func lowerLibpodLaunch(req *libpodContainerCreateRequest, it *createIntent) {
	it.Launch.Cmd = req.Command
	it.Launch.Entrypoint = req.Entrypoint
	if len(req.Env) > 0 {
		start := len(it.scratch)
		for name, value := range req.Env {
			it.scratch = append(it.scratch, name+"="+value)
		}
		env := it.window(start)
		slices.Sort(env)
		it.Launch.Env = env
	}
	if req.HealthConfig != nil {
		it.Launch.Health[0] = req.HealthConfig.Test
	}
	if req.StartupHealthConfig != nil {
		it.Launch.Health[1] = req.StartupHealthConfig.Test
	}
	it.Launch.HostEnvSources = hostEnvSources{
		EnvHost:   req.EnvHost,
		HTTPProxy: req.HTTPProxy != nil && *req.HTTPProxy,
		Secrets:   req.EnvSecrets,
		Merge:     req.EnvMerge,
	}
}

// lowerLibpodHostAccess lowers the privileged flag, the six namespace objects
// and the pod join, the fields the host-access rules read. See
// lowerCompatHostAccess.
func lowerLibpodHostAccess(req *libpodContainerCreateRequest, it *createIntent) {
	it.Shape = createShapeLibpod
	it.Privileged = req.Privileged
	it.PodJoin = req.Pod
	it.NS[createNSNet] = lowerLibpodNS(libpodNetNS, req.NetNS)
	it.NS[createNSPID] = lowerLibpodNS(libpodPidNS, req.PidNS)
	it.NS[createNSIPC] = lowerLibpodNS(libpodIpcNS, req.IpcNS)
	it.NS[createNSUser] = lowerLibpodNS(libpodUserNS, req.UserNS)
	it.NS[createNSUTS] = lowerLibpodNS(libpodUtsNS, req.UtsNS)
	it.NS[createNSCgroup] = lowerLibpodNS(libpodCgroupNS, req.CgroupNS)
}

// lowerLibpodNS normalises one specgen namespace object. The host, path and
// container checks are as loose as libpodNamespace's own (case and
// surrounding space), so a spelling Podman would refuse is still seen as what
// it would be. The rest of the modes are matched byte for byte, as Podman does.
func lowerLibpodNS(kind libpodNamespaceKind, ns libpodNamespace) nsIntent {
	n := nsIntent{Raw: ns.NSMode}
	switch {
	case ns.isHost():
		n.Mode = nsHost
	case ns.isPath():
		n.Mode = nsPath
		n.Ref = strings.TrimSpace(ns.Value)
	default:
		if ref, ok := ns.containerRef(); ok {
			n.Mode = nsContainer
			n.Ref = ref
			return n
		}
		switch {
		case strings.EqualFold(strings.TrimSpace(ns.NSMode), "container"):
			// A join with no target. Podman rejects it.
			n.Mode = nsUnknown
		case ns.NSMode == "" || ns.NSMode == "default":
			n.Mode = nsDefault
		case kind.knowsMode(ns.NSMode):
			n.Mode = nsPrivate
		default:
			n.Mode = nsUnknown
		}
	}
	return n
}

// lowerLibpodMounts lowers mounts[], volumes[], overlay_volumes[] and
// image_volumes[]. A mount is a bind when its type says so or its options
// carry bind or rbind, which is how the bind gate reads it, since the kernel
// treats those options as a host bind on any type.
func lowerLibpodMounts(req *libpodContainerCreateRequest, it *createIntent) {
	for i := range req.Mounts {
		m := &req.Mounts[i]
		mount := mountIntent{
			Type:    m.Type,
			Source:  m.Source,
			Dest:    m.Destination,
			Options: m.Options,
			Origin:  createOriginMounts,
		}
		switch {
		case strings.EqualFold(m.Type, "bind") || slices.Contains(m.Options, "bind") || slices.Contains(m.Options, "rbind"):
			mount.Kind = mountBind
		case strings.EqualFold(m.Type, "tmpfs"):
			mount.Kind = mountTmpfs
		case strings.EqualFold(m.Type, "image"):
			mount.Kind = mountImage
		default:
			mount.Kind = mountOther
		}
		it.Mounts = append(it.Mounts, mount)
	}
	for i := range req.OverlayVolumes {
		o := &req.OverlayVolumes[i]
		it.Mounts = append(it.Mounts, mountIntent{
			Kind:    mountOverlay,
			Source:  o.Source,
			Dest:    o.Destination,
			Options: o.Options,
			Origin:  createOriginOverlay,
		})
	}
	for i := range req.Volumes {
		v := &req.Volumes[i]
		it.Mounts = append(it.Mounts, mountIntent{
			Kind:    mountVolume,
			Source:  v.Name,
			Dest:    v.Dest,
			Options: v.Options,
			Subpath: v.SubPath,
			Origin:  createOriginVolumes,
		})
	}
	// Each image volume mounts another image's filesystem. Only the count and
	// the destination are read, so the entries carry no source. One that
	// doesn't decode has no destination, and Podman refuses the body.
	for _, raw := range req.ImageVolumes {
		var volume struct{ Destination string }
		_ = json.Unmarshal(raw, &volume)
		it.Mounts = append(it.Mounts, mountIntent{Kind: mountImage, Dest: volume.Destination, Origin: createOriginImageVolumes})
	}
}

func lowerLibpodHostPaths(req *libpodContainerCreateRequest, it *createIntent) {
	it.RootfsPropagation = req.RootfsPropagation
	if req.Rootfs != "" {
		it.HostPaths = append(it.HostPaths, hostPathIntent{Kind: hostPathRootfs, Path: req.Rootfs, Overlay: req.RootfsOverlay})
	}
	if req.InitPath != "" {
		it.HostPaths = append(it.HostPaths, hostPathIntent{Kind: hostPathInit, Path: req.InitPath})
	}
	if req.ConmonPidFile != "" {
		it.HostPaths = append(it.HostPaths, hostPathIntent{Kind: hostPathConmonPid, Path: req.ConmonPidFile})
	}
	if req.BaseHostsFile != "" {
		it.HostPaths = append(it.HostPaths, hostPathIntent{Kind: hostPathBaseHosts, Path: req.BaseHostsFile})
	}
	if req.LogConfiguration.Path != "" {
		it.HostPaths = append(it.HostPaths, hostPathIntent{Kind: hostPathLogPath, Path: req.LogConfiguration.Path})
	}
	if req.HealthLogDestination != "" {
		it.HostPaths = append(it.HostPaths, hostPathIntent{Kind: hostPathHealthLog, Path: req.HealthLogDestination})
	}
}

// lowerLibpodMountAccess lowers the mounts and the host paths. See
// lowerLibpodHostAccess.
func lowerLibpodMountAccess(req *libpodContainerCreateRequest, it *createIntent) {
	lowerLibpodMounts(req, it)
	lowerLibpodHostPaths(req, it)
}

// lowerLibpodDeviceAccess lowers the devices, GPUs and device cgroup rules. See
// lowerLibpodHostAccess.
func lowerLibpodDeviceAccess(req *libpodContainerCreateRequest, it *createIntent) {
	lowerLibpodDevices(req, it)
	it.GPUs = req.GPUs
	lowerLibpodCgroupRules(req, it)
}

// lowerLibpodDevices lowers devices[], host_device_list[] and devices_from[].
// devices_from is inert in Podman today and any value is refused, so each entry
// is carried as a device of its own origin.
func lowerLibpodDevices(req *libpodContainerCreateRequest, it *createIntent) {
	for _, device := range req.Devices {
		it.Devices = append(it.Devices, lowerLibpodDevice(device, createOriginDevices))
	}
	for _, device := range req.HostDeviceList {
		it.Devices = append(it.Devices, lowerLibpodDevice(device, createOriginHostDeviceList))
	}
	for _, from := range req.DevicesFrom {
		it.Devices = append(it.Devices, deviceIntent{HostPath: from, Origin: createOriginDevicesFrom})
	}
}

func lowerLibpodDevice(device libpodDevice, origin createOrigin) deviceIntent {
	// A fully qualified CDI name is kept whole: it can carry a colon of its
	// own, which the host-path split would cut in half.
	if qualifiedCDIDevice.MatchString(device.Path) {
		return deviceIntent{HostPath: device.Path, CDI: true, Origin: origin, Raw: device.Path}
	}
	hostPath, _ := splitLibpodDevicePath(device.Path)
	return deviceIntent{HostPath: hostPath, Origin: origin, Raw: device.Path}
}

// lowerLibpodCgroupRules renders device_cgroup_rule and the allow entries of
// resource_limits.devices in Docker's "<type> <major>:<minor> <perms>" form.
// An allow:false entry is a deny rule and grants nothing.
func lowerLibpodCgroupRules(req *libpodContainerCreateRequest, it *createIntent) {
	start := len(it.scratch)
	for _, rule := range req.DeviceCgroupRule {
		it.scratch = append(it.scratch, rule.docker())
	}
	limitsFrom := len(it.scratch) - start
	for _, rule := range req.ResourceLimits.Devices {
		if rule.Allow {
			it.scratch = append(it.scratch, rule.docker())
		}
	}
	it.CgroupRules = it.window(start)
	it.LimitRulesFrom = limitsFrom
}

// lowerLibpodConfinement lowers the libpod counterpart of
// lowerCompatConfinement.
func lowerLibpodConfinement(req *libpodContainerCreateRequest, it *createIntent) {
	it.CapAdd = req.CapAdd
	it.CapDrop = req.CapDrop
	lowerLibpodSecurity(req, it)
}

// lowerLibpodSecurity folds the libpod security fields into Sec. An empty
// seccomp_profile_path or apparmor_profile is the default, so it is no entry.
// seccomp_profile is the inline profile and is an entry of its own, since
// Podman reads it ahead of the path. unmask names paths to unmask and any value
// is the systempaths=unconfined equivalent.
func lowerLibpodSecurity(req *libpodContainerCreateRequest, it *createIntent) {
	sec := &it.Sec
	sec.SeccompPolicy = req.SeccompPolicy
	if path := strings.TrimSpace(req.SeccompProfilePath); path != "" {
		sec.Seccomp.Entries = append(sec.Seccomp.Entries, secProfile{Value: path})
	}
	if req.SeccompProfile != "" {
		sec.Seccomp.Entries = append(sec.Seccomp.Entries, secProfile{Value: strings.TrimSpace(req.SeccompProfile), Inline: true})
	}
	if profile := strings.TrimSpace(req.ApparmorProfile); profile != "" {
		sec.AppArmor.Entries = append(sec.AppArmor.Entries, secProfile{Value: profile})
	}
	for _, opt := range req.SelinuxOpts {
		sec.SELinux = append(sec.SELinux, strings.TrimSpace(opt))
	}
	if req.LabelNested {
		sec.SELinux = append(sec.SELinux, "nested")
	}
	if req.NoNewPrivileges {
		sec.NoNewPrivs = triTrue
	}
	sec.SystemPathsUnconfined = len(req.Unmask) > 0
	for _, option := range req.ProcfsOpts {
		sec.addProcOption(option)
	}
}

// addProcOption records option if it is the first refused one.
func (sec *secIntent) addProcOption(option string) {
	if !sec.ProcOptRefused && !procOptionAllowed(option) {
		sec.ProcOptRefused, sec.RefusedProcOpt = true, option
	}
}

// lowerLibpodNetworks lowers the network namespace, the pod join and the
// Networks map. Endpoints and Nets are sorted by network name. The network
// exposure guard adds the ports through lowerLibpodExposure.
func lowerLibpodNetworks(req *libpodContainerCreateRequest, it *createIntent) {
	lowerLibpodNetworkMode(req, it)
	lowerLibpodEndpoints(req, it)
}

// lowerLibpodNetworkMode lowers the pod join and the namespace the networks
// attach through, which checks ahead of the endpoints read.
func lowerLibpodNetworkMode(req *libpodContainerCreateRequest, it *createIntent) {
	it.PodJoin = req.Pod
	it.NS[createNSNet] = lowerLibpodNS(libpodNetNS, req.NetNS)
}

// lowerLibpodEndpoints lowers the Networks map, the one field that grows with
// the body. The inspector runs it just before the first check that reads the
// endpoints, so a body an earlier check denies never pays for it.
func lowerLibpodEndpoints(req *libpodContainerCreateRequest, it *createIntent) {
	for name, opts := range req.Networks {
		endpoint := endpointIntent{Network: name}
		if opts != nil {
			endpoint.StaticIPs = opts.StaticIPs
			endpoint.HasMAC = len(opts.StaticMAC) > 0
			endpoint.Aliases = opts.Aliases
			endpoint.DriverOpts = len(opts.Options)
		}
		it.Endpoints = append(it.Endpoints, endpoint)
		it.Nets = append(it.Nets, name)
	}
	slices.SortFunc(it.Endpoints, compareEndpoints)
	slices.Sort(it.Nets)
}
