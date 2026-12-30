package filter

import (
	"encoding/json"
	"sync"
)

// container_create_types.go holds the on-wire JSON shapes that the
// /containers/create inspector decodes from request bodies. The split keeps
// container_create.go focused on policy logic and ensures schema additions
// (new HostConfig fields, new Mount kinds, etc.) land in one obvious place.
// A schema addition also has to be added to resetForReuse below, which
// TestContainerCreateRequestResetForReuseClearsEveryField enforces.

// AllowedDeviceRequestEntry is the public wire type that operators populate
// in YAML to allowlist GPU/accelerator HostConfig.DeviceRequests entries.
type AllowedDeviceRequestEntry struct {
	Driver              string
	AllowedCapabilities [][]string
	MaxCount            *int
	// DeviceIDs, when non-empty, pins the request to an exact set of device
	// IDs (for example CDI names such as nvidia.com/gpu=0). Every ID in the
	// request must equal a listed ID byte for byte, and a request with no IDs
	// or with a non-zero Count (Docker rejects both together) is refused.
	DeviceIDs []string
	// Count, when non-nil, requires the request Count to equal it exactly.
	Count *int
	// Options, when non-empty, lists the only DeviceRequest Options entries a
	// request may carry. Each request key and value must equal a listed pair
	// byte for byte; a request with no Options still matches.
	Options map[string]string
	// AllowEmptyDriver also matches a request whose Driver is exactly empty.
	// Every other limit on the entry still applies. Such a request may name
	// DeviceIDs only against an entry that lists DeviceIDs, and may not carry
	// an empty capability set.
	AllowEmptyDriver bool
}

// allowedDeviceRequestEntry is the pre-processed form stored in
// containerCreatePolicy after canonicalization.
type allowedDeviceRequestEntry struct {
	driver              string     // lowercase
	allowedCapabilities [][]string // each inner slice sorted + deduped
	maxCount            *int
	deviceIDs           []string          // exact, case-sensitive; empty means unconstrained
	count               *int              // exact request Count; nil means unconstrained
	options             map[string]string // exact allowed Options entries; empty means unconstrained
	allowEmptyDriver    bool              // also matches a request with an empty Driver
}

// dockerDeviceRequest mirrors the Docker API HostConfig.DeviceRequests element.
type dockerDeviceRequest struct {
	Driver       string            `json:"Driver"`
	Count        int               `json:"Count"`
	DeviceIDs    []string          `json:"DeviceIDs"`
	Capabilities [][]string        `json:"Capabilities"`
	Options      map[string]string `json:"Options"`
}

// containerCreateArgv also accepts Docker's legacy single-string shape. Like
// Moby's StrSlice decoder, a string is one argument, never shell-split.
type containerCreateArgv []string

func (a *containerCreateArgv) UnmarshalJSON(data []byte) error {
	var argv []string
	if err := json.Unmarshal(data, &argv); err == nil {
		*a = argv
		return nil
	}
	var argument string
	if err := json.Unmarshal(data, &argument); err != nil {
		return err
	}
	*a = []string{argument}
	return nil
}

// containerCreateHealthcheck is the part of Config.Healthcheck the policy
// reads: the Test argv whose first element selects NONE, CMD or CMD-SHELL.
type containerCreateHealthcheck struct {
	Test []string `json:"Test"`
}

type containerCreateRequest struct {
	Cmd        containerCreateArgv       `json:"Cmd"`
	Entrypoint containerCreateArgv       `json:"Entrypoint"`
	Env        []string                  `json:"Env"`
	Image      string                    `json:"Image"`
	HostConfig containerCreateHostConfig `json:"HostConfig"`
	User       string                    `json:"User"`
	Labels     map[string]string         `json:"Labels"`
	// Healthcheck is Config.Healthcheck. Its Test is a command the daemon
	// runs inside the container on a timer, so it is held to the command
	// policy like Cmd and Entrypoint. See createLaunchPolicy.healthcheckDenyReason.
	Healthcheck *containerCreateHealthcheck `json:"Healthcheck"`
	// Volumes is Config.Volumes, the container paths an anonymous volume is
	// created at. dockerd reads each key as a path and nothing else. A Podman
	// upstream appends each key to the same "-v" list HostConfig.Binds feeds,
	// so a key spelled "/etc:/h" is a bind mount there. See
	// denyVolumeSpecReason in container_create.go, which checks the keys that
	// have ":/" in them the way Binds entries are checked. A container path
	// with a mode ("/data:z") has none and passes.
	Volumes map[string]struct{} `json:"Volumes"`
	// MacAddress is the deprecated, top-level (pre-API-1.44) container-wide
	// MAC address field. The daemon still honors it, applying it to the
	// container's primary network endpoint exactly like
	// NetworkingConfig.EndpointsConfig[*].MacAddress does — see
	// evalRootMAC in create_policy_scalars.go for why it is gated
	// identically to that field rather than left as an unchecked bypass.
	MacAddress       string                          `json:"MacAddress"`
	NetworkingConfig containerCreateNetworkingConfig `json:"NetworkingConfig"`
}

// containerCreateNetworkingConfig mirrors the Docker API
// NetworkingConfig object POST /containers/create accepts alongside
// HostConfig: a per-network-name map of endpoint settings applied when the
// container is attached to each network at create time. The daemon connects
// every entry here the same way POST /networks/*/connect does, so it carries
// the identical endpoint-config attack surface (static IP, MAC, links,
// driver opts) — see denyNetworkingConfigReason.
type containerCreateNetworkingConfig struct {
	EndpointsConfig endpointConfigMap `json:"EndpointsConfig"`
}

type containerCreateHostConfig struct {
	Privileged  bool   `json:"Privileged"`
	NetworkMode string `json:"NetworkMode"`
	// PortBindings and PublishAllPorts stay raw: only the network exposure gates
	// read them, and they read them from the lowered intent, so a body that
	// spells one oddly still decodes here.
	PortBindings      json.RawMessage         `json:"PortBindings"`
	PublishAllPorts   json.RawMessage         `json:"PublishAllPorts"`
	PidMode           string                  `json:"PidMode"`
	IpcMode           string                  `json:"IpcMode"`
	UsernsMode        string                  `json:"UsernsMode"`
	CgroupnsMode      string                  `json:"CgroupnsMode"`
	Binds             []string                `json:"Binds"`
	Mounts            []containerCreateMount  `json:"Mounts"`
	Tmpfs             map[string]string       `json:"Tmpfs"`
	Devices           []containerCreateDevice `json:"Devices"`
	DeviceRequests    []dockerDeviceRequest   `json:"DeviceRequests"`
	DeviceCgroupRules []string                `json:"DeviceCgroupRules"`
	SecurityOpt       []string                `json:"SecurityOpt"`
	CapAdd            []string                `json:"CapAdd"`
	CapDrop           []string                `json:"CapDrop"`
	ReadonlyRootfs    bool                    `json:"ReadonlyRootfs"`
	Memory            int64                   `json:"Memory"`
	MemorySwap        int64                   `json:"MemorySwap"`
	MemoryReservation int64                   `json:"MemoryReservation"`
	NanoCpus          int64                   `json:"NanoCpus"`
	CpuQuota          int64                   `json:"CpuQuota"`
	CpuPeriod         int64                   `json:"CpuPeriod"`
	CpuShares         int64                   `json:"CpuShares"`
	PidsLimit         *int64                  `json:"PidsLimit"`
	Sysctls           map[string]string       `json:"Sysctls"`
	VolumesFrom       []string                `json:"VolumesFrom"`
	UTSMode           string                  `json:"UTSMode"`
	CgroupParent      string                  `json:"CgroupParent"`
	GroupAdd          []string                `json:"GroupAdd"`
	ExtraHosts        []string                `json:"ExtraHosts"`
	// OomScoreAdj, StorageOpt and VolumeDriver are held by the opt-in
	// deny_negative_oom_score_adj, allow_storage_opts and
	// allowed_volume_drivers gates. See evalVolumeDrivers in create_policy_scalars.go.
	OomScoreAdj  int               `json:"OomScoreAdj"`
	StorageOpt   map[string]string `json:"StorageOpt"`
	VolumeDriver string            `json:"VolumeDriver"`
	// Links is the legacy HostConfig.Links ("container:alias"). dockerd
	// registers each one as a container name under the linking container, so
	// a link to a foreign container makes /<linker>/<alias> an alias the
	// victim answers to on every container route that takes a slash-bearing
	// name, and on Docker 28 and older it injects the target's environment
	// into the linker. Podman rejects the field. See the Links refusal in
	// containerCreatePolicy.inspect.
	Links   []string `json:"Links"`
	Runtime string   `json:"Runtime"`
	// Annotations is HostConfig.Annotations (Engine API 1.43+). A Podman
	// upstream maps it into the container's annotations, the same map
	// POST /libpod/containers/create reads, so it takes the same refusals.
	// See runtimeAnnotationsDenyReason.
	Annotations map[string]string `json:"Annotations"`
	// MaskedPaths overrides the default set of paths that Docker masks inside
	// the container. An empty slice signals systempaths=unconfined intent
	// delivered via the direct API path (the Docker CLI converts
	// --security-opt systempaths=unconfined to MaskedPaths=[] client-side),
	// and a non-empty one replaces the default set just the same, so package
	// systempaths judges any list sent. The pointer
	// distinguishes "not set" (nil) from "explicitly supplied" (non-nil).
	MaskedPaths   *[]string `json:"MaskedPaths"`
	ReadonlyPaths *[]string `json:"ReadonlyPaths"`
	// LogConfig carries the log driver's options. dockerd hands them to the
	// driver, and none of its built-in drivers takes a file to write the log
	// to. A Podman upstream turns each one into a "--log-opt" argument, and
	// the one named "path" is the file the container's log is written to on
	// the daemon host. See denyLogPathReason in container_create.go.
	LogConfig containerCreateLogConfig `json:"LogConfig"`
}

// containerCreateLogConfig mirrors the Docker API HostConfig.LogConfig object,
// narrowed to the fields the policy inspects. The log path gate refuses its
// option under every driver, so it reads Config alone; Type is the driver name
// allowed_log_drivers checks.
type containerCreateLogConfig struct {
	Type   string            `json:"Type"`
	Config map[string]string `json:"Config"`
}

type containerCreateMount struct {
	Type   string `json:"Type"`
	Source string `json:"Source"`
	// Target is the container mount point. Consistency is a macOS cache hint.
	// A Podman upstream rebuilds each Mount into one comma-joined "--mount"
	// string (compat containers_create.go addField) and re-splits it on
	// commas, so Type, Source, Target and Consistency are all written raw into
	// it: a comma in any of them injects extra mount fields. dockerd reads the
	// structured Mount and never rebuilds that string. See
	// denyCompatMountFieldInjectionReason.
	Target      string `json:"Target"`
	Consistency string `json:"Consistency"`
	// BindOptions.Propagation is written into that same "--mount" string for a
	// bind mount, so a comma in it is the same injection vector.
	BindOptions *containerCreateMountBindOptions `json:"BindOptions"`
	// VolumeOptions.Subpath (Engine API 1.45+) mounts a subdirectory of the
	// named volume instead of its root. ImageOptions.Subpath (Engine API
	// 1.55+) does the same for image-type mounts. Both are validated by
	// denyMountSubpathReason against a path-traversal escape. A Podman 6
	// upstream also writes VolumeOptions.Subpath raw into the "--mount"
	// string, so a comma in it injects mount fields the same way.
	VolumeOptions *containerCreateMountVolumeOptions `json:"VolumeOptions"`
	ImageOptions  *containerCreateMountImageOptions  `json:"ImageOptions"`
	// TmpfsOptions.Options (Engine API 1.46+) is a nested [][]string of raw
	// tmpfs mount option tokens (e.g. ["mode","1770"], ["exec"]), validated
	// by denyTmpfsOptionsReason.
	TmpfsOptions *containerCreateMountTmpfsOptions `json:"TmpfsOptions"`
}

// containerCreateMountBindOptions mirrors the Docker API Mount.BindOptions
// object, narrowed to the field the policy inspects.
type containerCreateMountBindOptions struct {
	Propagation string `json:"Propagation"`
}

// containerCreateMountVolumeOptions mirrors the Docker API Mount.VolumeOptions
// object, narrowed to the fields the policy inspects.
type containerCreateMountVolumeOptions struct {
	Subpath string `json:"Subpath"`
	// DriverConfig creates the named volume with a driver and a driver
	// options map when it does not already exist. With the built-in local
	// driver those options are forwarded to mount(2), so a volume-type mount
	// carrying {"type":"none","o":"bind","device":"/host/path"} is a bind
	// mount of an arbitrary host path — see denyLocalVolumeBindDeviceReason,
	// which checks the device against the same allowlist a Type: "bind"
	// mount is checked against.
	DriverConfig *containerCreateMountVolumeDriverConfig `json:"DriverConfig"`
}

// containerCreateMountVolumeDriverConfig mirrors the Docker API
// Mount.VolumeOptions.DriverConfig object. An empty Name selects the daemon's
// default driver, which is the local one.
type containerCreateMountVolumeDriverConfig struct {
	Name    string            `json:"Name"`
	Options map[string]string `json:"Options"`
}

// containerCreateMountImageOptions mirrors the Docker API Mount.ImageOptions
// object, narrowed to the field the policy inspects.
type containerCreateMountImageOptions struct {
	Subpath string `json:"Subpath"`
}

// containerCreateMountTmpfsOptions mirrors the Docker API Mount.TmpfsOptions
// object, narrowed to the field the policy inspects.
type containerCreateMountTmpfsOptions struct {
	Options [][]string `json:"Options"`
}

// knownContainerCreateMountTypes is the set of Mount.Type values Sockguard's
// policy has an explicit posture for: "bind" (allowlist-checked),
// "volume"/"tmpfs" (pass through, checked for subpath/options above), and
// "image" (image-trust-checked in enforce mode, see denyImageMountReason).
// Any other value — including future Docker Mount types this proxy has never
// seen — is denied fail-closed by denyUnknownMountTypeReason rather than
// silently passing through unchecked the way an unrecognized Type used to
// (extractAndValidateBindSource returns ok=false for it, which the bind-mount
// loop above treated as "nothing to check" rather than "deny").
var knownContainerCreateMountTypes = map[string]bool{
	"bind":   true,
	"volume": true,
	"tmpfs":  true,
	"image":  true,
}

type containerCreateDevice struct {
	PathOnHost string `json:"PathOnHost"`
}

// containerCreateRequestPool recycles the decode target for
// POST /containers/create. The inspector decodes one containerCreateRequest
// per request and drops it again before it returns, so the ~600-byte struct,
// the backing arrays behind every list field the body carried, and the
// buckets behind Labels/Sysctls are all garbage the moment the policy has
// finished reading them. Recycling them costs nothing in fidelity: the
// decode is still the same json.Unmarshal against the same type, so every
// field the policy reads and every type error a malformed body produces are
// exactly what they were before — only the allocation is removed.
var containerCreateRequestPool = sync.Pool{
	New: func() any { return new(containerCreateRequest) },
}

// containerCreateReuseCap bounds what a recycled decode target is allowed to
// keep hold of. Bodies are already capped at maxContainerCreateBodyBytes, but
// a single 1 MiB create with tens of thousands of Binds entries would
// otherwise leave its backing array parked in the pool for the lifetime of
// the process, once per P. A target that grew past this is dropped on release
// and the next request allocates a fresh one.
const containerCreateReuseCap = 64

// acquireContainerCreateRequest returns a decode target with every field at
// its zero value. The reset happens here rather than on release so the
// invariant holds for whatever comes out of the pool: a caller can never
// observe a previous request's Binds, Labels or PidsLimit, which would be a
// policy decision made against another client's body.
func acquireContainerCreateRequest() *containerCreateRequest {
	req, _ := containerCreateRequestPool.Get().(*containerCreateRequest)
	if req == nil {
		return new(containerCreateRequest)
	}
	req.resetForReuse()
	return req
}

// releaseContainerCreateRequest returns req to the pool unless it is holding
// more memory than it is worth recycling.
func releaseContainerCreateRequest(req *containerCreateRequest) {
	if req == nil || req.oversizedForReuse() {
		return
	}
	containerCreateRequestPool.Put(req)
}

// resetForReuse puts every field back to the value a freshly allocated
// containerCreateRequest would have, while keeping the capacity of the
// []string fields and the buckets of the map fields so the next decode can
// reuse them.
//
// Three rules, and each one is a correctness rule rather than a style choice:
//
//   - []string fields are truncated, not dropped. Their elements are cleared
//     first because encoding/json leaves an existing string unchanged for a
//     null array element. A reused field must decode like a fresh one.
//   - Slices of structs (Mounts, Devices, DeviceRequests) are dropped, not
//     truncated. encoding/json decodes into the existing element without
//     zeroing it first, so a reused element would keep the previous request's
//     VolumeOptions pointer or Capabilities for any key the new body omits.
//   - Maps are cleared and pointer fields are nil'd. A surviving PidsLimit
//     would satisfy a required-limit check the new body never asked for, and
//     a surviving MaskedPaths pointer reads as "explicitly set to empty",
//     which is the exact signal dimSystemPaths denies on.
func (r *containerCreateRequest) resetForReuse() {
	clear(r.Cmd)
	clear(r.Entrypoint)
	clear(r.Env)
	r.Cmd = r.Cmd[:0]
	r.Entrypoint = r.Entrypoint[:0]
	r.Env = r.Env[:0]
	r.Image = ""
	r.User = ""
	r.MacAddress = ""
	r.Healthcheck = nil
	clear(r.Labels)
	clear(r.Volumes)
	clear(r.NetworkingConfig.EndpointsConfig)

	h := &r.HostConfig
	h.Privileged = false
	h.NetworkMode = ""
	h.PortBindings = h.PortBindings[:0]
	h.PublishAllPorts = h.PublishAllPorts[:0]
	h.PidMode = ""
	h.IpcMode = ""
	h.UsernsMode = ""
	h.CgroupnsMode = ""
	clear(h.Binds)
	clear(h.DeviceCgroupRules)
	clear(h.SecurityOpt)
	clear(h.CapAdd)
	clear(h.CapDrop)
	clear(h.VolumesFrom)
	clear(h.GroupAdd)
	clear(h.ExtraHosts)
	clear(h.Links)
	h.Binds = h.Binds[:0]
	h.Mounts = nil
	clear(h.Tmpfs)
	h.Devices = nil
	h.DeviceRequests = nil
	h.DeviceCgroupRules = h.DeviceCgroupRules[:0]
	h.SecurityOpt = h.SecurityOpt[:0]
	h.CapAdd = h.CapAdd[:0]
	h.CapDrop = h.CapDrop[:0]
	h.ReadonlyRootfs = false
	h.Memory = 0
	h.MemorySwap = 0
	h.MemoryReservation = 0
	h.NanoCpus = 0
	h.CpuQuota = 0
	h.CpuPeriod = 0
	h.CpuShares = 0
	h.PidsLimit = nil
	clear(h.Sysctls)
	clear(h.Annotations)
	h.VolumesFrom = h.VolumesFrom[:0]
	h.UTSMode = ""
	h.CgroupParent = ""
	h.GroupAdd = h.GroupAdd[:0]
	h.ExtraHosts = h.ExtraHosts[:0]
	h.OomScoreAdj = 0
	clear(h.StorageOpt)
	h.VolumeDriver = ""
	h.Links = h.Links[:0]
	h.Runtime = ""
	h.MaskedPaths = nil
	h.ReadonlyPaths = nil
	h.LogConfig.Type = ""
	clear(h.LogConfig.Config)
}

// oversizedForReuse reports whether req grew past containerCreateReuseCap in
// any of the containers resetForReuse keeps, which is the point at which
// recycling it costs more memory than the allocation it saves.
func (r *containerCreateRequest) oversizedForReuse() bool {
	h := &r.HostConfig
	return overContainerCreateReuseCap(r.Cmd) ||
		overContainerCreateReuseCap(r.Entrypoint) ||
		overContainerCreateReuseCap(r.Env) ||
		overContainerCreateReuseCap(h.Binds) ||
		overContainerCreateReuseCap(h.DeviceCgroupRules) ||
		overContainerCreateReuseCap(h.SecurityOpt) ||
		overContainerCreateReuseCap(h.CapAdd) ||
		overContainerCreateReuseCap(h.CapDrop) ||
		overContainerCreateReuseCap(h.VolumesFrom) ||
		overContainerCreateReuseCap(h.GroupAdd) ||
		overContainerCreateReuseCap(h.ExtraHosts) ||
		overContainerCreateReuseCap(h.Links) ||
		len(r.Labels) > containerCreateReuseCap ||
		len(r.Volumes) > containerCreateReuseCap ||
		len(h.Sysctls) > containerCreateReuseCap ||
		len(h.Annotations) > containerCreateReuseCap ||
		len(h.Tmpfs) > containerCreateReuseCap ||
		len(h.StorageOpt) > containerCreateReuseCap ||
		len(h.LogConfig.Config) > containerCreateReuseCap ||
		len(r.NetworkingConfig.EndpointsConfig) > containerCreateReuseCap
}

func overContainerCreateReuseCap(values []string) bool {
	return cap(values) > containerCreateReuseCap
}
