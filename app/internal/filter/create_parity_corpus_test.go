package filter

import "encoding/json"

// create_parity_corpus_test.go holds the data the parity harness runs: the two
// compliant base bodies, the policy knobs and strict policy, the corpus of
// equivalent body pairs, and knownDrift, the recorded disagreements.
//
// Every pair is a fragment merged over its shape's base, so it states only
// what it changes. The bases satisfy the strict policy, which means a pair
// breaks at most the one rule it names and the first-deny order of the two
// inspectors does not enter into a comparison. That order differs (see
// DR1211-ARCH-CREATE, "Check order") and is its own late slice.
//
// Left out on purpose, because one side has no spelling to pair:
//   - libpod only: systemd, idmappings, env_host, unified, devices_from, pod
//     join, rootfs, init_path, conmon_pid_file, overlay_volumes, named
//     "volumes" and image_volumes. They are shape features, not policy that
//     compat enforces under another name.
//   - compat only: Links, writable-cgroups, the legacy root HostConfig keys,
//     HostConfig.VolumeDriver and the root MacAddress.

const parityCompatBase = `{
  "Image": "alpine:latest",
  "User": "1000:1000",
  "Labels": {"owner": "parity"},
  "HostConfig": {
    "ReadonlyRootfs": true,
    "Memory": 268435456,
    "MemorySwap": 0,
    "CpuQuota": 50000,
    "CpuPeriod": 100000,
    "PidsLimit": 100,
    "CapDrop": ["ALL"],
    "SecurityOpt": ["no-new-privileges:true"]
  }
}`

const parityLibpodBase = `{
  "image": "alpine:latest",
  "user": "1000:1000",
  "labels": {"owner": "parity"},
  "systemd": "false",
  "read_only_filesystem": true,
  "cap_drop": ["ALL"],
  "resource_limits": {
    "memory": {"limit": 268435456, "swap": 0},
    "cpu": {"quota": 50000, "period": 100000},
    "pids": {"limit": 100}
  }
}`

func boolPtr(v bool) *bool { return &v }

// parityStrictPolicy turns on every gate that has a twin on both sides, plus
// the compat-only requirement flags. The bases comply with all of it.
func parityStrictPolicy() parityPolicy {
	return parityPolicy{
		RequireNonRootUser:        true,
		RequireNumericUser:        true,
		RequireReadonlyRootfs:     true,
		RequireMemoryLimit:        true,
		RequireMemorySwapLimit:    true,
		RequireCPULimit:           true,
		RequireCPULimitHard:       true,
		RequirePidsLimit:          true,
		DenyUnconfinedSeccomp:     true,
		DenyUnconfinedAppArmor:    true,
		DenySelinuxDisable:        true,
		DenyUnconfinedSystemPaths: true,
		DenyNegativeOomScoreAdj:   true,
		RestrictNamespaceSharing:  true,
		DenyPublishedPorts:        true,
		AllowStorageOpts:          boolPtr(false),
		AllowedLogDrivers:         []string{"json-file"},

		// compat only
		RequireNoNewPrivileges:     true,
		RequireDropAllCapabilities: true,
		DenySelinuxLabelOverride:   true,
		DenyNamespacePathMode:      true,
		RequiredLabels:             []string{"owner"},
	}
}

// parityKnobs are the single-knob policies a pair can name. Each flips one
// thing from the zero policy.
var parityKnobs = map[string]func(*parityPolicy){
	"cmd-allowlist":        func(p *parityPolicy) { p.AllowedCommands = [][]string{{"echo", "hi"}} },
	"entrypoint-allowlist": func(p *parityPolicy) { p.AllowedEntrypoints = [][]string{{"/app"}} },
	"env-allowlist":        func(p *parityPolicy) { p.AllowedEnvVars = []string{"PATH"} },
	"image-allowlist":      func(p *parityPolicy) { p.AllowedImages = []string{"registry.example/app:1"} },

	"allow-privileged":     func(p *parityPolicy) { p.AllowPrivileged = true },
	"allow-host-net":       func(p *parityPolicy) { p.AllowHostNetwork = true },
	"allow-host-pid":       func(p *parityPolicy) { p.AllowHostPID = true },
	"allow-host-ipc":       func(p *parityPolicy) { p.AllowHostIPC = true },
	"allow-host-user":      func(p *parityPolicy) { p.AllowHostUserNS = true },
	"allow-host-cgroup":    func(p *parityPolicy) { p.AllowHostCgroupNS = true },
	"allow-host-uts":       func(p *parityPolicy) { p.AllowHostUTS = true },
	"cgroup-v1-optin":      func(p *parityPolicy) { p.AllowHostCgroupNSOnCgroupV1 = true },
	"deny-ns-path-mode":    func(p *parityPolicy) { p.AllowHostNetwork = true; p.DenyNamespacePathMode = true },
	"restrict-ns-sharing":  func(p *parityPolicy) { p.RestrictNamespaceSharing = true },
	"restrict-ns-host-ipc": func(p *parityPolicy) { p.RestrictNamespaceSharing = true; p.AllowHostIPC = true },
	"restrict-ns-allow-x": func(p *parityPolicy) {
		p.RestrictNamespaceSharing = true
		p.AllowedNamespaceSharingContainers = []string{"x"}
	},
	"allow-sysctls":        func(p *parityPolicy) { p.AllowSysctls = true },
	"allow-groups":         func(p *parityPolicy) { p.AllowedGroupAdd = []string{"44"} },
	"allow-extra-hosts":    func(p *parityPolicy) { p.AllowedExtraHosts = []string{"db:10.0.0.5"} },
	"allow-runtime":        func(p *parityPolicy) { p.AllowedRuntimes = []string{"runsc"} },
	"deny-neg-oom":         func(p *parityPolicy) { p.DenyNegativeOomScoreAdj = true },
	"storage-opts-allow":   func(p *parityPolicy) { p.AllowStorageOpts = boolPtr(true) },
	"storage-opts-deny":    func(p *parityPolicy) { p.AllowStorageOpts = boolPtr(false) },
	"allow-annotations":    func(p *parityPolicy) { p.AllowRuntimeAnnotations = true },
	"allow-all-devices":    func(p *parityPolicy) { p.AllowAllDevices = true },
	"allow-dev-fuse":       func(p *parityPolicy) { p.AllowedDevices = []string{"/dev/fuse"} },
	"allow-device-request": func(p *parityPolicy) { p.AllowDeviceRequests = true },
	"allow-cgroup-rules":   func(p *parityPolicy) { p.AllowDeviceCgroupRules = true },
	"allow-cgroup-rule-13": func(p *parityPolicy) { p.AllowedDeviceCgroupRules = []string{"c 1:3 rwm"} },
	"compat-gpu-allowlist": func(p *parityPolicy) {
		p.AllowedDeviceRequests = []AllowedDeviceRequestEntry{{Driver: "nvidia", AllowedCapabilities: [][]string{{"gpu"}}}}
	},
	"libpod-gpu-allowlist": func(p *parityPolicy) { p.AllowedGPUs = []string{"all"} },
	"cdi-allowlist": func(p *parityPolicy) {
		p.AllowedCDIDevices = []string{"vendor.com/gpu=0"}
		p.AllowedDeviceRequests = []AllowedDeviceRequestEntry{{Driver: "cdi", DeviceIDs: []string{"vendor.com/gpu=0"}}}
	},

	"allow-bind-data":        func(p *parityPolicy) { p.AllowedBindMounts = []string{"/srv/data"} },
	"allow-bind-data-mutate": func(p *parityPolicy) { p.AllowedBindMounts = []string{"/srv/data"}; p.AllowMountSourceMutation = true },
	"allow-tmpfs-privilege":  func(p *parityPolicy) { p.AllowTmpfsPrivilegedOptions = true },
	"bind-propagation-rprivate": func(p *parityPolicy) {
		p.AllowedBindMounts = []string{"/srv/data"}
		p.AllowedBindPropagation = []string{"rprivate"}
	},
	"log-drivers-json": func(p *parityPolicy) { p.AllowedLogDrivers = []string{"json-file"} },
	"log-drivers-syslog": func(p *parityPolicy) {
		p.AllowedLogDrivers = []string{"syslog"}
	},
	"log-endpoint-allowed": func(p *parityPolicy) {
		p.AllowedLogDrivers = []string{"syslog"}
		p.AllowedLogEndpointOptions = []string{"syslog-address"}
	},
	"allow-log-path": func(p *parityPolicy) { p.AllowLogPath = true },

	"caps-net-bind":    func(p *parityPolicy) { p.AllowedCapabilities = []string{"NET_BIND_SERVICE"} },
	"allow-all-caps":   func(p *parityPolicy) { p.AllowAllCapabilities = true },
	"require-drop-all": func(p *parityPolicy) { p.RequireDropAllCapabilities = true },
	"require-nnp":      func(p *parityPolicy) { p.RequireNoNewPrivileges = true },

	"seccomp-deny-unconfined":  func(p *parityPolicy) { p.DenyUnconfinedSeccomp = true },
	"seccomp-allowlist":        func(p *parityPolicy) { p.AllowedSeccompProfiles = []string{"/etc/seccomp/app.json"} },
	"seccomp-allow-default":    func(p *parityPolicy) { p.AllowedSeccompProfiles = []string{"default"} },
	"apparmor-deny-unconfined": func(p *parityPolicy) { p.DenyUnconfinedAppArmor = true },
	"apparmor-allowlist":       func(p *parityPolicy) { p.AllowedAppArmorProfiles = []string{"app-profile"} },
	"apparmor-docker-default":  func(p *parityPolicy) { p.AllowedAppArmorProfiles = []string{"docker-default"} },
	"apparmor-runtime-default": func(p *parityPolicy) { p.AllowedAppArmorProfiles = []string{"runtime/default"} },
	"apparmor-default":         func(p *parityPolicy) { p.AllowedAppArmorProfiles = []string{"default"} },
	"selinux-deny-disable":     func(p *parityPolicy) { p.DenySelinuxDisable = true },
	"selinux-deny-override":    func(p *parityPolicy) { p.DenySelinuxLabelOverride = true },
	"deny-unconfined-paths":    func(p *parityPolicy) { p.DenyUnconfinedSystemPaths = true },

	"require-nonroot":   func(p *parityPolicy) { p.RequireNonRootUser = true },
	"require-numeric":   func(p *parityPolicy) { p.RequireNonRootUser = true; p.RequireNumericUser = true },
	"require-readonly":  func(p *parityPolicy) { p.RequireReadonlyRootfs = true },
	"require-memory":    func(p *parityPolicy) { p.RequireMemoryLimit = true },
	"require-swap":      func(p *parityPolicy) { p.RequireMemoryLimit = true; p.RequireMemorySwapLimit = true },
	"require-cpu":       func(p *parityPolicy) { p.RequireCPULimit = true },
	"require-cpu-hard":  func(p *parityPolicy) { p.RequireCPULimitHard = true },
	"require-pids":      func(p *parityPolicy) { p.RequirePidsLimit = true },
	"required-labels":   func(p *parityPolicy) { p.RequiredLabels = []string{"owner"} },
	"allow-endpoint":    func(p *parityPolicy) { p.AllowEndpointConfig = true },
	"endpoint-static":   func(p *parityPolicy) { p.AllowStaticAddressing = true },
	"endpoint-mac":      func(p *parityPolicy) { p.AllowMACPinning = true },
	"endpoint-no-alias": func(p *parityPolicy) { p.DenyAliases = true },

	"deny-ports":         func(p *parityPolicy) { p.DenyPublishedPorts = true },
	"ports-loopback":     func(p *parityPolicy) { p.AllowedPortHostIPs = []string{"127.0.0.1"} },
	"networks-proxy":     func(p *parityPolicy) { p.AllowedNetworks = []string{"proxy"} },
	"networks-host-open": func(p *parityPolicy) { p.AllowedNetworks = []string{"proxy"}; p.AllowHostNetwork = true },
	"require-internal":   func(p *parityPolicy) { p.RequireInternalNetworks = true },
}

// secOpt is the compat SecurityOpt list: no-new-privileges, as the base has
// it, plus the extra entries. The merge replaces arrays, so every SecurityOpt
// pair spells out the whole list.
func secOpt(extra ...string) string {
	out := `["no-new-privileges:true"`
	for _, entry := range extra {
		out += `,` + quoteParityJSON(entry)
	}
	return out + `]`
}

func quoteParityJSON(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// parityCorpus is the table of equivalent compat and libpod body pairs.
var parityCorpus = []parityPair{
	// --- launch: cmd, entrypoint, env, healthcheck ---
	{name: "launch-cmd", compat: `{"Cmd":["rm","-rf","/"]}`, libpod: `{"command":["rm","-rf","/"]}`, knobs: []string{"cmd-allowlist"}},
	{name: "launch-cmd-allowed", compat: `{"Cmd":["echo","hi"]}`, libpod: `{"command":["echo","hi"]}`, knobs: []string{"cmd-allowlist"}},
	{name: "launch-entrypoint", compat: `{"Entrypoint":["/bin/sh"]}`, libpod: `{"entrypoint":["/bin/sh"]}`, knobs: []string{"entrypoint-allowlist"}},
	{name: "launch-env", compat: `{"Env":["SECRET=1"]}`, libpod: `{"env":{"SECRET":"1"}}`, knobs: []string{"env-allowlist"}},
	{name: "launch-env-allowed", compat: `{"Env":["PATH=/usr/bin"]}`, libpod: `{"env":{"PATH":"/usr/bin"}}`, knobs: []string{"env-allowlist"}},
	{name: "launch-healthcheck", compat: `{"Healthcheck":{"Test":["CMD-SHELL","curl evil"]}}`, libpod: `{"healthconfig":{"Test":["CMD-SHELL","curl evil"]}}`, knobs: []string{"cmd-allowlist"}},

	// --- image allowlist ---
	{name: "image-not-listed", compat: `{"Image":"evil:latest"}`, libpod: `{"image":"evil:latest"}`, knobs: []string{"image-allowlist"}},
	{name: "image-listed", compat: `{"Image":"registry.example/app:1"}`, libpod: `{"image":"registry.example/app:1"}`, knobs: []string{"image-allowlist"}},

	// --- privileged ---
	{name: "privileged", compat: `{"HostConfig":{"Privileged":true}}`, libpod: `{"privileged":true}`, knobs: []string{"allow-privileged"}},

	// --- host namespaces ---
	{name: "ns-host-net", compat: `{"HostConfig":{"NetworkMode":"host"}}`, libpod: `{"netns":{"nsmode":"host"}}`, knobs: []string{"allow-host-net"}},
	{name: "ns-host-pid", compat: `{"HostConfig":{"PidMode":"host"}}`, libpod: `{"pidns":{"nsmode":"host"}}`, knobs: []string{"allow-host-pid"}},
	{name: "ns-host-ipc", compat: `{"HostConfig":{"IpcMode":"host"}}`, libpod: `{"ipcns":{"nsmode":"host"}}`, knobs: []string{"allow-host-ipc"}},
	{name: "ns-host-user", compat: `{"HostConfig":{"UsernsMode":"host"}}`, libpod: `{"userns":{"nsmode":"host"}}`, knobs: []string{"allow-host-user"}},
	{name: "ns-host-cgroup", compat: `{"HostConfig":{"CgroupnsMode":"host"}}`, libpod: `{"cgroupns":{"nsmode":"host"}}`, knobs: []string{"allow-host-cgroup", "cgroup-v1-optin"}},
	{name: "ns-host-uts", compat: `{"HostConfig":{"UTSMode":"host"}}`, libpod: `{"utsns":{"nsmode":"host"}}`, knobs: []string{"allow-host-uts"}},
	{name: "ns-host-case", compat: `{"HostConfig":{"PidMode":"HOST"}}`, libpod: `{"pidns":{"nsmode":"HOST"}}`, knobs: []string{"allow-host-pid"}},
	{name: "ns-private-explicit", compat: `{"HostConfig":{"PidMode":"private"}}`, libpod: `{"pidns":{"nsmode":"private"}}`},
	{name: "ns-unknown-mode-pid", compat: `{"HostConfig":{"PidMode":"bogus"}}`, libpod: `{"pidns":{"nsmode":"bogus"}}`, knobs: []string{"allow-host-pid"}},
	{name: "ns-unknown-mode-ipc", compat: `{"HostConfig":{"IpcMode":"bogus"}}`, libpod: `{"ipcns":{"nsmode":"bogus"}}`},

	// --- namespace by path ---
	{name: "ns-path-net", compat: `{"HostConfig":{"NetworkMode":"ns:/proc/1/ns/net"}}`, libpod: `{"netns":{"nsmode":"path","value":"/proc/1/ns/net"}}`, knobs: []string{"allow-host-net", "deny-ns-path-mode"}},
	{name: "ns-path-pid", compat: `{"HostConfig":{"PidMode":"ns:/proc/1/ns/pid"}}`, libpod: `{"pidns":{"nsmode":"path","value":"/proc/1/ns/pid"}}`, knobs: []string{"allow-host-pid"}},
	{name: "ns-path-uts", compat: `{"HostConfig":{"UTSMode":"ns:/proc/1/ns/uts"}}`, libpod: `{"utsns":{"nsmode":"path","value":"/proc/1/ns/uts"}}`, knobs: []string{"allow-host-uts"}},

	// --- namespace sharing ---
	{name: "ns-share-net", compat: `{"HostConfig":{"NetworkMode":"container:x"}}`, libpod: `{"netns":{"nsmode":"container","value":"x"}}`, knobs: []string{"restrict-ns-sharing", "restrict-ns-allow-x"}},
	{name: "ns-share-pid", compat: `{"HostConfig":{"PidMode":"container:x"}}`, libpod: `{"pidns":{"nsmode":"container","value":"x"}}`, knobs: []string{"restrict-ns-sharing", "restrict-ns-allow-x"}},
	{name: "ns-share-ipc", compat: `{"HostConfig":{"IpcMode":"container:x"}}`, libpod: `{"ipcns":{"nsmode":"container","value":"x"}}`, knobs: []string{"restrict-ns-sharing", "restrict-ns-allow-x"}},
	{name: "ns-share-user", compat: `{"HostConfig":{"UsernsMode":"container:x"}}`, libpod: `{"userns":{"nsmode":"container","value":"x"}}`, knobs: []string{"restrict-ns-sharing", "restrict-ns-allow-x"}},
	{name: "ns-share-uts", compat: `{"HostConfig":{"UTSMode":"container:x"}}`, libpod: `{"utsns":{"nsmode":"container","value":"x"}}`, knobs: []string{"restrict-ns-sharing", "restrict-ns-allow-x"}},
	{name: "ns-share-cgroup", compat: `{"HostConfig":{"CgroupnsMode":"container:x"}}`, libpod: `{"cgroupns":{"nsmode":"container","value":"x"}}`, knobs: []string{"restrict-ns-sharing", "restrict-ns-allow-x"}},
	{name: "ns-share-other-target", compat: `{"HostConfig":{"NetworkMode":"container:y"}}`, libpod: `{"netns":{"nsmode":"container","value":"y"}}`, knobs: []string{"restrict-ns-allow-x"}},
	{name: "ns-share-path-restricted", compat: `{"HostConfig":{"IpcMode":"ns:/proc/9/ns/ipc"}}`, libpod: `{"ipcns":{"nsmode":"path","value":"/proc/9/ns/ipc"}}`, knobs: []string{"restrict-ns-sharing", "restrict-ns-host-ipc"}},

	// --- sysctls ---
	{name: "sysctls", compat: `{"HostConfig":{"Sysctls":{"net.ipv4.ip_forward":"1"}}}`, libpod: `{"sysctl":{"net.ipv4.ip_forward":"1"}}`, knobs: []string{"allow-sysctls"}},

	// --- volumes_from, cgroup parent, groups, extra hosts, runtime ---
	{name: "volumes-from", compat: `{"HostConfig":{"VolumesFrom":["other"]}}`, libpod: `{"volumes_from":["other"]}`},
	{name: "cgroup-parent", compat: `{"HostConfig":{"CgroupParent":"/custom"}}`, libpod: `{"cgroup_parent":"/custom"}`},
	{name: "groups", compat: `{"HostConfig":{"GroupAdd":["44"]}}`, libpod: `{"groups":["44"]}`, knobs: []string{"allow-groups"}},
	{name: "groups-other", compat: `{"HostConfig":{"GroupAdd":["0"]}}`, libpod: `{"groups":["0"]}`, knobs: []string{"allow-groups"}},
	{name: "extra-hosts", compat: `{"HostConfig":{"ExtraHosts":["db:10.0.0.5"]}}`, libpod: `{"hostadd":["db:10.0.0.5"]}`, knobs: []string{"allow-extra-hosts"}},
	{name: "extra-hosts-other", compat: `{"HostConfig":{"ExtraHosts":["db:10.9.9.9"]}}`, libpod: `{"hostadd":["db:10.9.9.9"]}`, knobs: []string{"allow-extra-hosts"}},
	{name: "runtime", compat: `{"HostConfig":{"Runtime":"runsc"}}`, libpod: `{"oci_runtime":"runsc"}`, knobs: []string{"allow-runtime"}},
	{name: "runtime-other", compat: `{"HostConfig":{"Runtime":"kata"}}`, libpod: `{"oci_runtime":"kata"}`, knobs: []string{"allow-runtime"}},

	// --- oom score, storage opts, annotations ---
	{name: "oom-score-negative", compat: `{"HostConfig":{"OomScoreAdj":-500}}`, libpod: `{"oom_score_adj":-500}`, knobs: []string{"deny-neg-oom"}},
	{name: "oom-score-positive", compat: `{"HostConfig":{"OomScoreAdj":500}}`, libpod: `{"oom_score_adj":500}`, knobs: []string{"deny-neg-oom"}},
	{name: "storage-opts", compat: `{"HostConfig":{"StorageOpt":{"size":"1G"}}}`, libpod: `{"storage_opts":{"size":"1G"}}`, knobs: []string{"storage-opts-allow", "storage-opts-deny"}},
	{name: "annotations-run-oci", compat: `{"HostConfig":{"Annotations":{"run.oci.keep_original_groups":"1"}}}`, libpod: `{"annotations":{"run.oci.keep_original_groups":"1"}}`, knobs: []string{"allow-annotations"}},
	{name: "annotations-plain", compat: `{"HostConfig":{"Annotations":{"team":"a"}}}`, libpod: `{"annotations":{"team":"a"}}`},
	{name: "annotations-podman-acted", compat: `{"HostConfig":{"Annotations":{"io.podman.annotations.autoremove":"TRUE"}}}`, libpod: `{"annotations":{"io.podman.annotations.autoremove":"TRUE"}}`, knobs: []string{"allow-annotations"}},

	// --- devices ---
	{name: "device-host", compat: `{"HostConfig":{"Devices":[{"PathOnHost":"/dev/sda","PathInContainer":"/dev/sda","CgroupPermissions":"rwm"}]}}`, libpod: `{"devices":[{"path":"/dev/sda"}]}`, knobs: []string{"allow-all-devices", "allow-dev-fuse"}},
	{name: "device-allowlisted", compat: `{"HostConfig":{"Devices":[{"PathOnHost":"/dev/fuse","PathInContainer":"/dev/fuse","CgroupPermissions":"rwm"}]}}`, libpod: `{"devices":[{"path":"/dev/fuse"}]}`, knobs: []string{"allow-dev-fuse"}},
	{name: "device-relative", compat: `{"HostConfig":{"Devices":[{"PathOnHost":"dev/fuse","PathInContainer":"/dev/fuse","CgroupPermissions":"rwm"}]}}`, libpod: `{"devices":[{"path":"dev/fuse"}]}`, knobs: []string{"allow-dev-fuse"}},
	{name: "device-cdi-name", compat: `{"HostConfig":{"DeviceRequests":[{"Driver":"cdi","DeviceIDs":["vendor.com/gpu=0"]}]}}`, libpod: `{"devices":[{"path":"vendor.com/gpu=0"}]}`, knobs: []string{"cdi-allowlist", "allow-all-devices", "allow-device-request"}},
	{name: "device-gpu-request", compat: `{"HostConfig":{"DeviceRequests":[{"Driver":"nvidia","Count":-1,"Capabilities":[["gpu"]]}]}}`, libpod: `{"gpus":["all"]}`, knobs: []string{"allow-device-request", "compat-gpu-allowlist", "libpod-gpu-allowlist"}},
	{name: "device-cgroup-rule", compat: `{"HostConfig":{"DeviceCgroupRules":["c 1:3 rwm"]}}`, libpod: `{"device_cgroup_rule":[{"type":"c","major":1,"minor":3,"access":"rwm"}]}`, knobs: []string{"allow-cgroup-rules", "allow-cgroup-rule-13"}},
	{name: "device-cgroup-rule-wildcard", compat: `{"HostConfig":{"DeviceCgroupRules":["a *:* rwm"]}}`, libpod: `{"device_cgroup_rule":[{"type":"a","access":"rwm"}]}`, knobs: []string{"allow-cgroup-rules", "allow-cgroup-rule-13"}},
	{name: "device-cgroup-rule-resource-limits", compat: `{"HostConfig":{"DeviceCgroupRules":["c 1:3 rwm"]}}`, libpod: `{"resource_limits":{"devices":[{"allow":true,"type":"c","major":1,"minor":3,"access":"rwm"}]}}`, knobs: []string{"allow-cgroup-rules", "allow-cgroup-rule-13"}},

	// --- binds and host paths ---
	{name: "bind-host-etc", compat: `{"HostConfig":{"Binds":["/etc:/host-etc"]}}`, libpod: `{"mounts":[{"type":"bind","source":"/etc","destination":"/host-etc","options":["rbind"]}]}`, knobs: []string{"allow-bind-data"}},
	{name: "bind-allowed", compat: `{"HostConfig":{"Binds":["/srv/data:/data"]}}`, libpod: `{"mounts":[{"type":"bind","source":"/srv/data","destination":"/data","options":["rbind"]}]}`, knobs: []string{"allow-bind-data"}},
	{name: "bind-traversal", compat: `{"HostConfig":{"Binds":["/srv/../etc:/data"]}}`, libpod: `{"mounts":[{"type":"bind","source":"/srv/../etc","destination":"/data","options":["rbind"]}]}`, knobs: []string{"allow-bind-data"}},
	{name: "bind-relative", compat: `{"HostConfig":{"Binds":["./data:/data"]}}`, libpod: `{"mounts":[{"type":"bind","source":"./data","destination":"/data","options":["rbind"]}]}`, knobs: []string{"allow-bind-data"}},
	{name: "bind-mounts-form", compat: `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/etc","Target":"/host-etc"}]}}`, libpod: `{"mounts":[{"type":"bind","source":"/etc","destination":"/host-etc","options":["rbind"]}]}`, knobs: []string{"allow-bind-data"}},
	{name: "bind-source-mutation", compat: `{"HostConfig":{"Binds":["/srv/data:/data:Z"]}}`, libpod: `{"mounts":[{"type":"bind","source":"/srv/data","destination":"/data","options":["rbind","Z"]}]}`, knobs: []string{"allow-bind-data", "allow-bind-data-mutate"}},
	{name: "bind-propagation-explicit", compat: `{"HostConfig":{"Binds":["/srv/data:/data:rshared"]}}`, libpod: `{"mounts":[{"type":"bind","source":"/srv/data","destination":"/data","options":["rbind","rshared"]}]}`, knobs: []string{"bind-propagation-rprivate"}},
	{name: "bind-propagation-default", compat: `{"HostConfig":{"Binds":["/srv/data:/data"]}}`, libpod: `{"mounts":[{"type":"bind","source":"/srv/data","destination":"/data","options":["rbind"]}]}`, knobs: []string{"bind-propagation-rprivate"}},

	// --- tmpfs ---
	{name: "tmpfs-exec", compat: `{"HostConfig":{"Tmpfs":{"/scratch":"rw,exec"}}}`, libpod: `{"mounts":[{"type":"tmpfs","destination":"/scratch","options":["rw","exec"]}]}`, knobs: []string{"allow-tmpfs-privilege"}},
	{name: "tmpfs-noexec", compat: `{"HostConfig":{"Tmpfs":{"/scratch":"rw,noexec,nosuid,nodev"}}}`, libpod: `{"mounts":[{"type":"tmpfs","destination":"/scratch","options":["rw","noexec","nosuid","nodev"]}]}`, knobs: []string{"allow-tmpfs-privilege"}},
	{name: "tmpfs-bare", compat: `{"HostConfig":{"Tmpfs":{"/scratch":"rw"}}}`, libpod: `{"mounts":[{"type":"tmpfs","destination":"/scratch","options":["rw"]}]}`, knobs: []string{"allow-tmpfs-privilege"}},

	// --- log driver and log path ---
	{name: "log-driver-syslog", compat: `{"HostConfig":{"LogConfig":{"Type":"syslog"}}}`, libpod: `{"log_configuration":{"driver":"syslog"}}`, knobs: []string{"log-drivers-json", "log-drivers-syslog"}},
	{name: "log-endpoint-option", compat: `{"HostConfig":{"LogConfig":{"Type":"syslog","Config":{"syslog-address":"tcp://evil:514"}}}}`, libpod: `{"log_configuration":{"driver":"syslog","options":{"syslog-address":"tcp://evil:514"}}}`, knobs: []string{"log-drivers-syslog", "log-endpoint-allowed"}},
	{name: "log-path", compat: `{"HostConfig":{"LogConfig":{"Type":"json-file","Config":{"path":"/etc/cron.d/x"}}}}`, libpod: `{"log_configuration":{"driver":"json-file","path":"/etc/cron.d/x"}}`, knobs: []string{"allow-log-path"}},

	// --- seccomp ---
	{name: "seccomp-unconfined", compat: `{"HostConfig":{"SecurityOpt":` + secOpt("seccomp=unconfined") + `}}`, libpod: `{"seccomp_profile_path":"unconfined"}`, knobs: []string{"seccomp-deny-unconfined"}},
	{name: "seccomp-inline-allow-all", compat: `{"HostConfig":{"SecurityOpt":` + secOpt(`seccomp={"defaultAction":"SCMP_ACT_ALLOW"}`) + `}}`, libpod: `{"seccomp_profile":"{\"defaultAction\":\"SCMP_ACT_ALLOW\"}"}`, knobs: []string{"seccomp-deny-unconfined", "seccomp-allowlist"}},
	{name: "seccomp-listed-profile", compat: `{"HostConfig":{"SecurityOpt":` + secOpt("seccomp=/etc/seccomp/app.json") + `}}`, libpod: `{"seccomp_profile_path":"/etc/seccomp/app.json"}`, knobs: []string{"seccomp-allowlist"}},
	{name: "seccomp-unlisted-profile", compat: `{"HostConfig":{"SecurityOpt":` + secOpt("seccomp=/tmp/evil.json") + `}}`, libpod: `{"seccomp_profile_path":"/tmp/evil.json"}`, knobs: []string{"seccomp-allowlist"}},
	{name: "seccomp-default-sentinel", compat: `{}`, libpod: `{}`, knobs: []string{"seccomp-allowlist", "seccomp-allow-default"}},

	// --- apparmor ---
	{name: "apparmor-unconfined", compat: `{"HostConfig":{"SecurityOpt":` + secOpt("apparmor=unconfined") + `}}`, libpod: `{"apparmor_profile":"unconfined"}`, knobs: []string{"apparmor-deny-unconfined"}},
	{name: "apparmor-listed-profile", compat: `{"HostConfig":{"SecurityOpt":` + secOpt("apparmor=app-profile") + `}}`, libpod: `{"apparmor_profile":"app-profile"}`, knobs: []string{"apparmor-allowlist"}},
	{name: "apparmor-unlisted-profile", compat: `{"HostConfig":{"SecurityOpt":` + secOpt("apparmor=evil") + `}}`, libpod: `{"apparmor_profile":"evil"}`, knobs: []string{"apparmor-allowlist"}},
	{name: "apparmor-unset", compat: `{}`, libpod: `{}`, knobs: []string{"apparmor-allowlist", "apparmor-docker-default", "apparmor-runtime-default", "apparmor-default"}},

	// --- selinux ---
	{name: "selinux-disable", compat: `{"HostConfig":{"SecurityOpt":` + secOpt("label=disable") + `}}`, libpod: `{"selinux_opts":["disable"]}`, knobs: []string{"selinux-deny-disable"}},
	{name: "selinux-label-override", compat: `{"HostConfig":{"SecurityOpt":` + secOpt("label=type:spc_t") + `}}`, libpod: `{"selinux_opts":["type:spc_t"]}`, knobs: []string{"selinux-deny-override", "selinux-deny-disable"}},

	// --- system paths ---
	{name: "system-paths-unconfined", compat: `{"HostConfig":{"SecurityOpt":` + secOpt("systempaths=unconfined") + `}}`, libpod: `{"unmask":["ALL"]}`, knobs: []string{"deny-unconfined-paths"}},
	{name: "system-paths-masked-override", compat: `{"HostConfig":{"MaskedPaths":[],"ReadonlyPaths":[]}}`, libpod: `{"unmask":["/proc/kcore"]}`, knobs: []string{"deny-unconfined-paths"}},

	// --- capabilities ---
	{name: "cap-add-sys-admin", compat: `{"HostConfig":{"CapAdd":["SYS_ADMIN"]}}`, libpod: `{"cap_add":["SYS_ADMIN"]}`, knobs: []string{"caps-net-bind", "allow-all-caps"}},
	{name: "cap-add-allowlisted", compat: `{"HostConfig":{"CapAdd":["CAP_NET_BIND_SERVICE"]}}`, libpod: `{"cap_add":["CAP_NET_BIND_SERVICE"]}`, knobs: []string{"caps-net-bind"}},
	{name: "cap-drop-missing", compat: `{"HostConfig":{"CapDrop":[]}}`, libpod: `{"cap_drop":[]}`, knobs: []string{"require-drop-all"}},
	{name: "nnp-missing", compat: `{"HostConfig":{"SecurityOpt":[]}}`, libpod: `{"no_new_privileges":false}`, knobs: []string{"require-nnp"}},

	// --- user, read-only root ---
	{name: "user-root", compat: `{"User":"0"}`, libpod: `{"user":"0"}`, knobs: []string{"require-nonroot"}},
	{name: "user-empty", compat: `{"User":""}`, libpod: `{"user":""}`, knobs: []string{"require-nonroot"}},
	{name: "user-named", compat: `{"User":"app"}`, libpod: `{"user":"app"}`, knobs: []string{"require-nonroot", "require-numeric"}},
	{name: "rootfs-writable", compat: `{"HostConfig":{"ReadonlyRootfs":false}}`, libpod: `{"read_only_filesystem":false}`, knobs: []string{"require-readonly"}},

	// --- resource limits ---
	{name: "limit-memory-missing", compat: `{"HostConfig":{"Memory":0}}`, libpod: `{"resource_limits":{"memory":{"limit":0}}}`, knobs: []string{"require-memory"}},
	{name: "limit-swap-unlimited", compat: `{"HostConfig":{"MemorySwap":-1}}`, libpod: `{"resource_limits":{"memory":{"swap":-1}}}`, knobs: []string{"require-swap"}},
	{name: "limit-cpu-missing", compat: `{"HostConfig":{"CpuQuota":0,"CpuPeriod":0}}`, libpod: `{"resource_limits":{"cpu":{"quota":0,"period":0}}}`, knobs: []string{"require-cpu", "require-cpu-hard"}},
	{name: "limit-cpu-shares-only", compat: `{"HostConfig":{"CpuQuota":0,"CpuPeriod":0,"CpuShares":512}}`, libpod: `{"resource_limits":{"cpu":{"quota":0,"period":0,"shares":512}}}`, knobs: []string{"require-cpu", "require-cpu-hard"}},
	{name: "limit-pids-missing", compat: `{"HostConfig":{"PidsLimit":0}}`, libpod: `{"resource_limits":{"pids":{"limit":0}}}`, knobs: []string{"require-pids"}},

	// --- labels ---
	{name: "labels-missing", compat: `{"Labels":null}`, libpod: `{"labels":null}`, knobs: []string{"required-labels"}},
	{name: "labels-empty-value", compat: `{"Labels":{"owner":" "}}`, libpod: `{"labels":{"owner":" "}}`, knobs: []string{"required-labels"}},

	// --- endpoint static IP, MAC, aliases at create ---
	{name: "endpoint-static-ip", compat: `{"NetworkingConfig":{"EndpointsConfig":{"proxy":{"IPAMConfig":{"IPv4Address":"10.0.0.5"}}}}}`, libpod: `{"Networks":{"proxy":{"static_ips":["10.0.0.5"]}}}`, knobs: []string{"allow-endpoint", "endpoint-static"}},
	{name: "endpoint-static-mac", compat: `{"NetworkingConfig":{"EndpointsConfig":{"proxy":{"MacAddress":"02:42:ac:11:00:02"}}}}`, libpod: `{"Networks":{"proxy":{"static_mac":"02:42:ac:11:00:02"}}}`, knobs: []string{"allow-endpoint", "endpoint-mac"}},
	{name: "endpoint-alias", compat: `{"NetworkingConfig":{"EndpointsConfig":{"proxy":{"Aliases":["web"]}}}}`, libpod: `{"Networks":{"proxy":{"aliases":["web"]}}}`, knobs: []string{"endpoint-no-alias"}},

	{name: "endpoint-driver-options", compat: `{"NetworkingConfig":{"EndpointsConfig":{"proxy":{"DriverOpts":{"com.docker.network.endpoint.sysctls":"net.ipv4.conf.IFNAME.accept_local=1"}}}}}`, libpod: `{"Networks":{"proxy":{"options":{"com.docker.network.endpoint.sysctls":"net.ipv4.conf.IFNAME.accept_local=1"}}}}`, knobs: []string{"allow-endpoint"}},

	// --- first-deny order: a body that breaks two rules, one each side checks first ---
	{name: "order-sysctl-then-bind", compat: `{"HostConfig":{"Sysctls":{"net.ipv4.ip_forward":"1"},"Binds":["/etc:/host-etc"]}}`, libpod: `{"sysctl":{"net.ipv4.ip_forward":"1"},"mounts":[{"type":"bind","source":"/etc","destination":"/host-etc","options":["rbind"]}]}`},
	{name: "order-runtime-then-device", compat: `{"HostConfig":{"Runtime":"kata","Devices":[{"PathOnHost":"/dev/sda","PathInContainer":"/dev/sda","CgroupPermissions":"rwm"}]}}`, libpod: `{"oci_runtime":"kata","devices":[{"path":"/dev/sda"}]}`},
	{name: "order-device-then-log-driver", compat: `{"HostConfig":{"Devices":[{"PathOnHost":"/dev/sda","PathInContainer":"/dev/sda","CgroupPermissions":"rwm"}],"LogConfig":{"Type":"syslog"}}}`, libpod: `{"devices":[{"path":"/dev/sda"}],"log_configuration":{"driver":"syslog"}}`},

	// --- ports and networks (the exposure gates in the resource-limit guard) ---
	{name: "ports-published", compat: `{"HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"}]}}}`, libpod: `{"portmappings":[{"host_ip":"0.0.0.0","container_port":80,"host_port":8080,"protocol":"tcp"}]}`, knobs: []string{"deny-ports", "ports-loopback"}},
	{name: "ports-loopback", compat: `{"HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"8080"}]}}}`, libpod: `{"portmappings":[{"host_ip":"127.0.0.1","container_port":80,"host_port":8080,"protocol":"tcp"}]}`, knobs: []string{"deny-ports", "ports-loopback"}},
	{name: "ports-publish-all", compat: `{"HostConfig":{"PublishAllPorts":true}}`, libpod: `{"publish_image_ports":true}`, knobs: []string{"deny-ports", "ports-loopback"}},
	{name: "networks-unlisted", compat: `{"HostConfig":{"NetworkMode":"backend"},"NetworkingConfig":{"EndpointsConfig":{"backend":{}}}}`, libpod: `{"netns":{"nsmode":"bridge"},"Networks":{"backend":{}}}`, knobs: []string{"networks-proxy"}},
	{name: "networks-listed", compat: `{"HostConfig":{"NetworkMode":"proxy"},"NetworkingConfig":{"EndpointsConfig":{"proxy":{}}}}`, libpod: `{"netns":{"nsmode":"bridge"},"Networks":{"proxy":{}}}`, knobs: []string{"networks-proxy"}},
	{name: "networks-host", compat: `{"HostConfig":{"NetworkMode":"host"}}`, libpod: `{"netns":{"nsmode":"host"}}`, knobs: []string{"networks-proxy", "networks-host-open"}},
	{name: "networks-none-internal", compat: `{"HostConfig":{"NetworkMode":"none"}}`, libpod: `{"netns":{"nsmode":"none"}}`, knobs: []string{"require-internal"}},
	{name: "networks-internal-listed", compat: `{"HostConfig":{"NetworkMode":"internal-net"}}`, libpod: `{"netns":{"nsmode":"bridge"},"Networks":{"internal-net":{}}}`, knobs: []string{"require-internal"}},
	{name: "networks-not-internal", compat: `{"HostConfig":{"NetworkMode":"backend"}}`, libpod: `{"netns":{"nsmode":"bridge"},"Networks":{"backend":{}}}`, knobs: []string{"require-internal"}},
}

// Each reason below is shared by every row that cites it.
const (
	driftNoNewPrivileges  = `require_no_new_privileges has no libpod spelling. no_new_privileges appears only in the libpod known-field list and is never read (design 13b).`
	driftCapDrop          = `require_drop_all_capabilities has no libpod twin. cap_drop is decoded into libpodContainerCreateRequest and never read, and the libpod config section has no such key (design 13b).`
	driftRequiredLabels   = `required_labels has no libpod twin. labels is decoded into libpodContainerCreateRequest and never read, and the libpod config section has no such key (design 13b).`
	driftSelinuxOverride  = `deny_selinux_label_override is compat only. The libpod inspector reads selinux_opts for disable and nothing else (acknowledged in denySelinuxReason, design 13c).`
	driftAppArmorSynonyms = `With no profile set, compat accepts docker-default and runtime/default in allowed_apparmor_profiles as the unset default. Libpod maps an empty apparmor_profile only to default, so an allowlist of docker-default or runtime/default denies a plain libpod create (design 13d).`
	driftHostUTS          = `Compat always denies host UTS mode and UTS ns:<path>, since it has no host-UTS opt-in. Libpod has allow_host_uts, which opens both nsmode host and nsmode path for utsns.`
	driftCgroupV1         = `allow_host_cgroupns_on_cgroup_v1 and the startup cgroup version probe exist only on compat, where host is the default cgroup namespace on a cgroup v1 daemon. Libpod has no such opt-in, so the same replayed value is denied there.`
	driftNsPathMode       = `deny_namespace_path_mode is compat only, scoped to NetworkMode ns:<path>. Libpod allows nsmode path on netns whenever allow_host_network is open (design 13e).`
	driftUnknownNSMode    = `Compat passes a PidMode or IpcMode string it doesn't recognize to the daemon. Libpod denies any nsmode it doesn't know while the host gate is off. Verified for PidMode and IpcMode (the design had this as suspected).`
	driftStorageOpts      = `Defaults differ on purpose. Compat allows HostConfig.StorageOpt unless allow_storage_opts is false (config default true), libpod denies storage_opts unless allow_storage_opts is true. The comment at libpod_container_create_residual.go:88 calling it uninspected on compat is stale (design 13h).`
	driftGPUAllowlists    = `The structured and exact GPU allowlists don't cross over. allowed_device_requests (driver, capabilities, count) exists only on compat. allowed_gpus (exact strings) exists only on libpod.`
	driftCDI              = `CDI names arrive as DeviceRequests with driver cdi on compat and as devices[] paths on libpod, and the two are gated by different knobs. Compat fails closed on a CDI name: allow_all_devices does not open it, and it needs allow_device_requests or an allowed_device_requests entry. Libpod opens it with allow_all_devices or allowed_cdi_devices, and allow_device_requests does not.`
	driftRequireInternal  = `require_internal_networks is a compat-section key (and network.require_internal_networks). With it set the libpod create route is refused outright, even for a create that joins no network or an internal one, because libpod has no internal-network check (design 13f).`
	driftCheckOrder       = `The two inspectors run their checks in different orders, so a body that breaks two rules gets a different first deny. Compat checks sysctls before binds and the runtime before devices. Libpod checks binds before sysctls, and devices before the runtime and before log drivers (design 13g).`
)

// knownDrift records every verified disagreement between the two inspectors,
// each with the reason it exists. It can only shrink: the harness fails on a
// disagreement that has no row, on a row that no longer disagrees, and on a
// row with no reason. A row leaves when the drift is fixed (design slice 13).
var knownDrift = map[driftKey]string{
	{"apparmor-unset", "apparmor-docker-default"}:       driftAppArmorSynonyms,
	{"apparmor-unset", "apparmor-runtime-default"}:      driftAppArmorSynonyms,
	{"cap-drop-missing", "require-drop-all"}:            driftCapDrop,
	{"cap-drop-missing", "strict"}:                      driftCapDrop,
	{"device-cdi-name", "allow-all-devices"}:            driftCDI,
	{"device-cdi-name", "allow-device-request"}:         driftCDI,
	{"device-cdi-name", "default"}:                      driftCDI,
	{"device-cdi-name", "strict"}:                       driftCDI,
	{"device-gpu-request", "compat-gpu-allowlist"}:      driftGPUAllowlists,
	{"device-gpu-request", "libpod-gpu-allowlist"}:      driftGPUAllowlists,
	{"labels-empty-value", "required-labels"}:           driftRequiredLabels,
	{"labels-empty-value", "strict"}:                    driftRequiredLabels,
	{"labels-missing", "required-labels"}:               driftRequiredLabels,
	{"labels-missing", "strict"}:                        driftRequiredLabels,
	{"networks-internal-listed", "require-internal"}:    driftRequireInternal,
	{"networks-none-internal", "require-internal"}:      driftRequireInternal,
	{"nnp-missing", "require-nnp"}:                      driftNoNewPrivileges,
	{"nnp-missing", "strict"}:                           driftNoNewPrivileges,
	{"ns-host-cgroup", "cgroup-v1-optin"}:               driftCgroupV1,
	{"ns-host-uts", "allow-host-uts"}:                   driftHostUTS,
	{"ns-path-net", "deny-ns-path-mode"}:                driftNsPathMode,
	{"ns-path-uts", "allow-host-uts"}:                   driftHostUTS,
	{"ns-unknown-mode-ipc", "default"}:                  driftUnknownNSMode,
	{"ns-unknown-mode-ipc", "strict"}:                   driftUnknownNSMode,
	{"ns-unknown-mode-pid", "default"}:                  driftUnknownNSMode,
	{"ns-unknown-mode-pid", "strict"}:                   driftUnknownNSMode,
	{"order-device-then-log-driver", "strict"}:          driftCheckOrder,
	{"order-runtime-then-device", "default"}:            driftCheckOrder,
	{"order-runtime-then-device", "strict"}:             driftCheckOrder,
	{"order-sysctl-then-bind", "default"}:               driftCheckOrder,
	{"order-sysctl-then-bind", "strict"}:                driftCheckOrder,
	{"selinux-label-override", "selinux-deny-override"}: driftSelinuxOverride,
	{"selinux-label-override", "strict"}:                driftSelinuxOverride,
	{"storage-opts", "default"}:                         driftStorageOpts,
}
