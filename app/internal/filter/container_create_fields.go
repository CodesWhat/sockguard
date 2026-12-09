package filter

// container_create_fields.go classifies every field of the Docker Engine
// container create body that the create structs (container_create_types.go)
// do not name. encoding/json drops those keys when it decodes, and the proxy
// forwards the original body, so each one reaches the daemon unread.
//
// Every field in app/testdata/docker-api/create-fields.json (the moby swagger's
// ContainerConfig, HostConfig and Resources properties) belongs to exactly one
// of:
//
//   - the create structs, which name it because a gate reads it;
//   - containerCreateInertFields, looked at and judged safe to pass uninspected,
//     each with the reason;
//   - containerCreateUngatedFields, looked at and judged security-relevant but
//     not gated yet. These are open work, not a verdict. A field moves out of
//     here when a gate for it lands, at which point the struct names it.
//
// TestCreateFields* enforces that, so a field Docker adds shows up as a red
// test instead of an uninspected key. Keys are "root.<Name>" for the body root
// and "HostConfig.<Name>" for HostConfig, spelled as the swagger spells them.
//
// Marking a field inert is a security claim. Write the reason so a reviewer can
// check it against what the daemon does with the field.

// containerCreateInertFields maps a swagger field that has no gate to why it is
// safe to pass uninspected.
var containerCreateInertFields = map[string]string{
	// Body root (ContainerConfig).
	"root.ArgsEscaped":     "Windows-only flag recording that Cmd is already escaped; the Linux daemon ignores it",
	"root.AttachStderr":    "picks which streams a later attach reads; grants no host access, and attach routes have their own rules",
	"root.AttachStdin":     "picks which streams a later attach reads; grants no host access, and attach routes have their own rules",
	"root.AttachStdout":    "picks which streams a later attach reads; grants no host access, and attach routes have their own rules",
	"root.Domainname":      "sets the container's own NIS domain name; sharing the host UTS namespace is gated through HostConfig.UTSMode",
	"root.ExposedPorts":    "metadata that publishes nothing by itself; publishing goes through HostConfig.PortBindings and PublishAllPorts, which the network exposure gates read",
	"root.Hostname":        "sets the container's own hostname; dockerd refuses it together with a shared UTS namespace, which HostConfig.UTSMode gates",
	"root.NetworkDisabled": "removes the container's network interfaces, which only narrows what it can reach",
	"root.OnBuild":         "image build trigger metadata; the daemon does not act on it at create",
	"root.OpenStdin":       "keeps the container's stdin open for a later attach; grants no host access",
	"root.Shell":           "default shell for shell-form commands; it picks a binary inside the image, and Healthcheck.Test is gated separately",
	"root.StdinOnce":       "closes stdin after the first attach; grants no host access",
	"root.StopSignal":      "signal sent to the container's own init at stop; it reaches only the container's processes",
	"root.StopTimeout":     "seconds the daemon waits before it kills the container; no host effect",
	"root.Tty":             "allocates a pseudo-terminal for the container's own stdio",
	"root.WorkingDir":      "directory inside the container's rootfs; a path under a bind mount is already held to the bind allowlist",

	// HostConfig.
	"HostConfig.AutoRemove":           "removes the container when it exits; the container's own lifecycle",
	"HostConfig.BlkioDeviceReadBps":   "block I/O throttle; Path is only stat'd for its device number, and the throttle can only slow the container",
	"HostConfig.BlkioDeviceReadIOps":  "block I/O throttle; Path is only stat'd for its device number, and the throttle can only slow the container",
	"HostConfig.BlkioDeviceWriteBps":  "block I/O throttle; Path is only stat'd for its device number, and the throttle can only slow the container",
	"HostConfig.BlkioDeviceWriteIOps": "block I/O throttle; Path is only stat'd for its device number, and the throttle can only slow the container",
	"HostConfig.BlkioWeight":          "relative block I/O weight inside the container's cgroup",
	"HostConfig.BlkioWeightDevice":    "per-device block I/O weight inside the container's cgroup; Path is only stat'd for its device number",
	"HostConfig.Cgroup":               "neither dockerd nor the Podman compat handler reads it; CgroupnsMode and CgroupParent are the gated cgroup knobs",
	"HostConfig.ConsoleSize":          "initial terminal size; Windows-only effect",
	"HostConfig.CpuCount":             "Windows-only CPU count; the Linux daemon rejects or ignores it",
	"HostConfig.CpuPercent":           "Windows-only CPU percentage; the Linux daemon rejects or ignores it",
	"HostConfig.CpuRealtimePeriod":    "real-time scheduler budget drawn from a parent cgroup the operator must have enabled; the daemon refuses it when the host has none",
	"HostConfig.CpuRealtimeRuntime":   "real-time scheduler budget drawn from a parent cgroup the operator must have enabled; the daemon refuses it when the host has none",
	"HostConfig.CpusetCpus":           "pins the container to CPUs it can already be scheduled on; the host's own cpuset still bounds it",
	"HostConfig.CpusetMems":           "pins the container to NUMA nodes it can already use; the host's own cpuset still bounds it",
	"HostConfig.Dns":                  "resolvers written to the container's own resolv.conf; the host's resolver config is untouched",
	"HostConfig.DnsOptions":           "options written to the container's own resolv.conf; the host's resolver config is untouched",
	"HostConfig.DnsSearch":            "search domains written to the container's own resolv.conf; the host's resolver config is untouched",
	"HostConfig.IOMaximumBandwidth":   "Windows-only storage throttle",
	"HostConfig.IOMaximumIOps":        "Windows-only storage throttle",
	"HostConfig.Init":                 "runs the daemon's configured init binary as PID 1; the client does not choose the binary",
	"HostConfig.Isolation":            "Windows isolation mode; the Linux daemon refuses any value but the default",
	"HostConfig.MemorySwappiness":     "swap preference inside the container's own memory cgroup",
	"HostConfig.OomKillDisable":       "stops the OOM killer inside the container's own memory cgroup; the Memory limit that require_memory_limit demands still caps it",
	"HostConfig.PortBindings":         "gated by the opt-in network exposure gates (deny_published_ports, allowed_port_host_ips), which read it from the raw body; with no gate set, publishing is allowed by design",
	"HostConfig.PublishAllPorts":      "gated by the same opt-in network exposure gates as PortBindings, which count it as a binding on the default address",
	"HostConfig.RestartPolicy":        "restarts the container after it exits; the container's own lifecycle",
	"HostConfig.ShmSize":              "size of the container's /dev/shm tmpfs, charged to the container's own memory cgroup",
	"HostConfig.Ulimits":              "per-process rlimits for the container's processes; the Podman-native create leaves rlimits ungated on the same reasoning (libpod_container_create_residual.go)",
	"HostConfig.Umask":                "initial umask of the container's process",
}

// containerCreateUngatedFields maps a swagger field that is security-relevant
// and has no gate, to what it reaches. These are candidates for a gate, not
// inert fields, and not decided here. Adding a gate moves the field into the
// create structs and out of this map.
var containerCreateUngatedFields = map[string]string{
	"HostConfig.ContainerIDFile": "the Podman compat handler hands it to CIDFile, a host path the service writes the container ID to; dockerd leaves the file to the client",
	"HostConfig.OomScoreAdj":     "dockerd accepts -1000..1000 with no capability check, so a negative value shields the container from the host's OOM killer at other workloads' expense",
	"HostConfig.StorageOpt":      "per-container storage driver options such as a rootfs size quota; the Podman-native create gates the same setting with allow_storage_opts, and the compat create forwards it as is",
	"HostConfig.VolumeDriver":    "picks the volume plugin for volumes the create makes implicitly; the local-driver device checks never see a plugin's options (Mounts[].VolumeOptions.DriverConfig has the same gap)",
}

// containerCreateStructOnlyFields maps a field the create structs name that the
// swagger does not list. The daemon still reads it, so the gate stays.
var containerCreateStructOnlyFields = map[string]string{
	"root.MacAddress": "deprecated top-level container MAC address, dropped from the swagger after API 1.43; the daemon still applies it to the primary endpoint (denyRootMacAddressReason)",
}
