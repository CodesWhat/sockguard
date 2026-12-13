package filter

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

// create_field_coverage_test.go is the field half of the create parity
// ratchets (the config half is TestCreateOptionParity in internal/config).
//
// Every field a create body can carry has to be accounted for on each shape:
// either the parity corpus (create_parity_corpus_test.go) has a pair that
// exercises it and the shape denies that pair under some policy, or the field
// has no pair for a stated reason. Three kinds of entry exist:
//
//   - Pairs: corpus pairs whose body sets this field. The shape must deny at
//     least one run of each, so the mapping is proven live.
//   - NoTwin: a gate reads the field but the other shape has no spelling, so
//     no pair can exist. The reason says what the other side does instead.
//   - Ungated: nothing reads the field. The reason is the claim that passing
//     it uninspected is safe, or the gap that is not yet closed.
//
// The compat universe is the moby swagger snapshot behind
// TestCreateFieldsAreClassified plus the struct-only fields. Its ungated
// reasons stay in containerCreateInertFields, the one place they live; a
// swagger field in neither that list nor compatFieldCoverage fails here. The
// libpod universe is libpodSpecGeneratorRootFields, the Podman v6.2.0
// snapshot.
//
// The ratchet fails on a field with no entry, on an entry whose field is gone,
// on a mapping the corpus doesn't back, and on an entry with no reason.

type fieldCoverage struct {
	// Pairs are parity corpus pair names that set the field.
	Pairs []string
	// NoTwin is why no pair can exist for a gated field.
	NoTwin string
	// Ungated is why no gate reads the field.
	Ungated string
	// Gap records part of a Pairs field that the shape does not enforce, and
	// the drift row or issue that tracks it.
	Gap string
	// DecodedOnly marks an Ungated field the create struct names anyway, so
	// a decode finds it but no gate reads it.
	DecodedOnly bool
}

func (c fieldCoverage) kinds() int {
	n := 0
	if len(c.Pairs) > 0 {
		n++
	}
	if c.NoTwin != "" {
		n++
	}
	if c.Ungated != "" {
		n++
	}
	return n
}

// fieldCoverageInputs is everything the ratchet compares for one shape.
type fieldCoverageInputs struct {
	shape parityShape
	// universe is every field the shape's body can carry.
	universe []string
	// gated is the set of fields a struct names, so a gate reads them.
	gated map[string]bool
	// table is the explicit coverage table.
	table map[string]fieldCoverage
	// inert is the compat list of reasons for fields no gate reads; nil for
	// libpod.
	inert map[string]string
	// denies reports whether the shape denies at least one run of a pair.
	denies map[string]bool
	// pairs is every corpus pair name.
	pairs map[string]bool
	// fragments is each pair's own body fragment for the shape, and merged is
	// that fragment over the shape's base body. A mapped pair has to set the
	// field in its fragment, so a field the base body already carries is not
	// covered by a pair that never touches it.
	fragments map[string]map[string]any
	merged    map[string]map[string]any
}

// fieldBodyPath turns a field name into the path of JSON keys that holds it in
// a request body. Compat names are root.<Name> or HostConfig.<Name>; libpod
// names are the SpecGenerator key. encoding/json matches keys without regard
// to case, so the lookup does too.
func fieldBodyPath(field string) []string {
	if name, ok := strings.CutPrefix(field, createFieldsRootScope+"."); ok {
		return []string{name}
	}
	return strings.Split(field, ".")
}

func bodyHasPath(body map[string]any, path []string) bool {
	for key, value := range body {
		if !strings.EqualFold(key, path[0]) {
			continue
		}
		if len(path) == 1 {
			return true
		}
		if child, ok := value.(map[string]any); ok && bodyHasPath(child, path[1:]) {
			return true
		}
	}
	return false
}

// fieldCoverageProblems checks one shape's coverage and returns every
// problem, sorted. An empty result means the ratchet holds.
func fieldCoverageProblems(in fieldCoverageInputs) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	inUniverse := map[string]bool{}
	for _, field := range in.universe {
		inUniverse[field] = true
	}

	for _, field := range in.universe {
		_, listed := in.table[field]
		reason, inert := in.inert[field]
		switch {
		case !listed && !inert:
			add("%s field %s has no coverage entry: add a corpus pair for it, or a NoTwin or Ungated entry with the reason", in.shape, field)
		case !listed && in.gated[field]:
			add("%s field %s is named by the create struct but is only listed as inert: map it to a corpus pair", in.shape, field)
		case inert && strings.TrimSpace(reason) == "":
			add("%s field %s has an empty inert reason", in.shape, field)
		}
	}

	for field, entry := range in.table {
		if !inUniverse[field] {
			add("stale %s coverage entry %s: the field is not in the %s body set, so delete the entry", in.shape, field, in.shape)
			continue
		}
		switch {
		case entry.kinds() == 0:
			add("%s coverage entry %s has no Pairs, NoTwin or Ungated", in.shape, field)
		case entry.kinds() > 1:
			add("%s coverage entry %s sets more than one of Pairs, NoTwin and Ungated", in.shape, field)
		}
		if entry.Ungated != "" && in.gated[field] && !entry.DecodedOnly {
			add("%s field %s is marked ungated but the create struct names it: gate it, or set DecodedOnly with the reason no gate reads it", in.shape, field)
		}
		if entry.DecodedOnly && (entry.Ungated == "" || !in.gated[field]) {
			add("%s field %s sets DecodedOnly but is not an ungated field the create struct names", in.shape, field)
		}
		if entry.NoTwin != "" && !in.gated[field] {
			add("%s field %s is marked NoTwin but nothing reads it, so it belongs in Ungated", in.shape, field)
		}
		if entry.Gap != "" && len(entry.Pairs) == 0 {
			add("%s coverage entry %s records a Gap but maps no pairs", in.shape, field)
		}
		for _, pair := range entry.Pairs {
			switch {
			case !in.pairs[pair]:
				add("%s coverage entry %s names pair %q, which is not in the corpus", in.shape, field, pair)
			case !in.denies[pair]:
				add("%s coverage entry %s names pair %q, which the %s inspector never denies, so the field is not shown to be gated", in.shape, field, pair, in.shape)
			case !bodyHasPath(in.fragments[pair], fieldBodyPath(field)) || !bodyHasPath(in.merged[pair], fieldBodyPath(field)):
				add("%s coverage entry %s names pair %q, which does not set %s in its %s body, so the pair proves nothing about the field", in.shape, field, pair, field, in.shape)
			}
		}
		if _, dup := in.inert[field]; dup && entry.Ungated != "" {
			add("%s field %s is ungated in both the inert list and the coverage table; keep the inert list", in.shape, field)
		}
	}
	sort.Strings(problems)
	return problems
}

// pairDenials returns, per pair, whether the shape denied any of its runs.
func pairDenials(runs []parityRun, shape parityShape) map[string]bool {
	out := map[string]bool{}
	for _, run := range runs {
		decision := run.compat
		if shape == shapeLibpod {
			decision = run.libpod
		}
		if decision.denied() {
			out[run.pair] = true
		}
	}
	return out
}

// pairBodies returns each pair's fragment and merged body for the shape.
func pairBodies(t *testing.T, shape parityShape) (fragments, merged map[string]map[string]any) {
	t.Helper()
	fragments = map[string]map[string]any{}
	merged = map[string]map[string]any{}
	for _, pair := range parityCorpus {
		fragment, base := pair.compat, parityCompatBase
		if shape == shapeLibpod {
			fragment, base = pair.libpod, parityLibpodBase
		}
		var frag, body map[string]any
		if err := json.Unmarshal([]byte(fragment), &frag); err != nil {
			t.Fatalf("pair %s %s fragment: %v", pair.name, shape, err)
		}
		if err := json.Unmarshal([]byte(mergeParityJSON(t, base, fragment)), &body); err != nil {
			t.Fatalf("pair %s %s merged body: %v", pair.name, shape, err)
		}
		fragments[pair.name] = frag
		merged[pair.name] = body
	}
	return fragments, merged
}

func corpusPairNames() map[string]bool {
	out := map[string]bool{}
	for _, pair := range parityCorpus {
		out[pair.name] = true
	}
	return out
}

func setOf(in map[string]struct{}) map[string]bool {
	out := make(map[string]bool, len(in))
	for key := range in {
		out[key] = true
	}
	return out
}

// structJSONNames lists the json names of a struct, as a set.
func structJSONNames(t *testing.T, typ reflect.Type) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for field := range typ.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			t.Fatalf("%s.%s has no json name", typ.Name(), field.Name)
		}
		out[name] = true
	}
	return out
}

func compatCoverageInputs(t *testing.T, runs []parityRun) fieldCoverageInputs {
	t.Helper()
	fragments, merged := pairBodies(t, shapeCompat)
	snapshot := readCreateFieldsSnapshot(t)
	universe := sortedKeys(snapshot.scoped())
	for field := range containerCreateStructOnlyFields {
		universe = append(universe, field)
	}
	slices.Sort(universe)
	return fieldCoverageInputs{
		shape:     shapeCompat,
		universe:  universe,
		gated:     setOf(createStructNamedFields(t)),
		table:     compatFieldCoverage,
		inert:     containerCreateInertFields,
		denies:    pairDenials(runs, shapeCompat),
		pairs:     corpusPairNames(),
		fragments: fragments,
		merged:    merged,
	}
}

func libpodCoverageInputs(t *testing.T, runs []parityRun) fieldCoverageInputs {
	t.Helper()
	fragments, merged := pairBodies(t, shapeLibpod)
	gated := structJSONNames(t, reflect.TypeFor[libpodContainerCreateRequest]())
	// The network exposure guard reads cni_networks from the forwarded body, since
	// the typed request can't name it.
	maps.Copy(gated, map[string]bool{"cni_networks": true})
	return fieldCoverageInputs{
		shape:     shapeLibpod,
		universe:  slices.Sorted(slices.Values(libpodSpecGeneratorRootFields)),
		gated:     foldedGated(gated),
		table:     libpodFieldCoverage,
		denies:    pairDenials(runs, shapeLibpod),
		pairs:     corpusPairNames(),
		fragments: fragments,
		merged:    merged,
	}
}

// foldedGated maps each struct json name to the SpecGenerator spelling in
// libpodSpecGeneratorRootFields, since encoding/json matches keys without
// regard to case.
func foldedGated(names map[string]bool) map[string]bool {
	out := map[string]bool{}
	for _, field := range libpodSpecGeneratorRootFields {
		for name := range names {
			if strings.EqualFold(name, field) {
				out[field] = true
			}
		}
	}
	return out
}

func TestCreateFieldCoverage(t *testing.T) {
	runs := runParityCorpus(t, parityCorpus)
	for _, in := range []fieldCoverageInputs{compatCoverageInputs(t, runs), libpodCoverageInputs(t, runs)} {
		if len(in.universe) == 0 {
			t.Fatalf("%s: empty field universe", in.shape)
		}
		for _, problem := range fieldCoverageProblems(in) {
			t.Error(problem)
		}
	}
}

func pairs(names ...string) fieldCoverage { return fieldCoverage{Pairs: names} }

func noTwin(why string) fieldCoverage { return fieldCoverage{NoTwin: why} }

func ungated(why string) fieldCoverage { return fieldCoverage{Ungated: why} }

func decodedOnly(why string) fieldCoverage { return fieldCoverage{Ungated: why, DecodedOnly: true} }

// compatFieldCoverage maps every compat field a gate reads to the corpus pairs
// that exercise it. The fields no gate reads are in containerCreateInertFields.
var compatFieldCoverage = map[string]fieldCoverage{
	"root.Cmd":              pairs("launch-cmd"),
	"root.Entrypoint":       pairs("launch-entrypoint"),
	"root.Env":              pairs("launch-env"),
	"root.Healthcheck":      pairs("launch-healthcheck"),
	"root.Image":            pairs("image-not-listed"),
	"root.User":             pairs("user-root", "user-named"),
	"root.Labels":           pairs("labels-missing"),
	"root.HostConfig":       pairs("privileged"),
	"root.NetworkingConfig": pairs("endpoint-static-ip", "endpoint-static-mac", "endpoint-driver-options", "endpoint-alias", "networks-unlisted"),
	// networks-none-internal is not listed for NetworkMode: compat accepts
	// none under require_internal_networks, so the pair never denies.
	"root.MacAddress": noTwin("deprecated top-level container MAC address. SpecGenerator has no container-wide MAC, only per-network static_mac, which the endpoint pairs cover."),
	"root.Volumes":    noTwin("anonymous volume paths that a Podman upstream reads as binds when a key looks like src:/dst. Libpod has the separate volumes[] and mounts[] arrays, which bind-host-etc covers."),

	"HostConfig.Annotations":       pairs("annotations-run-oci"),
	"HostConfig.Binds":             pairs("bind-host-etc", "bind-source-mutation", "bind-propagation-explicit"),
	"HostConfig.CapAdd":            pairs("cap-add-sys-admin"),
	"HostConfig.CapDrop":           pairs("cap-drop-missing"),
	"HostConfig.CgroupParent":      pairs("cgroup-parent"),
	"HostConfig.CgroupnsMode":      pairs("ns-host-cgroup", "ns-share-cgroup"),
	"HostConfig.CpuPeriod":         pairs("limit-cpu-missing"),
	"HostConfig.CpuQuota":          pairs("limit-cpu-missing"),
	"HostConfig.CpuShares":         pairs("limit-cpu-shares-only"),
	"HostConfig.DeviceCgroupRules": pairs("device-cgroup-rule"),
	"HostConfig.DeviceRequests":    pairs("device-gpu-request", "device-cdi-name"),
	"HostConfig.Devices":           pairs("device-host"),
	"HostConfig.ExtraHosts":        pairs("extra-hosts"),
	"HostConfig.GroupAdd":          pairs("groups"),
	"HostConfig.IpcMode":           pairs("ns-host-ipc", "ns-share-ipc"),
	"HostConfig.Links":             noTwin("legacy container links. SpecGenerator has no links field."),
	"HostConfig.LogConfig":         pairs("log-driver-syslog", "log-path"),
	"HostConfig.MaskedPaths":       pairs("system-paths-masked-override"),
	"HostConfig.Memory":            pairs("limit-memory-missing"),
	"HostConfig.MemorySwap":        pairs("limit-swap-unlimited"),
	"HostConfig.Mounts":            pairs("bind-mounts-form"),
	"HostConfig.NanoCpus":          pairs("limit-cpu-nano-missing"),
	"HostConfig.NetworkMode":       pairs("ns-host-net", "ns-path-net", "ns-share-net"),
	"HostConfig.OomScoreAdj":       pairs("oom-score-negative"),
	"HostConfig.PidMode":           pairs("ns-host-pid", "ns-share-pid"),
	"HostConfig.PidsLimit":         pairs("limit-pids-missing"),
	"HostConfig.PortBindings":      pairs("ports-published"),
	"HostConfig.PublishAllPorts":   pairs("ports-publish-all"),
	"HostConfig.Privileged":        pairs("privileged"),
	"HostConfig.ReadonlyPaths":     pairs("system-paths-masked-override"),
	"HostConfig.ReadonlyRootfs":    pairs("rootfs-writable"),
	"HostConfig.Runtime":           pairs("runtime"),
	"HostConfig.SecurityOpt":       pairs("seccomp-unconfined", "apparmor-unconfined", "selinux-disable", "nnp-missing", "system-paths-unconfined"),
	"HostConfig.StorageOpt":        pairs("storage-opts"),
	"HostConfig.Sysctls":           pairs("sysctls"),
	"HostConfig.Tmpfs":             pairs("tmpfs-exec"),
	"HostConfig.UTSMode":           pairs("ns-host-uts", "ns-share-uts"),
	"HostConfig.UsernsMode":        pairs("ns-host-user", "ns-share-user"),
	"HostConfig.VolumeDriver":      noTwin("volume driver name. SpecGenerator named volumes carry options, not a driver, so the pair can't be written (see allowed_volume_drivers in configDrift)."),
	"HostConfig.VolumesFrom":       pairs("volumes-from"),

	"HostConfig.MemoryReservation": decodedOnly("the create struct names it so the pooled HostConfig reset zeroes it (container_create_types.go). No gate reads a soft memory limit. require_memory_limit reads Memory, the hard limit."),
}

// libpodFieldCoverage accounts for every field of SpecGenerator at Podman
// v6.2.0, the set in libpodSpecGeneratorRootFields.
var libpodFieldCoverage = map[string]fieldCoverage{
	// Launch.
	"command":              pairs("launch-cmd"),
	"entrypoint":           pairs("launch-entrypoint"),
	"env":                  pairs("launch-env"),
	"healthconfig":         pairs("launch-healthcheck"),
	"startupHealthConfig":  noTwin("Podman's second health check, held to the command policy like healthconfig. Compat has Healthcheck only."),
	"env_host":             noTwin("copies the Podman daemon's environment into the container (allow_env_host). Compat Env is only what the body lists."),
	"httpproxy":            noTwin("makes Podman inject the daemon's proxy variables. Refused while an environment restriction is configured. Compat has no equivalent."),
	"secret_env":           noTwin("names Podman secrets to expose as variables. The launch policy refuses it while an environment restriction is configured, and owner isolation refuses a non-empty value. Compat has no equivalent."),
	"envmerge":             noTwin("env files merged by Podman. Refused while an environment restriction is configured. Compat has no equivalent."),
	"image":                pairs("image-not-listed"),
	"image_volumes":        noTwin("mounts the image's volumes, refused under allowed_images and image trust enforce. Compat's image volumes are the Volumes keys."),
	"image_volume_mode":    noTwin("tmpfs mode mounts an image's volumes as executable tmpfs (allow_tmpfs_privileged_options). Compat has no equivalent."),
	"rootfs":               noTwin("runs the container from a host directory, held by the host-path gate. Compat has no equivalent."),
	"rootfs_overlay":       noTwin("read only to know whether rootfs lands in an overlay option string. Compat has no equivalent."),
	"rootfs_propagation":   noTwin("mount propagation of the root filesystem (allowed_bind_propagation). Compat has no equivalent."),
	"init_path":            noTwin("host path of the init binary, held by the host-path gate. Compat Init uses the daemon's configured binary."),
	"conmon_pid_file":      noTwin("host path conmon writes its PID to, held by the host-path gate. Compat has no equivalent."),
	"base_hosts_file":      noTwin("host path of a hosts file to copy, held by the host-path gate. Compat has no equivalent."),
	"overlay_volumes":      noTwin("overlay mounts with host source, upper and work directories, held by the host-path gate. Compat has no equivalent."),
	"volumes":              noTwin("named volumes, whose options can name overlay host directories. Compat names them through Binds and Mounts."),
	"idmappings":           noTwin("custom UID and GID mappings (allow_custom_id_mappings). Compat has no equivalent."),
	"systemd":              noTwin("systemd mode (allow_systemd_mode). Compat has no equivalent."),
	"unified":              noTwin("raw cgroup v2 settings (allow_unified_cgroup_settings). Compat has no equivalent."),
	"host_device_list":     noTwin("pod infra container device list, held like devices. Compat has no equivalent."),
	"devices_from":         noTwin("inert in Podman today, refused as hardening. Compat has no equivalent."),
	"healthLogDestination": noTwin("host directory for health check results (allow_log_path). Compat has no equivalent."),
	"pod":                  noTwin("joining a pod shares its infra namespaces, held by restrict_namespace_sharing. Compat has no pods."),
	"network_options":      noTwin("pasta and slirp4netns options that can forward host ports, read by the port gates. Compat NetworkMode carries them inline and is read the same way."),

	// Identity and metadata the gates read.
	"user":   pairs("user-root", "user-named"),
	"labels": pairs("labels-missing"),

	// Namespaces.
	"privileged": pairs("privileged"),
	"netns":      pairs("ns-host-net", "ns-path-net", "ns-share-net"),
	"pidns":      pairs("ns-host-pid", "ns-share-pid"),
	"ipcns":      pairs("ns-host-ipc", "ns-share-ipc"),
	"userns":     pairs("ns-host-user", "ns-share-user"),
	"utsns":      pairs("ns-host-uts", "ns-share-uts"),
	"cgroupns":   pairs("ns-host-cgroup", "ns-share-cgroup"),

	// Mounts, devices and host paths.
	"mounts":               pairs("bind-host-etc", "tmpfs-exec", "bind-propagation-explicit", "bind-source-mutation"),
	"devices":              pairs("device-host", "device-cdi-name"),
	"device_cgroup_rule":   pairs("device-cgroup-rule"),
	"gpus":                 pairs("device-gpu-request"),
	"log_configuration":    pairs("log-driver-syslog", "log-path"),
	"unmask":               pairs("system-paths-unconfined"),
	"resource_limits":      pairs("limit-memory-missing", "limit-swap-unlimited", "limit-cpu-missing", "limit-pids-missing", "device-cgroup-rule-resource-limits"),
	"sysctl":               pairs("sysctls"),
	"storage_opts":         pairs("storage-opts"),
	"annotations":          pairs("annotations-run-oci"),
	"oom_score_adj":        pairs("oom-score-negative"),
	"read_only_filesystem": pairs("rootfs-writable"),
	"volumes_from":         pairs("volumes-from"),
	"cgroup_parent":        pairs("cgroup-parent"),
	"groups":               pairs("groups"),
	"hostadd":              pairs("extra-hosts"),
	"oci_runtime":          pairs("runtime"),

	// Security options.
	"cap_add":              pairs("cap-add-sys-admin"),
	"cap_drop":             pairs("cap-drop-missing"),
	"no_new_privileges":    pairs("nnp-missing"),
	"seccomp_profile_path": pairs("seccomp-unconfined"),
	"seccomp_profile":      pairs("seccomp-inline-allow-all"),
	"apparmor_profile":     pairs("apparmor-unconfined"),
	"selinux_opts":         pairs("selinux-disable", "selinux-label-override"),

	// Network exposure, read from the forwarded body by the resource-limit guard.
	"portmappings":        pairs("ports-published"),
	"publish_image_ports": pairs("ports-publish-all"),
	"Networks": {
		Pairs: []string{"networks-unlisted", "endpoint-static-ip", "endpoint-static-mac", "endpoint-driver-options", "endpoint-alias"},
		Gap:   "require_internal_networks is not enforced on this route: with it set the libpod create is refused outright and the check is not read from networks (knownDrift driftRequireInternal).",
	},

	// Decoded and never read.
	"name": decodedOnly("the container name. The create struct decodes it and no gate reads it."),

	// Not read by anything in the inspector.
	"label_nested":                   pairs("selinux-label-nested"),
	"secrets":                        decodedOnly("Podman secrets mounted into the container by name. No inspector gate and no allowlist. Only owner isolation reads it, and only when enabled. Compat has no secrets outside Swarm."),
	"seccomp_policy":                 ungated("default or image. With image, Podman takes the seccomp profile from the image's label, while the inspector reads an unset seccomp_profile_path as the default profile for allowed_seccomp_profiles. The image is the only input, so allowed_images and image trust bound it."),
	"cgroups_mode":                   ungated("enabled, disabled, no-conmon or split. Disabled and no-conmon change where the cgroup, and so the resource_limits that require_*_limit read, are applied. Not read."),
	"artifact_volumes":               ungated("mounts the content of a named Podman artifact. The source is the daemon's artifact store, not a host path, and nothing reads it."),
	"mask":                           ungated("adds paths to mask inside the container. Podman keeps its default masked set, and removing it is unmask, which is gated."),
	"hostusers":                      ungated("copies named host user accounts into the container's /etc/passwd. Reveals host account lines only."),
	"timezone":                       ungated("local copies the host's timezone setting into the container."),
	"dependencyContainers":           decodedOnly("orders startup after other containers. Owner isolation owner-checks it when enabled (libpod_create_references.go)."),
	"r_limits":                       ungated("per-process rlimits. Compat HostConfig.Ulimits is ungated on the same reasoning (libpod_container_create_residual.go)."),
	"throttleReadBpsDevice":          ungated("block I/O throttle that can only slow the container. Compat BlkioDeviceReadBps is inert on the same reasoning."),
	"throttleReadIOPSDevice":         ungated("block I/O throttle that can only slow the container. Compat BlkioDeviceReadIOps is inert on the same reasoning."),
	"throttleWriteBpsDevice":         ungated("block I/O throttle that can only slow the container. Compat BlkioDeviceWriteBps is inert on the same reasoning."),
	"throttleWriteIOPSDevice":        ungated("block I/O throttle that can only slow the container. Compat BlkioDeviceWriteIOps is inert on the same reasoning."),
	"weightDevice":                   ungated("relative block I/O weight inside the container's cgroup. Compat BlkioWeightDevice is inert on the same reasoning."),
	"intelRdt":                       ungated("Intel RDT resource class and monitoring group for the container's own processes. Resource isolation, no host access."),
	"chroot_directories":             ungated("container paths that Podman-managed files are also mounted at. Inside the container's rootfs."),
	"containerCreateCommand":         ungated("records the client's command line as metadata."),
	"create_working_dir":             ungated("creates the working directory inside the container's rootfs."),
	"work_dir":                       ungated("working directory inside the container's rootfs. A path under a bind mount is held by the bind allowlist. Compat WorkingDir is inert on the same reasoning."),
	"dns_option":                     ungated("options written to the container's own resolv.conf. Compat HostConfig.DnsOptions is inert on the same reasoning."),
	"dns_search":                     ungated("search domains written to the container's own resolv.conf. Compat HostConfig.DnsSearch is inert on the same reasoning."),
	"dns_server":                     ungated("resolvers written to the container's own resolv.conf. Compat HostConfig.Dns is inert on the same reasoning."),
	"expose":                         ungated("metadata that publishes nothing by itself. Publishing goes through portmappings and publish_image_ports, which the port gates read."),
	"group_entry":                    ungated("line added to the container's own /etc/group."),
	"passwd_entry":                   ungated("line added to the container's own /etc/passwd. The user field is what runs the process and is gated."),
	"manage_password":                ungated("whether Podman writes the container's own /etc/passwd and /etc/group entries."),
	"health_check_on_failure_action": ungated("what Podman does with the container when its health check fails. The container's own lifecycle."),
	"healthMaxLogCount":              ungated("count of health check results kept. Storage bound only."),
	"healthMaxLogSize":               ungated("size of health check results kept. Storage bound only."),
	"hostname":                       ungated("the container's own hostname. Sharing the host UTS namespace is gated through utsns."),
	"image_arch":                     ungated("picks which architecture of an image to pull. Image allowlists and trust still apply to the reference."),
	"image_os":                       ungated("picks which OS of an image to pull. Image allowlists and trust still apply to the reference."),
	"image_variant":                  ungated("picks which variant of an image to pull. Image allowlists and trust still apply to the reference."),
	"raw_image_name":                 ungated("the image name as the client typed it, kept as metadata. The image field is what is pulled and gated."),
	"init":                           ungated("runs the daemon's configured init binary as PID 1. The client does not choose the binary (init_path is gated)."),
	"init_container_type":            ungated("marks a pod init container, which changes its lifecycle only."),
	"networkOrder":                   ungated("order the container's networks are attached. The networks themselves are read by the network gates."),
	"personality":                    ungated("execution domain for the container's processes (such as LINUX32). No host access."),
	"procfs_opts":                    ungated("mount options of the container's own /proc."),
	"read_write_tmpfs":               ungated("gives a read-only container writable tmpfs mounts at /tmp, /var/tmp and /run. The root filesystem stays read-only."),
	"remove":                         ungated("removes the container when it exits. The container's own lifecycle."),
	"removeImage":                    ungated("removes the container's image when it is removed. Podman refuses it while another container uses the image."),
	"restart_policy":                 ungated("restarts the container after it exits. The container's own lifecycle."),
	"restart_tries":                  ungated("restart count for the policy. The container's own lifecycle."),
	"rootfs_mapping":                 ungated("UID and GID mapping applied to the rootfs, which rootfs and its host-path gate already hold."),
	"sdnotifyMode":                   ungated("how the container's sd_notify messages are proxied. No host access beyond the daemon's own notify socket."),
	"shm_size":                       ungated("size of the container's /dev/shm tmpfs, charged to its own memory cgroup. Compat ShmSize is inert on the same reasoning."),
	"shm_size_systemd":               ungated("size of the container's systemd tmpfs mounts, charged to its own memory cgroup."),
	"stdin":                          ungated("keeps the container's stdin open for a later attach."),
	"stop_signal":                    ungated("signal sent to the container's own init at stop."),
	"stop_timeout":                   ungated("seconds before the container is killed at stop."),
	"terminal":                       ungated("allocates a pseudo-terminal for the container's own stdio."),
	"timeout":                        ungated("maximum run time before Podman kills the container. Only shortens its life."),
	"umask":                          ungated("initial umask of the container's process."),
	"unsetenv":                       ungated("environment variables removed from the image defaults. Removal only."),
	"unsetenvall":                    ungated("removes the image's default environment. Removal only."),
	"use_image_hostname":             ungated("uses the image's /etc/hostname. Inside the container's rootfs."),
	"use_image_hosts":                ungated("uses the image's /etc/hosts. Inside the container's rootfs."),
	"use_image_resolve_conf":         ungated("uses the image's /etc/resolv.conf. Inside the container's rootfs."),
	"volatile":                       ungated("skips syncing the container's storage to disk."),
}

func cloneCoverage(m map[string]fieldCoverage) map[string]fieldCoverage {
	out := make(map[string]fieldCoverage, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneReasons(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// TestCreateFieldCoverageRatchetBites proves the ratchet fails, on modified
// copies of the inputs. The real tables are never edited.
func TestCreateFieldCoverageRatchetBites(t *testing.T) {
	runs := runParityCorpus(t, parityCorpus)
	for _, base := range []fieldCoverageInputs{compatCoverageInputs(t, runs), libpodCoverageInputs(t, runs)} {
		t.Run(string(base.shape), func(t *testing.T) {
			if problems := fieldCoverageProblems(base); len(problems) != 0 {
				t.Fatalf("ratchet is not green on the real tables, so the bite checks below mean nothing: %v", problems)
			}
			want := func(t *testing.T, in fieldCoverageInputs, substr string) {
				t.Helper()
				problems := fieldCoverageProblems(in)
				if len(problems) != 1 || !strings.Contains(problems[0], substr) {
					t.Errorf("problems = %v, want exactly one containing %q", problems, substr)
				}
			}

			t.Run("a new field with no entry fails", func(t *testing.T) {
				in := base
				in.universe = append(slices.Clone(base.universe), "SyntheticNewField")
				want(t, in, "field SyntheticNewField has no coverage entry")
			})

			t.Run("deleting any entry fails", func(t *testing.T) {
				for field := range base.table {
					if _, inert := base.inert[field]; inert {
						// Still classified by the inert list, so deleting the
						// table row is not a gap.
						continue
					}
					in := base
					in.table = cloneCoverage(base.table)
					delete(in.table, field)
					problems := fieldCoverageProblems(in)
					if len(problems) != 1 || !strings.Contains(problems[0], "field "+field+" has no coverage entry") {
						t.Errorf("deleting %s: problems = %v", field, problems)
					}
				}
			})

			t.Run("an entry for a field that is gone fails", func(t *testing.T) {
				in := base
				in.table = cloneCoverage(base.table)
				in.table["SyntheticGoneField"] = ungated("was removed upstream")
				want(t, in, "stale "+string(base.shape)+" coverage entry SyntheticGoneField")
			})

			t.Run("an entry that sets nothing fails", func(t *testing.T) {
				for field := range base.table {
					in := base
					in.table = cloneCoverage(base.table)
					in.table[field] = fieldCoverage{}
					want(t, in, "coverage entry "+field+" has no Pairs, NoTwin or Ungated")
					break
				}
			})

			t.Run("a pair the corpus lacks fails", func(t *testing.T) {
				for field, entry := range base.table {
					if len(entry.Pairs) == 0 {
						continue
					}
					in := base
					in.table = cloneCoverage(base.table)
					in.table[field] = fieldCoverage{Pairs: append(slices.Clone(entry.Pairs), "synthetic-missing-pair")}
					want(t, in, `names pair "synthetic-missing-pair", which is not in the corpus`)
					break
				}
			})

			t.Run("a pair the shape never denies fails", func(t *testing.T) {
				for field, entry := range base.table {
					if len(entry.Pairs) == 0 {
						continue
					}
					in := base
					in.denies = map[string]bool{}
					for pair, denied := range base.denies {
						in.denies[pair] = denied && pair != entry.Pairs[0]
					}
					problems := fieldCoverageProblems(in)
					if len(problems) == 0 {
						t.Errorf("a pair the %s inspector no longer denies (first pair of %s) passed", base.shape, field)
					}
					break
				}
			})

			t.Run("a denied pair that does not set the field fails", func(t *testing.T) {
				// The pair is denied and in the corpus, so only the presence
				// check can catch the mapping.
				for field, entry := range base.table {
					if len(entry.Pairs) == 0 {
						continue
					}
					var other string
					for _, pair := range sortedKeys(base.denies) {
						if !bodyHasPath(base.fragments[pair], fieldBodyPath(field)) {
							other = pair
							break
						}
					}
					if other == "" {
						t.Fatalf("no denied pair leaves %s unset", field)
					}
					in := base
					in.table = cloneCoverage(base.table)
					in.table[field] = fieldCoverage{Pairs: []string{other}, Gap: entry.Gap}
					want(t, in, "names pair \""+other+"\", which does not set "+field)
				}
			})

			t.Run("an empty ungated reason fails", func(t *testing.T) {
				for field, entry := range base.table {
					if entry.Ungated == "" || entry.DecodedOnly {
						continue
					}
					in := base
					in.table = cloneCoverage(base.table)
					in.table[field] = fieldCoverage{}
					want(t, in, "coverage entry "+field+" has no Pairs, NoTwin or Ungated")
					break
				}
			})

			t.Run("an ungated field a gate reads fails", func(t *testing.T) {
				for field, entry := range base.table {
					if _, inert := base.inert[field]; len(entry.Pairs) == 0 || inert {
						continue
					}
					in := base
					in.table = cloneCoverage(base.table)
					in.table[field] = ungated("claims nothing reads it")
					in.gated = maps.Clone(base.gated)
					in.gated[field] = true
					want(t, in, "field "+field+" is marked ungated but the create struct names it")
					break
				}
			})
		})
	}

	t.Run("compat inert list entries", func(t *testing.T) {
		base := compatCoverageInputs(t, runs)

		t.Run("an inert field with no reason fails", func(t *testing.T) {
			in := base
			in.inert = cloneReasons(base.inert)
			for field := range in.inert {
				in.inert[field] = ""
				break
			}
			problems := fieldCoverageProblems(in)
			if len(problems) != 1 || !strings.Contains(problems[0], "has an empty inert reason") {
				t.Errorf("problems = %v", problems)
			}
		})

		t.Run("a gated field only listed inert fails", func(t *testing.T) {
			in := base
			in.table = cloneCoverage(base.table)
			in.inert = cloneReasons(base.inert)
			delete(in.table, "HostConfig.Privileged")
			in.inert["HostConfig.Privileged"] = "claims nothing reads it"
			problems := fieldCoverageProblems(in)
			if len(problems) != 1 || !strings.Contains(problems[0], "named by the create struct but is only listed as inert") {
				t.Errorf("problems = %v", problems)
			}
		})

		t.Run("a field in both the inert list and the table fails", func(t *testing.T) {
			in := base
			in.table = cloneCoverage(base.table)
			in.inert = cloneReasons(base.inert)
			in.table["HostConfig.Privileged"] = ungated("duplicated")
			in.inert["HostConfig.Privileged"] = "duplicated"
			if len(fieldCoverageProblems(in)) == 0 {
				t.Error("a field in both lists passed")
			}
		})
	})
}
