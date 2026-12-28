package filter

import (
	"context"
	"fmt"

	"path"
	"slices"
	"strings"
)

// create_policy_mounts.go holds the mount and host path dimensions of
// evaluate: binds, named volumes, tmpfs and Mounts entries, the fields that
// name a host path that isn't a mount (rootfs, init_path, conmon_pid_file, log
// paths), bind propagation and image sources. Every one of them reads
// createIntent.Mounts and createIntent.HostPaths, so the two shapes share one
// walk (walkMounts) and differ only in which origins they feed it and in the
// wording of what it refuses.

// mountOrigins is a set of createOrigin values.
type mountOrigins uint32

func originSet(origins ...createOrigin) mountOrigins {
	var set mountOrigins
	for _, o := range origins {
		set |= 1 << o
	}
	return set
}

func (s mountOrigins) has(o createOrigin) bool { return s&(1<<o) != 0 }

// The origins each shape's bind gate walks. Compat's Binds, Mounts and
// Config.Volumes keys share one gate, in that order. Libpod's mounts[] has
// one of its own and its volumes[] and overlay_volumes[] have theirs, because
// its host path fields are checked between them.
var (
	compatBindOrigins  = originSet(createOriginBinds, createOriginMounts, createOriginConfigVolumes)
	libpodBindOrigins  = originSet(createOriginMounts)
	libpodOverlay      = originSet(createOriginOverlay)
	libpodNamedVolumes = originSet(createOriginVolumes)
)

// walkMounts calls visit for each mount whose origin is in origins, in intent
// order, and returns the first non-empty reason.
func walkMounts(it *createIntent, origins mountOrigins, visit func(m *mountIntent) string) string {
	for i := range it.Mounts {
		m := &it.Mounts[i]
		if !origins.has(m.Origin) {
			continue
		}
		if reason := visit(m); reason != "" {
			return reason
		}
	}
	return ""
}

// evalMountFields refuses a HostConfig.Mounts entry whose Type, Source,
// Target, Consistency, BindOptions.Propagation or VolumeOptions.Subpath
// carries a comma. A Podman upstream rebuilds each Mount into one
// comma-joined "--mount" string (compat containers_create.go's addField
// writes those fields raw) and re-splits it on commas
// (specgenutilexternal.FindMountType, specgenutil.parseMountOptions), so a
// comma in any of them injects additional mount fields: a "source=" that
// binds a host path past allowed_bind_mounts ({"Type":"bind","Target":
// "/h,source=/etc"} binds host /etc), a "U" that recursively chowns the
// source, or "exec", "suid" and "dev" that strip a tmpfs's safe defaults
// ({"Type":"tmpfs","Target":"/scratch,exec,suid,dev"}). Sockguard reads the
// fields as structured JSON and never re-splits them, so every injected field
// is invisible to the other gates. dockerd reads the structured Mount and
// never rebuilds this string, so a comma there is a literal character: a comma
// in a destination or source path is legal on dockerd but vanishingly rare,
// and refusing it is the price of closing the Podman injection (see
// podman.mdx). Compat only, and not against a known dockerd.
func evalMountFields(it *createIntent, p *createPolicy) string {
	if p.dockerUpstream {
		return ""
	}
	return walkMounts(it, originSet(createOriginMounts), func(m *mountIntent) string {
		fields := [...]struct{ label, value string }{
			{"type", m.Type},
			{"source", m.Source},
			{"target", m.Dest},
			{"consistency", m.Consistency},
			{"bind propagation", firstOption(m.Options)},
			{"subpath", m.VolumeSubpath},
		}
		for _, f := range fields {
			if strings.Contains(f.value, ",") {
				return fmt.Sprintf("%s denied: mount %s %q contains a comma a Podman upstream reads as a mount field separator", createTemplates(p).prefix, f.label, f.value)
			}
		}
		return ""
	})
}

func firstOption(options []string) string {
	if len(options) == 0 {
		return ""
	}
	return options[0]
}

// evalBindMounts holds the sources of binds to allowedBindMounts. Compat walks
// HostConfig.Binds, then each Mounts entry, then the Config.Volumes keys a
// Podman upstream reads as binds. Libpod walks mounts[].
func evalBindMounts(it *createIntent, p *createPolicy) string {
	if p.shape == createShapeLibpod {
		return walkMounts(it, libpodBindOrigins, func(m *mountIntent) string { return libpodMountReason(p, m) })
	}
	return walkMounts(it, compatBindOrigins, func(m *mountIntent) string {
		switch m.Origin {
		case createOriginBinds:
			return bindSpecReason(p, m.Raw)
		case createOriginConfigVolumes:
			// To dockerd a key is the container path of an anonymous volume and
			// nothing more (daemon/create_unix.go:45-73 in moby 28.5.1). Podman
			// 5.8.6 appends every key to the same "-v" list it builds from Binds
			// (pkg/api/handlers/compat/containers_create.go:536-541), so
			// {"Volumes":{"/etc:/h":{}}} is a bind mount of the host's /etc
			// there. Podman only mounts a key whose destination is an absolute
			// container path, and the destination always follows a ":", so a key
			// is checked only when it has ":/" in it. A whole "/abs:/abs" spec is
			// checked on any upstream, because on Podman it's a real bind. The
			// lowering sorts the keys, so a body with two bad keys always names
			// the same one.
			if strings.Contains(m.Raw, ":/") {
				return bindSpecReason(p, m.Raw)
			}
			return ""
		}
		return compatMountReason(p, m)
	})
}

// bindSpecReason holds one "source:destination[:options]" bind spec to
// allowedBindMounts: its source when that's an absolute host path, and the
// overlay directories its options name.
func bindSpecReason(p *createPolicy, bind string) string {
	if parts := strings.SplitN(bind, ":", 3); len(parts) == 3 {
		options := strings.FieldsFunc(parts[2], func(r rune) bool { return r == ',' || r == ':' })
		if reason := denyMountSourceMutationReason(options, false, p.allowMountSourceMutation, "container create"); reason != "" {
			return reason
		}
		// Podman can turn options on a legacy named-volume record into
		// local volume driver options when it creates the volume.
		// Driver option values can hold ":" (an NFS device is ":/exports/data"),
		// so this list splits on "," only.
		driverOptions := strings.Split(parts[2], ",")
		if reason := denyNamedVolumeDriverOptionsReason(driverOptions, p.allowedBindMounts, p.allowTmpfsPrivileged, "container create", tmpfsOptionKeyCompat); reason != "" {
			return reason
		}
	}
	// Podman reads a spec whose source starts with "/" or "." as a host path,
	// and only a source that starts with neither as a named volume
	// (specgen/volumes.go GenVolumeMounts). A "."-prefixed source is a relative
	// host path Podman resolves against the daemon's working directory
	// ("../../../../etc" is /etc from anywhere), which this proxy can't see, so
	// no allowlist entry can vouch for it. It used to be skipped as a named
	// volume; refuse it the way a relative mounts[] bind source is refused.
	if rawSource, _, hasDest := strings.Cut(bind, ":"); hasDest && strings.HasPrefix(rawSource, ".") {
		return fmt.Sprintf("container create denied: bind mount source %q is not an absolute path", rawSource)
	}
	// A Podman upstream reads the spec's third field as mount options and
	// takes an overlay's upper and work directory from them, for a named
	// volume as much as a host path. dockerd refuses those options itself.
	// See overlay_mount_options.go.
	if denyReason := denyBindOverlayReason(bind, p.allowedBindMounts, "container create"); denyReason != "" {
		return denyReason
	}
	if source, hasDest := extractHostBindSource(bind); hasDest && !hostMountPathAllowed(source, p.allowedBindMounts) {
		return fmt.Sprintf("container create denied: bind mount source %q is not allowlisted", source)
	}
	// On a Podman machine hosted on Windows (wsl, hyperv) Podman also re-joins
	// a drive letter into a host path: "c:/:/h" binds /mnt/c, "c:/../../etc:/h"
	// binds /etc, and a UNC-style "\\.\..\..\etc:/h" binds /etc. The source is
	// the first ":" field, so a single ASCII letter there with a third field
	// that starts with "/" (or a fourth field) is a drive-letter spec; "c:/h"
	// and "c:/h:ro" are still a one-letter named volume. This runs after the
	// overlay check so a drive-letter spec carrying overlay directories still
	// names the directory.
	if parts := strings.Split(bind, ":"); len(parts) > 1 {
		if strings.HasPrefix(parts[0], `\`) {
			return fmt.Sprintf("container create denied: bind mount source %q is a backslash path", parts[0])
		}
		if len(parts[0]) == 1 && isASCIILetter(parts[0][0]) && (len(parts) >= 4 || (len(parts) == 3 && strings.HasPrefix(parts[2], "/"))) {
			return fmt.Sprintf("container create denied: bind mount source %q is a Windows drive letter path", parts[0])
		}
	}
	return ""
}

// compatMountReason holds one HostConfig.Mounts entry's driver options and
// source.
func compatMountReason(p *createPolicy, m *mountIntent) string {
	if m.HasDriver {
		if denyReason := denyLocalVolumeBindDeviceReason(m.DriverName, m.DriverOpts, p.allowedBindMounts, "container create"); denyReason != "" {
			return denyReason
		}
		if denyReason := denyLocalVolumeTmpfsPrivilegeReason(m.DriverName, m.DriverOpts, p.allowTmpfsPrivileged, "container create", tmpfsOptionKeyCompat); denyReason != "" {
			return denyReason
		}
	}

	// Podman's compat handler calls os.MkdirAll on a volume-type Source
	// before it parses the entry, so an absolute one creates a host
	// directory. dockerd rejects an absolute path as a volume name, and a
	// tmpfs mount takes no Source there at all. npipe sources are
	// path-shaped by design and image sources are references, so those
	// types are left alone.
	if (strings.EqualFold(m.Type, "volume") || strings.EqualFold(m.Type, "tmpfs")) && strings.HasPrefix(m.Source, "/") {
		return fmt.Sprintf("container create denied: %s mount source %q is an absolute path", m.Type, m.Source)
	}

	if m.Kind != mountBind {
		return ""
	}
	if _, ok := normalizeBindMount(m.Source); !ok {
		// Podman sets an empty bind source to the destination
		// ({"Type":"bind","Target":"/etc"} binds host /etc) and resolves a
		// relative one against the daemon's working directory, both host
		// paths this proxy can't see. The compat handler feeds the entry to
		// the same -v/--mount parser the native create uses
		// (specgenutil/volumes.go getBindMount), which is why this mirrors
		// the native create's refusal of a non-absolute bind source rather
		// than skipping it.
		return fmt.Sprintf("container create denied: bind mount source %q is not an absolute path", m.Source)
	}
	if hostMountPathAllowed(m.Source, p.allowedBindMounts) {
		return ""
	}
	return fmt.Sprintf("container create denied: bind mount source %q is noncanonical or not allowlisted", m.Source)
}

// libpodMountReason enforces allowedBindMounts against one entry of the
// top-level "mounts" array.
//
// A bind source that isn't an absolute path is refused rather than skipped.
// Podman 5.8.6 makes every bind source absolute with filepath.Abs before it
// builds the container (pkg/specgen/generate/storage.go:203-208), which
// resolves a relative source, and an empty one, against the daemon's own
// working directory. "../../../../etc" is /etc from anywhere on the host, and
// this proxy can't see where the daemon is standing, so no allowlist entry can
// vouch for a relative path. The kernel also treats bind/rbind options on
// other types as host binds. Unmodeled filesystem/device mounts are refused;
// virtual filesystems without bind options do not read a host source.
func libpodMountReason(p *createPolicy, m *mountIntent) string {
	if reason := denyMountSourceMutationReason(m.Options, m.Type == "tmpfs", p.allowMountSourceMutation, "libpod container create"); reason != "" {
		return reason
	}
	if strings.EqualFold(m.Type, "tmpfs") && !p.allowTmpfsPrivileged {
		posture := tmpfsPostureOfList(m.Options...)
		if posture.enablesPrivilege() {
			return "libpod container create denied: tmpfs mount enables exec, dev, or suid (set " + tmpfsOptionKeyLibpod + ": true)"
		}
		// Podman mounts a tmpfs executable, and gives /dev no default
		// options, so a tmpfs here is only safe when it says so itself.
		if !posture.podmanSafe(m.Dest) {
			return "libpod container create denied: " + tmpfsPodmanRefusal(m.Dest, "request_body.libpod_container_create.allow_tmpfs_privileged_options")
		}
	}
	if m.Kind != mountBind {
		switch m.Type {
		case "cgroup", "cgroup2":
			// Matches the writable-cgroups refusal on the Docker create.
			if !readOnlyMountOptions(m.Options) {
				return fmt.Sprintf("libpod container create denied: a %s mount needs ro and may only add nosuid, nodev, noexec or relatime", m.Type)
			}
		case "proc", "sysfs":
			if p.denyUnconfinedPaths {
				return fmt.Sprintf("libpod container create denied: a %s mount is not allowed with deny_unconfined_system_paths", m.Type)
			}
		case "tmpfs", "ramfs", "devpts", "mqueue":
		default:
			return fmt.Sprintf("libpod container create denied: mount type %q is not supported; use a constrained bind or overlay_volumes mount", m.Type)
		}
		return ""
	}
	if _, ok := normalizeBindMount(m.Source); !ok {
		return fmt.Sprintf("libpod container create denied: bind mount source %q is not an absolute path", m.Source)
	}
	if hostMountPathAllowed(m.Source, p.allowedBindMounts) {
		return ""
	}
	return fmt.Sprintf("libpod container create denied: bind mount source %q is noncanonical or not allowlisted", m.Source)
}

// readOnlyMountOptions reports whether options has ro and otherwise only
// options that keep it read-only.
func readOnlyMountOptions(options []string) bool {
	for _, option := range options {
		switch option {
		case "ro", "nosuid", "nodev", "noexec", "relatime":
		default:
			return false
		}
	}
	return slices.Contains(options, "ro")
}

// procOptionAllowed reports whether option is a plain mount flag or a procfs
// option, the only ones a create may set for the container's /proc mount.
func procOptionAllowed(option string) bool {
	switch option {
	case "ro", "rw", "nosuid", "nodev", "noexec", "relatime":
		return true
	}
	key, value, _ := strings.Cut(option, "=")
	return (key == "hidepid" || key == "gid" || key == "subset") && value != "" && !strings.Contains(value, ",")
}

// evalProcOptions refuses an option for /proc that procOptionAllowed doesn't
// list, and any mount at /proc other than libpod's own proc type, so the
// options only ever apply to a proc mount.
func evalProcOptions(it *createIntent, p *createPolicy) string {
	prefix := createTemplates(p).prefix
	if it.Sec.ProcOptRefused {
		return procOptionDenyReason(it.Sec.RefusedProcOpt, prefix)
	}
	for i := range it.Mounts {
		m := &it.Mounts[i]
		if !isProcDest(m) || (p.shape == createShapeLibpod && m.Kind == mountOther && m.Type == "proc") {
			continue
		}
		return prefix + " denied: only a proc mount is allowed at /proc"
	}
	return ""
}

// isProcDest reports whether a mount lands on /proc. A HostConfig.Tmpfs key can
// carry options after a colon on a Podman upstream.
func isProcDest(m *mountIntent) bool {
	dest := m.Dest
	if m.Origin == createOriginTmpfs {
		dest, _, _ = strings.Cut(dest, ":")
	}
	return strings.Contains(dest, "proc") && path.Clean("/"+strings.TrimSpace(dest)) == "/proc"
}

func procOptionDenyReason(option, subject string) string {
	return fmt.Sprintf("%s denied: proc option %q is not allowed", subject, option)
}

// evalOverlayVolumes holds every overlay_volumes source, and every upper and
// work directory in its options, to allowedBindMounts. An overlay volume
// always carries a host-path source (Podman builds one only from a host
// directory), so an empty or otherwise non-allowlisted source fails closed.
// The source is the overlay's lowerdir, so it can't carry an overlay
// metacharacter either. Libpod only.
func evalOverlayVolumes(it *createIntent, p *createPolicy) string {
	return walkMounts(it, libpodOverlay, func(m *mountIntent) string {
		if reason := denyMountSourceMutationReason(m.Options, false, p.allowMountSourceMutation, "libpod container create"); reason != "" {
			return reason
		}
		if hasOverlayOptionMetacharacter(m.Source) {
			return fmt.Sprintf("libpod container create denied: overlay volume source %q contains a comma or backslash", m.Source)
		}
		if !hostMountPathAllowed(m.Source, p.allowedBindMounts) {
			return fmt.Sprintf("libpod container create denied: overlay volume source %q is not allowlisted (add it to allowed_bind_mounts)", m.Source)
		}
		return denyOverlayDirOptionsReason(m.Options, p.allowedBindMounts, "libpod container create")
	})
}

// evalNamedVolumes holds every upper and work directory a volumes entry names
// in its options to allowedBindMounts. The volume itself is named, not a host
// path, and stays unchecked here, but Podman overlays it when one of its
// options is "O" and then takes the upper and work directory off the host. The
// options are checked whether or not "O" is among them: without it Podman
// refuses an upperdir or workdir option as unknown, so no working create is
// lost, and nothing here depends on reading "O" the way Podman does. Its
// volume-opt options become driver options when Podman creates the volume.
// Libpod only.
func evalNamedVolumes(it *createIntent, p *createPolicy) string {
	return walkMounts(it, libpodNamedVolumes, func(m *mountIntent) string {
		if reason := denyMountSourceMutationReason(m.Options, false, p.allowMountSourceMutation, "libpod container create"); reason != "" {
			return reason
		}
		if denyReason := denyOverlayDirOptionsReason(m.Options, p.allowedBindMounts, "libpod container create"); denyReason != "" {
			return denyReason
		}
		return denyNamedVolumeDriverOptionsReason(m.Options, p.allowedBindMounts, p.allowTmpfsPrivileged, "libpod container create", tmpfsOptionKeyLibpod)
	})
}

// hostPath returns the first host path of a kind.
func (it *createIntent) hostPath(kind hostPathKind) (*hostPathIntent, bool) {
	for i := range it.HostPaths {
		if it.HostPaths[i].Kind == kind {
			return &it.HostPaths[i], true
		}
	}
	return nil, false
}

// evalRootfs holds a non-empty rootfs to allowedBindMounts. An empty rootfs is
// the image-based create's default and does nothing, so it passes; a
// non-empty one without an exact absolute path grant is denied, so a relative
// or malformed path fails closed. With rootfs_overlay the path is an overlay
// lowerdir, so it also can't carry an overlay metacharacter. Without it the
// path is only ever handed over as a path, where a comma or a backslash is
// just a character in a name. Libpod only.
func evalRootfs(it *createIntent, p *createPolicy) string {
	h, ok := it.hostPath(hostPathRootfs)
	if !ok {
		return ""
	}
	if h.Overlay && hasOverlayOptionMetacharacter(h.Path) {
		return fmt.Sprintf("libpod container create denied: rootfs path %q contains a comma or backslash, which rootfs_overlay can't mount safely", h.Path)
	}
	if !hostMountPathAllowed(h.Path, p.allowedBindMounts) {
		return fmt.Sprintf("libpod container create denied: rootfs path %q is not allowlisted (add it to allowed_bind_mounts)", h.Path)
	}
	return ""
}

// evalInitPath holds a non-empty init_path to allowedBindMounts, since it's a
// host binary the container runs as PID 1. Libpod only.
func evalInitPath(it *createIntent, p *createPolicy) string {
	h, ok := it.hostPath(hostPathInit)
	if !ok || hostMountPathAllowed(h.Path, p.allowedBindMounts) {
		return ""
	}
	return fmt.Sprintf("libpod container create denied: init_path %q is not allowlisted (add it to allowed_bind_mounts)", h.Path)
}

// evalHostFiles refuses a custom base_hosts_file path outright, and a
// non-empty conmon_pid_file. The pid file is a host path the daemon writes to
// rather than one the container reads, so the allowed_bind_mounts allowlist
// doesn't fit it; Podman acts on any non-empty value (len > 0), so that's the
// test here too. Libpod only.
func evalHostFiles(it *createIntent, p *createPolicy) string {
	if h, ok := it.hostPath(hostPathBaseHosts); ok && !isLibpodHostsFileSelector(h.Path) {
		return "libpod container create denied: setting base_hosts_file to a host path is not allowed"
	}
	if _, ok := it.hostPath(hostPathConmonPid); ok {
		return "libpod container create denied: setting conmon_pid_file is not allowed"
	}
	return ""
}

// evalLogPath refuses the log destinations a daemon writes to unless
// allowLogPath is set. Compat refuses a HostConfig.LogConfig.Config key a
// Podman upstream reads as the log path, whatever its value: Config is a data
// map, so the body key check doesn't refuse a key given twice there, and
// judging the value would mean agreeing with the daemon's decoder about which
// of the two it keeps. dockerd picks the log file itself, so this costs a
// Docker upstream nothing, unless a logging plugin there takes a "path" option
// of its own. Libpod refuses a non-empty log_configuration.path (Podman acts on
// any non-empty value) and a healthLogDestination that names a directory:
// "local" and "events_logger" keep healthcheck results in the container's own
// state, Podman compares the two exactly, and whatever isn't one of them is
// refused. allowed_bind_mounts isn't consulted, since it lists host paths a
// container may mount and these are paths the daemon writes.
func evalLogPath(it *createIntent, p *createPolicy) string {
	if p.allowLogPath {
		return ""
	}
	for i := range it.HostPaths {
		switch it.HostPaths[i].Kind {
		case hostPathLogPath:
			if p.shape == createShapeLibpod {
				return "libpod container create denied: setting log_configuration.path is not allowed (set allow_log_path: true)"
			}
			return "container create denied: setting a log path in HostConfig.LogConfig.Config is not allowed (set allow_log_path: true)"
		}
	}
	if h, ok := it.hostPath(hostPathHealthLog); ok {
		switch h.Path {
		case "", "local", "events_logger":
		default:
			return `libpod container create denied: setting healthLogDestination to a host directory is not allowed (set allow_log_path: true, or use "local" or "events_logger")`
		}
	}
	return ""
}

// evalImageSources refuses the mounts and volumes that mount another image's
// filesystem when it is not one the policy has vouched for. An active image
// allowlist refuses them, since their content is independent of the primary
// image checked at create time (libpod also refuses rootfs there). In
// image_trust enforce mode the create-body image is verified and pinned but an
// image mount smuggles in an unverified filesystem, so the create is refused
// until each source can be verified and pinned. warn mode and mode off don't
// claim that, and are left alone.
func evalImageSources(it *createIntent, p *createPolicy) string {
	prefix := createTemplates(p).prefix
	imageMount := func() *mountIntent {
		for i := range it.Mounts {
			m := &it.Mounts[i]
			if m.Origin == createOriginMounts && strings.EqualFold(m.Type, "image") {
				return m
			}
		}
		return nil
	}
	imageVolumes := func() bool {
		for i := range it.Mounts {
			if it.Mounts[i].Origin == createOriginImageVolumes {
				return true
			}
		}
		return false
	}
	if len(p.allowedImages) > 0 {
		if p.shape == createShapeLibpod {
			if _, rootfs := it.hostPath(hostPathRootfs); rootfs || imageVolumes() {
				return prefix + " denied: rootfs and image volumes are not supported with allowed_images"
			}
		}
		if imageMount() != nil {
			return prefix + " denied: image mounts are not supported with allowed_images"
		}
	}
	if !p.imageTrustEnforce {
		return ""
	}
	if p.shape == createShapeLibpod && imageVolumes() {
		return prefix + " denied: image volumes are not covered by image trust verification"
	}
	if m := imageMount(); m != nil {
		return fmt.Sprintf("%s denied: image mount source %q is not covered by image trust verification", prefix, m.Source)
	}
	return ""
}

// evalMountTypes refuses any HostConfig.Mounts entry whose Type is not one of
// the known set Sockguard's policy has an explicit posture for (see
// knownContainerCreateMountTypes). Compat only.
func evalMountTypes(it *createIntent, p *createPolicy) string {
	return walkMounts(it, originSet(createOriginMounts), func(m *mountIntent) string {
		mountType := strings.ToLower(strings.TrimSpace(m.Type))
		if mountType == "" || !knownContainerCreateMountTypes[mountType] {
			return fmt.Sprintf("%s denied: mount type %q is not allowed", createTemplates(p).prefix, m.Type)
		}
		return ""
	})
}

// evalMountSubpaths validates Mount.VolumeOptions.Subpath (Engine API 1.45+)
// and Mount.ImageOptions.Subpath (Engine API 1.55+): each must be empty or a
// clean relative path that does not escape the mount root via "..". Docker
// resolves the subpath inside the volume/image filesystem, so an unvalidated
// ".." component is a path-traversal escape from the intended mount root into
// arbitrary sibling content. Compat only.
func evalMountSubpaths(it *createIntent, p *createPolicy) string {
	return walkMounts(it, originSet(createOriginMounts), func(m *mountIntent) string {
		prefix := createTemplates(p).prefix
		if !validMountSubpath(m.VolumeSubpath) {
			return fmt.Sprintf("%s denied: mount volume subpath %q is invalid", prefix, m.VolumeSubpath)
		}
		if !validMountSubpath(m.ImageSubpath) {
			return fmt.Sprintf("%s denied: mount image subpath %q is invalid", prefix, m.ImageSubpath)
		}
		return ""
	})
}

// evalTmpfsOptions validates HostConfig.Mounts[].TmpfsOptions.Options (Engine
// API 1.46+): each entry must be a well-formed 1-or-2-element token list
// (malformed entries are rejected fail-closed rather than silently ignored),
// and exec/dev/suid-enabling options are denied unless
// allowTmpfsPrivilegedOptions is set. Compat only.
func evalTmpfsOptions(it *createIntent, p *createPolicy) string {
	return walkMounts(it, originSet(createOriginMounts), func(m *mountIntent) string {
		switch verdict, option := checkStructuredTmpfsOptions(m.TmpfsOpts); verdict {
		case tmpfsStructuredMalformed:
			return "container create denied: malformed tmpfs mount option"
		case tmpfsStructuredPrivileged:
			if !p.allowTmpfsPrivileged {
				return fmt.Sprintf("container create denied: tmpfs mount option %q is not allowed", option)
			}
		}
		// Podman's compat handler forwards only tmpfs-size and tmpfs-mode of a
		// Mounts tmpfs entry, so options listed here never reach the mount and
		// it comes up executable whatever they say.
		if p.podmanUpstream && !p.allowTmpfsPrivileged && strings.EqualFold(m.Type, "tmpfs") {
			return "container create denied: a Mounts tmpfs entry on a Podman upstream ignores TmpfsOptions.Options and mounts executable; use HostConfig.Tmpfs with noexec (for example /run:noexec) or set request_body.container_create.allow_tmpfs_privileged_options"
		}
		return ""
	})
}

// evalLegacyTmpfs follows Docker's comma-separated, last-wins handling of the
// legacy HostConfig.Tmpfs mount flags. dockerd reads the whole value as the
// option string, while Podman splits "key" or "key:value" on every colon and
// reads only the segment between the first and second colon, which comes from
// the key when the key has a colon and from the value otherwise. So the whole
// value, that key segment, and the value up to its first colon are each
// judged on their own, and a privileged option in any of them denies. A
// Podman upstream reads one of those, and that list must end with noexec,
// nosuid and nodev, because Podman leaves a tmpfs executable and gives /dev
// no default options at all. Compat only.
func evalLegacyTmpfs(it *createIntent, p *createPolicy) string {
	if p.allowTmpfsPrivileged {
		return ""
	}
	return walkMounts(it, originSet(createOriginTmpfs), func(m *mountIntent) string {
		dest, options := m.Dest, m.Raw
		_, keyOptions, hasKeyColon := strings.Cut(dest, ":")
		keyOptions, _, _ = strings.Cut(keyOptions, ":") // Podman drops everything after the second colon
		valueHead, _, _ := strings.Cut(options, ":")    // Podman's option list when the key has no colon
		if legacyTmpfsOptionsEnablePrivilege(keyOptions) || legacyTmpfsOptionsEnablePrivilege(options) || legacyTmpfsOptionsEnablePrivilege(valueHead) {
			return "container create denied: legacy tmpfs mount enables exec, dev, or suid"
		}
		if p.podmanUpstream {
			podmanOptions := valueHead
			if hasKeyColon {
				podmanOptions = keyOptions
			}
			podmanDest, _, _ := strings.Cut(dest, ":")
			if !tmpfsPostureOfList(podmanOptions).podmanSafe(podmanDest) {
				return "container create denied: " + tmpfsPodmanRefusal(podmanDest, "request_body.container_create.allow_tmpfs_privileged_options")
			}
		}
		return ""
	})
}

// evalBindPropagation applies allowed_bind_propagation to the propagation
// options of binds and mounts, and to the default a bind that names none
// gets. On compat that default depends on the daemon root, which a lookup
// reads at most once, and the error is set only when it could not be read.
// Libpod's default is Podman's rprivate and needs no lookup. Compat checks
// HostConfig.Binds and, on an upstream not known to be dockerd, the
// Config.Volumes keys a Podman upstream reads as binds, then each Mounts
// entry. Libpod checks rootfs_propagation, then mounts[], then volumes[].
func evalBindPropagation(ctx context.Context, it *createIntent, p *createPolicy) (string, error) {
	if !p.bindPropagation.enabled() {
		return "", nil
	}
	if p.shape == createShapeLibpod {
		return evalLibpodBindPropagation(ctx, it, p), nil
	}
	c := p.bindPropagation.check(ctx, "container create", p.podmanUpstream)
	for i := range it.Mounts {
		m := &it.Mounts[i]
		switch {
		case m.Origin == createOriginBinds:
		case m.Origin == createOriginConfigVolumes && !p.dockerUpstream && strings.Contains(m.Raw, ":/"):
		default:
			continue
		}
		if reason, err := c.bindSpec(m.Raw); reason != "" || err != nil {
			return reason, err
		}
	}
	for i := range it.Mounts {
		m := &it.Mounts[i]
		if m.Origin != createOriginMounts {
			continue
		}
		if len(m.Options) > 0 {
			if reason := c.explicit(fmt.Sprintf("mount %q", m.Source), m.Options); reason != "" {
				return reason, nil
			}
			continue
		}
		if m.Kind != mountBind {
			continue
		}
		if reason, err := c.implicit(m.Source); reason != "" || err != nil {
			return reason, err
		}
	}
	return "", nil
}

// evalLibpodBindPropagation applies allowed_bind_propagation to a native
// create: the propagation options of mounts[] and volumes[] entries,
// rootfs_propagation, and Podman's rprivate default for a bind that names
// none.
func evalLibpodBindPropagation(ctx context.Context, it *createIntent, p *createPolicy) string {
	c := p.bindPropagation.check(ctx, "libpod container create", true)
	if it.RootfsPropagation != "" {
		if reason := c.explicit("rootfs", []string{it.RootfsPropagation}); reason != "" {
			return reason
		}
	}
	for i := range it.Mounts {
		m := &it.Mounts[i]
		if m.Origin != createOriginMounts {
			continue
		}
		if tokens := propagationTokens(m.Options); len(tokens) > 0 {
			if reason := c.explicit(fmt.Sprintf("mount %q", m.Source), tokens); reason != "" {
				return reason
			}
			continue
		}
		if m.Kind == mountBind {
			if reason := c.podmanDefault(m.Source, m.Options); reason != "" {
				return reason
			}
		}
	}
	for i := range it.Mounts {
		m := &it.Mounts[i]
		if m.Origin != createOriginVolumes {
			continue
		}
		if reason := c.explicit(fmt.Sprintf("volume %q", m.Source), propagationTokens(m.Options)); reason != "" {
			return reason
		}
	}
	return ""
}

// denyNamedVolumeDriverOptionsReason holds the "volume-opt" options of a
// volumes entry to the same host-path rules as POST /libpod/volumes/create.
//
// When a container names a volume that doesn't exist, Podman creates it and
// turns every option that starts with "volume-opt" into a driver option, split
// on the first two "=" (libpod/runtime_ctr.go, util.ParseDriverOpts). The
// prefix is not followed by "=" in the check, so "volume-optx=device=/etc"
// counts. On the local driver those options are mount options, so
// "volume-opt=o=bind" and "volume-opt=device=/etc" bind the host's /etc into
// the new volume. An option Podman can't split is an error on its side and is
// left to it.
//
// The decoded options get both halves of the local volume gate that
// POST /libpod/volumes/create applies: the host-path rule, and the tmpfs rule
// (allow_tmpfs_privileged_options), since "volume-opt=type=tmpfs" with
// "volume-opt=o=exec,suid,dev" asks the local driver for the flags that option
// exists to refuse. optionKey names the config key the tmpfs denial points at.
func denyNamedVolumeDriverOptionsReason(options []string, allowedBindMounts []string, allowTmpfsPrivileged bool, subject, optionKey string) string {
	var driverOpts map[string]string
	for _, option := range options {
		if !strings.HasPrefix(option, "volume-opt") {
			continue
		}
		_, rest, _ := strings.Cut(option, "=")
		key, value, ok := strings.Cut(rest, "=")
		if !ok {
			continue
		}
		if driverOpts == nil {
			driverOpts = make(map[string]string)
		}
		driverOpts[key] = value
	}
	if len(driverOpts) == 0 {
		return ""
	}
	if reason := denyLocalVolumeBindDeviceReason("", driverOpts, allowedBindMounts, subject); reason != "" {
		return reason
	}
	return denyLocalVolumeTmpfsPrivilegeReason("", driverOpts, allowTmpfsPrivileged, subject, optionKey)
}
