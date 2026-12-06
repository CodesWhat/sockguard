package filter

import (
	"fmt"
	"math"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// local_volume_bind.go holds the one policy that decides whether a local
// volume driver options map reaches a host path the bind allowlist is
// supposed to govern.
//
// Docker's and Podman's built-in "local" driver forwards its type/o/device
// options straight to mount(2), so `{"type":"none","o":"bind","device":"/"}`
// bind-mounts an arbitrary host path into the container. That reaches the
// filesystem a HostConfig.Binds entry or a Type: "bind" mount would reach,
// but it arrives as a volume — through Mount.VolumeOptions.DriverConfig on
// POST /containers/create, or through DriverOpts on POST /volumes/create for
// a volume that is then mounted by name later — so none of the bind-mount
// allowlist checks used to see it.
//
// The same options map reaches the host without asking for a bind at all,
// and it does so in more than one shape, which is why the gate is a type
// ALLOWLIST rather than an enumerated list of dangerous spellings:
//
//   - `{"type":"ext4","device":"/dev/sda1"}` hands the kernel a raw block
//     device and a filesystem driver, which mounts the host's own storage
//     into the container.
//   - `{"type":"proc","device":"proc"}` (and sysfs, cgroup, debugfs, bpf,
//     tracefs, securityfs, and every other pseudo-filesystem) ignores the
//     device entirely and mounts host kernel state. Host /proc alone carries
//     /proc/1/root, which is the host's root filesystem.
//   - `{"type":"overlay","device":"overlay","o":"lowerdir=/,upperdir=…"}`
//     names its host paths in the mount data rather than in `device`, so a
//     check that only reads `device` never sees them.
//
// Each modeled host-backed type requires an exact source grant. Unmodeled
// types are denied because the meaning of their device and options is not
// known. Overlay directories in "o" require exact grants independently of
// the volume's declared type.

// localVolumeDriverName is the volume driver Docker and Podman fall back to
// when a create request names none, so an empty driver name selects it. The
// checks below therefore treat "" and "local" identically.
const localVolumeDriverName = "local"

// localVolumeBindMountOptions are the "o" tokens that set MS_BIND. Both
// daemons split "o" on commas and look each token up in a flag table keyed by
// the exact strings below, so matching whole tokens rather than a substring
// keeps an NFS option string like "addr=bind.example.com" from reading as a
// bind request.
var localVolumeBindMountOptions = map[string]bool{
	"bind":  true,
	"rbind": true,
}

// localVolumeBindFilesystemTypes are the "type" values that name a bind
// rather than a real filesystem. "none" is the conventional spelling
// (`--opt type=none --opt o=bind`); "bind" is included so a request that
// names it directly is treated the same way.
var localVolumeBindFilesystemTypes = map[string]bool{
	"none": true,
	"bind": true,
}

// localVolumeAllowedRemoteTypes names the types whose device denotes a remote
// export or is unused (tmpfs).
var localVolumeAllowedRemoteTypes = map[string]bool{
	"nfs":   true,
	"nfs4":  true,
	"cifs":  true,
	"smb3":  true,
	"tmpfs": true,
}

// For these filesystems the policy knows which options identify host paths.
// Restrict the list to block-backed filesystems and modeled overlay layers.
var localVolumeHostFilesystemTypes = map[string]bool{
	"btrfs": true, "exfat": true, "ext2": true, "ext3": true, "ext4": true,
	"f2fs": true, "iso9660": true, "ntfs": true, "ntfs3": true, "overlay": true,
	"squashfs": true, "udf": true, "vfat": true, "xfs": true,
}

// Only generic mount flags and modeled path options may accompany local
// host-backed filesystems. Driver-specific options can select additional host
// resources independently of the primary device.
var localVolumeGenericMountFlags = map[string]bool{
	"ro": true, "rw": true, "dev": true, "nodev": true,
	"exec": true, "noexec": true, "suid": true, "nosuid": true,
	"sync": true, "async": true, "dirsync": true,
	"atime": true, "noatime": true, "diratime": true, "nodiratime": true,
	"relatime": true, "norelatime": true, "strictatime": true, "nostrictatime": true,
}

// localVolumeHostPathOptions are the "o" keys whose value is a host path (or
// a colon-separated list of them) rather than a flag or a tunable. They are
// overlayfs's layer directories, which is the one filesystem in wide use that
// takes its sources in the mount data instead of in the mount source, so a
// check that reads only "device" sees nothing at all for
// `{"type":"overlay","o":"lowerdir=/,upperdir=/u,workdir=/w"}` while the
// kernel mounts the host's root.
//
// The "+" spellings are the kernel's append forms (data-only lower layers),
// listed because they reach the same parser and leaving them out would be a
// hole of exactly the shape this closes.
var localVolumeHostPathOptions = map[string]bool{
	"lowerdir":  true,
	"lowerdir+": true,
	"datadir+":  true,
	"upperdir":  true,
	"workdir":   true,
}

// localVolumeOptions collects mount sources before applying the type-specific
// policy. The mount keys must be canonical: Docker and Podman can interpret
// alternative spellings differently. An additional device may come from "o".
type localVolumeOptions struct {
	types         []string
	devices       []string
	primaryDevice bool
	ambiguousKeys bool
	ambiguousOpts bool
	unmodeledOpts bool
	// hostPaths are the paths named by an "o" key in
	// localVolumeHostPathOptions, each carrying the key it came from so the
	// denial can say which option reached the host.
	hostPaths []localVolumeHostPath
	bind      bool
}

// localVolumeHostPath is one path an "o" option names, with the option key
// that named it.
type localVolumeHostPath struct {
	option string
	path   string
}

// parseLocalVolumeOptions decodes a local driver options map. It reports
// false when the driver is not the local one or the map is empty — a
// third-party driver's options mean whatever that plugin decides, and an
// empty map asks for nothing.
func parseLocalVolumeOptions(driver string, options map[string]string) (localVolumeOptions, bool) {
	var parsed localVolumeOptions

	if len(options) == 0 {
		return parsed, false
	}
	if name := strings.TrimSpace(driver); name != "" && !strings.EqualFold(name, localVolumeDriverName) {
		return parsed, false
	}

	for key, value := range options {
		canonicalKey := strings.ToLower(strings.TrimSpace(key))
		if (canonicalKey == "type" || canonicalKey == "o" || canonicalKey == "device") && key != canonicalKey {
			parsed.ambiguousKeys = true
		}
		switch canonicalKey {
		case "device":
			parsed.primaryDevice = true
			parsed.devices = append(parsed.devices, value)
		case "type":
			fsType := strings.ToLower(strings.TrimSpace(value))
			parsed.types = append(parsed.types, fsType)
			if value != fsType {
				parsed.ambiguousOpts = true
			}
			if localVolumeBindFilesystemTypes[fsType] {
				parsed.bind = true
			}
		case "o":
			// The daemon's mount-flag parser and the overlay parser disagree
			// about escaped commas. Refuse these before either can reinterpret
			// the option boundaries.
			if strings.Contains(value, `\,`) || strings.ContainsRune(value, 0) {
				parsed.ambiguousOpts = true
			}
			for _, option := range strings.Split(value, ",") {
				if localVolumeBindMountOptions[strings.ToLower(strings.TrimSpace(option))] {
					parsed.bind = true
					continue
				}
				// btrfs takes extra members of a multi-device
				// filesystem as "device=" entries in the mount data
				// rather than as the mount source, and both daemons
				// pass "o" through to mount(2) verbatim, so a device
				// spelled there reaches the kernel exactly as the
				// "device" option does.
				name, optionValue, hasValue := strings.Cut(option, "=")
				if !hasValue {
					flag := strings.TrimSpace(option)
					parsed.unmodeledOpts = parsed.unmodeledOpts || (flag != "" && !localVolumeGenericMountFlags[flag])
					continue
				}
				name = strings.ToLower(strings.TrimSpace(name))
				if name == "device" {
					parsed.devices = append(parsed.devices, optionValue)
					continue
				}
				// overlayfs names its layer directories here rather than in
				// the mount source, so these reach the host exactly as
				// "device" does and are checked against the same allowlist
				// whatever the type says.
				if !localVolumeHostPathOptions[name] {
					parsed.unmodeledOpts = true
					continue
				}
				if !strings.HasSuffix(name, "+") && strings.HasSuffix(optionValue, `\`) {
					parsed.ambiguousOpts = true
				}
				for _, dir := range overlayOptionPaths(name, optionValue) {
					if dir != "" || name != "lowerdir" {
						parsed.hostPaths = append(parsed.hostPaths, localVolumeHostPath{option: name, path: dir})
					}
				}
			}
		}
	}

	slices.Sort(parsed.types)
	slices.Sort(parsed.devices)
	slices.SortFunc(parsed.hostPaths, func(a, b localVolumeHostPath) int {
		if c := strings.Compare(a.option, b.option); c != 0 {
			return c
		}
		return strings.Compare(a.path, b.path)
	})
	return parsed, true
}

func overlayOptionPaths(name, value string) []string {
	switch name {
	case "lowerdir":
		return splitOverlayDirList(value)
	case "upperdir", "workdir":
		return splitEscapedOverlayPaths(value, 0)
	default:
		// The modern append options take one literal, unescaped path.
		return []string{value}
	}
}

// splitOverlayDirList splits an overlayfs directory list the way the kernel's
// own option parser does: on ":" only when it is unescaped, with "\" escaping
// the byte that follows it. A path carrying a literal colon is spelled "\:"
// and has to stay one path, because splitting it would compare two prefixes
// that are not the directory the kernel mounts.
//
// A trailing backslash escapes nothing, so it is kept as itself rather than
// dropped: the value that gets checked has to be the value the kernel sees.
func splitOverlayDirList(value string) []string {
	return splitEscapedOverlayPaths(value, ':')
}

// A zero separator decodes a single escaped path without splitting it.
func splitEscapedOverlayPaths(value string, separator byte) []string {
	var (
		dirs    []string
		current strings.Builder
		escaped bool
	)
	for i := range len(value) {
		c := value[i]
		switch {
		case escaped:
			current.WriteByte(c)
			escaped = false
		case c == '\\':
			escaped = true
		case separator != 0 && c == separator:
			dirs = append(dirs, current.String())
			current.Reset()
		default:
			current.WriteByte(c)
		}
	}
	if escaped {
		current.WriteByte('\\')
	}
	return append(dirs, current.String())
}

// mountsHostFilesystem is conservative when several spellings of the type
// key are present or the type is omitted. Any device in a request like this
// is checked as a possible host source.
func (o localVolumeOptions) mountsHostFilesystem() bool {
	for _, fsType := range o.types {
		if !localVolumeAllowedRemoteTypes[fsType] {
			return true
		}
	}
	return len(o.types) == 0
}

// localVolumeBindDevices reports the host paths a local volume driver options
// map would bind-mount, sorted so a map carrying more than one spelling of
// the device key denies on a stable path. It returns nil when the driver is
// not the local one, when the options request no bind, or when they name no
// device — a non-bind local volume (tmpfs, nfs, cifs, a quota-only size opt)
// and a third-party driver's options are both left entirely alone.
func localVolumeBindDevices(driver string, options map[string]string) []string {
	parsed, ok := parseLocalVolumeOptions(driver, options)
	if !ok || !parsed.bind {
		return nil
	}
	return parsed.devices
}

// normalizeLocalVolumeDevice formats a device for denial messages. Policy
// comparisons use the original path and never use this display spelling.
func normalizeLocalVolumeDevice(device string) (string, bool) {
	trimmed := strings.TrimSpace(device)
	if trimmed == "" {
		return "", false
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	return path.Clean(trimmed), true
}

// denyLocalVolumeBindDeviceReason checks every host path a local volume driver
// options map reaches against allowedBindMounts, using the same exact path rule
// (hostMountPathAllowed) a HostConfig.Binds entry or a Type: "bind" mount is
// checked against. The allowlist is a path allowlist only, so a read-only
// request is neither required nor consulted here, exactly as it is not for a
// "/host:/ctr:ro" bind.
//
// Every declared type must be understood even when the device has an exact
// grant, since a filesystem such as proc can ignore the device entirely.
func denyLocalVolumeBindDeviceReason(driver string, options map[string]string, allowedBindMounts []string, subject string) string {
	parsed, local := parseLocalVolumeOptions(driver, options)
	if !local {
		return ""
	}
	if parsed.ambiguousKeys {
		return fmt.Sprintf("%s denied: local mount options require canonical type, device, and o keys", subject)
	}
	if parsed.ambiguousOpts {
		return fmt.Sprintf("%s denied: ambiguous local volume mount options", subject)
	}

	if parsed.bind {
		for _, device := range parsed.devices {
			if _, ok := normalizeBindMount(device); !ok || !hostMountPathAllowed(device, allowedBindMounts) {
				return fmt.Sprintf("%s denied: bind mount source %q is noncanonical or not allowlisted", subject, device)
			}
		}
	}

	if parsed.mountsHostFilesystem() {
		for _, device := range parsed.devices {
			// The message quotes the submitted spelling, not a cleaned one, so
			// a noncanonical path is not reported as if it were the grant.
			if _, ok := normalizeLocalVolumeDevice(device); !ok || !hostMountPathAllowed(device, allowedBindMounts) {
				return fmt.Sprintf("%s denied: local volume device %q is noncanonical or not allowlisted", subject, device)
			}
		}
	}
	for _, fsType := range parsed.types {
		if !localVolumeAllowedRemoteTypes[fsType] && !localVolumeBindFilesystemTypes[fsType] && !localVolumeHostFilesystemTypes[fsType] {
			return fmt.Sprintf("%s denied: local volume filesystem type %q is not supported", subject, fsType)
		}
	}
	if !parsed.primaryDevice && (parsed.bind || (len(parsed.types) > 0 && parsed.mountsHostFilesystem())) {
		return fmt.Sprintf("%s denied: local volume mount requires a primary device", subject)
	}

	for _, hostPath := range parsed.hostPaths {
		if _, ok := normalizeLocalVolumeDevice(hostPath.path); !ok || !hostMountPathAllowed(hostPath.path, allowedBindMounts) {
			return fmt.Sprintf("%s denied: local volume %s path %q is noncanonical or not allowlisted", subject, hostPath.option, hostPath.path)
		}
	}

	if parsed.mountsHostFilesystem() && parsed.unmodeledOpts {
		return fmt.Sprintf("%s denied: local volume contains unsupported host filesystem mount options", subject)
	}
	if fsType := options["type"]; localVolumeAllowedRemoteTypes[fsType] && !validRemoteVolumeMount(fsType, options) {
		return fmt.Sprintf("%s denied: unsupported %s volume source or mount options", subject, fsType)
	}

	return ""
}

// Remote filesystem sources are arguments to the daemon's mount helper.
// Each accepted option is a complete flag or a typed value for that filesystem.
var (
	volumeHostName   = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$`)
	volumeRemotePath = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
	// Flags and enumerated values. Every numeric tunable lives in a range
	// table below instead, so a value is bounded and not just digit-shaped.
	nfsVolumeOption = regexp.MustCompile(`^(hard|soft|softerr|softreval|nosoftreval|intr|nointr|lock|nolock|tcp|udp|bg|fg|cto|nocto|ac|noac|` +
		`resvport|noresvport|fsc|nofsc|sharecache|nosharecache|` +
		`(vers|nfsvers)=[234](\.[0-2])?|proto=((tcp|udp)6?|rdma)|mountproto=(tcp|udp)6?|` +
		`lookupcache=(all|none|pos|positive)|local_lock=(none|all|flock|posix)|` +
		`sec=(none|sys|krb5|krb5i|krb5p))$`)
	smbVolumeOption = regexp.MustCompile(`^(guest|seal|serverino|noserverino|noperm|nounix|forceuid|forcegid|nobrl|mfsymlinks|` +
		`vers=(1\.0|2\.0|2\.1|3\.0|3\.02|3\.1\.1|default)|` +
		`cache=(none|strict|loose)|iocharset=[A-Za-z0-9_-]{1,32}|` +
		`(file_mode|dir_mode)=0?[0-7]{3,4}|` +
		`(username|user|password|pass|domain)=[A-Za-z0-9._@%+=!-]+|` +
		`sec=(none|krb5i?|ntlmsspi?))$`)
	tmpfsVolumeOption = regexp.MustCompile(`^(noswap|(size|nr_blocks|nr_inodes)=[0-9]+[kKmMgGtT]?|` +
		`size=[0-9]+%|(uid|gid)=[0-9]+|mode=0?[0-7]{3,4})$`)
)

// volumeValueRange is an inclusive bound on a decimal option value.
type volumeValueRange struct{ min, max uint64 }

// Numeric tunables per filesystem. Values must be plain decimal digits and fall
// inside the range the kernel or mount helper accepts for that option.
var (
	nfsVolumeNumbers = map[string]volumeValueRange{
		"port": {0, 65535}, "mountport": {0, 65535},
		"rsize": {0, 1048576}, "wsize": {0, 1048576},
		"timeo": {0, 600000}, "retrans": {0, 65535},
		"actimeo": {0, 2592000}, "acregmin": {0, 2592000}, "acregmax": {0, 2592000},
		"acdirmin": {0, 2592000}, "acdirmax": {0, 2592000},
		"nconnect": {1, 16}, "minorversion": {0, 2}, "namlen": {0, 255},
	}
	smbVolumeNumbers = map[string]volumeValueRange{
		"uid": {0, math.MaxUint32}, "gid": {0, math.MaxUint32},
		"port": {0, 65535}, "actimeo": {0, 2592000},
		"rsize": {0, 16777216}, "wsize": {0, 16777216},
	}
)

func validVolumeNumber(value string, bounds volumeValueRange) bool {
	if value == "" || len(value) > 10 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	n, err := strconv.ParseUint(value, 10, 64)
	return err == nil && n >= bounds.min && n <= bounds.max
}

// validRemoteVolumeOption judges one comma-separated "o" entry against a
// filesystem's flag pattern and numeric range table.
func validRemoteVolumeOption(fsType, option string, pattern *regexp.Regexp, numbers map[string]volumeValueRange) bool {
	if pattern.MatchString(option) {
		return true
	}
	key, value, found := strings.Cut(option, "=")
	if !found {
		return false
	}
	if bounds, ok := numbers[key]; ok {
		return validVolumeNumber(value, bounds)
	}
	if key == "clientaddr" && fsType != "cifs" && fsType != "smb3" && fsType != "tmpfs" {
		ip, err := netip.ParseAddr(value)
		return err == nil && ip.Zone() == ""
	}
	return false
}

func validVolumeServer(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	if len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']' {
		ip, err := netip.ParseAddr(host[1 : len(host)-1])
		return err == nil && ip.Is6() && ip.Zone() == ""
	}
	return len(host) <= 254 && volumeHostName.MatchString(host)
}

func validRemoteVolumeMount(fsType string, options map[string]string) bool {
	optionPattern, optionNumbers := nfsVolumeOption, nfsVolumeNumbers
	switch fsType {
	case "smb3", "cifs":
		optionPattern, optionNumbers = smbVolumeOption, smbVolumeNumbers
	case "tmpfs":
		optionPattern, optionNumbers = tmpfsVolumeOption, nil
	}

	hasAddr := false
	for option := range strings.SplitSeq(options["o"], ",") {
		if option == "" || localVolumeGenericMountFlags[option] {
			continue
		}
		if addr, ok := strings.CutPrefix(option, "addr="); ok && fsType != "tmpfs" && validVolumeServer(addr) {
			hasAddr = true
			continue
		}
		if !validRemoteVolumeOption(fsType, option, optionPattern, optionNumbers) {
			return false
		}
	}
	device := options["device"]
	switch fsType {
	case "tmpfs":
		return device == "" || device == "tmpfs" || device == "none"
	case "smb3", "cifs":
		unc, ok := strings.CutPrefix(device, "//")
		host, share, found := strings.Cut(unc, "/")
		return ok && found && validVolumeServer(host) && share != "" && share[0] != '/' && volumeRemotePath.MatchString("/"+share)
	default:
		host, export, found := strings.Cut(device, ":/")
		return found && ((host == "" && hasAddr) || validVolumeServer(host)) && volumeRemotePath.MatchString("/"+export)
	}
}

// denyLocalVolumeTmpfsPrivilegeReason is the tmpfs half of the local volume
// gate. The local driver forwards type and o to mount(2), so
// {"type":"tmpfs","o":"exec,suid,dev"} is a tmpfs volume with the flags
// allow_tmpfs_privileged_options exists to refuse, reached as a volume instead
// of a tmpfs mount. The "o" list is read the way a tmpfs mount's is: last
// option wins, "suid=1" style tokens enable. Keys are matched
// case-insensitively and every "o" key is judged on its own, because the
// daemons don't agree on which of two spellings they keep.
func denyLocalVolumeTmpfsPrivilegeReason(driver string, options map[string]string, allowTmpfsPrivileged bool, subject, optionKey string) string {
	if allowTmpfsPrivileged || len(options) == 0 {
		return ""
	}
	if name := strings.TrimSpace(driver); name != "" && !strings.EqualFold(name, localVolumeDriverName) {
		return ""
	}
	tmpfs := false
	var lists []string
	for key, value := range options {
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "type":
			if strings.EqualFold(strings.TrimSpace(value), "tmpfs") {
				tmpfs = true
			}
		case "o":
			lists = append(lists, value)
		}
	}
	if !tmpfs {
		return ""
	}
	// With no "o" at all the kernel's tmpfs defaults apply: exec, suid and
	// dev all on. So the list has to say noexec, nosuid and nodev itself.
	if len(lists) == 0 {
		lists = []string{""}
	}
	for _, list := range lists {
		posture := tmpfsPostureOfList(list)
		if posture.enablesPrivilege() {
			return subject + " denied: local tmpfs volume options enable exec, dev, or suid (set " + optionKey + ": true)"
		}
		if !posture.fullyRestricted() {
			return subject + " denied: a local tmpfs volume mounts exec, suid and dev unless o lists noexec,nosuid,nodev (or set " + optionKey + ": true)"
		}
	}
	return ""
}

// The full config keys a tmpfs denial tells the operator to set, one per API
// family. Compat container create, service and volume routes share the first.
const (
	tmpfsOptionKeyCompat = "request_body.container_create.allow_tmpfs_privileged_options"
	tmpfsOptionKeyLibpod = "request_body.libpod_container_create.allow_tmpfs_privileged_options"
)
