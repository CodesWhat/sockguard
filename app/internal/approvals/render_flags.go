package approvals

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"github.com/codeswhat/sockguard/v3/app/internal/systempaths"
)

// Risk flag codes.
const (
	FlagPrivileged       = "privileged"
	FlagCapAdd           = "cap_add"
	FlagBindMount        = "bind_mount"
	FlagVolumeMount      = "volume_mount"
	FlagMount            = "mount"
	FlagDevices          = "devices"
	FlagDeviceRequests   = "device_requests"
	FlagHostNetwork      = "host_network"
	FlagHostPID          = "host_pid"
	FlagHostIPC          = "host_ipc"
	FlagHostUTS          = "host_uts"
	FlagHostUserns       = "host_userns"
	FlagHostCgroupns     = "host_cgroupns"
	FlagContainerJoin    = "container_namespace_join"
	FlagSecurityOpt      = "security_opt"
	FlagUser             = "user"
	FlagPublishedPorts   = "published_ports"
	FlagRuntime          = "runtime"
	FlagVolumesFrom      = "volumes_from"
	FlagMemoryUnlimited  = "memory_unlimited"
	FlagPidsUnlimited    = "pids_unlimited"
	FlagTTY              = "tty"
	FlagStdin            = "stdin"
	FlagClearsPaths      = "clears_default_paths"
	FlagOverLimit        = "over_limit"
	flagValueSeparator   = ", "
	containerCreateRoute = "container_create"
	execCreateRoute      = "exec_create"

	libpodContainerCreateRoute = "libpod_container_create"
)

// riskFlags reads the decoded body of a container create or an exec create and
// returns its typed highlights in a fixed order. It never refuses and never
// replaces the leaf listing: a field it does not know still appears there.
// Other routes have no flags in this version.
func riskFlags(method, path string, tree any) []Flag {
	root, ok := tree.(*jsonObject)
	if !ok || method != http.MethodPost {
		return nil
	}
	switch routeKind(path) {
	case containerCreateRoute:
		return containerCreateFlags(root)
	case libpodContainerCreateRoute:
		return libpodContainerCreateFlags(root)
	case execCreateRoute:
		return execCreateFlags(root)
	}
	return nil
}

// libpodContainerCreateFlags reads libpod's own create body. Only added
// capabilities are highlighted in it so far.
func libpodContainerCreateFlags(root *jsonObject) []Flag {
	if v := quotedStrings(root, "cap_add"); v != "" {
		return []Flag{{Code: FlagCapAdd, Detail: v}}
	}
	return nil
}

// routeKind names the route a normalized path belongs to, ignoring an API
// version prefix such as /v1.45. It reads the route table: Docker's container
// create and libpod's own create read different bodies, and exec create has
// one body shape in both families. Only POST routes have a renderer; the
// caller has already checked the method.
func routeKind(path string) string {
	m, ok := route.Lookup(http.MethodPost, apipath.StripVersionPrefix(path))
	if !ok {
		return ""
	}
	e := m.Entry()
	switch {
	case e.Hook == route.HookContainerCreate:
		return containerCreateRoute
	case e.Hook == route.HookLibpodContainerCreate:
		return libpodContainerCreateRoute
	case e.Hook == route.HookExec && e.Effect == route.EffectCreate:
		return execCreateRoute
	}
	return ""
}

// systemPathsDetail says why the create policy would refuse the list under key,
// or "" for one it takes, an absent or null field included.
func systemPathsDetail(host *jsonObject, key string, check func([]string) (systempaths.Refusal, bool)) string {
	v, _ := host.get(key)
	list, ok := v.([]any)
	if !ok {
		return ""
	}
	if len(list) == 0 {
		return "an explicit empty " + key + " clears that field's defaults"
	}
	// A null element reaches the daemon as "", as it does here.
	entries := make([]string, len(list))
	for i, e := range list {
		entries[i], _ = e.(string)
	}
	refusal, refused := check(entries)
	switch {
	case !refused:
		return ""
	case refusal.Unknown:
		return key + " has an entry that isn't a Docker default: " + strconv.QuoteToASCII(refusal.Path)
	default:
		return key + " is missing the default path " + refusal.Path
	}
}

func containerCreateFlags(root *jsonObject) []Flag {
	var flags []Flag
	add := func(code, detail string) { flags = append(flags, Flag{Code: code, Detail: detail}) }

	host := objectField(root, "HostConfig")
	if host != nil {
		if truthy(host, "Privileged") {
			add(FlagPrivileged, "true")
		}
		if v := quotedStrings(host, "CapAdd"); v != "" {
			add(FlagCapAdd, v)
		}
		for _, bind := range stringList(host, "Binds") {
			add(bindFlag(bind))
		}
		if detail := systemPathsDetail(host, "MaskedPaths", systempaths.CheckMasked); detail != "" {
			add(FlagClearsPaths, detail)
		}
		if detail := systemPathsDetail(host, "ReadonlyPaths", systempaths.CheckReadonly); detail != "" {
			add(FlagClearsPaths, detail)
		}
		for _, m := range objectList(host, "Mounts") {
			add(mountFlag(m))
		}
		if devs := deviceList(host); devs != "" {
			add(FlagDevices, devs)
		}
		if n := listLen(host, "DeviceRequests"); n > 0 {
			add(FlagDeviceRequests, strconv.Itoa(n)+" requested")
		}
		for _, f := range []struct{ field, host, code string }{
			{"NetworkMode", "host", FlagHostNetwork},
			{"PidMode", "host", FlagHostPID},
			{"IpcMode", "host", FlagHostIPC},
			{"UTSMode", "host", FlagHostUTS},
			{"UsernsMode", "host", FlagHostUserns},
			{"CgroupnsMode", "host", FlagHostCgroupns},
		} {
			mode := stringField(host, f.field)
			switch {
			case mode == f.host:
				add(f.code, strconv.QuoteToASCII(mode))
			case strings.HasPrefix(mode, "container:"):
				add(FlagContainerJoin, strconv.QuoteToASCII(f.field+"="+mode))
			}
		}
		if v := quotedStrings(host, "SecurityOpt"); v != "" {
			add(FlagSecurityOpt, v)
		}
	}
	if user := stringField(root, "User"); user != "" {
		add(FlagUser, strconv.QuoteToASCII(user))
	}
	if vols := objectField(root, "Volumes"); vols != nil {
		for _, key := range vols.keys {
			add(volumesKeyFlag(key))
		}
	}
	if ports := publishedPorts(host); ports != "" {
		add(FlagPublishedPorts, ports)
	}
	if host != nil {
		if rt := stringField(host, "Runtime"); rt != "" {
			add(FlagRuntime, strconv.QuoteToASCII(rt))
		}
		if v := quotedStrings(host, "VolumesFrom"); v != "" {
			add(FlagVolumesFrom, v)
		}
	}
	if host == nil || numberField(host, "Memory") <= 0 {
		add(FlagMemoryUnlimited, "no memory limit is set")
	}
	if host == nil || numberField(host, "PidsLimit") <= 0 {
		add(FlagPidsUnlimited, "no pids limit is set")
	}
	return flags
}

func execCreateFlags(root *jsonObject) []Flag {
	var flags []Flag
	add := func(code, detail string) { flags = append(flags, Flag{Code: code, Detail: detail}) }
	if truthy(root, "Privileged") {
		add(FlagPrivileged, "true")
	}
	if user := stringField(root, "User"); user != "" {
		add(FlagUser, strconv.QuoteToASCII(user))
	}
	if truthy(root, "Tty") {
		add(FlagTTY, "true")
	}
	if truthy(root, "AttachStdin") {
		add(FlagStdin, "true")
	}
	return flags
}

// volumesKeyFlag describes one key of the top-level Volumes map. The key is
// normally a container path that becomes an anonymous volume. A key that
// carries a source (src:dst) is read as a bind, so a host path smuggled
// through this field is still flagged as one.
func volumesKeyFlag(key string) (code, detail string) {
	if strings.Contains(key, ":") {
		return bindFlag(key)
	}
	return FlagVolumeMount, "anonymous volume at " + strconv.QuoteToASCII(key)
}

// bindFlag describes one HostConfig.Binds entry: source:target[:options]. A
// source that starts with a slash is a host path, anything else a named
// volume. An entry with no colon names only a destination, which is an
// anonymous volume, not a host bind.
func bindFlag(bind string) (code, detail string) {
	parts := strings.SplitN(bind, ":", 3)
	if len(parts) == 1 {
		return FlagVolumeMount, "anonymous volume at " + strconv.QuoteToASCII(bind)
	}
	source := parts[0]
	target, mode := "", "rw"
	if len(parts) > 1 {
		target = parts[1]
	}
	if len(parts) > 2 && parts[2] != "" {
		mode = parts[2]
	}
	code, sourceKind := FlagVolumeMount, "volume"
	if strings.HasPrefix(source, "/") {
		code, sourceKind = FlagBindMount, "host"
	}
	return code, sourceKind + " " + strconv.QuoteToASCII(source) + " to " + strconv.QuoteToASCII(target) + " mode " + strconv.QuoteToASCII(mode)
}

// mountFlag describes one HostConfig.Mounts entry.
func mountFlag(m *jsonObject) (code, detail string) {
	typ := stringField(m, "Type")
	source := stringField(m, "Source")
	target := stringField(m, "Target")
	mode := "rw"
	if truthy(m, "ReadOnly") {
		mode = "ro"
	}
	switch typ {
	case "bind":
		code = FlagBindMount
	case "volume":
		code = FlagVolumeMount
		if device, ok := localDriverBind(m); ok {
			// A local-driver volume with o=bind or a device option mounts a host
			// path under a volume's name.
			code = FlagBindMount
			source = source + " (local driver, device " + device + ")"
		}
	default:
		code = FlagMount
	}
	return code, "type " + strconv.QuoteToASCII(typ) + " source " + strconv.QuoteToASCII(source) +
		" to " + strconv.QuoteToASCII(target) + " mode " + mode
}

// localDriverBind reports whether a volume mount uses the local driver with a
// bind option (o=bind) or a device option, and returns the quoted device.
func localDriverBind(m *jsonObject) (device string, ok bool) {
	vo := objectField(m, "VolumeOptions")
	if vo == nil {
		return "", false
	}
	dc := objectField(vo, "DriverConfig")
	if dc == nil {
		return "", false
	}
	if name := stringField(dc, "Name"); name != "" && name != "local" {
		return "", false
	}
	opts := objectField(dc, "Options")
	if opts == nil {
		return "", false
	}
	dev, hasDevice := opts.get("device")
	devStr, _ := dev.(string)
	bound := false
	if o, has := opts.get("o"); has {
		if os, isStr := o.(string); isStr {
			for _, opt := range strings.Split(os, ",") {
				if k, _, _ := strings.Cut(strings.TrimSpace(opt), "="); k == "bind" || k == "rbind" {
					bound = true
				}
			}
		}
	}
	if !bound && !hasDevice {
		return "", false
	}
	return strconv.QuoteToASCII(devStr), true
}

func deviceList(host *jsonObject) string {
	var out []string
	for _, d := range objectList(host, "Devices") {
		out = append(out, strconv.QuoteToASCII(stringField(d, "PathOnHost")))
	}
	return strings.Join(out, flagValueSeparator)
}

// publishedPorts lists host-side port publications: HostConfig.PortBindings
// entries and PublishAllPorts.
func publishedPorts(host *jsonObject) string {
	var out []string
	if host != nil {
		if truthy(host, "PublishAllPorts") {
			out = append(out, "all exposed ports")
		}
		if pb := objectField(host, "PortBindings"); pb != nil {
			for i, port := range pb.keys {
				var binds []string
				if list, ok := pb.vals[i].([]any); ok {
					for _, e := range list {
						b, ok := e.(*jsonObject)
						if !ok {
							continue
						}
						binds = append(binds, strconv.QuoteToASCII(stringField(b, "HostIp"))+":"+strconv.QuoteToASCII(stringField(b, "HostPort")))
					}
				}
				entry := strconv.QuoteToASCII(port)
				if len(binds) > 0 {
					entry += " via " + strings.Join(binds, "/")
				}
				out = append(out, entry)
			}
		}
	}
	return strings.Join(out, flagValueSeparator)
}

// objectField returns the named field as an object, matching the name the way
// the engine's decoder does, or nil.
func objectField(o *jsonObject, name string) *jsonObject {
	v, ok := o.get(name)
	if !ok {
		return nil
	}
	obj, _ := v.(*jsonObject)
	return obj
}

func stringField(o *jsonObject, name string) string {
	v, _ := o.get(name)
	s, _ := v.(string)
	return s
}

func truthy(o *jsonObject, name string) bool {
	v, _ := o.get(name)
	b, _ := v.(bool)
	return b
}

// numberField returns a numeric field, or 0 for an absent or non-numeric one.
// Values that don't fit a float are treated as large and positive.
func numberField(o *jsonObject, name string) float64 {
	v, _ := o.get(name)
	n, ok := v.(json.Number)
	if !ok {
		return 0
	}
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil && f == 0 {
		return 1
	}
	return f
}

func stringList(o *jsonObject, name string) []string {
	v, _ := o.get(name)
	list, _ := v.([]any)
	var out []string
	for _, e := range list {
		if s, ok := e.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func quotedStrings(o *jsonObject, name string) string {
	list := stringList(o, name)
	for i, s := range list {
		list[i] = strconv.QuoteToASCII(s)
	}
	return strings.Join(list, flagValueSeparator)
}

func objectList(o *jsonObject, name string) []*jsonObject {
	v, _ := o.get(name)
	list, _ := v.([]any)
	var out []*jsonObject
	for _, e := range list {
		if obj, ok := e.(*jsonObject); ok {
			out = append(out, obj)
		}
	}
	return out
}

func listLen(o *jsonObject, name string) int {
	v, _ := o.get(name)
	list, _ := v.([]any)
	return len(list)
}
