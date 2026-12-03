package approvals

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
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
	flagValueSeparator   = ", "
	containerCreateRoute = "container_create"
	execCreateRoute      = "exec_create"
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
	case execCreateRoute:
		return execCreateFlags(root)
	}
	return nil
}

// routeKind names the route a normalized path belongs to, ignoring an API
// version prefix such as /v1.45.
func routeKind(path string) string {
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if len(segs) > 0 && isVersionSegment(segs[0]) {
		segs = segs[1:]
	}
	switch {
	case len(segs) == 2 && segs[0] == "containers" && segs[1] == "create":
		return containerCreateRoute
	case len(segs) == 3 && segs[0] == "containers" && segs[2] == "exec":
		return execCreateRoute
	}
	return ""
}

func isVersionSegment(s string) bool {
	if len(s) < 2 || s[0] != 'v' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if c := s[i]; c != '.' && (c < '0' || c > '9') {
			return false
		}
	}
	return true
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

// bindFlag describes one HostConfig.Binds entry: source:target[:options]. A
// source that starts with a slash is a host path, anything else a named
// volume.
func bindFlag(bind string) (code, detail string) {
	parts := strings.SplitN(bind, ":", 3)
	source := parts[0]
	target, mode := "", "rw"
	if len(parts) > 1 {
		target = parts[1]
	}
	if len(parts) > 2 && parts[2] != "" {
		mode = parts[2]
	}
	code = FlagVolumeMount
	if strings.HasPrefix(source, "/") {
		code = FlagBindMount
	}
	return code, "host " + strconv.QuoteToASCII(source) + " to " + strconv.QuoteToASCII(target) + " mode " + strconv.QuoteToASCII(mode)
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
	default:
		code = FlagMount
	}
	return code, "type " + strconv.QuoteToASCII(typ) + " source " + strconv.QuoteToASCII(source) +
		" to " + strconv.QuoteToASCII(target) + " mode " + mode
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
