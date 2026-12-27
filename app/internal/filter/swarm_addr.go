package filter

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The ports the daemon accepts for the data path (VXLAN) port. It reads 0 as
// its own default, 4789.
const (
	MinSwarmDataPathPort = 1024
	MaxSwarmDataPathPort = 49151
)

// swarmDefaultPort is the port the daemon adds to a listen address that names
// none.
const swarmDefaultPort = 2377

// swarmAddrAllowlist holds one address allowlist in canonical form. set is
// kept apart from the entries so a list whose entries don't parse refuses
// everything instead of turning the check off.
type swarmAddrAllowlist struct {
	set     bool
	entries []string
}

func newSwarmAddrAllowlist(values []string, canonical func(string) (string, bool)) swarmAddrAllowlist {
	list := swarmAddrAllowlist{set: len(values) > 0}
	for _, value := range values {
		if entry, ok := canonical(strings.TrimSpace(value)); ok {
			list.entries = append(list.entries, entry)
		}
	}
	return list
}

// permits reports whether a client's value passes. An empty value leaves the
// choice to the daemon, so it always does.
func (l swarmAddrAllowlist) permits(value string, canonical func(string) (string, bool)) bool {
	if !l.set || value == "" {
		return true
	}
	key, ok := canonical(value)
	return ok && slices.Contains(l.entries, key)
}

// ValidSwarmListenAddr reports whether value can be an allowed_listen_addrs
// entry.
func ValidSwarmListenAddr(value string) bool {
	_, ok := swarmListenEntry(strings.TrimSpace(value))
	return ok
}

// ValidSwarmAdvertiseAddr reports whether value can be an
// allowed_advertise_addrs entry.
func ValidSwarmAdvertiseAddr(value string) bool {
	_, ok := swarmAdvertiseEntry(strings.TrimSpace(value))
	return ok
}

// ValidSwarmDataPathAddr reports whether value can be an
// allowed_data_path_addrs entry.
func ValidSwarmDataPathAddr(value string) bool {
	_, ok := swarmDataPathAddrKey(strings.TrimSpace(value))
	return ok
}

type swarmAddr struct {
	host      string
	port      string
	hasPort   bool // written as host:port, even with an empty port
	bracketed bool // written as [IPv6] with no port
}

// splitSwarmAddr reads a listen or advertise value. It refuses the characters
// the daemon's URL parse would cut off or decode, so what's compared is what
// the daemon binds.
func splitSwarmAddr(value string) (swarmAddr, bool) {
	if value == "" || hasSwarmAddrMetacharacter(value) {
		return swarmAddr{}, false
	}
	if host, port, err := net.SplitHostPort(value); err == nil {
		return swarmAddr{host: host, port: port, hasPort: true}, true
	}
	if inner, ok := strings.CutPrefix(value, "["); ok {
		inner, ok = strings.CutSuffix(inner, "]")
		ip, err := netip.ParseAddr(inner)
		return swarmAddr{host: inner, bracketed: true}, ok && err == nil && ip.Is6()
	}
	if strings.Contains(value, ":") {
		_, err := netip.ParseAddr(value)
		return swarmAddr{host: value}, err == nil
	}
	return swarmAddr{host: value}, true
}

func hasSwarmAddrMetacharacter(value string) bool {
	return strings.ContainsAny(value, "/?#@% \t\r\n")
}

// canonicalSwarmHost compares IP addresses as addresses and leaves anything
// else, an interface name, exactly as written.
func canonicalSwarmHost(host string) string {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String()
	}
	return host
}

func swarmAddrKey(host, port string) (string, bool) {
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return "", false
	}
	return net.JoinHostPort(canonicalSwarmHost(host), strconv.FormatUint(number, 10)), true
}

// listenHostPort reads a listen address as the daemon does: an optional
// tcp:// scheme, 0.0.0.0 for a missing host and 2377 for a missing port.
func listenHostPort(value string) (string, string, bool) {
	addr, ok := splitSwarmAddr(strings.TrimPrefix(value, "tcp://"))
	if !ok {
		return "", "", false
	}
	// The daemon refuses a bare IPv6 address here.
	if !addr.hasPort && !addr.bracketed && strings.Contains(addr.host, ":") {
		return "", "", false
	}
	host, port := addr.host, addr.port
	if host == "" {
		host = "0.0.0.0"
	}
	if port == "" {
		port = strconv.Itoa(swarmDefaultPort)
	}
	return host, port, true
}

func swarmListenAddrKey(value string) (string, bool) {
	host, port, ok := listenHostPort(value)
	if !ok {
		return "", false
	}
	return swarmAddrKey(host, port)
}

func swarmListenEntry(value string) (string, bool) {
	// An entry may write IPv6 without brackets, a request may not.
	if ip, err := netip.ParseAddr(value); err == nil && ip.Is6() && ip.Zone() == "" {
		return swarmAddrKey(value, strconv.Itoa(swarmDefaultPort))
	}
	if strings.HasSuffix(value, ":") {
		return "", false
	}
	return swarmListenAddrKey(value)
}

// swarmAdvertiseAddrKey reads a client's advertise address. With no port the
// daemon uses the listen address's port, not 2377.
func swarmAdvertiseAddrKey(listenAddr string) func(string) (string, bool) {
	return func(value string) (string, bool) {
		addr, ok := splitSwarmAddr(value)
		// The daemon takes [IPv6] only with a port.
		if !ok || addr.host == "" || addr.bracketed {
			return "", false
		}
		port := addr.port
		if !addr.hasPort {
			port = strconv.Itoa(swarmDefaultPort)
			if listenAddr != "" {
				if _, port, ok = listenHostPort(listenAddr); !ok {
					return "", false
				}
			}
		}
		return swarmAddrKey(addr.host, port)
	}
}

func swarmAdvertiseEntry(value string) (string, bool) {
	addr, ok := splitSwarmAddr(value)
	if !ok || addr.host == "" || addr.bracketed {
		return "", false
	}
	port := addr.port
	if !addr.hasPort {
		port = strconv.Itoa(swarmDefaultPort)
	}
	return swarmAddrKey(addr.host, port)
}

// swarmDataPathAddrKey reads a data path address, which is an IP address or an
// interface name and takes neither a port nor brackets.
func swarmDataPathAddrKey(value string) (string, bool) {
	if value == "" || hasSwarmAddrMetacharacter(value) {
		return "", false
	}
	if _, err := netip.ParseAddr(value); err != nil && strings.ContainsAny(value, ":[]") {
		return "", false
	}
	return canonicalSwarmHost(value), true
}
