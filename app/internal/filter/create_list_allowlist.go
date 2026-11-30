package filter

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// hostGatewayAddress is the magic ExtraHosts address the daemon resolves to
// the host's gateway IP.
const hostGatewayAddress = "host-gateway"

// denyListEntries checks every value of a create-body list field against
// verdict. verdict returns "" for an allowed value, or the tail of the deny
// reason ("is not allowlisted", "is malformed") for a refused one. The first
// offender is named in the reason, so a client sees which entry broke.
func denyListEntries(denyPrefix, field string, values []string, verdict func(string) string) string {
	for _, value := range values {
		if why := verdict(value); why != "" {
			return fmt.Sprintf("%s denied: %s %q %s", denyPrefix, field, value, why)
		}
	}
	return ""
}

// CanonicalGID reports whether s is a canonical numeric gid: ASCII digits
// only, no leading zeros except "0" itself, and within uint32.
func CanonicalGID(s string) bool {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(s, 10, 32)
	return err == nil
}

// canonicalGIDAllowlist keeps the canonical, de-duplicated entries of a
// configured allowed_group_add. Config validation rejects the rest at startup.
func canonicalGIDAllowlist(entries []string) map[string]struct{} {
	out := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if CanonicalGID(entry) {
			out[entry] = struct{}{}
		}
	}
	return out
}

// groupAddVerdict builds the denyListEntries verdict for GroupAdd/groups. A
// member passes only on an exact match against an allowlisted canonical gid.
func groupAddVerdict(allowed map[string]struct{}) func(string) string {
	return func(gid string) string {
		if _, ok := allowed[gid]; ok {
			return ""
		}
		return "is not an allowlisted numeric gid"
	}
}

// ParseExtraHost splits a "host:address" entry the way the daemon does: on the
// first colon only, because an IPv6 address carries colons of its own. Both
// parts must be non-empty, and the address must be an IP or host-gateway. The
// returned address is canonical (netip form) so equivalent IPv6 spellings
// compare equal.
func ParseExtraHost(entry string) (host, address string, ok bool) {
	host, address, found := strings.Cut(entry, ":")
	if !found || host == "" || address == "" || strings.ContainsAny(host, " \t\r\n") {
		return "", "", false
	}
	if address == hostGatewayAddress {
		return host, address, true
	}
	addr, err := netip.ParseAddr(address)
	if err != nil || addr.Zone() != "" {
		return "", "", false
	}
	return host, addr.String(), true
}

type extraHostEntry struct {
	hostPattern string
	address     string
}

// extraHostAllowlist parses the configured allowed_extra_hosts, dropping
// entries that don't parse (config validation rejects them at startup).
func extraHostAllowlist(entries []string) []extraHostEntry {
	out := make([]extraHostEntry, 0, len(entries))
	for _, entry := range entries {
		if host, address, ok := ParseExtraHost(entry); ok {
			out = append(out, extraHostEntry{hostPattern: host, address: address})
		}
	}
	return out
}

// extraHostVerdict builds the denyListEntries verdict for ExtraHosts/hostadd.
// The host part matches an allowlisted glob ("*" only); the address matches
// exactly.
func extraHostVerdict(allowed []extraHostEntry) func(string) string {
	return func(entry string) string {
		host, address, ok := ParseExtraHost(entry)
		if !ok {
			return "is malformed, want host:address"
		}
		for _, a := range allowed {
			if a.address == address && matchGlobSegment(a.hostPattern, host) {
				return ""
			}
		}
		return "is not allowlisted"
	}
}
