package filter

import (
	"encoding/json"
	"net/netip"
)

// subnetAllowlist is allowed_subnets. It is in force when the list is
// non-empty, and then it alone judges a network create's address config. An
// entry that doesn't parse matches nothing, so a list of only such entries
// refuses every subnet.
type subnetAllowlist struct {
	enabled  bool
	prefixes []netip.Prefix
}

func newSubnetAllowlist(entries []string) subnetAllowlist {
	list := subnetAllowlist{enabled: len(entries) > 0}
	for _, entry := range entries {
		if prefix, ok := parseSubnet(entry); ok {
			list.prefixes = append(list.prefixes, prefix)
		}
	}
	return list
}

// parseSubnet reads a CIDR and masks its host bits. netip accepts a subset of
// what the engines' net.ParseCIDR and netip.ParsePrefix accept, and reads that
// subset as they do. An IPv4-mapped IPv6 address is refused: moby unmaps it
// to IPv4 and Podman keeps it as written.
func parseSubnet(value string) (netip.Prefix, bool) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || prefix.Addr().Is4In6() {
		return netip.Prefix{}, false
	}
	return prefix.Masked(), true
}

// prefixWithin reports whether every address of inner is in outer. Both must
// be masked.
func prefixWithin(inner, outer netip.Prefix) bool {
	return inner.Bits() >= outer.Bits() && outer.Contains(inner.Addr())
}

// addressWithin reports whether value is an address inside subnet, with no
// zone and not IPv4-mapped.
func addressWithin(value string, subnet netip.Prefix) bool {
	addr, err := netip.ParseAddr(value)
	return err == nil && addr.Zone() == "" && !addr.Is4In6() && subnet.Contains(addr)
}

func (l subnetAllowlist) allows(subnet netip.Prefix) bool {
	for _, allowed := range l.prefixes {
		if prefixWithin(subnet, allowed) {
			return true
		}
	}
	return false
}

// ipamConfigEntry is moby's network.IPAMConfig, read as strings.
type ipamConfigEntry struct {
	Subnet     string            `json:"Subnet"`
	IPRange    string            `json:"IPRange"`
	Gateway    string            `json:"Gateway"`
	AuxAddress map[string]string `json:"AuxiliaryAddresses"`
}

// denyIPAMConfigReason judges one Docker IPAM config entry. An empty Gateway
// or IPRange is the engine's "not set"; an empty auxiliary address is not.
func (l subnetAllowlist) denyIPAMConfigReason(raw json.RawMessage) string {
	var entry ipamConfigEntry
	if err := decodePolicySubsetJSON(raw, &entry); err != nil {
		return "network create denied: IPAM config entry could not be inspected"
	}
	subnet, ok := parseSubnet(entry.Subnet)
	if !ok {
		return "network create denied: IPAM subnet is missing or is not a valid CIDR"
	}
	if !l.allows(subnet) {
		return "network create denied: IPAM subnet is not within allowed_subnets"
	}
	if entry.Gateway != "" && !addressWithin(entry.Gateway, subnet) {
		return "network create denied: IPAM gateway is not an address inside its subnet"
	}
	if entry.IPRange != "" {
		ipRange, ok := parseSubnet(entry.IPRange)
		if !ok || !prefixWithin(ipRange, subnet) {
			return "network create denied: IPAM IP range is not inside its subnet"
		}
	}
	for _, address := range entry.AuxAddress {
		if !addressWithin(address, subnet) {
			return "network create denied: IPAM auxiliary address is not an address inside its subnet"
		}
	}
	return ""
}

// libpodSubnetEntry is go.podman.io/common's types.Subnet, read as strings.
type libpodSubnetEntry struct {
	Subnet     string `json:"subnet"`
	Gateway    string `json:"gateway"`
	LeaseRange *struct {
		StartIP string `json:"start_ip"`
		EndIP   string `json:"end_ip"`
	} `json:"lease_range"`
}

// denyLibpodSubnetReason judges one entry of a libpod create's subnets.
func (l subnetAllowlist) denyLibpodSubnetReason(raw json.RawMessage) string {
	var entry libpodSubnetEntry
	if err := decodePolicySubsetJSON(raw, &entry); err != nil {
		return "libpod network create denied: subnet entry could not be inspected"
	}
	subnet, ok := parseSubnet(entry.Subnet)
	if !ok {
		return "libpod network create denied: subnet is missing or is not a valid CIDR"
	}
	if !l.allows(subnet) {
		return "libpod network create denied: subnet is not within allowed_subnets"
	}
	if entry.Gateway != "" && !addressWithin(entry.Gateway, subnet) {
		return "libpod network create denied: gateway is not an address inside its subnet"
	}
	if lease := entry.LeaseRange; lease != nil {
		for _, address := range []string{lease.StartIP, lease.EndIP} {
			if address != "" && !addressWithin(address, subnet) {
				return "libpod network create denied: lease range is not inside its subnet"
			}
		}
	}
	return ""
}
