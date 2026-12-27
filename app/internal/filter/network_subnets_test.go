package filter

import (
	"testing"
)

func TestNetworkCreateAllowedSubnets(t *testing.T) {
	const (
		missing = "network create denied: IPAM subnet is missing or is not a valid CIDR"
		outside = "network create denied: IPAM subnet is not within allowed_subnets"
		gateway = "network create denied: IPAM gateway is not an address inside its subnet"
		ipRange = "network create denied: IPAM IP range is not inside its subnet"
		aux     = "network create denied: IPAM auxiliary address is not an address inside its subnet"
		entry   = "network create denied: IPAM config entry could not be inspected"
	)
	opts := NetworkOptions{AllowedSubnets: []string{"10.20.0.0/16", "fd00:20::/32"}}
	cfg := func(entries string) string { return `{"Name":"n","IPAM":{"Config":[` + entries + `]}}` }
	tests := []struct {
		name string
		opts NetworkOptions
		body string
		want string
	}{
		{name: "no IPAM", opts: opts, body: `{"Name":"n"}`},
		{name: "null IPAM", opts: opts, body: `{"IPAM":null}`},
		{name: "empty config", opts: opts, body: cfg(``)},
		{name: "null config", opts: opts, body: `{"IPAM":{"Config":null}}`},
		{name: "inside", opts: opts, body: cfg(`{"Subnet":"10.20.1.0/24"}`)},
		{name: "equal", opts: opts, body: cfg(`{"Subnet":"10.20.0.0/16"}`)},
		{name: "ipv6 inside", opts: opts, body: cfg(`{"Subnet":"fd00:20:1::/64","Gateway":"fd00:20:1::1"}`)},
		{name: "everything set", opts: opts, body: cfg(`{"Subnet":"10.20.1.0/24","Gateway":"10.20.1.1","IPRange":"10.20.1.128/25","AuxiliaryAddresses":{"a":"10.20.1.5"}}`)},
		{name: "empty optional strings", opts: opts, body: cfg(`{"Subnet":"10.20.1.0/24","Gateway":"","IPRange":""}`)},
		{name: "lowercase keys", opts: opts, body: cfg(`{"subnet":"10.99.0.0/24"}`), want: outside},
		{name: "outside", opts: opts, body: cfg(`{"Subnet":"192.168.0.0/24"}`), want: outside},
		{name: "wider than allowed", opts: opts, body: cfg(`{"Subnet":"10.0.0.0/8"}`), want: outside},
		{name: "host bits reaching into the list", opts: opts, body: cfg(`{"Subnet":"10.20.0.1/8"}`), want: outside},
		{name: "second entry outside", opts: opts, body: cfg(`{"Subnet":"10.20.1.0/24"},{"Subnet":"10.21.0.0/24"}`), want: outside},
		{name: "ipv6 outside", opts: opts, body: cfg(`{"Subnet":"fd00:21::/64"}`), want: outside},
		{name: "no subnet", opts: opts, body: cfg(`{"Gateway":"10.20.1.1"}`), want: missing},
		{name: "empty subnet", opts: opts, body: cfg(`{"Subnet":""}`), want: missing},
		{name: "null entry", opts: opts, body: cfg(`null`), want: missing},
		{name: "bare address", opts: opts, body: cfg(`{"Subnet":"10.20.1.0"}`), want: missing},
		{name: "padded", opts: opts, body: cfg(`{"Subnet":" 10.20.1.0/24"}`), want: missing},
		{name: "zone", opts: opts, body: cfg(`{"Subnet":"fd00:20::%eth0/64"}`), want: missing},
		{name: "mapped subnet", opts: opts, body: cfg(`{"Subnet":"::ffff:10.20.1.0/120"}`), want: missing},
		{name: "number subnet", opts: opts, body: cfg(`{"Subnet":1}`), want: entry},
		{name: "string entry", opts: opts, body: cfg(`"10.20.1.0/24"`), want: entry},
		{name: "gateway outside", opts: opts, body: cfg(`{"Subnet":"10.20.1.0/24","Gateway":"10.20.2.1"}`), want: gateway},
		{name: "gateway mapped", opts: opts, body: cfg(`{"Subnet":"10.20.1.0/24","Gateway":"::ffff:10.20.1.1"}`), want: gateway},
		{name: "gateway with zone", opts: opts, body: cfg(`{"Subnet":"fd00:20::/64","Gateway":"fd00:20::1%eth0"}`), want: gateway},
		{name: "gateway junk", opts: opts, body: cfg(`{"Subnet":"10.20.1.0/24","Gateway":"router"}`), want: gateway},
		{name: "gateway other family", opts: opts, body: cfg(`{"Subnet":"10.20.1.0/24","Gateway":"fd00:20::1"}`), want: gateway},
		{name: "range wider than subnet", opts: opts, body: cfg(`{"Subnet":"10.20.1.0/24","IPRange":"10.20.0.0/16"}`), want: ipRange},
		{name: "range elsewhere", opts: opts, body: cfg(`{"Subnet":"10.20.1.0/24","IPRange":"10.20.2.0/25"}`), want: ipRange},
		{name: "range junk", opts: opts, body: cfg(`{"Subnet":"10.20.1.0/24","IPRange":"10.20.1.1"}`), want: ipRange},
		{name: "aux outside", opts: opts, body: cfg(`{"Subnet":"10.20.1.0/24","AuxiliaryAddresses":{"a":"10.20.1.5","b":"10.20.2.5"}}`), want: aux},
		{name: "aux empty", opts: opts, body: cfg(`{"Subnet":"10.20.1.0/24","AuxiliaryAddresses":{"a":""}}`), want: aux},
		{name: "aux null", opts: opts, body: cfg(`{"Subnet":"10.20.1.0/24","AuxiliaryAddresses":{"a":null}}`), want: aux},
		{
			name: "list wins over allow_custom_ipam_config",
			opts: NetworkOptions{AllowCustomIPAMConfig: true, AllowedSubnets: []string{"10.20.0.0/16"}},
			body: cfg(`{"Subnet":"192.168.0.0/24"}`), want: outside,
		},
		{
			name: "an unusable list admits nothing",
			opts: NetworkOptions{AllowCustomIPAMConfig: true, AllowedSubnets: []string{"nope"}},
			body: cfg(`{"Subnet":"10.20.1.0/24"}`), want: outside,
		},
		{
			name: "IPAM driver keeps its gate",
			opts: opts, body: `{"IPAM":{"Driver":"x","Config":[{"Subnet":"10.20.1.0/24"}]}}`,
			want: `network create denied: IPAM driver "x" is not allowed`,
		},
		{
			name: "IPAM options keep their gate",
			opts: opts, body: `{"IPAM":{"Options":{"a":"b"},"Config":[{"Subnet":"10.20.1.0/24"}]}}`,
			want: "network create denied: IPAM options are not allowed",
		},
		{name: "off: denied without allow", body: cfg(`{"Subnet":"10.20.1.0/24"}`), want: "network create denied: custom IPAM config is not allowed"},
		{name: "off: any with allow", opts: NetworkOptions{AllowCustomIPAMConfig: true}, body: cfg(`{"Subnet":"junk"}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reason, err := newNetworkPolicy(tt.opts).inspect(nil, makeInspectRequest(t, tt.body), "/networks/create")
			if err != nil {
				t.Fatalf("inspect() error = %v", err)
			}
			if reason != tt.want {
				t.Fatalf("inspect() reason = %q, want %q", reason, tt.want)
			}
		})
	}
}

func TestLibpodNetworkCreateAllowedSubnets(t *testing.T) {
	const (
		missing = "libpod network create denied: subnet is missing or is not a valid CIDR"
		outside = "libpod network create denied: subnet is not within allowed_subnets"
		gateway = "libpod network create denied: gateway is not an address inside its subnet"
		lease   = "libpod network create denied: lease range is not inside its subnet"
		entry   = "libpod network create denied: subnet entry could not be inspected"
	)
	opts := NetworkOptions{AllowedSubnets: []string{"10.20.0.0/16"}}
	cfg := func(entries string) string { return `{"name":"n","subnets":[` + entries + `]}` }
	tests := []struct {
		name string
		opts NetworkOptions
		body string
		want string
	}{
		{name: "no subnets", opts: opts, body: `{"name":"n"}`},
		{name: "empty subnets", opts: opts, body: cfg(``)},
		{name: "inside", opts: opts, body: cfg(`{"subnet":"10.20.1.0/24","gateway":"10.20.1.1","lease_range":{"start_ip":"10.20.1.10","end_ip":"10.20.1.20"}}`)},
		{name: "empty lease range", opts: opts, body: cfg(`{"subnet":"10.20.1.0/24","lease_range":{}}`)},
		{name: "capital keys", opts: opts, body: cfg(`{"Subnet":"10.99.0.0/24"}`), want: outside},
		{name: "outside", opts: opts, body: cfg(`{"subnet":"10.99.0.0/24"}`), want: outside},
		{name: "host bits reaching into the list", opts: opts, body: cfg(`{"subnet":"10.20.0.1/8"}`), want: outside},
		{name: "second outside", opts: opts, body: cfg(`{"subnet":"10.20.1.0/24"},{"subnet":"10.99.0.0/24"}`), want: outside},
		{name: "missing", opts: opts, body: cfg(`{"gateway":"10.20.1.1"}`), want: missing},
		{name: "null entry", opts: opts, body: cfg(`null`), want: missing},
		{name: "non-object", opts: opts, body: cfg(`[]`), want: entry},
		{name: "gateway outside", opts: opts, body: cfg(`{"subnet":"10.20.1.0/24","gateway":"10.20.2.1"}`), want: gateway},
		{name: "lease start outside", opts: opts, body: cfg(`{"subnet":"10.20.1.0/24","lease_range":{"start_ip":"10.20.0.10"}}`), want: lease},
		{name: "lease end outside", opts: opts, body: cfg(`{"subnet":"10.20.1.0/24","lease_range":{"end_ip":"10.20.2.10"}}`), want: lease},
		{name: "lease junk", opts: opts, body: cfg(`{"subnet":"10.20.1.0/24","lease_range":{"end_ip":"x"}}`), want: lease},
		{
			name: "list wins over allow_custom_ipam_config",
			opts: NetworkOptions{AllowCustomIPAMConfig: true, AllowedSubnets: []string{"10.20.0.0/16"}},
			body: cfg(`{"subnet":"10.99.0.0/24"}`), want: outside,
		},
		{
			name: "IPAM options keep their gate",
			opts: opts, body: `{"ipam_options":{"driver":"dhcp"},"subnets":[{"subnet":"10.20.1.0/24"}]}`,
			want: "libpod network create denied: IPAM options are not allowed",
		},
		{name: "off: denied without allow", body: cfg(`{"subnet":"10.20.1.0/24"}`), want: "libpod network create denied: custom subnet configuration is not allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reason, err := newNetworkPolicy(tt.opts).inspectLibpodCreate(nil, makeInspectRequest(t, tt.body), "/libpod/networks/create")
			if err != nil {
				t.Fatalf("inspectLibpodCreate() error = %v", err)
			}
			if reason != tt.want {
				t.Fatalf("inspectLibpodCreate() reason = %q, want %q", reason, tt.want)
			}
		})
	}
}

func TestLibpodNetworkCreateRoutesNeedCustomIPAMConfig(t *testing.T) {
	routes := `{"driver":"bridge","routes":[{"destination":"10.0.0.0/8","gateway":"10.20.0.5"}]}`
	for name, tc := range map[string]struct {
		opts   NetworkOptions
		body   string
		denied bool
	}{
		"default":                    {NetworkOptions{}, routes, true},
		"allowed_subnets alone":      {NetworkOptions{AllowedSubnets: []string{"10.20.0.0/16"}}, routes, true},
		"custom config allowed":      {NetworkOptions{AllowCustomIPAMConfig: true}, routes, false},
		"custom config and a subnet": {NetworkOptions{AllowCustomIPAMConfig: true, AllowedSubnets: []string{"10.20.0.0/16"}}, routes, false},
		"empty routes":               {NetworkOptions{}, `{"driver":"bridge","routes":[]}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			reason, err := newNetworkPolicy(tc.opts).inspectLibpodCreate(nil, makeInspectRequest(t, tc.body), "/libpod/networks/create")
			if err != nil {
				t.Fatal(err)
			}
			if (reason != "") != tc.denied {
				t.Errorf("reason = %q, want denied %v", reason, tc.denied)
			}
		})
	}
}
