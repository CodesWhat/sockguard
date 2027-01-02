package filter

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSwarmAddressAllowlists(t *testing.T) {
	listen := SwarmOptions{AllowedListenAddrs: []string{"0.0.0.0", "[fd00::1]:2377", "fd00::2", "eth0:7000"}}
	advertise := SwarmOptions{AllowedAdvertiseAddrs: []string{"10.0.0.10", "[fd00::1]:2377", "eth0", "10.0.0.11:7000"}}
	dataPath := SwarmOptions{AllowedDataPathAddrs: []string{"10.0.0.10", "fd00::1", "eth0"}}

	tests := []struct {
		name  string
		opts  SwarmOptions
		field string
		value string
		extra string // more JSON members
		deny  bool
	}{
		{name: "listen CLI default", opts: listen, field: "ListenAddr", value: "0.0.0.0:2377"},
		{name: "listen without port", opts: listen, field: "ListenAddr", value: "0.0.0.0"},
		{name: "listen empty port", opts: listen, field: "ListenAddr", value: "0.0.0.0:", deny: true},
		{name: "listen bracketed IPv4 empty port", opts: listen, field: "ListenAddr", value: "[0.0.0.0]:", deny: true},
		{name: "listen bracketed IPv4", opts: listen, field: "ListenAddr", value: "[0.0.0.0]:2377", deny: true},
		{name: "listen bracketed interface", opts: listen, field: "ListenAddr", value: "[eth0]:7000", deny: true},
		{name: "listen port only", opts: listen, field: "ListenAddr", value: ":2377"},
		{name: "listen tcp scheme", opts: listen, field: "ListenAddr", value: "tcp://0.0.0.0:2377"},
		{name: "listen leading zero port", opts: listen, field: "ListenAddr", value: "0.0.0.0:02377"},
		{name: "listen IPv6 other spelling", opts: listen, field: "ListenAddr", value: "[FD00:0:0::1]:2377"},
		{name: "listen bracketed IPv6 without port", opts: listen, field: "ListenAddr", value: "[fd00::2]"},
		{name: "listen IPv4-mapped", opts: listen, field: "ListenAddr", value: "[::ffff:0.0.0.0]:2377"},
		{name: "listen interface", opts: listen, field: "ListenAddr", value: "eth0:7000"},
		{name: "listen omitted", opts: listen, field: "ListenAddr", value: ""},
		{name: "listen bare IPv6 request", opts: listen, field: "ListenAddr", value: "fd00::2", deny: true},
		{name: "listen other port", opts: listen, field: "ListenAddr", value: "0.0.0.0:2378", deny: true},
		{name: "listen port zero", opts: listen, field: "ListenAddr", value: "0.0.0.0:0", deny: true},
		{name: "listen named port", opts: listen, field: "ListenAddr", value: "0.0.0.0:swarm", deny: true},
		{name: "listen port out of range", opts: listen, field: "ListenAddr", value: "0.0.0.0:70000", deny: true},
		{name: "listen interface case", opts: listen, field: "ListenAddr", value: "Eth0:7000", deny: true},
		{name: "listen userinfo", opts: listen, field: "ListenAddr", value: "0.0.0.0@10.9.9.9", deny: true},
		{name: "listen query", opts: listen, field: "ListenAddr", value: "0.0.0.0?x", deny: true},
		{name: "listen whitespace", opts: listen, field: "ListenAddr", value: " 0.0.0.0", deny: true},
		{name: "listen other scheme", opts: listen, field: "ListenAddr", value: "unix://0.0.0.0", deny: true},

		{name: "advertise without port", opts: advertise, field: "AdvertiseAddr", value: "10.0.0.10"},
		{name: "advertise default port", opts: advertise, field: "AdvertiseAddr", value: "10.0.0.10:2377"},
		{name: "advertise IPv6", opts: advertise, field: "AdvertiseAddr", value: "[fd00::1]:2377"},
		{name: "advertise bare IPv6", opts: advertise, field: "AdvertiseAddr", value: "fd00::1"},
		{name: "advertise interface", opts: advertise, field: "AdvertiseAddr", value: "eth0"},
		{name: "advertise omitted", opts: advertise, field: "AdvertiseAddr", value: ""},
		{name: "advertise takes the listen port", opts: advertise, field: "AdvertiseAddr", value: "10.0.0.11", extra: `,"ListenAddr":"0.0.0.0:7000"`},
		{name: "advertise listen port not listed", opts: advertise, field: "AdvertiseAddr", value: "10.0.0.10", extra: `,"ListenAddr":"0.0.0.0:7000"`, deny: true},
		{name: "advertise unreadable listen", opts: advertise, field: "AdvertiseAddr", value: "10.0.0.10", extra: `,"ListenAddr":"0.0.0.0:swarm"`, deny: true},
		{name: "advertise other address", opts: advertise, field: "AdvertiseAddr", value: "10.9.9.9", deny: true},
		{name: "advertise bracketed IPv6 without port", opts: advertise, field: "AdvertiseAddr", value: "[fd00::1]", deny: true},
		{name: "advertise empty port", opts: advertise, field: "AdvertiseAddr", value: "10.0.0.10:", deny: true},
		{name: "advertise port only", opts: advertise, field: "AdvertiseAddr", value: ":2377", deny: true},
		{name: "advertise tcp scheme", opts: advertise, field: "AdvertiseAddr", value: "tcp://10.0.0.10:2377", deny: true},
		{name: "advertise interface case", opts: advertise, field: "AdvertiseAddr", value: "ETH0", deny: true},

		{name: "data path address", opts: dataPath, field: "DataPathAddr", value: "10.0.0.10"},
		{name: "data path IPv6", opts: dataPath, field: "DataPathAddr", value: "FD00::0001"},
		{name: "data path interface", opts: dataPath, field: "DataPathAddr", value: "eth0"},
		{name: "data path omitted", opts: dataPath, field: "DataPathAddr", value: ""},
		{name: "data path with port", opts: dataPath, field: "DataPathAddr", value: "10.0.0.10:2377", deny: true},
		{name: "data path brackets", opts: dataPath, field: "DataPathAddr", value: "[fd00::1]", deny: true},
		{name: "data path other", opts: dataPath, field: "DataPathAddr", value: "eth1", deny: true},

		{name: "no list", opts: SwarmOptions{}, field: "AdvertiseAddr", value: "anything?at all"},
		{name: "unreadable entry still restricts", opts: SwarmOptions{AllowedDataPathAddrs: []string{""}}, field: "DataPathAddr", value: "eth0", deny: true},
	}

	reasons := map[string]string{
		"ListenAddr":    "listen address %q is not in allowed_listen_addrs",
		"AdvertiseAddr": "advertise address %q is not in allowed_advertise_addrs",
		"DataPathAddr":  "data path address %q is not in allowed_data_path_addrs",
	}
	for _, route := range []string{"init", "join"} {
		for _, tt := range tests {
			t.Run(route+" "+tt.name, func(t *testing.T) {
				body := fmt.Sprintf(`{%q:%q%s}`, tt.field, tt.value, tt.extra)
				want := ""
				if tt.deny {
					want = "swarm " + route + " denied: " + fmt.Sprintf(reasons[tt.field], tt.value)
				}
				assertSwarmVerdict(t, tt.opts, "/swarm/"+route, body, want)
			})
		}
	}
}

func TestSwarmDataPathPortAllowlist(t *testing.T) {
	opts := SwarmOptions{AllowedDataPathPorts: []int{5000}}
	assertSwarmVerdict(t, opts, "/swarm/init", `{"DataPathPort":5000}`, "")
	assertSwarmVerdict(t, opts, "/swarm/init", `{"DataPathPort":0}`, "swarm init denied: the default data path port 4789 is not in allowed_data_path_ports")
	assertSwarmVerdict(t, opts, "/swarm/init", `{}`, "swarm init denied: the default data path port 4789 is not in allowed_data_path_ports")
	assertSwarmVerdict(t, SwarmOptions{AllowedDataPathPorts: []int{4789}}, "/swarm/init", `{}`, "")
	assertSwarmVerdict(t, opts, "/swarm/init", `{"DataPathPort":4789}`, "swarm init denied: data path port 4789 is not in allowed_data_path_ports")
	assertSwarmVerdict(t, opts, "/swarm/init", `{"datapathport":70000}`, "swarm init denied: data path port 70000 is not in allowed_data_path_ports")
	assertSwarmVerdict(t, opts, "/swarm/init", `{"DataPathPort":4294967296}`, "swarm init denied: request body could not be inspected")
	// The daemon's join request has no data path port.
	assertSwarmVerdict(t, opts, "/swarm/join", `{"DataPathPort":4789}`, "")
	assertSwarmVerdict(t, SwarmOptions{}, "/swarm/init", `{"DataPathPort":4789}`, "")
}

func TestSwarmAddressFallbacks(t *testing.T) {
	advertise := SwarmOptions{AllowedAdvertiseAddrs: []string{"10.0.0.10", "[fd00::1]", "eth0"}}
	dataPath := SwarmOptions{AllowedDataPathAddrs: []string{"10.0.0.10", "eth0"}}
	both := SwarmOptions{AllowedAdvertiseAddrs: advertise.AllowedAdvertiseAddrs, AllowedDataPathAddrs: dataPath.AllowedDataPathAddrs}

	const (
		sentDataPath   = `advertise address %q is also the data path address and is not in allowed_data_path_addrs`
		listenDataPath = `listen address %q is also the data path address and is not in allowed_data_path_addrs`
		listenHost     = `listen address %q is also the advertise address and is not in allowed_advertise_addrs`
		listenPort     = `listen address %q sets the advertised port and no allowed_advertise_addrs entry uses it`
		unlisted       = `advertise address %q is not in allowed_advertise_addrs`
	)
	type verdict struct{ reason, value string }
	pass := verdict{}
	tests := []struct {
		name       string
		opts       SwarmOptions
		body       string
		init, join verdict
	}{
		{
			name: "malformed TCP listen address cannot supply the advertised port", opts: advertise,
			body: `{"ListenAddr":"tcp://\u007f"}`,
			init: verdict{listenHost, "tcp://\x7f"}, join: verdict{listenHost, "tcp://\x7f"},
		},
		{name: "CLI default", opts: both, body: `{"ListenAddr":"0.0.0.0:2377"}`},
		{name: "nothing sent", opts: both, body: `{}`},
		{
			name: "advertise is the data path", opts: dataPath, body: `{"AdvertiseAddr":"10.9.9.9"}`,
			init: verdict{sentDataPath, "10.9.9.9"}, join: verdict{sentDataPath, "10.9.9.9"},
		},
		{
			name: "unreadable advertise is the data path", opts: dataPath, body: `{"AdvertiseAddr":"10.0.0.10@10.9.9.9"}`,
			init: verdict{sentDataPath, "10.0.0.10@10.9.9.9"}, join: verdict{sentDataPath, "10.0.0.10@10.9.9.9"},
		},
		{name: "listed advertise is the data path", opts: dataPath, body: `{"ListenAddr":"10.9.9.9:2377","AdvertiseAddr":"10.0.0.10:7000"}`},
		{name: "data path sent", opts: dataPath, body: `{"ListenAddr":"10.9.9.9:2377","AdvertiseAddr":"10.9.9.9","DataPathAddr":"10.0.0.10"}`},
		{
			name: "listen host is advertised", opts: advertise, body: `{"ListenAddr":"10.9.9.9:2377"}`,
			join: verdict{listenHost, "10.9.9.9:2377"},
		},
		{name: "listed listen host", opts: both, body: `{"ListenAddr":"10.0.0.10:2377"}`},
		{name: "listed listen interface", opts: both, body: `{"ListenAddr":"eth0"}`},
		{
			name: "listen host on another port", opts: advertise, body: `{"ListenAddr":"10.0.0.10:7000"}`,
			init: verdict{listenPort, "10.0.0.10:7000"}, join: verdict{listenHost, "10.0.0.10:7000"},
		},
		{
			name: "listen port is advertised", opts: advertise, body: `{"ListenAddr":"0.0.0.0:7000"}`,
			init: verdict{listenPort, "0.0.0.0:7000"}, join: verdict{listenPort, "0.0.0.0:7000"},
		},
		{
			name: "unreadable listen", opts: advertise, body: `{"ListenAddr":"[0.0.0.0]:"}`,
			init: verdict{listenHost, "[0.0.0.0]:"}, join: verdict{listenHost, "[0.0.0.0]:"},
		},
		{
			name: "empty listen port under advertise without port", opts: advertise, body: `{"ListenAddr":"0.0.0.0:","AdvertiseAddr":"10.0.0.10"}`,
			init: verdict{unlisted, "10.0.0.10"}, join: verdict{unlisted, "10.0.0.10"},
		},
		{
			name: "listen host is the data path", opts: dataPath, body: `{"ListenAddr":"10.9.9.9:2377"}`,
			join: verdict{listenDataPath, "10.9.9.9:2377"},
		},
		{
			name: "unreadable listen is the data path", opts: dataPath, body: `{"ListenAddr":"[10.0.0.10]:2377"}`,
			join: verdict{listenDataPath, "[10.0.0.10]:2377"},
		},
		{
			name: "join may drop an interface advertise", opts: advertise, body: `{"ListenAddr":"10.9.9.9:2377","AdvertiseAddr":"eth0"}`,
			join: verdict{listenHost, "10.9.9.9:2377"},
		},
		{
			name: "join may drop an interface data path", opts: dataPath, body: `{"ListenAddr":"10.9.9.9:2377","AdvertiseAddr":"eth0"}`,
			join: verdict{listenDataPath, "10.9.9.9:2377"},
		},
		{name: "interface advertise with the CLI default", opts: both, body: `{"ListenAddr":"0.0.0.0:2377","AdvertiseAddr":"eth0"}`},
		{name: "bracketed entry", opts: advertise, body: `{"AdvertiseAddr":"[fd00::1]:2377"}`},
		{
			name: "bracketed request without port", opts: advertise, body: `{"AdvertiseAddr":"[fd00::1]"}`,
			init: verdict{unlisted, "[fd00::1]"}, join: verdict{unlisted, "[fd00::1]"},
		},
	}
	for _, tt := range tests {
		for route, want := range map[string]verdict{"init": tt.init, "join": tt.join} {
			t.Run(route+" "+tt.name, func(t *testing.T) {
				reason := ""
				if want != pass {
					reason = "swarm " + route + " denied: " + fmt.Sprintf(want.reason, want.value)
				}
				assertSwarmVerdict(t, tt.opts, "/swarm/"+route, tt.body, reason)
			})
		}
	}
}

func assertSwarmVerdict(t *testing.T, opts SwarmOptions, path, body, want string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	got, err := newSwarmPolicy(opts).inspect(nil, req, path)
	if err != nil {
		t.Fatalf("inspect() error = %v", err)
	}
	if got != want {
		t.Fatalf("%s %s: denyReason = %q, want %q", path, body, got, want)
	}
}

func TestValidSwarmAllowlistEntries(t *testing.T) {
	tests := []struct {
		value                       string
		listen, advertise, dataPath bool
	}{
		{value: "10.0.0.10", listen: true, advertise: true, dataPath: true},
		{value: "10.0.0.10:2377", listen: true, advertise: true},
		{value: "fd00::1", listen: true, advertise: true, dataPath: true},
		{value: "[fd00::1]", listen: true, advertise: true},
		{value: "[fd00::1]:2377", listen: true, advertise: true},
		{value: "eth0", listen: true, advertise: true, dataPath: true},
		{value: ":2377", listen: true},
		{value: "tcp://0.0.0.0:2377", listen: true},
		{value: ""},
		{value: "10.0.0.10:"},
		{value: "10.0.0.10:65536"},
		{value: "[10.0.0.10]"},
		{value: "10.0.0.0/24"},
		{value: "eth0:a:b"},
		{value: "two words"},
		{value: "eth\x00zero"},
		{value: "eth\x1fzero"},
		{value: "eth\x7fzero"},
		{value: "tcp://eth\x7fzero"},
		{value: "tcp://eth|zero"},
		{value: "tcp://eth0", listen: true},
		{value: "0.0.0.0", listen: true},
		{value: "::", listen: true},
		{value: "[::]:2377", listen: true},
		{value: "::ffff:0.0.0.0", listen: true},
		{value: "[0.0.0.0]:2377"},
		{value: "eth*"},
		{value: "10.0.0.256"},
		{value: "010.0.0.1"},
		{value: "10", listen: true, advertise: true, dataPath: true},
		{value: "eth0.100", listen: true, advertise: true, dataPath: true},
	}
	for _, tt := range tests {
		if got := ValidSwarmListenAddr(tt.value); got != tt.listen {
			t.Errorf("ValidSwarmListenAddr(%q) = %v, want %v", tt.value, got, tt.listen)
		}
		if got := ValidSwarmAdvertiseAddr(tt.value); got != tt.advertise {
			t.Errorf("ValidSwarmAdvertiseAddr(%q) = %v, want %v", tt.value, got, tt.advertise)
		}
		if got := ValidSwarmDataPathAddr(tt.value); got != tt.dataPath {
			t.Errorf("ValidSwarmDataPathAddr(%q) = %v, want %v", tt.value, got, tt.dataPath)
		}
	}
}
