package filter

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func inspectContainerCreateBody(t *testing.T, policy containerCreatePolicy, body string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/containers/create", bytes.NewBufferString(body))
	reason, err := policy.inspect(nil, req, "/containers/create")
	return inspectorDenyReason(t, reason, err)
}

func TestCanonicalGID(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"0", true},
		{"44", true},
		{"995", true},
		{"4294967295", true},
		{"4294967296", false},
		{"99999999999999999999", false},
		{"", false},
		{"044", false},
		{"00", false},
		{"+44", false},
		{"-1", false},
		{" 44", false},
		{"44 ", false},
		{"4 4", false},
		{"docker", false},
		{"0x2c", false},
		{"4.4", false},
		{"٤٤", false}, // Arabic-Indic digits
	}
	for _, tt := range tests {
		if got := CanonicalGID(tt.in); got != tt.want {
			t.Errorf("CanonicalGID(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestParseExtraHost(t *testing.T) {
	tests := []struct {
		in       string
		wantHost string
		wantAddr string
		wantOK   bool
	}{
		{"db:10.0.0.5", "db", "10.0.0.5", true},
		{"host.docker.internal:host-gateway", "host.docker.internal", "host-gateway", true},
		{"v6:::1", "v6", "::1", true},
		{"v6:2001:0db8:0000:0000:0000:0000:0000:0001", "v6", "2001:db8::1", true},
		{"v4mapped:::ffff:1.2.3.4", "v4mapped", "::ffff:1.2.3.4", true},
		{"", "", "", false},
		{"nocolon", "", "", false},
		{":10.0.0.5", "", "", false},
		{"db:", "", "", false},
		{"db:not-an-ip", "", "", false},
		{"db:Host-Gateway", "", "", false},
		{"db:10.0.0.256", "", "", false},
		{"db:fe80::1%eth0", "", "", false},
		{"db:[::1]", "", "", false},
		{"my host:10.0.0.5", "", "", false},
		{"a.internal;google.com:10.0.0.1", "", "", false},
		{"*.internal:10.0.0.1", "", "", false},
		{"db,x:10.0.0.1", "", "", false},
		{"dé:10.0.0.1", "", "", false},
		{"my_host-1.Example:10.0.0.1", "my_host-1.Example", "10.0.0.1", true},
		{strings.Repeat("a", 254) + ":10.0.0.1", "", "", false},
		{strings.Repeat("a", 253) + ":10.0.0.1", strings.Repeat("a", 253), "10.0.0.1", true},
	}
	for _, tt := range tests {
		host, addr, ok := ParseExtraHost(tt.in)
		if ok != tt.wantOK || host != tt.wantHost || addr != tt.wantAddr {
			t.Errorf("ParseExtraHost(%q) = (%q, %q, %v), want (%q, %q, %v)", tt.in, host, addr, ok, tt.wantHost, tt.wantAddr, tt.wantOK)
		}
	}
}

func TestParseExtraHostPattern(t *testing.T) {
	for _, in := range []string{"*.internal:10.0.0.1", "*:host-gateway", "a*b:::1"} {
		if _, _, ok := ParseExtraHostPattern(in); !ok {
			t.Errorf("ParseExtraHostPattern(%q) rejected", in)
		}
	}
	for _, in := range []string{"*.internal;google.com:10.0.0.1", "a b:10.0.0.1", ":10.0.0.1", "*.x:nope", "*.x:"} {
		if _, _, ok := ParseExtraHostPattern(in); ok {
			t.Errorf("ParseExtraHostPattern(%q) accepted", in)
		}
	}
}

func TestContainerCreateGroupAddAllowlist(t *testing.T) {
	const unset = "container create denied: supplemental group IDs are not allowed"
	tests := []struct {
		name       string
		allowed    []string
		groupAdd   string
		wantReason string
	}{
		{"unset denies", nil, `["44"]`, unset},
		{"empty denies", []string{}, `["44"]`, unset},
		{"no groups passes", []string{"44"}, `[]`, ""},
		{"allowed", []string{"44", "995"}, `["44","995"]`, ""},
		{"subset allowed", []string{"44", "995"}, `["995"]`, ""},
		{"zero when listed", []string{"0"}, `["0"]`, ""},
		{"zero unlisted", []string{"44"}, `["0"]`, `container create denied: GroupAdd entry "0" is not an allowlisted numeric gid`},
		{"unmatched names entry", []string{"44"}, `["44","45"]`, `container create denied: GroupAdd entry "45" is not an allowlisted numeric gid`},
		{"name denied", []string{"44"}, `["docker"]`, `container create denied: GroupAdd entry "docker" is not an allowlisted numeric gid`},
		{"leading zero", []string{"44"}, `["044"]`, `container create denied: GroupAdd entry "044" is not an allowlisted numeric gid`},
		{"plus prefix", []string{"44"}, `["+44"]`, `container create denied: GroupAdd entry "+44" is not an allowlisted numeric gid`},
		{"leading space", []string{"44"}, `[" 44"]`, `container create denied: GroupAdd entry " 44" is not an allowlisted numeric gid`},
		{"negative", []string{"44"}, `["-1"]`, `container create denied: GroupAdd entry "-1" is not an allowlisted numeric gid`},
		{"overflow", []string{"44"}, `["4294967296"]`, `container create denied: GroupAdd entry "4294967296" is not an allowlisted numeric gid`},
		{"bad config entries ignored", []string{"docker", "044", "44"}, `["044"]`, `container create denied: GroupAdd entry "044" is not an allowlisted numeric gid`},
		{"only bad config entries denies", []string{"docker"}, `["44"]`, unset},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newContainerCreatePolicy(ContainerCreateOptions{AllowedGroupAdd: tt.allowed})
			got := inspectContainerCreateBody(t, policy, `{"HostConfig":{"GroupAdd":`+tt.groupAdd+`}}`)
			if got != tt.wantReason {
				t.Fatalf("reason = %q, want %q", got, tt.wantReason)
			}
		})
	}
}

func TestContainerCreateExtraHostsAllowlist(t *testing.T) {
	const unset = "container create denied: ExtraHosts is not allowed"
	tests := []struct {
		name       string
		allowed    []string
		extraHosts string
		wantReason string
	}{
		{"unset denies", nil, `["host.docker.internal:host-gateway"]`, unset},
		{"empty list passes", []string{"*:host-gateway"}, `[]`, ""},
		{"exact allowed", []string{"host.docker.internal:host-gateway"}, `["host.docker.internal:host-gateway"]`, ""},
		{"glob host", []string{"*.internal:host-gateway"}, `["a.internal:host-gateway","b.internal:host-gateway"]`, ""},
		{"star only host", []string{"*:host-gateway"}, `["anything:host-gateway"]`, ""},
		{"glob unmatched host", []string{"*.internal:host-gateway"}, `["db.example:host-gateway"]`, `container create denied: ExtraHosts entry "db.example:host-gateway" is not allowlisted`},
		{"address matched exactly", []string{"db:10.0.0.5"}, `["db:10.0.0.6"]`, `container create denied: ExtraHosts entry "db:10.0.0.6" is not allowlisted`},
		{"address is not a glob", []string{"db:10.0.0.*"}, `["db:10.0.0.5"]`, unset},
		{"gateway not an ip", []string{"db:10.0.0.5"}, `["db:host-gateway"]`, `container create denied: ExtraHosts entry "db:host-gateway" is not allowlisted`},
		{"ipv6 allowed", []string{"db:::1"}, `["db:::1"]`, ""},
		{"ipv6 equivalent spelling", []string{"db:2001:db8::1"}, `["db:2001:0db8:0:0:0:0:0:1"]`, ""},
		{"ipv6 unmatched", []string{"db:2001:db8::1"}, `["db:2001:db8::2"]`, `container create denied: ExtraHosts entry "db:2001:db8::2" is not allowlisted`},
		{"semicolon multi-name", []string{"*.internal:10.0.0.1"}, `["a.internal;google.com:10.0.0.1"]`, `container create denied: ExtraHosts entry "a.internal;google.com:10.0.0.1" is malformed, want host:address`},
		{"glob in request host", []string{"*.internal:10.0.0.1"}, `["*.internal:10.0.0.1"]`, `container create denied: ExtraHosts entry "*.internal:10.0.0.1" is malformed, want host:address`},
		{"config entry with semicolon ignored", []string{"*.internal;google.com:10.0.0.1"}, `["a.internal:10.0.0.1"]`, unset},
		{"malformed no colon", []string{"*:host-gateway"}, `["db"]`, `container create denied: ExtraHosts entry "db" is malformed, want host:address`},
		{"malformed empty host", []string{"*:host-gateway"}, `[":10.0.0.5"]`, `container create denied: ExtraHosts entry ":10.0.0.5" is malformed, want host:address`},
		{"malformed empty address", []string{"*:host-gateway"}, `["db:"]`, `container create denied: ExtraHosts entry "db:" is malformed, want host:address`},
		{"malformed bad address", []string{"*:host-gateway"}, `["db:nope"]`, `container create denied: ExtraHosts entry "db:nope" is malformed, want host:address`},
		{"second entry named", []string{"*:host-gateway"}, `["a:host-gateway","b:10.1.1.1"]`, `container create denied: ExtraHosts entry "b:10.1.1.1" is not allowlisted`},
		{"bad config entries ignored", []string{"nocolon", "db:10.0.0.5"}, `["nocolon"]`, `container create denied: ExtraHosts entry "nocolon" is malformed, want host:address`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := newContainerCreatePolicy(ContainerCreateOptions{AllowedExtraHosts: tt.allowed})
			got := inspectContainerCreateBody(t, policy, `{"HostConfig":{"ExtraHosts":`+tt.extraHosts+`}}`)
			if got != tt.wantReason {
				t.Fatalf("reason = %q, want %q", got, tt.wantReason)
			}
		})
	}
}

// replayBody is the shape of a Watchtower recreate: the inspect output of a
// container started with group_add and extra_hosts, sent back to create.
const replayBody = `{"Hostname":"","Image":"nginx","Env":null,"Cmd":null,"Labels":null,
"HostConfig":{"Binds":null,"NetworkMode":"","PortBindings":null,"RestartPolicy":{"Name":"","MaximumRetryCount":0},
"VolumesFrom":null,"CapAdd":null,"CapDrop":null,"Dns":null,"DnsOptions":null,"DnsSearch":null,
"ExtraHosts":["host.docker.internal:host-gateway","db:2001:db8::5"],"GroupAdd":["44","995"],
"IpcMode":"","Cgroup":"","Links":null,"PidMode":"","Privileged":false,"ReadonlyRootfs":false,
"SecurityOpt":null,"UTSMode":"","UsernsMode":"","Runtime":"runc","CgroupParent":"","Devices":null,
"DeviceCgroupRules":null,"DeviceRequests":null,"MaskedPaths":null,"ReadonlyPaths":null},
"NetworkingConfig":{"EndpointsConfig":{"app-net":{"Aliases":["app"],"NetworkID":"0123456789abcdef"}}}}`

func TestContainerCreateRecreateReplayWithGroupAddAndExtraHosts(t *testing.T) {
	body := replayBody
	denied := newContainerCreatePolicy(ContainerCreateOptions{})
	if got := inspectContainerCreateBody(t, denied, body); got != "container create denied: supplemental group IDs are not allowed" {
		t.Fatalf("default policy reason = %q", got)
	}
	groupsOnly := newContainerCreatePolicy(ContainerCreateOptions{AllowedGroupAdd: []string{"44", "995"}})
	if got := inspectContainerCreateBody(t, groupsOnly, body); got != "container create denied: ExtraHosts is not allowed" {
		t.Fatalf("groups-only policy reason = %q", got)
	}
	both := newContainerCreatePolicy(ContainerCreateOptions{
		AllowedRuntimes:   []string{"runc"},
		AllowedGroupAdd:   []string{"44", "995"},
		AllowedExtraHosts: []string{"host.docker.internal:host-gateway", "db:2001:db8::5"},
	})
	if got := inspectContainerCreateBody(t, both, body); got != "" {
		t.Fatalf("allowlisted replay denied: %q", got)
	}
}

func TestLibpodContainerCreateGroupsAndHostAddAllowlist(t *testing.T) {
	const (
		unsetGroups = "libpod container create denied: supplemental group IDs are not allowed"
		unsetHosts  = "libpod container create denied: ExtraHosts is not allowed"
	)
	tests := []struct {
		name       string
		opts       LibpodContainerCreateOptions
		body       string
		wantReason string
	}{
		{"groups unset", LibpodContainerCreateOptions{}, `{"groups":["44"]}`, unsetGroups},
		{"groups allowed", LibpodContainerCreateOptions{AllowedGroupAdd: []string{"44"}}, `{"groups":["44"]}`, ""},
		{"groups name denied", LibpodContainerCreateOptions{AllowedGroupAdd: []string{"44"}}, `{"groups":["docker"]}`, `libpod container create denied: groups entry "docker" is not an allowlisted numeric gid`},
		{"groups leading zero", LibpodContainerCreateOptions{AllowedGroupAdd: []string{"44"}}, `{"groups":["044"]}`, `libpod container create denied: groups entry "044" is not an allowlisted numeric gid`},
		{"groups overflow", LibpodContainerCreateOptions{AllowedGroupAdd: []string{"44"}}, `{"groups":["4294967296"]}`, `libpod container create denied: groups entry "4294967296" is not an allowlisted numeric gid`},
		{"groups plus prefix", LibpodContainerCreateOptions{AllowedGroupAdd: []string{"44"}}, `{"groups":["+44"]}`, `libpod container create denied: groups entry "+44" is not an allowlisted numeric gid`},
		{"hostadd unset", LibpodContainerCreateOptions{}, `{"hostadd":["a:10.0.0.1"]}`, unsetHosts},
		{"hostadd allowed glob", LibpodContainerCreateOptions{AllowedExtraHosts: []string{"*.internal:host-gateway"}}, `{"hostadd":["x.internal:host-gateway"]}`, ""},
		{"hostadd ipv6", LibpodContainerCreateOptions{AllowedExtraHosts: []string{"db:::1"}}, `{"hostadd":["db:::1"]}`, ""},
		{"hostadd unmatched", LibpodContainerCreateOptions{AllowedExtraHosts: []string{"*.internal:host-gateway"}}, `{"hostadd":["x.example:host-gateway"]}`, `libpod container create denied: hostadd entry "x.example:host-gateway" is not allowlisted`},
		{"hostadd semicolon multi-name", LibpodContainerCreateOptions{AllowedExtraHosts: []string{"*.internal:10.0.0.1"}}, `{"hostadd":["a.internal;google.com:10.0.0.1"]}`, `libpod container create denied: hostadd entry "a.internal;google.com:10.0.0.1" is malformed, want host:address`},
		{"hostadd malformed", LibpodContainerCreateOptions{AllowedExtraHosts: []string{"*:host-gateway"}}, `{"hostadd":["bad"]}`, `libpod container create denied: hostadd entry "bad" is malformed, want host:address`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.opts.AllowSystemdMode = true
			policy := newLibpodContainerCreatePolicy(tt.opts)
			if got := inspectLibpod(t, policy, []byte(tt.body)); got != tt.wantReason {
				t.Fatalf("reason = %q, want %q", got, tt.wantReason)
			}
		})
	}
}
