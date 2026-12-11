package upstream

import (
	"strings"
	"testing"
)

func TestParseEndpointAddressRejections(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ raw, want string }{
		{"tcp://[::1", "upstream endpoint"},
		{"tcp:///path", "missing host:port"},
		{"tcp://user@host:2375", "userinfo"},
		{"tcp://host:2375?x=1", "userinfo"},
		{"tcp://host:2375#frag", "userinfo"},
		{"ftp://host:21", "unsupported"},
	} {
		if _, err := parseEndpointAddress(tc.raw); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("parseEndpointAddress(%q) err = %v, want one containing %q", tc.raw, err, tc.want)
		}
	}
}

func TestParseDockerHostEdges(t *testing.T) {
	t.Parallel()
	if got, network, err := parseDockerHost("unix://"); err != nil || got != "unix:///var/run/docker.sock" || network != "unix" {
		t.Fatalf("parseDockerHost(unix://) = (%q, %q, %v)", got, network, err)
	}
	if got, network, err := parseDockerHost("tcp://[fe80::1%25eth0]:2375"); err != nil || got != "tcp://[fe80::1%25eth0]:2375" || network != "tcp" {
		t.Fatalf("parseDockerHost(zoned ipv6) = (%q, %q, %v)", got, network, err)
	}
	for raw, want := range map[string]string{
		"tcp://[fe80::1%25Ethernet%202]:2375": "tcp://[fe80::1%25Ethernet%202]:2375",
		"tcp://[fe80::1%25a%25b]:2375":        "tcp://[fe80::1%25a%25b]:2375",
	} {
		if got, network, err := parseDockerHost(raw); err != nil || got != want || network != "tcp" {
			t.Fatalf("parseDockerHost(%q) = (%q, %q, %v), want %q", raw, got, network, err, want)
		}
		again, _, err := parseDockerHost(want)
		if err != nil || again != want {
			t.Fatalf("canonical %q did not round-trip: (%q, %v)", want, again, err)
		}
	}
	for raw, want := range map[string]string{
		"tcp://daemon:2375/a b%3A%2F%2Fc": "tcp://daemon:2375/a%20b%3A//c",
		"tcp://daemon:2375/a%3A%2F%2Fc":   "tcp://daemon:2375/a%3A%2F%2Fc",
	} {
		got, network, err := parseDockerHost(raw)
		if err != nil || got != want || network != "tcp" {
			t.Fatalf("parseDockerHost(%q) = (%q, %q, %v), want %q", raw, got, network, err, want)
		}
		if again, _, err := parseDockerHost(want); err != nil || again != want {
			t.Fatalf("canonical %q did not round-trip: (%q, %v)", want, again, err)
		}
	}
	for _, raw := range []string{"tcp://?", "tcp://host:2375?", "tcp://host:2375?x=1", "tcp://host:2375#", "tcp://host:2375#f", "?", "host:2375?", "tcp://not:ipv6%25eth0:2375", "tcp://[fe80::1%25a%2Fb]:2375"} {
		if _, _, err := parseDockerHost(raw); err == nil {
			t.Fatalf("parseDockerHost(%q) succeeded, want error", raw)
		}
	}
	for _, raw := range []string{"%25", "tcp://a%25b:2375", "tcp://[::%25]:2375", "unix://unix://x", "tcp://tcp://x", "tcp://host:notaport", "ssh://host"} {
		if _, _, err := parseDockerHost(raw); err == nil {
			t.Fatalf("parseDockerHost(%q) succeeded, want error", raw)
		}
	}
}

func TestBuildEndpointAndValidateSpecRejectUnknownSchemes(t *testing.T) {
	t.Parallel()
	spec := EndpointSpec{Address: "ftp://host:21"}
	if _, err := BuildEndpoint(spec); err == nil {
		t.Fatal("BuildEndpoint accepted an ftp scheme")
	}
	if err := ValidateSpec(spec); err == nil {
		t.Fatal("ValidateSpec accepted an ftp scheme")
	}
}
