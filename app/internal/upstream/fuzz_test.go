package upstream

import (
	"net/url"
	"testing"
)

func FuzzParseEndpointAddress(f *testing.F) {
	for _, seed := range []string{
		"",
		"/var/run/docker.sock",
		"./sock",
		"../sock",
		"unix:///var/run/docker.sock",
		"unix://relative%2Fsock",
		"unix://",
		"unix://a://b",
		"tcp://127.0.0.1:2375",
		"tcp://[::1]:2376/base/path",
		"https://host:443/a%2Fb",
		"tcp://host",
		"tcp://user@host:1",
		"tcp://host:1?x=1",
		"ftp://host:1",
		"  tcp://host:1  ",
		"tcp://[fe80::1%25en0]:2375",
		"tcp://daemon:2375/a b%3A%2F%2Fc",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		parsed, err := parseEndpointAddress(raw)
		if err != nil {
			return
		}
		_ = parsed.escapedBasePath()

		var canonical string
		switch parsed.network {
		case "tcp":
			// url.URL escapes the host, so an IPv6 zone (%en0) survives the round trip.
			canonical = (&url.URL{Scheme: "tcp", Host: parsed.address}).String() + parsed.escapedBasePath()
		case "unix":
			// Bare paths are taken literally and never re-parsed as URLs.
			if _, err := url.Parse("unix://" + parsed.address); err != nil {
				return
			}
			canonical = "unix://" + parsed.address
		default:
			t.Fatalf("unexpected network %q for %q", parsed.network, raw)
		}
		again, err := parseEndpointAddress(canonical)
		if err != nil {
			t.Fatalf("canonical form %q of %q failed to parse: %v", canonical, raw, err)
		}
		// rawBasePath is only set when the escaped form differs from the default
		// encoding, so compare the decoded path and its escaped form instead of
		// the raw struct.
		if again.network != parsed.network ||
			again.address != parsed.address ||
			again.basePath != parsed.basePath ||
			again.escapedBasePath() != parsed.escapedBasePath() {
			t.Fatalf("not idempotent for %q via %q: %+v vs %+v", raw, canonical, parsed, again)
		}
	})
}

func FuzzParseDockerHost(f *testing.F) {
	for _, seed := range []string{
		"",
		"tcp://",
		"tcp://localhost",
		"tcp://localhost:2375",
		"tcp://[::1]:",
		"tcp://[::1]",
		"[::1]:2376",
		"host:2376/path",
		"unix://",
		"unix:///var/run/docker.sock",
		"unix://a://b",
		"npipe:////./pipe/docker",
		"tcp://user@host:1",
		"tcp://host:abc",
		"tcp://host:99999",
		"tcp://daemon:2375/a b%3A%2F%2Fc",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		normalized, network, err := parseDockerHost(raw)
		if err != nil {
			if normalized != "" || network != "" {
				t.Fatalf("error with non-empty results for %q", raw)
			}
			return
		}
		if network != "tcp" && network != "unix" {
			t.Fatalf("unexpected network %q for %q", network, raw)
		}
		again, network2, err := parseDockerHost(normalized)
		if err != nil {
			t.Fatalf("normalized %q of %q failed to re-parse: %v", normalized, raw, err)
		}
		if again != normalized || network2 != network {
			t.Fatalf("not idempotent for %q: %q/%s then %q/%s", raw, normalized, network, again, network2)
		}
	})
}
