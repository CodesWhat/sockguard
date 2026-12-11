package tlsbootstrap

import (
	"net"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The oracles below spell the accepted forms out as literals instead of
// calling the production helpers, so a drift in validHostname or
// clientNamePattern shows up as a disagreement.
var (
	oracleHostname = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	oracleClient   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$`)
)

func oracleServerNameOK(name string) bool {
	if net.ParseIP(name) != nil {
		return true
	}
	return len(name) <= 253 && oracleHostname.MatchString(name)
}

// FuzzNormalizeServerNames feeds arbitrary --server-name values and checks
// which names end up in the certificate SANs. The call must succeed exactly
// when every trimmed name is a non-empty IP or valid DNS name. On success every
// distinct name is kept once, DNS names land in the DNS partition, IPs in the
// IP partition, and nothing is dropped or duplicated.
func FuzzNormalizeServerNames(f *testing.F) {
	f.Add("localhost", "127.0.0.1", "::1")
	f.Add("sockguard.example.com", "  10.0.0.5 ", "")
	f.Add("-bad.example", "a..b", "x_y")
	f.Add(strings.Repeat("a", 64), strings.Repeat("a.", 130), "café.example")
	f.Add("a.b-c.d", "A.B", "[::1]")
	f.Add("localhost", "localhost", "127.0.0.1")
	f.Add("sockguard", "10.0.0.5", "2001:db8::1")

	f.Fuzz(func(t *testing.T, a, b, c string) {
		in := []string{a, b, c}
		all, dns, ips, err := normalizeServerNames(in)

		wantOK := true
		var wantAll, wantDNS, wantIPs []string
		for _, raw := range in {
			name := strings.TrimSpace(raw)
			if name == "" || !oracleServerNameOK(name) {
				wantOK = false
				break
			}
			if slices.Contains(wantAll, name) {
				continue
			}
			wantAll = append(wantAll, name)
			if ip := net.ParseIP(name); ip != nil {
				wantIPs = append(wantIPs, ip.String())
			} else {
				wantDNS = append(wantDNS, name)
			}
		}

		if !wantOK {
			if err == nil {
				t.Fatalf("normalizeServerNames(%q) accepted an invalid name set: all=%q", in, all)
			}
			if all != nil || dns != nil || ips != nil {
				t.Fatalf("normalizeServerNames(%q) returned values alongside error %v", in, err)
			}
			return
		}
		if err != nil {
			t.Fatalf("normalizeServerNames(%q) rejected a valid name set: %v", in, err)
		}
		if !slices.Equal(all, wantAll) {
			t.Fatalf("normalizeServerNames(%q) all = %q, want %q", in, all, wantAll)
		}
		if !slices.Equal(dns, wantDNS) {
			t.Fatalf("normalizeServerNames(%q) dns = %q, want %q", in, dns, wantDNS)
		}
		gotIPs := make([]string, 0, len(ips))
		for _, ip := range ips {
			gotIPs = append(gotIPs, ip.String())
		}
		if !slices.Equal(gotIPs, wantIPs) {
			t.Fatalf("normalizeServerNames(%q) ips = %q, want %q", in, gotIPs, wantIPs)
		}
	})
}

// FuzzNormalizeClients checks --client handling against a literal name pattern
// and the file layout rejectFileNameCollisions guards. The call must succeed
// exactly when every name matches and no two names write the same file (client
// X's key file is client "X-key"'s certificate file). On success the result is
// the distinct names, sorted.
func FuzzNormalizeClients(f *testing.F) {
	f.Add("ci", "deploy", "monitor")
	f.Add("a", "a", "a")
	f.Add("A", "-x", "x-")
	f.Add("x", "x-key", "x-key-key")
	f.Add("", strings.Repeat("a", 64), "a.b")
	f.Add("ci", "ci-2", "traefik.prod")

	f.Fuzz(func(t *testing.T, a, b, c string) {
		in := []string{a, b, c}
		out, err := normalizeClients(in)

		wantOK := true
		var want []string
		for _, name := range in {
			if !oracleClient.MatchString(name) {
				wantOK = false
				break
			}
			if !slices.Contains(want, name) {
				want = append(want, name)
			}
		}
		if wantOK {
			slices.Sort(want)
			owner := map[string]string{}
			for _, name := range want {
				for _, file := range []string{"client-" + name + ".pem", "client-" + name + "-key.pem"} {
					if _, taken := owner[file]; taken {
						wantOK = false
					}
					owner[file] = name
				}
			}
		}

		if !wantOK {
			if err == nil {
				t.Fatalf("normalizeClients(%q) = %q, want an error", in, out)
			}
			return
		}
		if err != nil {
			t.Fatalf("normalizeClients(%q) rejected a valid client set: %v", in, err)
		}
		if !slices.Equal(out, want) {
			t.Fatalf("normalizeClients(%q) = %q, want %q", in, out, want)
		}
	})
}
