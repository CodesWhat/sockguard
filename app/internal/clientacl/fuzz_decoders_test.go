package clientacl

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// FuzzParseLabelGrant covers the single definition of a well-formed
// `com.sockguard.allow.<method>` grant. The label comes from a container the
// client controls. An accepted grant names a known method, lists at least one
// pattern, and every pattern is rooted and trimmed; a refusal returns neither
// a method nor patterns.
func FuzzParseLabelGrant(f *testing.F) {
	f.Add("get", "/containers/**")
	f.Add("POST", "/containers/*/start, /containers/*/stop")
	f.Add("get", "**")
	f.Add("get", "containers/json")
	f.Add("get", "/ok, bad")
	f.Add("delete", "")
	f.Add("delete", " , ,")
	f.Add("bogus", "/x")
	f.Add("", "/x")
	f.Add("Patch", "/a/[b")
	f.Add("get\n", "/x")

	f.Fuzz(func(t *testing.T, suffix, value string) {
		if len(suffix)+len(value) > 1<<16 {
			t.Skip()
		}
		key := DefaultLabelPrefix + suffix
		method, patterns, err := parseLabelGrant(key, value, DefaultLabelPrefix)
		method2, patterns2, err2 := parseLabelGrant(key, value, DefaultLabelPrefix)
		if method != method2 || !slices.Equal(patterns, patterns2) || (err == nil) != (err2 == nil) {
			t.Fatalf("parseLabelGrant is not deterministic for %q=%q", key, value)
		}
		if err != nil {
			if method != "" || patterns != nil {
				t.Fatalf("partial result (%q, %v) alongside error %v", method, patterns, err)
			}
			if err.Error() == "" {
				t.Fatalf("empty rejection reason for %q=%q", key, value)
			}
			return
		}
		if method != strings.ToUpper(suffix) {
			t.Fatalf("method %q does not come from suffix %q", method, suffix)
		}
		if !slices.Equal(patterns, splitLabelPatterns(value)) || len(patterns) == 0 {
			t.Fatalf("patterns %v differ from the split of %q", patterns, value)
		}
		for _, p := range patterns {
			if !strings.HasPrefix(p, "/") || p != strings.TrimSpace(p) || strings.Contains(p, ",") {
				t.Fatalf("accepted pattern %q is not rooted, trimmed and comma-free", p)
			}
		}
	})
}

// FuzzRemoteIP covers the peer-address reader behind the allowed-CIDR check.
// An accepted address is unmapped, and the host:port form agrees with the bare
// host, so a port can never change which prefix a client falls in.
func FuzzRemoteIP(f *testing.F) {
	f.Add("10.0.0.1:2375")
	f.Add("10.0.0.1")
	f.Add("[::1]:2375")
	f.Add("::1")
	f.Add("[::1]")
	f.Add("::ffff:10.0.0.1")
	f.Add("[::ffff:10.0.0.1]:80")
	f.Add("fe80::1%eth0")
	f.Add("[fe80::1%eth0]:80")
	f.Add("@")
	f.Add("")
	f.Add("1.2.3.4:")
	f.Add("[[::1]]")

	f.Fuzz(func(t *testing.T, remote string) {
		addr, ok := remoteIP(remote)
		addr2, ok2 := remoteIP(remote)
		if addr != addr2 || ok != ok2 {
			t.Fatalf("remoteIP is not deterministic for %q", remote)
		}
		if !ok {
			if addr.IsValid() {
				t.Fatalf("valid address %v returned with ok=false for %q", addr, remote)
			}
			return
		}
		if !addr.IsValid() || addr.Is4In6() {
			t.Fatalf("accepted address %v for %q is invalid or still 4in6", addr, remote)
		}
		// A zone can hold brackets and colons, which no net.Conn address
		// produces, so the host:port comparison covers zone-free addresses.
		if addr.Zone() != "" {
			return
		}
		withPort, okPort := remoteIP(netipJoin(addr, "2375"))
		if !okPort || withPort != addr {
			t.Fatalf("host:port form of %v gave %v, %v", addr, withPort, okPort)
		}
	})
}

func netipJoin(addr netip.Addr, port string) string {
	if addr.Is6() {
		return "[" + addr.String() + "]:" + port
	}
	return addr.String() + ":" + port
}

// FuzzIPMatches covers the daemon-supplied container address comparison. A
// match requires the text to parse as an address equal to the wanted one once
// 4in6 mapping is dropped, and nothing else.
func FuzzIPMatches(f *testing.F) {
	f.Add("172.18.0.2", "172.18.0.2")
	f.Add("::ffff:172.18.0.2", "172.18.0.2")
	f.Add("172.18.0.2", "::ffff:172.18.0.2")
	f.Add("fe80::1%eth0", "fe80::1")
	f.Add("fe80::1", "fe80::1%eth0")
	f.Add("", "172.18.0.2")
	f.Add("172.18.0.2/16", "172.18.0.2")
	f.Add(" 172.18.0.2", "172.18.0.2")
	f.Add("::1", "::1")

	f.Fuzz(func(t *testing.T, raw, wantRaw string) {
		want, err := netip.ParseAddr(wantRaw)
		if err != nil {
			t.Skip()
		}
		want = want.Unmap()
		got := ipMatches(raw, want)
		if got != ipMatches(raw, want) {
			t.Fatalf("ipMatches is not deterministic for %q", raw)
		}
		parsed, perr := netip.ParseAddr(raw)
		if wantMatch := perr == nil && parsed.Unmap() == want; got != wantMatch {
			t.Fatalf("ipMatches(%q, %v) = %v, want %v", raw, want, got, wantMatch)
		}
		if raw == "" && got {
			t.Fatalf("empty address matched %v", want)
		}
	})
}
