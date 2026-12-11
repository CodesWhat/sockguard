package tlsbootstrap

import (
	"net"
	"strings"
	"testing"
)

// FuzzNormalizeServerNames feeds arbitrary --server-name values. Accepted
// names must each be an IP or a hostname that is safe to put in a certificate
// SAN (ASCII letters, digits, '-' and '.', bounded label and total length),
// the DNS and IP partitions must account for every accepted name exactly once,
// and the result must be stable when fed back in.
func FuzzNormalizeServerNames(f *testing.F) {
	f.Add("localhost", "127.0.0.1", "::1")
	f.Add("sockguard.example.com", "  10.0.0.5 ", "")
	f.Add("-bad.example", "a..b", "x_y")
	f.Add(strings.Repeat("a", 64), strings.Repeat("a.", 130), "café.example")
	f.Add("a.b-c.d", "A.B", "[::1]")

	f.Fuzz(func(t *testing.T, a, b, c string) {
		in := []string{a, b, c}
		all, dns, ips, err := normalizeServerNames(in)
		if err != nil {
			if all != nil || dns != nil || ips != nil {
				t.Fatalf("normalizeServerNames(%q) returned values alongside error %v", in, err)
			}
			return
		}
		if len(dns)+len(ips) != len(all) {
			t.Fatalf("normalizeServerNames(%q): %d dns + %d ip != %d names", in, len(dns), len(ips), len(all))
		}
		seen := map[string]bool{}
		for _, name := range all {
			if seen[name] {
				t.Fatalf("normalizeServerNames(%q) repeated %q", in, name)
			}
			seen[name] = true
			if name != strings.TrimSpace(name) || name == "" {
				t.Fatalf("normalizeServerNames(%q) kept untrimmed or empty name %q", in, name)
			}
			if net.ParseIP(name) != nil {
				continue
			}
			if len(name) > 253 {
				t.Fatalf("accepted hostname %q is longer than 253 bytes", name)
			}
			for _, label := range strings.Split(name, ".") {
				if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
					t.Fatalf("accepted hostname %q has invalid label %q", name, label)
				}
			}
			for i := 0; i < len(name); i++ {
				ch := name[i]
				if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') && ch != '-' && ch != '.' {
					t.Fatalf("accepted hostname %q contains byte %q", name, ch)
				}
			}
		}
		again, dns2, ips2, err := normalizeServerNames(all)
		if err != nil || strings.Join(again, "|") != strings.Join(all, "|") ||
			len(dns2) != len(dns) || len(ips2) != len(ips) {
			t.Fatalf("normalizeServerNames is not stable: %q -> %q -> (%q, %v)", in, all, again, err)
		}
	})
}

// FuzzNormalizeClients checks --client handling. The invariant that matters is
// the one rejectFileNameCollisions exists for: no two accepted clients may
// resolve to the same file, because the second would overwrite the first's
// private key.
func FuzzNormalizeClients(f *testing.F) {
	f.Add("ci", "deploy", "ci-key")
	f.Add("a", "a", "a")
	f.Add("A", "-x", "x-")
	f.Add("x", "x-key", "x-key-key")
	f.Add("", strings.Repeat("a", 64), "a.b")

	f.Fuzz(func(t *testing.T, a, b, c string) {
		in := []string{a, b, c}
		out, err := normalizeClients(in)
		if err != nil {
			return
		}
		owner := map[string]string{}
		for i, name := range out {
			if !clientNamePattern.MatchString(name) {
				t.Fatalf("normalizeClients(%q) accepted invalid name %q", in, name)
			}
			if i > 0 && out[i-1] >= name {
				t.Fatalf("normalizeClients(%q) = %q, want sorted and unique", in, out)
			}
			for _, file := range []string{ClientCertFileName(name), ClientKeyFileName(name)} {
				if other, dup := owner[file]; dup {
					t.Fatalf("normalizeClients(%q) accepted %q and %q, both write %s", in, other, name, file)
				}
				owner[file] = name
			}
		}
		for _, raw := range in {
			if !clientNamePattern.MatchString(raw) {
				continue
			}
			found := false
			for _, name := range out {
				found = found || name == raw
			}
			if !found {
				t.Fatalf("normalizeClients(%q) = %q dropped valid name %q", in, out, raw)
			}
		}
	})
}
