package tlsbootstrap

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidHostnameLengthBoundaries(t *testing.T) {
	l63 := strings.Repeat("a", 63)
	cases := []struct {
		name string
		in   string
		want bool
	}{
		{"empty", "", false},
		{"one char", "a", true},
		{"label 63", l63, true},
		{"label 64", l63 + "a", false},
		{"total 253", l63 + "." + l63 + "." + l63 + "." + strings.Repeat("a", 61), true},
		{"total 254", l63 + "." + l63 + "." + l63 + "." + strings.Repeat("a", 62), false},
		{"total 252", l63 + "." + l63 + "." + l63 + "." + strings.Repeat("a", 60), true},
		// The character check is ASCII only, so no multibyte label can pass;
		// the length boundary is pinned by the ASCII 63 and 64 cases above.
		{"multibyte label is refused by the character check", strings.Repeat("é", 4), false},
	}
	for _, tc := range cases {
		if got := validHostname(tc.in); got != tc.want {
			t.Errorf("%s: validHostname(len %d) = %v, want %v", tc.name, len(tc.in), got, tc.want)
		}
	}
}

func TestValidHostnameCharacterClassBoundaries(t *testing.T) {
	for r := rune(0); r < 256; r++ {
		allowed := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-'
		if r == '.' {
			continue
		}
		in := "a" + string(r) + "a"
		if got := validHostname(in); got != allowed {
			t.Errorf("validHostname(%q) = %v, want %v", in, got, allowed)
		}
	}
	for _, c := range []string{"a", "z", "A", "Z", "0", "9"} {
		if !validHostname(c) {
			t.Errorf("validHostname(%q) = false, want true", c)
		}
	}
	// A hyphen is a legal character but never legal at either end of a label.
	for _, c := range []string{"-", "-a", "a-", "a.-b", "a-.b"} {
		if validHostname(c) {
			t.Errorf("validHostname(%q) = true, want false", c)
		}
	}
	for _, c := range []string{"`", "{", "@", "[", "/", ":", "_"} {
		if validHostname(c) {
			t.Errorf("validHostname(%q) = true, want false", c)
		}
	}
}

func TestBootstrapExistingCARenewWindowBoundary(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pki")
	if _, err := Bootstrap(opts(dir, "a")); err != nil {
		t.Fatal(err)
	}
	notAfter := loadCert(t, filepath.Join(dir, CAFileName)).NotAfter
	if renewWindow != 30*24*time.Hour {
		t.Fatalf("renewWindow = %v, want 30 days", renewWindow)
	}
	threshold := notAfter.Add(-30 * 24 * time.Hour)

	real := now
	defer func() { now = real }()

	cases := []struct {
		name      string
		at        time.Time
		wantError bool
	}{
		{"one second before threshold", threshold.Add(-time.Second), false},
		{"exactly at threshold", threshold, true},
		{"one second after threshold", threshold.Add(time.Second), true},
		{"inside the old plus-window", notAfter.Add(-15 * 24 * time.Hour), true},
	}
	for _, tc := range cases {
		at := tc.at
		now = func() time.Time { return at }
		_, _, _, err := loadOrCreateCA(dir)
		got := err != nil && strings.Contains(err.Error(), "existing CA expires")
		if got != tc.wantError {
			t.Errorf("%s: err = %v, want CA-expiry error = %v", tc.name, err, tc.wantError)
		}
		if err != nil && !tc.wantError {
			t.Errorf("%s: unexpected error %v", tc.name, err)
		}
		if tc.wantError && err != nil {
			if want := "existing CA expires " + notAfter.Format(time.DateOnly) + ";"; !strings.Contains(err.Error(), want) {
				t.Errorf("%s: err = %v, want it to contain %q", tc.name, err, want)
			}
		}
	}
}
