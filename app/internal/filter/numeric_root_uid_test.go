package filter

import "testing"

// A UID past 2^31-1 overflows a 32-bit int. It has to be refused on every build,
// never read as an ordinary non-root name: a 32-bit Sockguard can sit in front
// of a 64-bit daemon.
func TestNumericUIDOutsideInt32IsRefused(t *testing.T) {
	t.Parallel()
	for _, user := range []string{
		"2147483648", "4294967296", "4294967296:1000", "+4294967296", "-4294967296",
		"9223372036854775808", "99999999999999999999",
	} {
		if isNonRootUser(user) {
			t.Errorf("isNonRootUser(%q) = true, want false", user)
		}
		if !isRootUser(user) {
			t.Errorf("isRootUser(%q) = false, want true", user)
		}
	}
	for _, user := range []string{"1000", "2147483647", "-2147483648", "svc-4294967296"} {
		if !isNonRootUser(user) {
			t.Errorf("isNonRootUser(%q) = false, want true", user)
		}
		if isRootUser(user) {
			t.Errorf("isRootUser(%q) = true, want false", user)
		}
	}
}
