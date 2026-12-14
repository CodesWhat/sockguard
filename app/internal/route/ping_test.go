package route

import "testing"

// TestIsPingMatchesLiteralPaths holds IsPing to the two literal paths it
// replaced, over every sample path (all prefixes, trailing slashes and
// identifier shapes) and a few paths that only look like a ping.
func TestIsPingMatchesLiteralPaths(t *testing.T) {
	literal := func(p string) bool { return p == "/_ping" || p == "/libpod/_ping" }
	paths := []string{"", "/", "/_ping", "/libpod/_ping", "/_ping/", "/libpod/_ping/", "/_ping/x", "/libpodx/_ping", "/v1.45/_ping", "/containers/_ping"}
	for _, s := range Samples() {
		paths = append(paths, s.Path)
	}
	for _, p := range paths {
		if got, want := IsPing(p), literal(p); got != want {
			t.Errorf("IsPing(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestIsPingDoesNotAllocate(t *testing.T) {
	for _, p := range []string{"/_ping", "/libpod/_ping", "/containers/json"} {
		if n := testing.AllocsPerRun(100, func() { _ = IsPing(p) }); n != 0 {
			t.Errorf("IsPing(%q) allocs = %v, want 0", p, n)
		}
	}
}
