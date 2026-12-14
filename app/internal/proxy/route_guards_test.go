package proxy

import (
	"slices"
	"testing"
)

// TestUnprefixedLibpodRoots pins the first segments the second lookup runs
// for. They come from the table's OverrideUnprefixedLibpod rows, so a row added
// under a new root fails here until the list below is reviewed.
func TestUnprefixedLibpodRoots(t *testing.T) {
	want := []string{"/images", "/play", "/pods", "/system"}
	got := slices.Clone(unprefixedLibpodRoots)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("unprefixedLibpodRoots = %v, want %v", got, want)
	}
	for path, want := range map[string]bool{
		"/images/pull": true, "/play/kube": true, "/pods/prune": true, "/system/prune": true,
		"/images": false, "/imagesx/pull": false, "/containers/json": false, "": false, "images/pull": false, "/": false,
	} {
		if got := unprefixedLibpodCandidate(path); got != want {
			t.Errorf("unprefixedLibpodCandidate(%q) = %v, want %v", path, got, want)
		}
	}
}
