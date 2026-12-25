package filter

import (
	"context"
	"strconv"
	"testing"
)

// The ID limit bounds memory a client can pin by updating many containers at
// once: exactly maxContainerUpdateLockIDs fit, and a released ID frees a slot.
func TestContainerUpdateLockSetBoundsDistinctIDs(t *testing.T) {
	var locks containerUpdateLockSet
	releases := make([]func(), 0, maxContainerUpdateLockIDs)
	for i := range maxContainerUpdateLockIDs {
		release, ok := locks.acquire(context.Background(), strconv.Itoa(i))
		if !ok {
			t.Fatalf("acquire %d refused, want %d IDs to fit", i, maxContainerUpdateLockIDs)
		}
		releases = append(releases, release)
	}

	if _, ok := locks.acquire(context.Background(), "one-more"); ok {
		t.Fatalf("acquired more than %d distinct IDs", maxContainerUpdateLockIDs)
	}

	releases[0]()
	release, ok := locks.acquire(context.Background(), "one-more")
	if !ok {
		t.Fatal("acquire refused after an ID was released")
	}
	release()
	for _, release := range releases[1:] {
		release()
	}
	if len(locks.entries) != 0 {
		t.Errorf("%d IDs left after every release, want 0", len(locks.entries))
	}
}
