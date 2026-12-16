package proxy

// Survivors from the 2026-12-15 gremlins run (49697352122) in this package,
// re-applied by hand with go test -overlay. The v4 manifest push cutoff and the
// copy buffer pool Put guard were real gaps (tested below). The rest cannot
// change behavior:
//
// hijack.go record (next <= current): on equal values CompareAndSwap stores the
// value already there.
//
// timeout.go graceBoundDeadline (d > configured): on equal values both
// branches return the same duration.
//
// timeout.go stopGraceFromQuery (n > int64(maxStopGrace/time.Second)): at the
// cap the clamp and the plain conversion both give maxStopGrace.
//
// timeout.go stopGraceFromQuery (d > best): on equal durations the update
// rewrites the same best value.

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// legacyManifestAPIVersion is true for API majors 0 through 3 only. v4 is the
// first version where /manifests/{name}/push is a manifest create.
func TestMutationCRPLegacyManifestAPIVersionBoundary(t *testing.T) {
	for _, tt := range []struct {
		path string
		want bool
	}{
		{"/libpod/manifests/x/push", true},
		{"/v3.9.9/libpod/manifests/x/push", true},
		{"/v4.0.0/libpod/manifests/x/push", false},
		{"/v4.9.3/libpod/manifests/x/push", false},
		{"/v5.8.1-dev/libpod/manifests/x/push", false},
	} {
		r := httptest.NewRequest(http.MethodPost, tt.path, nil)
		if got := legacyManifestAPIVersion(r); got != tt.want {
			t.Errorf("legacyManifestAPIVersion(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

// Put must drop a buffer smaller than copyBufferSize instead of slicing it
// past its capacity, and must keep one of exactly copyBufferSize.
func TestMutationCRPCopyBufferPoolPut(t *testing.T) {
	var pool copyBufferPool
	t.Run("short buffer is dropped without panic", func(t *testing.T) {
		pool.Put(make([]byte, copyBufferSize-1))
		pool.Put(make([]byte, 10))
	})
	t.Run("full-size buffer is kept", func(t *testing.T) {
		// sync.Pool may drop an item (always so under -race 1 in 4), so
		// allow many tries; a Put that never stores can never hit.
		for range 500 {
			buf := pool.Get()
			pool.Put(buf)
			if again := pool.Get(); &again[0] == &buf[0] {
				return
			}
		}
		t.Fatal("a buffer of exactly copyBufferSize was never reused after Put")
	})
}
