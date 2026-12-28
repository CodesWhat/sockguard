package ratelimit

import (
	"math"
	"testing"
	"time"
)

// The slowest rate with the largest cost waits about 4.29e9 seconds, which wraps
// negative in a 32-bit int.
func TestBucket_AllowN_RetryAfterFitsInt32(t *testing.T) {
	t.Parallel()
	frozen := time.Unix(1_700_000_000, 0)
	b := newBucket(0.00001, MaxPackedBurst, func() time.Time { return frozen })
	if ok, _ := b.AllowN(MaxPackedBurst); !ok {
		t.Fatal("AllowN() on a full bucket = false, want true")
	}
	ok, retryAfter := b.AllowN(MaxPackedBurst)
	if ok || retryAfter != math.MaxInt32 {
		t.Fatalf("AllowN() on an empty bucket = (%v, %d), want (false, %d)", ok, retryAfter, math.MaxInt32)
	}
}
