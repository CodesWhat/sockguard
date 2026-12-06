package ratelimit

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// pausingClock is a fixedClock whose next Now call after arm blocks until
// release is closed, and says so on entered. The bucket reads its clock right
// after the limiter has looked it up and before it records its access, so
// pausing there holds an admission in the window an eviction must not cut
// through.
type pausingClock struct {
	*fixedClock
	armed    atomic.Bool
	entered  chan struct{}
	released chan struct{}
}

func newPausingClock(t time.Time) *pausingClock {
	return &pausingClock{
		fixedClock: newFixedClock(t),
		entered:    make(chan struct{}),
		released:   make(chan struct{}),
	}
}

func (c *pausingClock) arm() { c.armed.Store(true) }

func (c *pausingClock) Now() time.Time {
	now := c.fixedClock.Now()
	if c.armed.CompareAndSwap(true, false) {
		close(c.entered)
		<-c.released
	}
	return now
}

// An eviction that starts while a warm admission is between its bucket lookup
// and its charge must wait for the charge. Without that, eviction retires the
// idle full bucket, the admission drains the retired one, and the client's next
// request lands on a fresh full bucket: one extra token for nothing.
func TestLimiterEvictionDoesNotRetireABucketMidAdmission(t *testing.T) {
	t.Parallel()
	start := time.Unix(1_000_000, 0)
	clk := newPausingClock(start)
	l := newLimiterWithClock(1, 1, clk.Now)
	defer l.Stop()

	// An idle burst-one bucket that has never been charged.
	l.buckets.Store("client", newBucket(1, 1, clk.Now))
	clk.Advance(time.Hour)

	var wg sync.WaitGroup
	var admitted atomic.Bool
	clk.arm()
	wg.Add(1)
	go func() {
		defer wg.Done()
		ok, _ := l.AllowN("client", 1)
		admitted.Store(ok)
	}()
	<-clk.entered // the admission holds the bucket, before it records its access

	evictDone := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(evictDone)
		l.evict(limiterEvictTTL)
	}()

	// Wait until eviction has either finished or is queued on the write lock. A
	// pending writer makes a new read lock fail, and nothing else can, because
	// the paused admission is the only reader.
	deadline := time.Now().Add(10 * time.Second)
	for settled := false; !settled; {
		select {
		case <-evictDone:
			settled = true
		default:
			if l.evictionMu.TryRLock() {
				l.evictionMu.RUnlock()
			} else {
				settled = true
			}
		}
		if !settled {
			if time.Now().After(deadline) {
				t.Fatal("eviction neither finished nor queued behind the admission")
			}
			runtime.Gosched()
		}
	}

	close(clk.released)
	wg.Wait()

	if !admitted.Load() {
		t.Fatal("the idle full bucket should have admitted the paused request")
	}
	if ok, _ := l.AllowN("client", 1); ok {
		t.Fatal("a second request at the same instant was admitted: eviction retired the bucket mid-admission and the client got a fresh burst")
	}
}
