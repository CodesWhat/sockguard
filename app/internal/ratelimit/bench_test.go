package ratelimit

// bench_test.go — benchmarks and concurrency stress tests for the ratelimit
// package. Tests here cover:
//   - BenchmarkLimiterAllowNParallel: many-client parallel throughput (lock
//     contention / sync.Map cost under realistic workload)
//   - BenchmarkLimiterAllowNHot: warm-bucket admissions and refusals
//   - TestLimiterStop_MidFlightRace: Limiter.Stop() called while concurrent
//     AllowN calls are in-flight — asserts no panic and no goroutine leak.

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// BenchmarkLimiterAllowNParallel
//
// Spread across 1000 unique client IDs to stress the bucket-lookup path under
// realistic multi-client concurrency. After the first pass every bucket is
// warm, so the benchmark exercises the sync.Map Load hot path.
// ---------------------------------------------------------------------------

const parallelClientCount = 1000

func BenchmarkLimiterAllowNParallel(b *testing.B) {
	// 65535 is the packed-design ceiling (MaxPackedBurst): values above it
	// truncate in the 16.16 fixed-point encoding and corrupt token counts, so
	// "effectively unlimited" sentinels like 1e9 are no longer valid here.
	l := newLimiterWithClock(65535, 65535, time.Now)
	defer l.Stop()

	// Pre-generate the client IDs so the measured loop indexes a slice instead
	// of allocating a string via Sprintf each iteration — otherwise the per-call
	// Sprintf alloc would mask AllowN's own allocation profile.
	ids := make([]string, parallelClientCount)
	for i := range ids {
		ids[i] = fmt.Sprintf("client-%d", i)
	}

	// Pre-warm all buckets so we're not measuring cold-path allocation.
	for i := 0; i < parallelClientCount; i++ {
		l.AllowN(ids[i], 1) //nolint:errcheck
	}

	var idx atomic.Int64
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			// Round-robin across the client pool to exercise many distinct
			// sync.Map entries per goroutine.
			i := int(idx.Add(1)) % parallelClientCount
			l.AllowN(ids[i], 1) //nolint:errcheck
		}
	})
}

func BenchmarkLimiterAllowNParallelOneProfile(b *testing.B) {
	l := newLimiterWithClock(100, 100, time.Now)
	b.Cleanup(l.Stop)
	const profile = "ci"
	l.AllowN(profile, 1) //nolint:errcheck // Warm up the bucket.

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			l.AllowN(profile, 1) //nolint:errcheck // Charge and denial add no allocations.
		}
	})
}

// ---------------------------------------------------------------------------
// BenchmarkLimiterAllowNHot
//
// Measure admissions and refusals for one client with a warm bucket.
// ---------------------------------------------------------------------------

func BenchmarkLimiterAllowNHot(b *testing.B) {
	const client = "hot-client"
	b.Run("admitted", func(b *testing.B) {
		const batchSize = 32 * 1024
		const fullBucket = uint32(MaxPackedBurst) << packedFracBits
		l := newLimiterWithClock(MaxPackedBurst, MaxPackedBurst, time.Now)
		defer l.Stop()
		if ok, _ := l.AllowN(client, 1); !ok {
			b.Fatal("warm-up request denied")
		}
		value, _ := l.buckets.Load(client)
		bkt := value.(*bucket)

		b.ReportAllocs()
		batchRemaining := batchSize
		for b.Loop() {
			if batchRemaining == 0 {
				b.StopTimer()
				// Refill the existing bucket without measuring setup work.
				bkt.state.Store(packState(fullBucket, unpackMS(bkt.state.Load())))
				batchRemaining = batchSize
				b.StartTimer()
			}
			if ok, _ := l.AllowN(client, 1); !ok {
				b.Fatal("warm bucket denied a request before its batch ended")
			}
			batchRemaining--
		}
	})

	b.Run("saturated", func(b *testing.B) {
		// Keep the real clock in the measured path, with a refill rate of
		// one token per 18 hours so the bucket stays empty.
		l := newLimiterWithClock(1/float64(packedFracScale), MaxPackedBurst, time.Now)
		defer l.Stop()
		if ok, _ := l.AllowN(client, MaxPackedBurst); !ok {
			b.Fatal("could not drain the new bucket")
		}

		b.ReportAllocs()
		for b.Loop() {
			if ok, _ := l.AllowN(client, 1); ok {
				b.Fatal("saturated bucket admitted a request")
			}
		}
	})
}

// ---------------------------------------------------------------------------
// TestLimiterStop_MidFlightRace
//
// Verifies that Limiter.Stop() can be called safely while AllowN calls are
// running concurrently:
//   - No panic (closed stopCh must not race with eviction goroutine reads)
//   - No goroutine leak: Stop joins the limiter's own eviction goroutine, so
//     it must return within a bounded window
// ---------------------------------------------------------------------------

func TestLimiterStop_MidFlightRace(t *testing.T) {
	t.Parallel()
	const (
		workerCount  = 50
		clientCount  = 200
		stopAfterMs  = 10
		drainTimeout = 3 * time.Second
	)

	l := newLimiterWithClock(65535, 65535, time.Now)

	// Spawn workers that hammer AllowN with rotating client IDs.
	var (
		wg      sync.WaitGroup
		stopped atomic.Bool
	)
	wg.Add(workerCount)
	for w := 0; w < workerCount; w++ {
		go func(workerID int) {
			defer wg.Done()
			i := 0
			for !stopped.Load() {
				clientID := fmt.Sprintf("client-%d", (workerID*workerCount+i)%clientCount)
				l.AllowN(clientID, 1) //nolint:errcheck
				i++
			}
		}(w)
	}

	defer func() {
		stopped.Store(true)
		wg.Wait()
	}()

	// Let workers run briefly, then stop the limiter mid-flight.
	time.Sleep(stopAfterMs * time.Millisecond)
	// Stop joins the eviction goroutine via its WaitGroup, so returning
	// within the bound is the per-limiter proof that the goroutine exited.
	// No process-wide goroutine count is involved, so parallel tests can't
	// perturb it.
	stopReturned := make(chan struct{})
	go func() {
		defer close(stopReturned)
		l.Stop() // must not panic even with concurrent AllowN calls
	}()
	select {
	case <-stopReturned:
	case <-time.After(drainTimeout):
		t.Fatal("Limiter.Stop did not return within the drain timeout; eviction goroutine did not exit")
	}
	stopped.Store(true)
	wg.Wait()

	// Stop must be idempotent and still return promptly.
	secondStop := make(chan struct{})
	go func() {
		defer close(secondStop)
		l.Stop()
	}()
	select {
	case <-secondStop:
	case <-time.After(drainTimeout):
		t.Fatal("second Limiter.Stop did not return within the drain timeout")
	}
}

// ---------------------------------------------------------------------------
// Packed-path micro-benchmarks
//
// These benchmarks target the packed atomic.Uint64 token bucket path.
// Run with -benchmem to verify allocs/op = 0.
//
//	go test -bench=BenchmarkBucket_AllowNPacked -benchmem ./internal/ratelimit/
//
// ---------------------------------------------------------------------------

// BenchmarkBucket_AllowNPacked hammers the packed bucket with a real clock.
// At ~tens of ns per call the initial 65535 tokens drain within the first
// ~65k iterations and refills add only ~65 tokens per elapsed millisecond, so
// the overwhelming majority of iterations (>99%) measure the DENY branch;
// elapsedMS > 0 is observed on well under 1% of calls. That is acceptable for
// this benchmark's purpose — proving both branches of the packed design are
// allocation-free — but the ns/op figure is dominated by denials, not admits.
func BenchmarkBucket_AllowNPacked(b *testing.B) {
	bkt := newBucket(65535, 65535, time.Now)
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		bkt.AllowN(1) //nolint:errcheck
	}
}

// BenchmarkBucket_AllowNPackedParallel exercises the CAS retry loop under
// concurrent access. As with the serial variant, the bucket spends most of
// the run drained, so this predominantly measures contended CAS on the deny
// branch. Verify allocs/op = 0 with -benchmem.
func BenchmarkBucket_AllowNPackedParallel(b *testing.B) {
	bkt := newBucket(65535, 65535, time.Now)
	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			bkt.AllowN(1) //nolint:errcheck
		}
	})
}

var isPingSink bool

func BenchmarkIsPingPath(b *testing.B) {
	for _, p := range []string{"/_ping", "/libpod/_ping", "/containers/json", "/containers/abc123/start"} {
		b.Run(p, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				isPingSink = isPingPath(p)
			}
		})
	}
}
