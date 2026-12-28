package cmd

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
)

// fakeCgroupProber answers from a script: outcomes[i] for the i-th call, the
// last entry repeating. onCall, when set, runs before the answer returns.
type fakeCgroupProber struct {
	outcomes []cgroupProbeOutcome
	calls    atomic.Int64
	onCall   func(n int64)
}

func (f *fakeCgroupProber) probe(_ context.Context, _ http.RoundTripper, _ upstream.Endpoint, _ *string) cgroupProbeOutcome {
	n := f.calls.Add(1)
	if f.onCall != nil {
		f.onCall(n)
	}
	i := int(n) - 1
	if i >= len(f.outcomes) {
		i = len(f.outcomes) - 1
	}
	return f.outcomes[i]
}

func newFakeProbeTracker(t *testing.T, f *fakeCgroupProber) *cgroupV1Tracker {
	t.Helper()
	d := newSwitchableCgroupDaemon(t, cgroupInfoV1)
	tracker := newTestCgroupTracker(t, d)
	tracker.probe = f.probe
	tracker.retryBase = 5 * time.Millisecond
	tracker.retryMax = 20 * time.Millisecond
	tracker.seed(true, false)
	return tracker
}

// newSyntheticProbeTracker builds a tracker that needs no listening socket, so
// it can live inside a synctest bubble: the resolver points at a socket that
// is never dialed and every probe answers from the fake. Tests set the retry
// bounds themselves and drive time with time.Sleep inside the bubble.
func newSyntheticProbeTracker(f *fakeCgroupProber, base, max time.Duration) *cgroupV1Tracker {
	logger, _ := flavorTestLogger()
	tracker := newCgroupV1Tracker(newServeDeps(), unprobedSingleSocketResolver(), logger)
	tracker.probe = f.probe
	tracker.retryBase = base
	tracker.retryMax = max
	tracker.seed(true, false)
	return tracker
}

// runSyntheticTracker starts tracker.run in the bubble and returns a stop that
// cancels it and waits for run to return, so the bubble can end.
func runSyntheticTracker(tracker *cgroupV1Tracker, interval time.Duration) (stop func(), done <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		tracker.run(ctx, interval)
	}()
	return func() {
		cancel()
		<-exited
	}, exited
}

// wantProbeCalls fails the test unless the fake has been called exactly n
// times once every goroutine in the bubble has settled.
func wantProbeCalls(t *testing.T, f *fakeCgroupProber, n int64, when string) {
	t.Helper()
	synctest.Wait()
	if got := f.calls.Load(); got != n {
		t.Fatalf("probe calls %s = %d, want %d", when, got, n)
	}
}

func TestNextCgroupRetryDelay(t *testing.T) {
	t.Parallel()
	now := time.Now()
	tests := []struct {
		name     string
		prev     time.Duration
		nextTick time.Time
		want     time.Duration
		wantOK   bool
	}{
		{"first retry uses base", 0, now.Add(time.Hour), time.Second, true},
		{"doubles", time.Second, now.Add(time.Hour), 2 * time.Second, true},
		{"doubles again", 4 * time.Second, now.Add(time.Hour), 8 * time.Second, true},
		{"caps at max", 20 * time.Second, now.Add(time.Hour), 30 * time.Second, true},
		{"stays at cap", 30 * time.Second, now.Add(time.Hour), 30 * time.Second, true},
		{"stops when retry would land on the tick", 4 * time.Second, now.Add(8 * time.Second), 0, false},
		{"stops when retry would land after the tick", 0, now.Add(500 * time.Millisecond), 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := nextCgroupRetryDelay(tt.prev, time.Second, 30*time.Second, now, tt.nextTick)
			if got != tt.want || ok != tt.wantOK {
				t.Fatalf("nextCgroupRetryDelay = (%v, %v), want (%v, %v)", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestCgroupV1TrackerRefreshRetryVerdict(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		outcome   cgroupProbeOutcome
		wantRetry bool
		wantV1    bool
	}{
		{"probe error asks for retry", cgroupProbeFailed, true, false},
		{"clean not-v1 is final", cgroupProbeNotEligible, false, false},
		{"v1 opens the gate", cgroupProbeEligible, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeCgroupProber{outcomes: []cgroupProbeOutcome{tt.outcome}}
			tracker := newFakeProbeTracker(t, f)
			if got := tracker.refresh(t.Context()); got != tt.wantRetry {
				t.Fatalf("refresh retry = %v, want %v", got, tt.wantRetry)
			}
			if tracker.isV1() != tt.wantV1 {
				t.Fatalf("isV1 = %v, want %v", tracker.isV1(), tt.wantV1)
			}
		})
	}
}

// A transient /info failure opens the gate on the second retry of the backoff
// (5ms, then 10ms), long before the next regular tick, and probing stops there.
func TestCgroupV1TrackerTransientFailureRecoversBeforeTick(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeCgroupProber{outcomes: []cgroupProbeOutcome{cgroupProbeFailed, cgroupProbeFailed, cgroupProbeEligible}}
		tracker := newSyntheticProbeTracker(f, 5*time.Millisecond, 20*time.Millisecond)
		stop, _ := runSyntheticTracker(tracker, time.Hour)
		defer stop()

		tracker.kick()
		wantProbeCalls(t, f, 1, "after the kick")
		time.Sleep(4 * time.Millisecond) // 4ms: first retry (5ms) not due
		wantProbeCalls(t, f, 1, "before the first retry")
		time.Sleep(2 * time.Millisecond) // 6ms: first retry ran, second due at 15ms
		wantProbeCalls(t, f, 2, "after the first retry")
		if tracker.isV1() {
			t.Fatal("gate opened before a probe succeeded")
		}
		time.Sleep(8 * time.Millisecond) // 14ms
		wantProbeCalls(t, f, 2, "before the second retry")
		time.Sleep(2 * time.Millisecond) // 16ms: second retry saw v1
		wantProbeCalls(t, f, 3, "after the second retry")
		if !tracker.isV1() {
			t.Fatal("gate must open once a retry sees v1")
		}

		// Nothing probes again until the hourly tick.
		time.Sleep(59 * time.Minute)
		wantProbeCalls(t, f, 3, "after success, before the tick")
	})
}

// A clean "not v1" answer is not retried, but the regular tick still re-probes.
func TestCgroupV1TrackerNotV1IsNotRetried(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeCgroupProber{outcomes: []cgroupProbeOutcome{cgroupProbeNotEligible}}
		tracker := newSyntheticProbeTracker(f, 5*time.Millisecond, 20*time.Millisecond)
		stop, _ := runSyntheticTracker(tracker, time.Hour)
		defer stop()

		tracker.kick()
		wantProbeCalls(t, f, 1, "after the kick")
		time.Sleep(30 * time.Minute)
		wantProbeCalls(t, f, 1, "well past any retry delay")
		if tracker.isV1() {
			t.Fatal("gate must stay closed on not-v1")
		}
		time.Sleep(31 * time.Minute) // past the hourly tick
		wantProbeCalls(t, f, 2, "after the regular tick")
	})
}

// The backoff doubles from the base to the cap: delays 10ms, 20ms, 40ms, 40ms,
// so probes land at 0, 10, 30, 70 and 110ms.
func TestCgroupV1TrackerRetryBackoffDoublesToCap(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeCgroupProber{outcomes: []cgroupProbeOutcome{cgroupProbeFailed}}
		tracker := newSyntheticProbeTracker(f, 10*time.Millisecond, 40*time.Millisecond)
		stop, _ := runSyntheticTracker(tracker, time.Hour)
		defer stop()

		tracker.kick()
		wantProbeCalls(t, f, 1, "at 0ms")
		var elapsed time.Duration
		for _, step := range []struct {
			at   time.Duration
			want int64
		}{
			{9 * time.Millisecond, 1},
			{11 * time.Millisecond, 2},
			{29 * time.Millisecond, 2},
			{31 * time.Millisecond, 3},
			{69 * time.Millisecond, 3},
			{71 * time.Millisecond, 4},
			{109 * time.Millisecond, 4},
			{111 * time.Millisecond, 5},
		} {
			time.Sleep(step.at - elapsed)
			elapsed = step.at
			wantProbeCalls(t, f, step.want, "at "+step.at.String())
		}
	})
}

// With a persistent failure the gate stays closed and retries stop at the next
// tick instead of running forever. Each tick window holds the tick's own probe
// plus the retries that land strictly before the next tick.
func TestCgroupV1TrackerPersistentFailureStopsRetrying(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeCgroupProber{outcomes: []cgroupProbeOutcome{cgroupProbeFailed}}
		const interval = 100 * time.Millisecond
		tracker := newSyntheticProbeTracker(f, 10*time.Millisecond, 10*time.Millisecond)
		stop, _ := runSyntheticTracker(tracker, interval)
		defer stop()

		tracker.kick()
		wantProbeCalls(t, f, 1, "at 0ms")

		// First window: the kick probe at 0 and retries at 10..90ms, ten in all.
		time.Sleep(95 * time.Millisecond)
		wantProbeCalls(t, f, 10, "at 95ms")
		// The retry that would land on the tick at 100ms is not scheduled.
		time.Sleep(4 * time.Millisecond)
		wantProbeCalls(t, f, 10, "at 99ms, just before the tick")
		// The tick probes once and restarts the backoff.
		time.Sleep(6 * time.Millisecond)
		wantProbeCalls(t, f, 11, "at 105ms, after the tick")
		time.Sleep(10 * time.Millisecond)
		wantProbeCalls(t, f, 12, "at 115ms, first retry of the second window")

		// Second window: tick at 100ms plus retries at 110..190ms, ten in all.
		time.Sleep(80 * time.Millisecond)
		wantProbeCalls(t, f, 20, "at 195ms")
		time.Sleep(10 * time.Millisecond)
		wantProbeCalls(t, f, 21, "at 205ms, after the second tick")

		if tracker.isV1() {
			t.Fatal("gate must stay closed while probes keep failing")
		}
	})
}

// The option turned off while a probe is in flight must not be reopened by
// that probe's late v1 answer, and no retry follows.
func TestCgroupV1TrackerUnwantedMidProbeStaysClosed(t *testing.T) {
	t.Parallel()
	f := &fakeCgroupProber{outcomes: []cgroupProbeOutcome{cgroupProbeEligible}}
	tracker := newFakeProbeTracker(t, f)
	f.onCall = func(int64) { tracker.setWanted(false) }
	if retry := tracker.refresh(t.Context()); retry {
		t.Fatal("refresh must not ask for a retry once the option is off")
	}
	if tracker.isV1() {
		t.Fatal("a result landing after the option was turned off reopened the gate")
	}
	if tracker.isWanted() {
		t.Fatal("publish must not resurrect the wanted bit")
	}

	// Same race on the error path: no retry loop for an unwanted option.
	f2 := &fakeCgroupProber{outcomes: []cgroupProbeOutcome{cgroupProbeFailed}}
	tracker2 := newFakeProbeTracker(t, f2)
	f2.onCall = func(int64) { tracker2.setWanted(false) }
	if retry := tracker2.refresh(t.Context()); retry {
		t.Fatal("a failed probe for an unwanted option must not retry")
	}
}

// Canceling the context stops the loop, including a pending retry, and no
// probe runs afterward however much time passes.
func TestCgroupV1TrackerCancelStopsRetry(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &fakeCgroupProber{outcomes: []cgroupProbeOutcome{cgroupProbeFailed}}
		tracker := newSyntheticProbeTracker(f, 10*time.Millisecond, 10*time.Millisecond)
		stop, done := runSyntheticTracker(tracker, time.Hour)
		defer stop()

		tracker.kick()
		time.Sleep(25 * time.Millisecond) // probes at 0, 10 and 20ms
		wantProbeCalls(t, f, 3, "before cancel")

		// A retry timer is pending (30ms). Cancel before it fires.
		stop()
		select {
		case <-done:
		default:
			t.Fatal("run did not return after cancel")
		}
		time.Sleep(time.Hour)
		wantProbeCalls(t, f, 3, "after cancel")
	})
}

// A reload that enables the option while /info errors kicks the run loop, which
// retries on its backoff and opens the gate long before the regular tick.
func TestReloadCgroupProbeFailureRetriesBeforeTick(t *testing.T) {
	f := &fakeCgroupProber{outcomes: []cgroupProbeOutcome{cgroupProbeFailed, cgroupProbeEligible}}
	tracker := newFakeProbeTracker(t, f)
	tracker.seed(false, false)

	initial := config.Defaults()
	fx := newReloadCoordinatorFixture(t, &initial)
	fx.coordinator.runtime.cgroupV1 = tracker
	go tracker.run(t.Context(), time.Hour)

	reloaded := initial
	reloaded.RequestBody.ContainerCreate.AllowHostCgroupNSOnCgroupV1 = true
	fx.loadCfg = &reloaded
	fx.coordinator.reload()

	waitForCgroup(t, "reload retry to open the gate", tracker.isV1)
	if n := f.calls.Load(); n != 2 {
		t.Fatalf("probe calls = %d, want 2", n)
	}
}
