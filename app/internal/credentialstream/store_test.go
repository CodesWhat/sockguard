package credentialstream

import (
	"crypto/sha256"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// watched reports the cause a watch of stream ended with, on a channel.
func watched(t *testing.T, stream *Stream) <-chan Cause {
	t.Helper()
	ended := make(chan Cause, 1)
	t.Cleanup(stream.Watch(func(cause Cause) { ended <- cause }))
	return ended
}

func TestApplyReachesAWatcher(t *testing.T) {
	t.Parallel()
	never := Lifetime{}
	for _, tt := range []struct {
		name  string
		start Lifetime
		// apply is the committed set; nil removes the credential.
		apply map[Credential]Lifetime
		jump  time.Duration // clock jump after Apply
		want  Cause
	}{
		{name: "removed", start: expiresAt(time.Hour), want: CauseRemoved},
		{name: "removed with no expiry", start: never, want: CauseRemoved},
		{name: "unchanged", start: expiresAt(time.Hour), apply: map[Credential]Lifetime{testCredential: expiresAt(time.Hour)}},
		{name: "shortened", start: expiresAt(time.Hour), apply: map[Credential]Lifetime{testCredential: expiresAt(time.Minute)}, jump: time.Minute, want: CauseExpired},
		{name: "set in the past", start: expiresAt(time.Hour), apply: map[Credential]Lifetime{testCredential: expiresAt(-time.Hour)}, want: CauseExpired},
		{name: "expiry added", start: never, apply: map[Credential]Lifetime{testCredential: expiresAt(-time.Second)}, want: CauseExpired},
		{name: "extended", start: expiresAt(time.Hour), apply: map[Credential]Lifetime{testCredential: expiresAt(3 * time.Hour)}, jump: 2 * time.Hour},
		{name: "extended then reached", start: expiresAt(time.Hour), apply: map[Credential]Lifetime{testCredential: expiresAt(3 * time.Hour)}, jump: 3 * time.Hour, want: CauseExpired},
		{name: "expiry dropped", start: expiresAt(time.Hour), apply: map[Credential]Lifetime{testCredential: never}, jump: 1000 * time.Hour},
		{name: "new digest under the same id", start: never, apply: map[Credential]Lifetime{{ID: "team-a", Profile: "ci", Digest: [sha256.Size]byte{1}}: never}, want: CauseRemoved},
		{name: "moved to another profile", start: never, apply: map[Credential]Lifetime{{ID: "team-a", Profile: "ops"}: never}, want: CauseRemoved},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stream, clock, store := newTestStream()
			store.Apply(map[Credential]Lifetime{testCredential: tt.start})
			ended := watched(t, stream)
			store.Apply(tt.apply)
			clock.jump(tt.jump)
			if tt.want == "" {
				select {
				case cause := <-ended:
					t.Fatalf("the stream ended: %s", cause)
				case <-time.After(20 * time.Millisecond):
				}
				return
			}
			select {
			case cause := <-ended:
				if cause != tt.want {
					t.Fatalf("cause = %q, want %q", cause, tt.want)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the stream was not ended")
			}
		})
	}
}

func TestStoreKeepsOneStatePerCommittedCredential(t *testing.T) {
	t.Parallel()
	store := NewStore()
	first := store.State(testCredential, expiresAt(time.Hour))

	// A candidate config, which may be rejected, changes nothing.
	if got := store.State(testCredential, expiresAt(-time.Hour)); got != first {
		t.Fatal("a second State for the same credential")
	}
	if lifetime, removed, _ := first.snapshot(); removed || !lifetime.Expires.Equal(testBase.Add(time.Hour)) {
		t.Fatalf("asking for the State changed it: %+v removed=%v", lifetime, removed)
	}

	for range 100 {
		store.State(testCredential, expiresAt(time.Hour))
		store.Apply(map[Credential]Lifetime{testCredential: expiresAt(time.Hour)})
	}
	if store.Len() != 1 {
		t.Fatalf("Len() = %d after repeated reloads, want 1", store.Len())
	}

	store.Apply(nil)
	if store.Len() != 0 {
		t.Fatalf("Len() = %d after removal, want 0", store.Len())
	}
	second := store.State(testCredential, Lifetime{})
	store.Apply(map[Credential]Lifetime{testCredential: {}})
	if second == first {
		t.Fatal("re-adding reused the removed State")
	}
	if _, removed, _ := first.snapshot(); !removed {
		t.Fatal("re-adding revived the removed State")
	}
	if _, removed, _ := second.snapshot(); removed {
		t.Fatal("the new State is removed")
	}

	// A committed credential no chain asked for gets no State, and a nil Store
	// takes an Apply.
	empty := NewStore()
	empty.Apply(map[Credential]Lifetime{testCredential: {}})
	if empty.Len() != 0 {
		t.Fatalf("Apply made %d States", empty.Len())
	}
	var none *Store
	none.Apply(nil)
}

// Every watcher sees a removal or a change, however it lands against the start
// of the watch. Run under -race. Not parallel: it counts goroutines.
func TestApplyRacingWatch(t *testing.T) {
	baseline := runtime.NumGoroutine()
	for i := range 500 {
		store := NewStore()
		stream := &Stream{State: store.State(testCredential, Lifetime{})}
		ended := make(chan Cause, 1)
		var wg sync.WaitGroup
		var stop func()
		wg.Add(2)
		go func() {
			defer wg.Done()
			stop = stream.Watch(func(cause Cause) { ended <- cause })
		}()
		go func() {
			defer wg.Done()
			if i%2 == 0 {
				store.Apply(nil)
				return
			}
			store.Apply(map[Credential]Lifetime{testCredential: {Expires: testBase.AddDate(-20, 0, 0), HasExpiry: true}})
		}()
		wg.Wait()
		select {
		case <-ended:
		case <-time.After(3 * time.Second):
			t.Fatalf("iteration %d: a watcher missed the change", i)
		}
		stop()
	}
	waitFor(t, "goroutines to drain", func() bool { return runtime.NumGoroutine() <= baseline })
}

// State replaces an expired State. The old one is told, or a wall clock that
// steps back would leave its streams out of reach of every later Apply.
func TestReplacingAnExpiredStateRemovesTheOldOne(t *testing.T) {
	t.Parallel()
	later := expiresAt(3 * time.Hour)

	for _, tt := range []struct {
		name string
		// stepBack is how far the clock goes back after the replacement.
		stepBack time.Duration
		want     Cause
	}{
		{name: "clock stepped back", stepBack: time.Hour, want: CauseRemoved},
		{name: "still past the expiry", want: CauseExpired},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			old, clock, store := newTestStream()
			clock.jump(time.Hour)
			renewed := &Stream{State: store.State(testCredential, later), Now: old.Now, NewTimer: old.NewTimer}
			clock.jump(-tt.stepBack)

			if cause := old.Cause(); cause != tt.want {
				t.Errorf("Cause() on the old State = %q, want %q", cause, tt.want)
			}
			if cause := renewed.Cause(); cause != "" {
				t.Errorf("Cause() on the new State = %q, want none", cause)
			}
		})
	}

	// The watcher's own clock stays short of the expiry and its timer never
	// fires, so only the change to the State can end it.
	for _, tt := range []struct {
		name  string
		ahead time.Duration // how far the watcher's clock is past testBase
		want  Cause
	}{
		{name: "watcher sees the removal", want: CauseRemoved},
		{name: "watcher past the expiry", ahead: time.Hour, want: CauseExpired},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			old, clock, store := newTestStream()
			var past atomic.Bool
			old.Now = func() time.Time {
				if past.Load() {
					return testBase.Add(tt.ahead)
				}
				return testBase
			}
			old.NewTimer = func(time.Duration) (<-chan time.Time, func()) { return nil, func() {} }
			oldEnded := watched(t, old)

			past.Store(true)
			clock.jump(time.Hour)
			renewed := &Stream{State: store.State(testCredential, later), Now: store.Now, NewTimer: clock.timer}
			renewedEnded := watched(t, renewed)

			select {
			case cause := <-oldEnded:
				if cause != tt.want {
					t.Errorf("cause = %q, want %q", cause, tt.want)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the old stream was not ended")
			}
			select {
			case cause := <-renewedEnded:
				t.Fatalf("the new stream ended: %s", cause)
			case <-time.After(20 * time.Millisecond):
			}
		})
	}
}
