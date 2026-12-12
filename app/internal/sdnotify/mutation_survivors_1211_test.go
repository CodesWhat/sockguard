package sdnotify

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Kills the `usec == 0` boundary in WatchdogInterval: systemd's
// timestamp_is_set() refuses 0, so one microsecond is the smallest accepted value.
func TestWatchdogIntervalMinimumUsec(t *testing.T) {
	pid := os.Getpid()
	tests := []struct {
		name string
		usec string
		want time.Duration
		ok   bool
	}{
		{"negative", "-5", 0, false},
		{"zero", "0", 0, false},
		{"one microsecond is accepted", "1", 500 * time.Nanosecond, true},
		{"two microseconds", "2", time.Microsecond, true},
		{"three microseconds keeps the half", "3", 1500 * time.Nanosecond, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := WatchdogInterval(lookup(map[string]string{"WATCHDOG_USEC": tt.usec}), pid)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("WatchdogInterval(%q) = (%v, %v), want (%v, %v)", tt.usec, got, ok, tt.want, tt.ok)
			}
		})
	}
}

// Kills the `interval <= 0` boundary in KeepAlive: a zero interval returns
// before the first ping instead of pinging and then panicking in NewTicker,
// while the smallest positive interval still runs the initial health check.
func TestKeepAliveIntervalBoundary(t *testing.T) {
	// A short private dir keeps the socket path under the unix path limit.
	dir, err := os.MkdirTemp("", "sdn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	n := New(env(map[string]string{"NOTIFY_SOCKET": filepath.Join(dir, "missing.sock")}))

	for _, interval := range []time.Duration{0, -time.Second} {
		calls := 0
		n.KeepAlive(context.Background(), interval, func() bool {
			calls++
			return true
		}, nil)
		if calls != 0 {
			t.Errorf("interval %v: healthy called %d times, want 0", interval, calls)
		}
	}

	t.Run("1ns runs the initial health callback", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		calls := 0
		done := make(chan struct{})
		go func() {
			defer close(done)
			n.KeepAlive(ctx, time.Nanosecond, func() bool {
				calls++
				cancel()
				return false
			}, nil)
		}()
		select {
		case <-done:
		case <-time.After(60 * time.Second):
			t.Fatal("KeepAlive did not return after cancel")
		}
		if calls < 1 {
			t.Errorf("healthy called %d times, want at least 1", calls)
		}
	})
}
