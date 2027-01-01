package inspectcache

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// A coalesced waiter must honor its own context: when another caller's
// resolve is slow, a waiter whose context is canceled returns promptly with
// ctx.Err() instead of blocking until the in-flight call completes.
func TestLookupWaiterHonorsContextCancellation(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	resolverStarted := make(chan struct{})
	cache := New(DefaultTTL, DefaultMaxSize, time.Now,
		func(_ context.Context, _, _ string) (map[string]string, bool, error) {
			close(resolverStarted)
			<-release
			return map[string]string{"k": "v"}, true, nil
		},
	)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, found, err := cache.Lookup(context.Background(), "container", "abc"); err != nil || !found {
			t.Errorf("first Lookup = found %v, err %v; want found true, nil", found, err)
		}
	}()

	<-resolverStarted

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	var waiterErr error
	go func() {
		defer close(done)
		_, _, waiterErr = cache.Lookup(ctx, "container", "abc")
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("canceled waiter still blocked after 2s — ctx cancellation not honored")
	}
	if !errors.Is(waiterErr, context.Canceled) {
		t.Fatalf("waiter err = %v, want context.Canceled", waiterErr)
	}

	// The in-flight resolve is unaffected: release it and the first caller
	// completes normally (and the result is memoized for future lookups).
	close(release)
	wg.Wait()

	labels, found, err := cache.Lookup(context.Background(), "container", "abc")
	if err != nil || !found || labels["k"] != "v" {
		t.Fatalf("post-release Lookup = %v, %v, %v; want cached value", labels, found, err)
	}
}

func TestLookupRetriesAfterResolvingCallerEnds(t *testing.T) {
	t.Parallel()

	disconnect := errors.New("client disconnected")
	tests := []struct {
		name string
		ctx  func(context.Context) (context.Context, context.CancelFunc)
		end  func(context.CancelFunc)
		want error
	}{
		{
			name: "cancellation with cause",
			ctx: func(ctx context.Context) (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancelCause(ctx)
				return ctx, func() { cancel(disconnect) }
			},
			end:  func(cancel context.CancelFunc) { cancel() },
			want: disconnect,
		},
		{
			name: "deadline",
			ctx: func(ctx context.Context) (context.Context, context.CancelFunc) {
				return context.WithTimeout(ctx, time.Second)
			},
			end:  func(context.CancelFunc) { time.Sleep(time.Second) },
			want: context.DeadlineExceeded,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := tc.ctx(t.Context())
				defer cancel()
				release := make(chan struct{})
				calls := 0
				cache := New(0, DefaultMaxSize, time.Now, func(ctx context.Context, _, _ string) (string, bool, error) {
					calls++
					if calls == 1 {
						<-ctx.Done()
						return "", false, fmt.Errorf("inspect: %w", context.Cause(ctx))
					}
					<-release
					return "resolved", true, nil
				})

				go func() {
					if _, found, err := cache.Lookup(ctx, "container", "abc"); found || !errors.Is(err, tc.want) {
						t.Errorf("first Lookup = found %v, err %v; want not found and %v", found, err, tc.want)
					}
				}()
				synctest.Wait()
				for range 2 {
					go func() {
						got, found, err := cache.Lookup(t.Context(), "container", "abc")
						if got != "resolved" || !found || err != nil {
							t.Errorf("waiter Lookup = %q, %v, %v; want resolved value", got, found, err)
						}
					}()
				}
				synctest.Wait()
				tc.end(cancel)
				synctest.Wait()
				close(release)
				synctest.Wait()

				if calls != 2 {
					t.Errorf("resolver calls = %d, want one original and one shared replacement", calls)
				}
				if _, _, err := cache.Lookup(t.Context(), "container", "abc"); err != nil || calls != 3 {
					t.Errorf("later Lookup err = %v, calls = %d; want fresh lookup with nil error", err, calls)
				}
			})
		})
	}
}

func TestLookupSharesResolverErrorWhileResolvingCallerIsLive(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		calls := 0
		// A transport can return a context error even though the caller remains live.
		upstreamErr := fmt.Errorf("inspect: %w", context.DeadlineExceeded)
		cache := New(0, DefaultMaxSize, time.Now, func(context.Context, string, string) (string, bool, error) {
			calls++
			<-release
			return "", false, upstreamErr
		})
		lookup := func() {
			if _, found, err := cache.Lookup(t.Context(), "container", "abc"); found || !errors.Is(err, upstreamErr) {
				t.Errorf("Lookup = found %v, err %v; want shared upstream error", found, err)
			}
		}
		go lookup()
		synctest.Wait()
		go lookup()
		synctest.Wait()
		close(release)
		synctest.Wait()
		if calls != 1 {
			t.Errorf("resolver calls = %d, want one shared lookup", calls)
		}
	})
}
