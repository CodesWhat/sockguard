package inspectcache

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
)

func TestLookupScopesPendingAndCachedMetadataToEndpoint(t *testing.T) {
	t.Parallel()

	resolver, err := upstream.New([]upstream.Endpoint{{Name: "primary"}, {Name: "standby"}}, upstream.Options{
		Interval: -1,
		Probe: func(_ context.Context, ep upstream.Endpoint) error {
			if ep.Name == "primary" {
				return errors.New("test marks primary inactive")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	first := resolver.PinRequest(t.Context())
	if err := resolver.CheckReachable(t.Context()); err != nil {
		t.Fatal(err)
	}
	second := resolver.PinRequest(t.Context())
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	cache := New(time.Minute, 8, time.Now, func(ctx context.Context, _, _ string) (string, bool, error) {
		if upstream.PinnedEndpoint(ctx) == upstream.PinnedEndpoint(first) {
			close(started)
			<-release
			return "primary", true, nil
		}
		return "standby", true, nil
	})
	go func() {
		defer close(done)
		got, found, err := cache.Lookup(first, "container", "web")
		if got != "primary" || !found || err != nil {
			t.Errorf("primary lookup = %q, found=%v, err=%v", got, found, err)
		}
	}()
	t.Cleanup(func() {
		close(release)
		<-done
	})
	<-started

	ctx, cancel := context.WithTimeout(second, time.Second)
	defer cancel()
	for range 2 {
		got, found, err := cache.Lookup(ctx, "container", "web")
		if got != "standby" || !found || err != nil {
			t.Fatalf("standby lookup = %q, found=%v, err=%v", got, found, err)
		}
	}
}
