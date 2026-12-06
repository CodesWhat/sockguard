package clientacl

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/testhelp"
	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
)

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	addr, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("parse addr %q: %v", s, err)
	}
	return addr
}

func TestClientCacheHitsWithinTTL(t *testing.T) {
	baseNow := time.Unix(1_700_000_000, 0)
	var nowOffset atomic.Int64
	var calls atomic.Int32

	resolver := func(_ context.Context, addr netip.Addr) (resolvedClient, bool, error) {
		calls.Add(1)
		return resolvedClient{ID: "c-" + addr.String(), Name: "a", Labels: nil}, true, nil
	}

	cache := newClientCache(
		10*time.Second,
		4,
		func() time.Time { return baseNow.Add(time.Duration(nowOffset.Load())) },
		resolver,
	)

	ip := mustAddr(t, "10.0.0.1")

	if _, _, err := cache.Lookup(context.Background(), ip); err != nil {
		t.Fatalf("first lookup: %v", err)
	}
	nowOffset.Store(int64(5 * time.Second))
	if _, _, err := cache.Lookup(context.Background(), ip); err != nil {
		t.Fatalf("cached lookup: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("resolver calls within TTL = %d, want 1", got)
	}

	nowOffset.Store(int64(11 * time.Second))
	if _, _, err := cache.Lookup(context.Background(), ip); err != nil {
		t.Fatalf("post-TTL lookup: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("resolver calls after TTL = %d, want 2", got)
	}
}

// TestClientCacheReResolvesWhenCachedContainerNoLongerLive is the regression
// test for the stale-identity finding: within the cache TTL, if the
// container backing a cached found=true entry is torn down (verifyLive
// starts returning false — e.g. Docker reassigned the IP to a brand-new
// container), the next Lookup for the same IP must re-resolve instead of
// applying the stale container's cached identity/labels to the new owner.
func TestClientCacheReResolvesWhenCachedContainerNoLongerLive(t *testing.T) {
	baseNow := time.Unix(1_700_000_000, 0)
	var nowOffset atomic.Int64
	var calls atomic.Int32
	var live atomic.Bool
	live.Store(true)

	resolver := func(_ context.Context, addr netip.Addr) (resolvedClient, bool, error) {
		calls.Add(1)
		return resolvedClient{ID: "container-x", Name: "x", Labels: map[string]string{"team": "x-owner"}}, true, nil
	}

	cache := newClientCache(
		10*time.Second,
		4,
		func() time.Time { return baseNow.Add(time.Duration(nowOffset.Load())) },
		resolver,
	)
	cache.verifyLive = func(_ context.Context, id string, _ netip.Addr) bool {
		if id != "container-x" {
			t.Fatalf("verifyLive called with unexpected id %q", id)
		}
		return live.Load()
	}

	ip := mustAddr(t, "10.0.0.5")

	client, found, err := cache.Lookup(context.Background(), ip)
	if err != nil || !found || client.ID != "container-x" {
		t.Fatalf("first lookup = (%+v, found=%v, err=%v), want container-x", client, found, err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("resolver calls after first lookup = %d, want 1", got)
	}

	// Container X is torn down; its IP is about to be reassigned. Still well
	// within the 10s TTL.
	live.Store(false)
	nowOffset.Store(int64(2 * time.Second))

	// A new container Y (with different labels) now answers at the same IP.
	resolver2Called := atomic.Bool{}
	cache.resolve = func(_ context.Context, addr netip.Addr) (resolvedClient, bool, error) {
		calls.Add(1)
		resolver2Called.Store(true)
		return resolvedClient{ID: "container-y", Name: "y", Labels: map[string]string{"team": "y-owner"}}, true, nil
	}

	client, found, err = cache.Lookup(context.Background(), ip)
	if err != nil || !found {
		t.Fatalf("second lookup = (%+v, found=%v, err=%v)", client, found, err)
	}
	if !resolver2Called.Load() {
		t.Fatal("expected a fresh resolve after the cached container stopped being live")
	}
	if client.ID != "container-y" {
		t.Fatalf("second lookup resolved to %q, want container-y (stale container-x identity served instead)", client.ID)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("resolver calls after cached container died = %d, want 2", got)
	}
}

func TestClientCacheCoalescesConcurrentMissesPerIP(t *testing.T) {
	const callers = 16

	release := make(chan struct{})
	start := make(chan struct{})
	var ready sync.WaitGroup
	ready.Add(callers)

	var calls atomic.Int32
	resolver := func(_ context.Context, _ netip.Addr) (resolvedClient, bool, error) {
		calls.Add(1)
		<-release
		return resolvedClient{ID: "c1"}, true, nil
	}

	cache := newClientCache(10*time.Second, 8, time.Now, resolver)
	ip := mustAddr(t, "10.0.0.7")

	results := make(chan error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ready.Done()
			<-start
			_, _, err := cache.Lookup(context.Background(), ip)
			results <- err
		}()
	}

	ready.Wait()
	close(start)

	// Wait until the leader goroutine has entered the resolver (it is now
	// blocked on <-release), then release so all waiters can unblock.
	testhelp.Eventually(t, func() bool { return calls.Load() >= 1 })
	close(release)

	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatalf("lookup error: %v", err)
		}
	}

	if got := calls.Load(); got != 1 {
		t.Fatalf("resolver calls for concurrent burst = %d, want 1", got)
	}
}

func TestClientCacheStaleVerificationDoesNotOverwriteNewerResolve(t *testing.T) {
	baseNow := time.Unix(1_700_000_000, 0)
	var nowOffset atomic.Int64
	var calls atomic.Int32
	resolver := func(_ context.Context, _ netip.Addr) (resolvedClient, bool, error) {
		call := calls.Add(1)
		return resolvedClient{ID: fmt.Sprintf("container-%d", call)}, true, nil
	}

	cache := newClientCache(
		10*time.Second,
		8,
		func() time.Time { return baseNow.Add(time.Duration(nowOffset.Load())) },
		resolver,
	)
	ip := mustAddr(t, "10.0.0.8")
	if _, _, err := cache.Lookup(context.Background(), ip); err != nil {
		t.Fatalf("prime cache: %v", err)
	}

	verificationStarted := make(chan struct{})
	releaseVerification := make(chan struct{})
	var verifications atomic.Int32
	cache.verifyLive = func(context.Context, string, netip.Addr) bool {
		if verifications.Add(1) == 1 {
			close(verificationStarted)
			<-releaseVerification
			return false
		}
		return true
	}

	result := make(chan resolvedClient, 1)
	errs := make(chan error, 1)
	go func() {
		client, _, err := cache.Lookup(context.Background(), ip)
		result <- client
		errs <- err
	}()
	<-verificationStarted

	nowOffset.Store(int64(11 * time.Second))
	refreshed, found, err := cache.Lookup(context.Background(), ip)
	if err != nil || !found || refreshed.ID != "container-2" {
		t.Fatalf("refresh lookup = (%+v, found=%v, err=%v), want container-2", refreshed, found, err)
	}
	close(releaseVerification)

	if err := <-errs; err != nil {
		t.Fatalf("stale verification lookup: %v", err)
	}
	if got := <-result; got.ID != "container-2" {
		t.Fatalf("stale verification lookup resolved %q, want newer container-2", got.ID)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("resolver calls = %d, want 2 without an overwrite from the stale verification", got)
	}
}

func TestClientCacheDifferentIPsIndependent(t *testing.T) {
	var calls atomic.Int32
	resolver := func(_ context.Context, _ netip.Addr) (resolvedClient, bool, error) {
		calls.Add(1)
		return resolvedClient{ID: "x"}, true, nil
	}

	cache := newClientCache(10*time.Second, 8, time.Now, resolver)
	ctx := context.Background()

	for _, s := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		if _, _, err := cache.Lookup(ctx, mustAddr(t, s)); err != nil {
			t.Fatalf("lookup %s: %v", s, err)
		}
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("resolver calls for 3 distinct IPs = %d, want 3", got)
	}

	// Repeat — all three should now hit the cache.
	for _, s := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		if _, _, err := cache.Lookup(ctx, mustAddr(t, s)); err != nil {
			t.Fatalf("cached lookup %s: %v", s, err)
		}
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("resolver calls after cache hits = %d, want 3", got)
	}
}

func TestClientCacheDoesNotCacheErrors(t *testing.T) {
	var calls atomic.Int32
	resolver := func(_ context.Context, _ netip.Addr) (resolvedClient, bool, error) {
		calls.Add(1)
		return resolvedClient{}, false, errors.New("upstream flake")
	}

	cache := newClientCache(10*time.Second, 4, time.Now, resolver)
	ip := mustAddr(t, "10.0.0.9")

	if _, _, err := cache.Lookup(context.Background(), ip); err == nil {
		t.Fatal("expected error on first lookup")
	}
	if _, _, err := cache.Lookup(context.Background(), ip); err == nil {
		t.Fatal("expected error on second lookup")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("resolver calls for two errored lookups = %d, want 2 (errors must not cache)", got)
	}
}

func TestClientCacheRechecksAnUnresolvedIdentity(t *testing.T) {
	calls := 0
	resolver := func(_ context.Context, _ netip.Addr) (resolvedClient, bool, error) {
		calls++
		if calls == 1 {
			return resolvedClient{}, false, nil
		}
		return resolvedClient{ID: "newly-resolved"}, true, nil
	}
	now := time.Unix(1_700_000_000, 0)
	cache := newClientCache(10*time.Second, 4, func() time.Time { return now }, resolver)
	addr := mustAddr(t, "10.0.0.99")
	if _, found, err := cache.Lookup(t.Context(), addr); err != nil || found {
		t.Fatalf("first lookup: found=%v, err=%v", found, err)
	}
	client, found, err := cache.Lookup(t.Context(), addr)
	if err != nil || !found || client.ID != "newly-resolved" {
		t.Fatalf("second lookup: id=%q, found=%v, err=%v", client.ID, found, err)
	}
	if _, found, err := cache.Lookup(t.Context(), addr); err != nil || !found || calls != 2 {
		t.Fatalf("cached positive lookup: found=%v, err=%v, resolver calls=%d", found, err, calls)
	}
}

// TestClientCacheEvictsByInsertionOrderUnderCap pins approximate-LRU
// semantics: cache hits do NOT promote, so eviction follows insertion
// order. Re-accessing an older entry does not save it from eviction.
// This trade reduces hit-path lock contention; see clientCache.Lookup
// for the rationale.
func TestClientCacheEvictsByInsertionOrderUnderCap(t *testing.T) {
	baseNow := time.Unix(1_700_000_000, 0)
	var nowOffset atomic.Int64
	var calls atomic.Int32
	resolver := func(_ context.Context, _ netip.Addr) (resolvedClient, bool, error) {
		calls.Add(1)
		return resolvedClient{ID: "x"}, true, nil
	}

	cache := newClientCache(
		10*time.Second,
		2,
		func() time.Time { return baseNow.Add(time.Duration(nowOffset.Load())) },
		resolver,
	)
	ctx := context.Background()

	a := mustAddr(t, "10.1.0.1")
	b := mustAddr(t, "10.1.0.2")
	c := mustAddr(t, "10.1.0.3")

	if _, _, err := cache.Lookup(ctx, a); err != nil {
		t.Fatal(err)
	}
	nowOffset.Store(int64(time.Millisecond))
	if _, _, err := cache.Lookup(ctx, b); err != nil {
		t.Fatal(err)
	}
	// Re-accessing a is a pure cache hit — no promotion, no resolver call.
	nowOffset.Store(int64(2 * time.Millisecond))
	if _, _, err := cache.Lookup(ctx, a); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("re-access of a triggered a resolver call: got %d, want 2", got)
	}

	// Insert c — at cap=2, the LRU tail (a, the older insertion) is evicted.
	nowOffset.Store(int64(3 * time.Millisecond))
	if _, _, err := cache.Lookup(ctx, c); err != nil {
		t.Fatal(err)
	}

	// b should still be cached (younger insertion).
	callsBefore := calls.Load()
	if _, _, err := cache.Lookup(ctx, b); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != callsBefore {
		t.Fatalf("b should have hit cache after c displaced a; resolver was called %d times", got-callsBefore)
	}

	// a should have been evicted — next lookup re-resolves.
	callsBefore = calls.Load()
	if _, _, err := cache.Lookup(ctx, a); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != callsBefore+1 {
		t.Fatalf("a should have been evicted by c (older insertion); want 1 extra resolver call, got %d", got-callsBefore)
	}
}

func TestClientCacheEvictsBeyondMaxSize(t *testing.T) {
	baseNow := time.Unix(1_700_000_000, 0)
	var nowOffset atomic.Int64
	var calls atomic.Int32
	resolver := func(_ context.Context, _ netip.Addr) (resolvedClient, bool, error) {
		calls.Add(1)
		return resolvedClient{ID: "x"}, true, nil
	}

	cache := newClientCache(
		10*time.Second,
		2,
		func() time.Time { return baseNow.Add(time.Duration(nowOffset.Load())) },
		resolver,
	)
	ctx := context.Background()

	a := mustAddr(t, "10.0.0.1")
	b := mustAddr(t, "10.0.0.2")
	c := mustAddr(t, "10.0.0.3")

	if _, _, err := cache.Lookup(ctx, a); err != nil {
		t.Fatal(err)
	}
	nowOffset.Store(int64(time.Millisecond))
	if _, _, err := cache.Lookup(ctx, b); err != nil {
		t.Fatal(err)
	}
	nowOffset.Store(int64(2 * time.Millisecond))
	// Inserting c at cap=2 should evict the oldest surviving entry (a).
	if _, _, err := cache.Lookup(ctx, c); err != nil {
		t.Fatal(err)
	}

	callsBefore := calls.Load()
	// b and c should still be cached; a should have been evicted.
	if _, _, err := cache.Lookup(ctx, b); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cache.Lookup(ctx, c); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != callsBefore {
		t.Fatalf("resolver called %d extra times for b/c after eviction; both should still be cached", got-callsBefore)
	}
	if _, _, err := cache.Lookup(ctx, a); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != callsBefore+1 {
		t.Fatalf("expected one extra resolver call for evicted a, got %d", got-callsBefore)
	}
}

// fakeDockerClient points an upstreamResolver at an httptest server instead of
// a unix socket. Unix-socket helpers derive their path from t.Name(), and the
// subtest names below overrun the 104-byte sun_path limit on darwin.
func fakeDockerClient(t *testing.T, handler http.Handler) *http.Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rewritten := req.Clone(req.Context())
			rewritten.URL.Scheme = "http"
			rewritten.URL.Host = srv.Listener.Addr().String()
			return http.DefaultTransport.RoundTrip(rewritten)
		}),
	}
}

func seedCacheEntry(c *clientCache, addr netip.Addr, client resolvedClient, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.storeLocked(clientCacheKey{addr: addr}, client, at)
}

// TestClientCacheVerifiesCachedAddressOwnership pins the cache hit-path
// contract: a found=true entry is served only while the daemon still reports
// that container ID holding the requested address.
//
// The regression it guards is a label-ACL profile confusion. `docker stop`
// leaves a container inspectable (GET /containers/{id}/json still answers 200)
// but releases its IP back to IPAM immediately, so within the 10s TTL a new
// container can claim the address. An existence-only check passes in that
// window and hands the stopped container's memoized Labels and pre-compiled
// labelACLRules to the new owner. Only `docker rm` (404) was ever caught.
func TestClientCacheVerifiesCachedAddressOwnership(t *testing.T) {
	const (
		v4     = "172.28.0.7"
		v6     = "2001:db8:cafe::7"
		listV4 = `[{"Id":"container-y","Names":["/y"],"Labels":{"team":"y-owner"},` +
			`"NetworkSettings":{"Networks":{"appnet":{"IPAddress":"` + v4 +
			`","GlobalIPv6Address":"` + v6 + `"}}}}]`
	)

	tests := []struct {
		name             string
		addr             string
		inspectStatus    int
		inspectBody      string
		wantID           string
		wantOwnerLabel   string
		wantResolveCalls int32
	}{
		{
			// The core regression. Stopped-but-not-removed is the exact shape
			// Docker reports: the container inspects fine, its endpoints are
			// blank, and the address is already back in the IPAM pool.
			name:             "stopped container released the address",
			addr:             v4,
			inspectStatus:    http.StatusOK,
			inspectBody:      `{"Id":"container-x","NetworkSettings":{"IPAddress":"","GlobalIPv6Address":"","Networks":{"appnet":{"IPAddress":"","GlobalIPv6Address":""}}}}`,
			wantID:           "container-y",
			wantOwnerLabel:   "y-owner",
			wantResolveCalls: 1,
		},
		{
			name:             "container survived but moved to another address",
			addr:             v4,
			inspectStatus:    http.StatusOK,
			inspectBody:      `{"Id":"container-x","NetworkSettings":{"Networks":{"appnet":{"IPAddress":"172.28.0.99"}}}}`,
			wantID:           "container-y",
			wantOwnerLabel:   "y-owner",
			wantResolveCalls: 1,
		},
		{
			name:             "removed container inspects 404",
			addr:             v4,
			inspectStatus:    http.StatusNotFound,
			inspectBody:      `{"message":"No such container: container-x"}`,
			wantID:           "container-y",
			wantOwnerLabel:   "y-owner",
			wantResolveCalls: 1,
		},
		{
			name:             "undecodable inspect body fails closed",
			addr:             v4,
			inspectStatus:    http.StatusOK,
			inspectBody:      `{`,
			wantID:           "container-y",
			wantOwnerLabel:   "y-owner",
			wantResolveCalls: 1,
		},
		{
			name:             "still owns the address via a user-defined network",
			addr:             v4,
			inspectStatus:    http.StatusOK,
			inspectBody:      `{"Id":"container-x","NetworkSettings":{"IPAddress":"","Networks":{"appnet":{"IPAddress":"` + v4 + `"}}}}`,
			wantID:           "container-x",
			wantOwnerLabel:   "x-owner",
			wantResolveCalls: 0,
		},
		{
			// False-negative guard: a legacy default-bridge container reports
			// its address only on the flattened NetworkSettings fields. Reading
			// Networks alone would evict a perfectly valid entry on every
			// request and turn the cache into a permanent re-resolve.
			name:             "default bridge reports the address only at top level",
			addr:             v4,
			inspectStatus:    http.StatusOK,
			inspectBody:      `{"Id":"container-x","NetworkSettings":{"IPAddress":"` + v4 + `","GlobalIPv6Address":"","Networks":{}}}`,
			wantID:           "container-x",
			wantOwnerLabel:   "x-owner",
			wantResolveCalls: 0,
		},
		{
			name:             "default bridge reports the ipv6 address only at top level",
			addr:             v6,
			inspectStatus:    http.StatusOK,
			inspectBody:      `{"Id":"container-x","NetworkSettings":{"GlobalIPv6Address":"` + v6 + `","Networks":{}}}`,
			wantID:           "container-x",
			wantOwnerLabel:   "x-owner",
			wantResolveCalls: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var inspectX atomic.Int32
			client := fakeDockerClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/containers/json":
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(listV4))
				case "/containers/container-x/json":
					inspectX.Add(1)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tt.inspectStatus)
					_, _ = w.Write([]byte(tt.inspectBody))
				case "/containers/container-y/json":
					// Liveness check the resolve path runs after a match.
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"Id":"container-y"}`))
				default:
					t.Errorf("unexpected daemon path %q", r.URL.Path)
					http.NotFound(w, r)
				}
			}))

			resolver := upstreamResolver{client: client}
			var resolveCalls atomic.Int32
			at := time.Unix(1_700_000_000, 0)
			cache := newClientCache(
				10*time.Second,
				8,
				func() time.Time { return at },
				func(ctx context.Context, addr netip.Addr) (resolvedClient, bool, error) {
					resolveCalls.Add(1)
					return resolver.resolveClient(ctx, addr)
				},
			)
			cache.verifyLive = resolver.containerOwnsAddr

			addr := mustAddr(t, tt.addr)
			seedCacheEntry(cache, addr, resolvedClient{
				ID:     "container-x",
				Name:   "x",
				Labels: map[string]string{"team": "x-owner"},
			}, at)

			got, found, err := cache.Lookup(context.Background(), addr)
			if err != nil {
				t.Fatalf("Lookup() error = %v", err)
			}
			if !found {
				t.Fatal("Lookup() found = false, want true")
			}
			if got.ID != tt.wantID {
				t.Fatalf("Lookup() ID = %q, want %q (stale entry served)", got.ID, tt.wantID)
			}
			if got.Labels["team"] != tt.wantOwnerLabel {
				t.Fatalf("Lookup() labels = %#v, want team=%q", got.Labels, tt.wantOwnerLabel)
			}
			if n := resolveCalls.Load(); n != tt.wantResolveCalls {
				t.Fatalf("resolve calls = %d, want %d", n, tt.wantResolveCalls)
			}
			if n := inspectX.Load(); n != 1 {
				t.Fatalf("inspects of the cached container = %d, want exactly 1", n)
			}
		})
	}
}

// TestContainerOwnsAddrFailsClosedOnTransportError covers the branch the
// table above cannot reach: the daemon is unreachable, so ownership is
// unknown and the entry must not be trusted.
func TestContainerOwnsAddrFailsClosedOnTransportError(t *testing.T) {
	resolver := upstreamResolver{client: &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("dial /var/run/docker.sock: connection refused")
		}),
	}}

	if resolver.containerOwnsAddr(context.Background(), "container-x", mustAddr(t, "172.28.0.7")) {
		t.Fatal("containerOwnsAddr() = true with an unreachable daemon, want false")
	}
}

// TestClientCacheTTLBoundaryTreatsExactAgeAsExpired pins the strict
// freshness comparison in Lookup: now.Sub(entry.at) < ttl, not <=. An entry
// whose age exactly equals the TTL must be treated as stale (re-resolve),
// not served as a fresh hit.
func TestClientCacheTTLBoundaryTreatsExactAgeAsExpired(t *testing.T) {
	baseNow := time.Unix(1_700_000_000, 0)
	var nowOffset atomic.Int64
	var calls atomic.Int32
	resolver := func(_ context.Context, _ netip.Addr) (resolvedClient, bool, error) {
		calls.Add(1)
		return resolvedClient{ID: "fresh"}, true, nil
	}

	const ttl = 10 * time.Second
	cache := newClientCache(
		ttl,
		4,
		func() time.Time { return baseNow.Add(time.Duration(nowOffset.Load())) },
		resolver,
	)
	ip := mustAddr(t, "10.0.2.1")
	seedCacheEntry(cache, ip, resolvedClient{ID: "stale"}, baseNow)

	// Age is exactly the TTL — must be treated as expired, not as a fresh hit.
	nowOffset.Store(int64(ttl))
	client, found, err := cache.Lookup(context.Background(), ip)
	if err != nil || !found {
		t.Fatalf("Lookup() = (%+v, found=%v, err=%v)", client, found, err)
	}
	if client.ID != "fresh" {
		t.Fatalf("Lookup() at age==ttl served %q, want a fresh re-resolve (boundary entry treated as still fresh)", client.ID)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("resolver calls at age==ttl = %d, want 1 (boundary must re-resolve)", got)
	}
}

// TestClientCacheAppliesAugmentOnSuccessfulResolve pins the augment-gating
// contract in resolveAndStoreLocked: augment only runs when the resolve
// succeeded (err == nil). A resolver that returns err == nil and found ==
// true with augment configured must have augment applied to the result.
func TestClientCacheAppliesAugmentOnSuccessfulResolve(t *testing.T) {
	resolver := func(_ context.Context, addr netip.Addr) (resolvedClient, bool, error) {
		return resolvedClient{ID: "c-" + addr.String()}, true, nil
	}

	cache := newClientCache(10*time.Second, 4, time.Now, resolver)
	var augmentCalls atomic.Int32
	cache.augment = func(c resolvedClient) resolvedClient {
		augmentCalls.Add(1)
		c.Name = "augmented"
		return c
	}

	ip := mustAddr(t, "10.0.1.1")
	client, found, err := cache.Lookup(context.Background(), ip)
	if err != nil || !found {
		t.Fatalf("Lookup() = (%+v, found=%v, err=%v)", client, found, err)
	}
	if client.Name != "augmented" {
		t.Fatalf("Lookup() Name = %q, want %q (augment hook was skipped on a successful resolve)", client.Name, "augmented")
	}
	if got := augmentCalls.Load(); got != 1 {
		t.Fatalf("augment calls = %d, want 1", got)
	}
}

// TestStoreLocked_DrainScansPastFirstFreshEntry pins the "scan the whole
// list, not just what capacity needs" contract of the TTL-scrub pass in
// storeLocked: multiple stale entries anywhere in the list get pruned in one
// pass, not just however many the plain capacity-eviction loop happens to
// need to make room for the new entry.
func TestStoreLocked_DrainScansPastFirstFreshEntry(t *testing.T) {
	baseNow := time.Unix(1_700_000_000, 0)
	const ttl = 5 * time.Second

	cache := newClientCache(
		ttl,
		3,
		func() time.Time { return baseNow },
		func(_ context.Context, _ netip.Addr) (resolvedClient, bool, error) {
			return resolvedClient{}, false, errors.New("resolver should not be called")
		},
	)

	a := mustAddr(t, "10.0.3.1")
	b := mustAddr(t, "10.0.3.2")
	c := mustAddr(t, "10.0.3.3")
	d := mustAddr(t, "10.0.3.4")

	// a and b are both well past ttl by the time d is inserted; c is
	// inserted fresh, at the same moment as d.
	seedCacheEntry(cache, a, resolvedClient{ID: "a"}, baseNow)
	seedCacheEntry(cache, b, resolvedClient{ID: "b"}, baseNow)
	seedCacheEntry(cache, c, resolvedClient{ID: "c"}, baseNow.Add(ttl+time.Millisecond))
	seedCacheEntry(cache, d, resolvedClient{ID: "d"}, baseNow.Add(ttl+time.Millisecond))

	cache.mu.Lock()
	_, bStillPresent := cache.entries[clientCacheKey{addr: b}]
	n := len(cache.entries)
	cache.mu.Unlock()

	if bStillPresent {
		t.Fatal("expected the stale non-tail entry b to be scrubbed by the TTL drain, but it is still cached")
	}
	if n != 2 {
		t.Fatalf("cache size after insert = %d, want 2 (c and d only; a and b scrubbed as stale)", n)
	}
}

// TestStoreLocked_DrainRemovesEntryExactlyAtTTLBoundary pins the >= boundary
// on the TTL-scrub comparison (at.Sub(entry.at) >= ttl, not >). Two entries
// whose age is exactly equal to the TTL must both be scrubbed by the drain
// pass, not left for the plain capacity-eviction loop (which only removes as
// many entries as needed to get under cap, and would leave one of them
// stranded in the cache).
func TestStoreLocked_DrainRemovesEntryExactlyAtTTLBoundary(t *testing.T) {
	baseNow := time.Unix(1_700_000_000, 0)
	const ttl = 5 * time.Second

	cache := newClientCache(
		ttl,
		3,
		func() time.Time { return baseNow },
		func(_ context.Context, _ netip.Addr) (resolvedClient, bool, error) {
			return resolvedClient{}, false, errors.New("resolver should not be called")
		},
	)

	a := mustAddr(t, "10.0.3.11")
	b := mustAddr(t, "10.0.3.12")
	c := mustAddr(t, "10.0.3.13")
	d := mustAddr(t, "10.0.3.14")

	// a and b are inserted at baseNow; c and d are both inserted exactly ttl
	// later, so at the moment d is stored, a and b's age is exactly ttl.
	seedCacheEntry(cache, a, resolvedClient{ID: "a"}, baseNow)
	seedCacheEntry(cache, b, resolvedClient{ID: "b"}, baseNow)
	seedCacheEntry(cache, c, resolvedClient{ID: "c"}, baseNow.Add(ttl))
	seedCacheEntry(cache, d, resolvedClient{ID: "d"}, baseNow.Add(ttl))

	cache.mu.Lock()
	_, bStillPresent := cache.entries[clientCacheKey{addr: b}]
	n := len(cache.entries)
	cache.mu.Unlock()

	if bStillPresent {
		t.Fatal("expected the entry at exactly age==ttl to be scrubbed by the TTL drain, but it is still cached")
	}
	if n != 2 {
		t.Fatalf("cache size after insert = %d, want 2 (c and d only; a and b at exactly age==ttl scrubbed)", n)
	}
}

// TestStoreLocked_ZeroMaxSizeSkipsEmptyEvictionLoop pins the order.Len() > 0
// guard on the fallback capacity-eviction loop: with maxSize == 0 the order
// list is always empty, so the loop must never attempt to pop a tail
// element — doing so on an empty list would dereference a nil element.
func TestStoreLocked_ZeroMaxSizeSkipsEmptyEvictionLoop(t *testing.T) {
	cache := newClientCache(
		10*time.Second,
		0,
		time.Now,
		func(_ context.Context, _ netip.Addr) (resolvedClient, bool, error) {
			return resolvedClient{ID: "x"}, true, nil
		},
	)

	if _, _, err := cache.Lookup(context.Background(), mustAddr(t, "10.0.4.1")); err != nil {
		t.Fatalf("Lookup() with maxSize=0 must not fail: %v", err)
	}
}

func TestClientCacheScopesMetadataAndPendingResolutionToEndpoint(t *testing.T) {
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
	addr := mustAddr(t, "192.0.2.1")
	cache := newClientCache(time.Minute, 8, time.Now, func(ctx context.Context, _ netip.Addr) (resolvedClient, bool, error) {
		if upstream.PinnedEndpoint(ctx) == upstream.PinnedEndpoint(first) {
			close(started)
			<-release
			return resolvedClient{ID: "primary"}, true, nil
		}
		return resolvedClient{ID: "standby"}, true, nil
	})
	go func() {
		defer close(done)
		got, found, err := cache.Lookup(first, addr)
		if got.ID != "primary" || !found || err != nil {
			t.Errorf("primary lookup = %q, found=%v, err=%v", got.ID, found, err)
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
		got, found, err := cache.Lookup(ctx, addr)
		if got.ID != "standby" || !found || err != nil {
			t.Fatalf("standby lookup = %q, found=%v, err=%v", got.ID, found, err)
		}
	}
}
