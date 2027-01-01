package inspectcache

import (
	"container/list"
	"context"
	"errors"
	"sync"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/upstream"
)

// DefaultTTL and DefaultMaxSize match the small, burst-flattening cache
// profile used elsewhere in Sockguard: short-lived entries, bounded size,
// and no attempt to memoize long-term daemon state.
const (
	DefaultTTL     = 10 * time.Second
	DefaultMaxSize = 256
)

type entry[V any] struct {
	value V
	found bool
	at    time.Time
}

type entryNode[V any] struct {
	key   key
	entry entry[V]
}

type lookup[V any] struct {
	done           chan struct{}
	value          V
	found          bool
	err            error
	callerCanceled bool
}

type key struct {
	endpoint   upstream.EndpointIdentity
	kind       string
	identifier string
}

// Cache coalesces concurrent inspect calls for the same resource and endpoint
// and, when constructed with a positive TTL, memoizes successful (found)
// results for that duration. A non-positive TTL disables memoization
// entirely: only genuinely concurrent callers share a result (via the
// in-flight coalescing below); every call that lands after the resolve
// completes hits the resolver fresh. Not-found results are intentionally
// never memoized regardless of TTL — see Lookup — to avoid an owner-isolation
// window where a name created within the TTL is still treated as nonexistent.
//
// V is the resolved value type (label maps, inspect metadata, ...). The cache
// itself never inspects V; freshness and coalescing semantics are identical
// for every instantiation.
//
// Eviction is approximate LRU: storeLocked drops the tail when the map hits
// maxSize and re-promotes refreshed entries, but cache hits do NOT promote.
// That trade keeps the hot-path critical section to a map lookup + scalar
// reads — no list write — so bursts of hits run without serializing on the
// list head. TTL-drained tail entries are evicted first on store, so a
// burst-then-quiet pattern still reclaims stale state correctly.
type Cache[V any] struct {
	ttl     time.Duration
	maxSize int
	now     func() time.Time
	resolve func(context.Context, string, string) (V, bool, error)

	mu       sync.Mutex
	entries  map[key]*list.Element // value: *entryNode[V]
	order    *list.List
	inFlight map[key]*lookup[V]
}

func New[V any](
	ttl time.Duration,
	maxSize int,
	now func() time.Time,
	resolve func(context.Context, string, string) (V, bool, error),
) *Cache[V] {
	return &Cache[V]{
		ttl:      ttl,
		maxSize:  maxSize,
		now:      now,
		resolve:  resolve,
		entries:  make(map[key]*list.Element),
		order:    list.New(),
		inFlight: make(map[key]*lookup[V]),
	}
}

// Lookup returns the cached value for a resource when it is still fresh and
// shares any in-flight miss with concurrent callers. If the resolving
// caller's context causes the lookup to fail, live waiters retry together.
// Errors and not-found results are never cached.
//
// Reference-typed values (maps, pointers) are shared with the cache and any
// concurrent waiter — they MUST NOT be mutated by the caller. Each lookup is
// invariably followed by a read-only match check, so the read-only contract
// has held since the cache was introduced; dropping the defensive clones
// trades 1–2 allocs per call for that invariant.
func (c *Cache[V]) Lookup(ctx context.Context, kind, identifier string) (V, bool, error) {
	cacheKey := key{endpoint: upstream.PinnedEndpoint(ctx), kind: kind, identifier: identifier}
	for {
		now := c.now()
		c.mu.Lock()
		if elem, ok := c.entries[cacheKey]; ok {
			node := elem.Value.(*entryNode[V])
			if now.Sub(node.entry.at) < c.ttl {
				value, found := node.entry.value, node.entry.found
				c.mu.Unlock()
				return value, found, nil
			}
		}
		call, ok := c.inFlight[cacheKey]
		if !ok {
			break
		}
		c.mu.Unlock()
		select {
		case <-call.done:
			if !call.callerCanceled {
				return call.value, call.found, call.err
			}
			if err := ctx.Err(); err != nil {
				var zero V
				return zero, false, err
			}
		case <-ctx.Done():
			var zero V
			return zero, false, ctx.Err()
		}
	}
	call := &lookup[V]{done: make(chan struct{})}
	c.inFlight[cacheKey] = call
	c.mu.Unlock()

	value, found, err := c.resolve(ctx, kind, identifier)
	ctxErr := ctx.Err()
	callerCanceled := ctxErr != nil && (errors.Is(err, ctxErr) || errors.Is(err, context.Cause(ctx)))

	c.mu.Lock()
	// Only memoize positive (found) results, and only when the cache was
	// constructed with a positive TTL. Caching a not-found verdict would open
	// an owner-isolation window: an attacker could inspect a not-yet-existing
	// name (caching found=false → pass-through), then within the TTL a victim
	// creates a resource with that name, and the attacker's subsequent
	// operations would hit the stale negative entry and bypass the ownership
	// check. Concurrent identical misses are still coalesced via inFlight; they
	// just are not persisted past that in-flight window.
	//
	// A non-positive TTL closes the parallel found=true race: Docker names and
	// tags are mutable and get reused (delete + recreate under a different
	// owner within the window), so memoizing even a positive result can hand
	// out a stale identity's verdict for a resource that has since changed
	// hands. Callers for whom that race matters (e.g. visibility) construct
	// the cache with ttl<=0 to keep in-flight coalescing without the
	// across-request memoization.
	if err == nil && found && c.ttl > 0 {
		c.storeLocked(cacheKey, value, found, c.now())
	}
	delete(c.inFlight, cacheKey)
	call.value = value
	call.found = found
	call.err = err
	call.callerCanceled = callerCanceled
	close(call.done)
	c.mu.Unlock()

	return value, found, err
}

func (c *Cache[V]) storeLocked(cacheKey key, value V, found bool, at time.Time) {
	if elem, ok := c.entries[cacheKey]; ok {
		node := elem.Value.(*entryNode[V])
		node.entry = entry[V]{value: value, found: found, at: at}
		c.order.MoveToFront(elem)
		return
	}
	if len(c.entries) >= c.maxSize {
		// At capacity. First drain TTL-expired entries — the LRU tail is the
		// most likely candidate but any stale entry anywhere in the list
		// should go. Walk from back to front since older nodes cluster there.
		for e := c.order.Back(); e != nil; {
			node := e.Value.(*entryNode[V])
			prev := e.Prev()
			if at.Sub(node.entry.at) >= c.ttl {
				delete(c.entries, node.key)
				c.order.Remove(e)
			}
			e = prev
		}
		// If still over capacity, evict from the LRU tail.
		for c.order.Len() > 0 && len(c.entries) >= c.maxSize {
			tail := c.order.Back()
			tailNode := tail.Value.(*entryNode[V])
			delete(c.entries, tailNode.key)
			c.order.Remove(tail)
		}
	}
	node := &entryNode[V]{key: cacheKey, entry: entry[V]{value: value, found: found, at: at}}
	c.entries[cacheKey] = c.order.PushFront(node)
}
