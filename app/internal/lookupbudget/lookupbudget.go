// Package lookupbudget caps how many upstream inspects one request may spend
// naming the members of a network or pod.
//
// Narrowing a network, service or pod response judges every attached container
// or service with its own inspect, and nothing bounds how many a response
// names. The budget rides on the request context so every layer that narrows
// the same response (owner isolation and visibility) draws from one pool,
// across network items and resource kinds. Only lookups that actually dial the
// daemon are charged: a memo hit, or labels or pattern metadata an earlier layer already left on
// the request, costs nothing.
package lookupbudget

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
)

// DefaultLimit is the number of daemon lookups one request may spend on
// membership narrowing.
const DefaultLimit = 256

// ErrExceeded reports that the request's membership lookup budget is spent.
// Callers fail closed on it before issuing the lookup that would exceed it.
var ErrExceeded = errors.New("membership lookup budget exceeded")

// Budget counts membership lookups for one request. The zero value allows none;
// use New.
type Budget struct {
	limit int64
	used  atomic.Int64
}

// New returns a budget that allows limit lookups.
func New(limit int) *Budget {
	return &Budget{limit: int64(limit)}
}

// Charge spends one lookup, or returns ErrExceeded when none is left. A nil
// budget allows everything. It is safe for concurrent use.
func (b *Budget) Charge() error {
	if b == nil {
		return nil
	}
	if b.used.Add(1) > b.limit {
		return ErrExceeded
	}
	return nil
}

// Used reports how many lookups have been charged, counting refused ones only
// up to the limit.
func (b *Budget) Used() int {
	if b == nil {
		return 0
	}
	return int(min(b.used.Load(), b.limit))
}

type contextKey struct{}

// WithBudget returns ctx carrying b.
func WithBudget(ctx context.Context, b *Budget) context.Context {
	return context.WithValue(ctx, contextKey{}, b)
}

// FromContext returns the budget on ctx, or nil when there is none.
func FromContext(ctx context.Context) *Budget {
	b, _ := ctx.Value(contextKey{}).(*Budget)
	return b
}

// Charge spends one lookup from the budget on ctx. A context with no budget
// has no cap, which only a path that never went through Attach can reach.
func Charge(ctx context.Context) error {
	return FromContext(ctx).Charge()
}

// Attach returns r carrying a DefaultLimit budget, or r itself when it already
// carries one. Each layer that narrows a response calls it before handing the
// request down, so whichever layer is outermost creates the budget the other
// reuses.
func Attach(r *http.Request) *http.Request {
	if FromContext(r.Context()) != nil {
		return r
	}
	return r.WithContext(WithBudget(r.Context(), New(DefaultLimit)))
}
