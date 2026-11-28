package upstream

import (
	"context"
	"errors"
)

type requestAffinityKey struct{}

// EndpointIdentity is a comparable identity for the endpoint selected for one
// request. Caches key on the identity itself to isolate distinct resolvers as
// well as their endpoints.
type EndpointIdentity struct {
	resolver *Resolver
	state    *endpointState
}

// Index returns the endpoint's position in its resolver, or zero for an
// unpinned request. Use it only in state owned by one resolver.
func (e EndpointIdentity) Index() int {
	if e.state == nil {
		return 0
	}
	return e.state.index
}

// PinnedEndpoint returns the endpoint identity supplied by PinRequest, or a
// zero identity when the context belongs to an unpinned operation.
func PinnedEndpoint(ctx context.Context) EndpointIdentity {
	identity, _ := ctx.Value(requestAffinityKey{}).(EndpointIdentity)
	return identity
}

// PinRequest snapshots endpoint selection for all dispatch and side calls
// made with this request context. A nested caller keeps the original binding.
func (r *Resolver) PinRequest(ctx context.Context) context.Context {
	if PinnedEndpoint(ctx).resolver != nil {
		return ctx
	}
	return context.WithValue(ctx, requestAffinityKey{}, EndpointIdentity{resolver: r, state: r.activeState()})
}

func (r *Resolver) requestState(pinned EndpointIdentity) (*endpointState, error) {
	state := pinned.state
	switch {
	case pinned.resolver == nil:
		state = r.activeState()
	case pinned.resolver != r:
		return nil, errors.New("upstream: request pinned to a different resolver")
	}
	if state == nil {
		return nil, ErrNoEndpoints
	}
	return state, nil
}
