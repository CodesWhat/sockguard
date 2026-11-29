package upstream

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEndpointIdentityIndex(t *testing.T) {
	t.Parallel()

	if got := PinnedEndpoint(context.Background()).Index(); got != 0 {
		t.Fatalf("unpinned Index() = %d, want 0", got)
	}

	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	resolver, err := New([]Endpoint{
		{Network: "tcp", Address: srv.Listener.Addr().String()},
		{Network: "tcp", Address: srv.Listener.Addr().String()},
	}, Options{Interval: -1})
	if err != nil {
		t.Fatal(err)
	}
	for i := range resolver.states {
		resolver.states[i].known.Store(true)
		resolver.states[i].healthy.Store(i == 1)
	}
	ctx := resolver.PinRequest(context.Background())
	if got := PinnedEndpoint(ctx).Index(); got != 1 {
		t.Fatalf("pinned Index() = %d, want 1", got)
	}
}

func TestDialRequestRejectsForeignResolverPin(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	newResolver := func() *Resolver {
		r, err := New([]Endpoint{{Network: "tcp", Address: srv.Listener.Addr().String()}}, Options{Interval: -1})
		if err != nil {
			t.Fatal(err)
		}
		r.states[0].known.Store(true)
		r.states[0].healthy.Store(true)
		return r
	}
	owner, other := newResolver(), newResolver()

	ctx := owner.PinRequest(context.Background())
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://docker/_ping", nil)
	conn, _, err := other.DialRequest(context.Background(), req)
	if err == nil {
		_ = conn.Close()
		t.Fatal("DialRequest accepted a request pinned to a different resolver")
	}
}
