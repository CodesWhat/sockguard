package upstream

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequestAffinityKeepsDispatchAndUpgradeOnSelectedEndpoint(t *testing.T) {
	t.Parallel()

	servePath := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.Path)
	})
	primary := httptest.NewServer(servePath)
	t.Cleanup(primary.Close)
	standby := httptest.NewServer(servePath)
	t.Cleanup(standby.Close)
	resolver, err := New([]Endpoint{
		{Network: "tcp", Address: primary.Listener.Addr().String(), BasePath: "/primary"},
		{Network: "tcp", Address: standby.Listener.Addr().String(), BasePath: "/standby"},
	}, Options{Interval: -1})
	if err != nil {
		t.Fatal(err)
	}
	resolver.states[0].known.Store(true)
	resolver.states[0].healthy.Store(true)
	resolver.states[1].known.Store(true)
	resolver.states[1].healthy.Store(true)
	ctx := resolver.PinRequest(t.Context())

	check := func(req *http.Request, want string) {
		t.Helper()
		resp, err := resolver.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(resp.Body)
		if err != nil || string(got) != want {
			t.Fatalf("path = %q, err=%v, want %q", got, err, want)
		}
	}
	check(httptest.NewRequestWithContext(ctx, http.MethodGet, "http://docker/info", nil), "/primary/info")
	resolver.states[0].healthy.Store(false)
	check(httptest.NewRequestWithContext(ctx, http.MethodGet, "http://docker/_ping", nil), "/primary/_ping")
	nextCtx := resolver.PinRequest(t.Context())
	check(httptest.NewRequestWithContext(nextCtx, http.MethodGet, "http://docker/_ping", nil), "/standby/_ping")

	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://docker/_ping", nil)
	checkDial := func(ctx context.Context, req *http.Request) {
		t.Helper()
		conn, upstreamReq, err := resolver.DialRequest(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if got := conn.RemoteAddr().String(); got != primary.Listener.Addr().String() {
			t.Fatalf("dialed %q, want %q", got, primary.Listener.Addr())
		}
		if got := upstreamReq.URL.Path; got != "/primary/_ping" {
			t.Fatalf("dial path = %q, want /primary/_ping", got)
		}
	}
	checkDial(ctx, req)
	checkDial(ctx, req.WithContext(t.Context()))
	checkDial(t.Context(), req)
	if conn, _, err := resolver.DialRequest(nextCtx, req); err == nil {
		conn.Close()
		t.Fatal("raw dial accepted conflicting endpoint bindings")
	}
	if got := PinnedEndpoint(resolver.PinRequest(ctx)); got != PinnedEndpoint(ctx) {
		t.Fatal("re-pinning changed endpoint binding")
	}
	if resp, err := NewSingleSocket("/unused-other.sock").RoundTrip(req); err == nil {
		resp.Body.Close()
		t.Fatal("transport accepted an endpoint binding from another resolver")
	}

	primary.Close()
	if resp, err := resolver.RoundTrip(req); err == nil {
		resp.Body.Close()
		t.Fatal("pinned request succeeded after endpoint shut down")
	}
	if conn, _, err := resolver.DialRequest(ctx, req); err == nil {
		conn.Close()
		t.Fatal("pinned raw dial succeeded after endpoint shut down")
	}
}
