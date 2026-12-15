package clientacl

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// TestClientCacheTTLIsTenSeconds pins the identity cache window. The tests that
// build their own cache pass a TTL in directly, so nothing else reads the
// constant's value.
func TestClientCacheTTLIsTenSeconds(t *testing.T) {
	t.Parallel()
	if clientCacheTTL != 10*time.Second {
		t.Fatalf("clientCacheTTL = %v, want 10s", clientCacheTTL)
	}
}

// TestNewACLResolveClientForClientCachesWithinTheTTL checks the production
// wiring end to end: a second lookup for the same address inside the TTL is
// served from the cache and does not list containers again.
func TestNewACLResolveClientForClientCachesWithinTheTTL(t *testing.T) {
	list := `[{"Id":"c1","Names":["/c1"],"Labels":{"team":"x"},` +
		`"NetworkSettings":{"Networks":{"appnet":{"IPAddress":"10.0.5.3"}}}}]`
	var listCalls atomic.Int32
	client := fakeDockerClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			listCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(list))
		case "/containers/c1/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Id":"c1","NetworkSettings":{"Networks":{"appnet":{"IPAddress":"10.0.5.3"}}}}`))
		default:
			t.Errorf("unexpected daemon path %q", r.URL.Path)
			http.NotFound(w, r)
		}
	}))

	lookup := newACLResolveClientForClient(client, "")
	for i := range 2 {
		got, found, err := lookup(context.Background(), mustAddr(t, "10.0.5.3"))
		if err != nil || !found || got.ID != "c1" {
			t.Fatalf("lookup %d = (%+v, found=%v, err=%v)", i, got, found, err)
		}
	}
	if n := listCalls.Load(); n != 1 {
		t.Fatalf("container list calls = %d, want 1 (second lookup inside the TTL must hit the cache)", n)
	}
}
