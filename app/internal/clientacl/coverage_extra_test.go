package clientacl

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// A cached identity whose verification fails while another caller has already
// evicted the entry must fall through to a fresh resolve, not reuse the entry.
func TestClientCacheReResolvesWhenEntryEvictedDuringVerification(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	resolves := 0
	cache := newClientCache(10*time.Second, 4, func() time.Time { return now },
		func(context.Context, netip.Addr) (resolvedClient, bool, error) {
			resolves++
			return resolvedClient{ID: "fresh"}, true, nil
		})
	ip := mustAddr(t, "10.0.0.9")
	if _, _, err := cache.Lookup(context.Background(), ip); err != nil {
		t.Fatal(err)
	}

	cache.verifyLive = func(context.Context, string, netip.Addr) bool {
		cache.mu.Lock()
		defer cache.mu.Unlock()
		for key, elem := range cache.entries {
			delete(cache.entries, key)
			cache.order.Remove(elem)
		}
		return false
	}
	client, found, err := cache.Lookup(context.Background(), ip)
	if err != nil || !found || client.ID != "fresh" {
		t.Fatalf("lookup = (%+v, %v, %v), want fresh re-resolve", client, found, err)
	}
	if resolves != 2 {
		t.Fatalf("resolves = %d, want 2", resolves)
	}
}

func TestMiddlewareWithRoundTripperIdentityStageNeverUsesTransport(t *testing.T) {
	rt := roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("identity stage must not contact the daemon")
	})
	opts := Options{
		AllowedCIDRs:    []string{"10.0.0.0/8"},
		ContainerLabels: ContainerLabelOptions{Enabled: true},
		Stage:           StageIdentity,
	}
	handler := MiddlewareWithRoundTripper(rt, testLogger(), opts)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	for remote, want := range map[string]int{"10.0.0.1:1": http.StatusNoContent, "192.0.2.1:1": http.StatusForbidden} {
		req := httptest.NewRequest(http.MethodGet, "/version", nil)
		req.RemoteAddr = remote
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("remote %s status = %d, want %d", remote, rec.Code, want)
		}
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
