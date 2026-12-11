package upstream

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// Kills the `i >= len(r.states)` boundary in EndpointRoundTripper: the index
// equal to the endpoint count is out of range and must be an error, not an
// index panic. Each valid index must also route to its own endpoint.
func TestEndpointRoundTripperIndexBounds(t *testing.T) {
	// A short private dir keeps the socket paths under the unix path limit.
	dir, err := os.MkdirTemp("", "ups")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	hits := map[string]chan struct{}{"a": make(chan struct{}, 8), "b": make(chan struct{}, 8)}
	var endpoints []Endpoint
	for _, name := range []string{"a", "b"} {
		path := filepath.Join(dir, name+".sock")
		ln, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		hit := hits[name]
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hit <- struct{}{}
			w.WriteHeader(http.StatusNoContent)
		})}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		endpoints = append(endpoints, Endpoint{Name: path, Network: "unix", Address: path})
	}
	r, err := New(endpoints, Options{Interval: -1})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	tests := []struct {
		name    string
		index   int
		wantErr string
		wantHit string
	}{
		{"negative", -1, "upstream: endpoint index -1 out of range (2 endpoints)", ""},
		{"first", 0, "", "a"},
		{"last", 1, "", "b"},
		{"equal to count", 2, "upstream: endpoint index 2 out of range (2 endpoints)", ""},
		{"past count", 3, "upstream: endpoint index 3 out of range (2 endpoints)", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt, err := r.EndpointRoundTripper(tt.index)
			if tt.wantErr == "" {
				if err != nil || rt == nil {
					t.Fatalf("EndpointRoundTripper(%d) = (%v, %v), want a round tripper", tt.index, rt, err)
				}
				req, reqErr := http.NewRequest(http.MethodGet, "http://docker/_ping", nil)
				if reqErr != nil {
					t.Fatal(reqErr)
				}
				resp, rtErr := rt.RoundTrip(req)
				if rtErr != nil {
					t.Fatalf("RoundTrip via index %d: %v", tt.index, rtErr)
				}
				_ = resp.Body.Close()
				for name, ch := range hits {
					want := 0
					if name == tt.wantHit {
						want = 1
					}
					if got := len(ch); got != want {
						t.Errorf("index %d: endpoint %s served %d requests, want %d", tt.index, name, got, want)
					}
					for len(ch) > 0 {
						<-ch
					}
				}
				return
			}
			if err == nil || err.Error() != tt.wantErr || rt != nil {
				t.Fatalf("EndpointRoundTripper(%d) = (%v, %v), want error %q", tt.index, rt, err, tt.wantErr)
			}
		})
	}
}
