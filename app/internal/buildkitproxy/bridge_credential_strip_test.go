package buildkitproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
)

// TestBridgeStripsClientCredentialBeforeForwarding covers the streams that
// arrive after a 101 upgrade: the serve chain's carrier layer never sees their
// headers, so the bridge must drop the client credential itself before any
// forwarder clones the headers to the daemon.
func TestBridgeStripsClientCredentialBeforeForwarding(t *testing.T) {
	const secret = "sgc1_canary_" + "ca11ab1eca11ab1eca11ab1eca11ab1eca11ab1eca11ab1eca11ab1eca11ab1e"

	cases := []struct {
		name string
		path string
	}{
		{"plain passthrough forward", "/grpc.health.v1.Health/Check"},
		{"control info mediated forward", "/moby.buildkit.v1.Control/Info"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var seen []http.Header
			var seenTrailers []http.Header
			daemon := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				// Trailers are only complete once the body has been read to EOF.
				mu.Lock()
				seen = append(seen, r.Header.Clone())
				seenTrailers = append(seenTrailers, r.Trailer.Clone())
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			})
			tb := newTestBridge(t, EndpointGRPC, allowAllPolicy, DefaultLimits(), daemon)
			receipts := func() int {
				mu.Lock()
				defer mu.Unlock()
				return len(seen)
			}
			forward := func(name string, req *http.Request) {
				t.Helper()
				before := receipts()
				resp, err := tb.driver.RoundTrip(req)
				if err != nil {
					t.Fatalf("%s: RoundTrip: %v", name, err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if got := receipts() - before; got != 1 {
					t.Fatalf("%s: daemon received %d requests, want 1", name, got)
				}
			}

			for name, headers := range map[string][][2]string{
				"valid":     {{headercredential.HeaderName, secret}},
				"lowercase": {{"x-sockguard-credential", secret}},
				"repeated":  {{headercredential.HeaderName, secret}, {headercredential.HeaderName, "junk"}},
			} {
				req := newGRPCRequest(t, tc.path, "")
				for _, h := range headers {
					req.Header.Add(h[0], h[1])
				}
				forward(name, req)
			}

			// A declared HTTP/2 request trailer carrying the credential, sent over
			// the real h2 tunnel on a body
			// that is a valid empty gRPC message so mediation lets it through.
			for _, name := range []string{headercredential.HeaderName, "x-sockguard-credential"} {
				req := newGRPCRequest(t, tc.path, "\x00\x00\x00\x00\x00")
				req.Trailer = http.Header{name: {secret}, "X-Keep-Trailer": {"kept"}}
				forward("trailer "+name, req)
			}

			mu.Lock()
			defer mu.Unlock()
			for _, h := range seen {
				for k, vs := range h {
					if strings.EqualFold(k, headercredential.HeaderName) || strings.Contains(strings.Join(vs, ","), "ca11ab1e") {
						t.Errorf("daemon received the client credential in header %q: %v", k, vs)
					}
				}
			}
			for _, tr := range seenTrailers {
				for k, vs := range tr {
					if strings.EqualFold(k, headercredential.HeaderName) || strings.Contains(strings.Join(vs, ","), "ca11ab1e") {
						t.Errorf("daemon received the client credential in trailer %q: %v", k, vs)
					}
				}
			}
		})
	}
}

// TestBridgeStripsClientCredentialTrailerAtStreamEntry hands handleStream a
// stream whose request trailer map carries the credential, declared with a
// value and undeclared with none, and checks the bridge drops it from the
// inbound request itself. The forwarders build their own outgoing request, so
// what the daemon sees cannot show whether the strip happened; the inbound map
// is where a later clone or a future forwarder would pick the credential up.
func TestBridgeStripsClientCredentialTrailerAtStreamEntry(t *testing.T) {
	const secret = "sgc1_canary_" + "ca11ab1eca11ab1eca11ab1eca11ab1eca11ab1eca11ab1eca11ab1eca11ab1e"
	for name, trailer := range map[string]http.Header{
		"declared with a value":  {headercredential.HeaderName: {secret}, "X-Keep-Trailer": {"kept"}},
		"declared lowercase":     {"x-sockguard-credential": {secret}, "X-Keep-Trailer": {"kept"}},
		"declared, no value yet": {headercredential.HeaderName: nil, "X-Keep-Trailer": {"kept"}},
	} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeClientLeg{resp: &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader("")),
			}}
			b := newUnitTestBridge(t, fake)
			req := httptest.NewRequest(http.MethodPost, "/grpc.health.v1.Health/Check", nil)
			req.Trailer = trailer
			req.Header.Set(headercredential.HeaderName, secret)

			b.handleStream(httptest.NewRecorder(), req)

			if fake.gotReq == nil {
				t.Fatal("the stream never reached the client leg, so the check is vacuous")
			}
			for k := range req.Trailer {
				if strings.EqualFold(k, headercredential.HeaderName) {
					t.Errorf("credential trailer %q survived on the inbound request", k)
				}
			}
			if req.Trailer.Get("X-Keep-Trailer") != "kept" {
				t.Errorf("an unrelated trailer was dropped: %v", req.Trailer)
			}
			for k := range fake.gotReq.Header {
				if strings.EqualFold(k, headercredential.HeaderName) {
					t.Errorf("credential header %q reached the client leg", k)
				}
			}
			for k := range fake.gotReq.Trailer {
				if strings.EqualFold(k, headercredential.HeaderName) {
					t.Errorf("credential trailer %q reached the client leg", k)
				}
			}
		})
	}
}
