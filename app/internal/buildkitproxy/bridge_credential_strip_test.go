package buildkitproxy

import (
	"io"
	"net/http"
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
			daemon := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = append(seen, r.Header.Clone())
				mu.Unlock()
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusOK)
			})
			tb := newTestBridge(t, EndpointGRPC, allowAllPolicy, DefaultLimits(), daemon)

			for name, headers := range map[string][][2]string{
				"valid":     {{headercredential.HeaderName, secret}},
				"lowercase": {{"x-sockguard-credential", secret}},
				"repeated":  {{headercredential.HeaderName, secret}, {headercredential.HeaderName, "junk"}},
			} {
				req := newGRPCRequest(t, tc.path, "")
				for _, h := range headers {
					req.Header.Add(h[0], h[1])
				}
				resp, err := tb.driver.RoundTrip(req)
				if err != nil {
					t.Fatalf("%s: RoundTrip: %v", name, err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}

			mu.Lock()
			defer mu.Unlock()
			if len(seen) == 0 {
				t.Fatal("the daemon never saw a request, so the absence check is vacuous")
			}
			for _, h := range seen {
				for k, vs := range h {
					if strings.EqualFold(k, headercredential.HeaderName) || strings.Contains(strings.Join(vs, ","), "ca11ab1e") {
						t.Errorf("daemon received the client credential in header %q: %v", k, vs)
					}
				}
			}
		})
	}
}
