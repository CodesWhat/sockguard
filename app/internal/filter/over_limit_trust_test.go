package filter

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
)

// countingRegistry answers every signature lookup with status and counts them.
func countingRegistry(t *testing.T, status int) (host string, requests *atomic.Int32) {
	t.Helper()
	requests = new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(status)
	}))
	t.Cleanup(server.Close)
	return strings.TrimPrefix(server.URL, "http://"), requests
}

// A create inside every limit that trust refuses, whether the image is
// unsigned or the registry is failing, is answered as it is without the block:
// no ask and not one extra registry request.
func TestOverLimitTrustFailureInsideTheLimitsNeverAsks(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusServiceUnavailable} {
		for _, hold := range []bool{false, true} {
			t.Run(http.StatusText(status), func(t *testing.T) {
				t.Parallel() // most of the time goes on registry retries
				host, requests := countingRegistry(t, status)
				image := host + "/acme/app:1"
				trusted := func(c *holdHarnessConfig) {
					trust := ImageTrustOptions{
						Mode:               "enforce",
						AllowedSigningKeys: []SigningKeyOptions{{PEM: generateTestECDSAPEM(t)}},
						AllowedRegistries:  []string{host},
						VerifyTimeout:      "5s",
					}
					c.policyConfig.ContainerCreate.AllowedImages = []string{image}
					c.policyConfig.ContainerCreate.ImageTrust = trust
					c.policyConfig.LibpodContainerCreate.AllowedImages = []string{image}
					c.policyConfig.LibpodContainerCreate.ImageTrust = trust
				}
				for _, route := range createRoutes {
					body := route.body(createBody{image: image})

					control := newOverLimitHarness(t, false, nil, trusted)
					requests.Store(0)
					want := control.do(createRequest(route.path, body))
					baseline := requests.Load()
					if baseline == 0 {
						t.Fatal("the control never reached the registry; the case proves nothing")
					}

					h := newOverLimitHarness(t, false, overLimitBlock(), trusted)
					requests.Store(0)
					got := h.do(createRequest(route.path, body))
					if n := requests.Load(); n != baseline {
						t.Errorf("%s: %d registry requests, want the %d a rule without the block makes", route.name, n, baseline)
					}
					assertFirstRefusal(t, got, want, h)

					if hold {
						held := newOverLimitHarness(t, true, overLimitBlock(), trusted)
						requests.Store(0)
						assertFirstRefusal(t, held.do(createRequest(route.path, body)), want, held)
						if n := requests.Load(); n != baseline {
							t.Errorf("%s hold: %d registry requests, want %d", route.name, n, baseline)
						}
					}
				}
			})
		}
	}
}

// The passes of a rule with over_limit share the profile's image trust state,
// so the block loads no trust root of its own, and a failed load is never read
// as something an operator can approve.
func TestOverLimitSharesImageTrustState(t *testing.T) {
	original := loadLiveTrustedRoot
	t.Cleanup(func() { loadLiveTrustedRoot = original })
	loads := 0
	loadLiveTrustedRoot = func() (root.TrustedMaterial, error) {
		loads++
		return nil, errors.New("TUF mirror unreachable")
	}
	keyless := func(c *holdHarnessConfig) {
		trust := ImageTrustOptions{
			Mode:           "enforce",
			AllowedKeyless: []KeylessOptions{{Issuer: "https://accounts.google.com", SubjectPattern: ".*@example.com"}},
		}
		c.policyConfig.ContainerCreate.ImageTrust = trust
		c.policyConfig.LibpodContainerCreate.ImageTrust = trust
	}

	control := newOverLimitHarness(t, false, nil, keyless)
	baseline := loads
	for _, hold := range []bool{false, true} {
		loads = 0
		h := newOverLimitHarness(t, hold, overLimitBlock(), keyless)
		if loads != baseline {
			t.Fatalf("hold=%t: %d trust root loads, want the %d a rule without the block makes", hold, loads, baseline)
		}
		for _, route := range createRoutes {
			for _, body := range []string{route.body(createBody{}), route.body(createBody{pids: 500})} {
				assertFirstRefusal(t, h.do(createRequest(route.path, body)), control.do(createRequest(route.path, body)), h)
			}
		}
	}
}
