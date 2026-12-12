package filter

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// manyEndpointsBody is a privileged create that also names n networks, so the
// request is denied at the first host-access check and everything after it is
// work the inspector shouldn't spend on it.
func manyEndpointsBody(n int) string {
	var b strings.Builder
	b.WriteString(`{"Image":"alpine","HostConfig":{"Privileged":true},"NetworkingConfig":{"EndpointsConfig":{`)
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"net%05d":{}`, i)
	}
	b.WriteString(`}}}`)
	return b.String()
}

// BenchmarkInspectCompatDeniedManyEndpoints runs the compat inspector over a
// body that is denied early and carries n endpoint configs. Time per entry
// should hold steady as n doubles.
func BenchmarkInspectCompatDeniedManyEndpoints(b *testing.B) {
	policy := newContainerCreatePolicy(ContainerCreateOptions{})
	for _, n := range []int{500, 1000, 2000, 4000} {
		body := manyEndpointsBody(n)
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))
				reason, err := policy.inspect(nil, req, "/containers/create")
				if err != nil || reason != "container create denied: privileged containers are not allowed" {
					b.Fatalf("reason = %q, err = %v", reason, err)
				}
			}
		})
	}
}

// BenchmarkLowerCompatNetworksMany lowers n endpoint configs and the network
// name set they make up.
func BenchmarkLowerCompatNetworksMany(b *testing.B) {
	for _, n := range []int{500, 1000, 2000, 4000} {
		req := new(containerCreateRequest)
		req.HostConfig.NetworkMode = "net00001"
		req.NetworkingConfig.EndpointsConfig = make(map[string]*networkEndpointConfig, n)
		for i := range n {
			req.NetworkingConfig.EndpointsConfig[fmt.Sprintf("net%05d", i)] = &networkEndpointConfig{}
		}
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				it := acquireCreateIntent()
				lowerCompatNetworks(req, it)
				releaseCreateIntent(it)
			}
		})
	}
}

func TestLowerCompatNetworksNets(t *testing.T) {
	cases := []struct {
		name string
		mode string
		eps  []string
		want []string
	}{
		{"none", "", nil, nil},
		{"mode only", "mynet", nil, []string{"mynet"}},
		{"keyword mode", "host", []string{"b", "a"}, []string{"a", "b"}},
		{"mode among endpoints", "m", []string{"z", "a"}, []string{"a", "m", "z"}},
		{"mode duplicates endpoint", "b", []string{"c", "b", "a"}, []string{"a", "b", "c"}},
		{"empty endpoint name", "", []string{"", "a"}, []string{"", "a"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := new(containerCreateRequest)
			req.HostConfig.NetworkMode = tc.mode
			if tc.eps != nil {
				req.NetworkingConfig.EndpointsConfig = map[string]*networkEndpointConfig{}
				for _, name := range tc.eps {
					req.NetworkingConfig.EndpointsConfig[name] = &networkEndpointConfig{}
				}
			}
			it := acquireCreateIntent()
			defer releaseCreateIntent(it)
			lowerCompatNetworks(req, it)
			if !slices.Equal(it.Nets, tc.want) {
				t.Fatalf("Nets = %q, want %q", it.Nets, tc.want)
			}
		})
	}
}
