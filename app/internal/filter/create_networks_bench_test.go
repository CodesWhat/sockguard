package filter

import (
	"fmt"
	"log/slog"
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

// manyVolumesBody is a create that names n Config.Volumes. Privileged makes it
// a body the first host-access check denies.
func manyVolumesBody(n int, privileged bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, `{"Image":"alpine","HostConfig":{"Privileged":%t},"Volumes":{`, privileged)
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"vol%05d:/data%05d:ro":{}`, i, i)
	}
	b.WriteString(`}}`)
	return b.String()
}

// manyLibpodNetworksBody is manyEndpointsBody for the libpod shape.
func manyLibpodNetworksBody(n int, privileged bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, `{"image":"alpine","privileged":%t,"systemd":"false","Networks":{`, privileged)
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"net%05d":{}`, i)
	}
	b.WriteString(`}}`)
	return b.String()
}

// BenchmarkInspectCompatDeniedManyVolumes and the libpod networks benchmark
// below run an inspector over a body denied by the first host-access check.
// Time per entry should hold steady as n doubles.
func BenchmarkInspectCompatDeniedManyVolumes(b *testing.B) {
	policy := newContainerCreatePolicy(ContainerCreateOptions{})
	for _, n := range []int{500, 1000, 2000, 4000} {
		body := manyVolumesBody(n, true)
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

func BenchmarkInspectLibpodDeniedManyNetworks(b *testing.B) {
	policy := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})
	for _, n := range []int{500, 1000, 2000, 4000} {
		body := manyLibpodNetworksBody(n, true)
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				req := httptest.NewRequest(http.MethodPost, "/libpod/containers/create", strings.NewReader(body))
				reason, err := policy.inspect(nil, req, "/libpod/containers/create")
				if err != nil || reason != "libpod container create denied: privileged containers are not allowed" {
					b.Fatalf("reason = %q, err = %v", reason, err)
				}
			}
		})
	}
}

// inspectedIntentLen runs inspect and returns how many entries it lowered into
// a slice. A fresh intent seeded into the pool is the one inspect takes, and
// the pool hands it back as inspect released it, unreset. The pool may drop an
// entry, which reads as zero, so it retries and keeps the largest reading.
func inspectedIntentLen(t *testing.T, inspect func() (string, error), lenOf func(*createIntent) int) (string, int) {
	t.Helper()
	var reason string
	most := 0
	for range 20 {
		createIntentPool.Put(new(createIntent))
		var err error
		reason, err = inspect()
		if err != nil {
			t.Fatal(err)
		}
		it, _ := createIntentPool.Get().(*createIntent)
		if it != nil {
			most = max(most, lenOf(it))
		}
	}
	return reason, most
}

// TestInspectDenyBeforeLoweringLargeFields pins that a body an early check
// denies doesn't pay to lower the field that grows with it: the mounts of the
// compat inspector and the endpoints of the libpod one. The same body without
// the denying field is the control, which lowers them.
func TestInspectDenyBeforeLoweringLargeFields(t *testing.T) {
	// Small enough that the intent is still recycled, which is how the test
	// sees what it lowered.
	const n = 30
	compat := newContainerCreatePolicy(ContainerCreateOptions{})
	libpod := newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{})
	run := func(p interface {
		inspect(*slog.Logger, *http.Request, string) (string, error)
	}, path, body string) func() (string, error) {
		return func() (string, error) {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			return p.inspect(nil, req, path)
		}
	}
	mountsLen := func(it *createIntent) int { return len(it.Mounts) }
	endpointsLen := func(it *createIntent) int { return len(it.Endpoints) }

	cases := []struct {
		name       string
		denied     func() (string, error)
		control    func() (string, error)
		lenOf      func(*createIntent) int
		wantDenied string
	}{
		{
			name:       "compat mounts",
			denied:     run(compat, "/containers/create", manyVolumesBody(n, true)),
			control:    run(compat, "/containers/create", manyVolumesBody(n, false)),
			lenOf:      mountsLen,
			wantDenied: "container create denied: privileged containers are not allowed",
		},
		{
			name:       "libpod endpoints",
			denied:     run(libpod, "/libpod/containers/create", manyLibpodNetworksBody(n, true)),
			control:    run(libpod, "/libpod/containers/create", manyLibpodNetworksBody(n, false)),
			lenOf:      endpointsLen,
			wantDenied: "libpod container create denied: privileged containers are not allowed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, controlLen := inspectedIntentLen(t, tc.control, tc.lenOf)
			if controlLen < n {
				t.Fatalf("control lowered %d entries, want at least %d", controlLen, n)
			}
			reason, deniedLen := inspectedIntentLen(t, tc.denied, tc.lenOf)
			if reason != tc.wantDenied {
				t.Fatalf("reason = %q, want %q", reason, tc.wantDenied)
			}
			if deniedLen != 0 {
				t.Fatalf("a denied body lowered %d entries before the denial", deniedLen)
			}
		})
	}
}
