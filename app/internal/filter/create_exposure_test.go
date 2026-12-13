package filter

import (
	"encoding/json"
	"slices"
	"testing"
)

func lowerExposureCompat(t *testing.T, body string) *createIntent {
	t.Helper()
	req := new(containerCreateRequest)
	if err := json.Unmarshal([]byte(body), req); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	it := new(createIntent)
	lowerCompatExposure(req, it)
	return it
}

func lowerExposureLibpod(t *testing.T, body string) *createIntent {
	t.Helper()
	req := new(libpodContainerCreateRequest)
	if err := json.Unmarshal([]byte(body), req); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	it := new(createIntent)
	lowerLibpodExposure(req, it)
	return it
}

func portHosts(it *createIntent) []string {
	hosts := make([]string, 0, len(it.Ports))
	for _, port := range it.Ports {
		hosts = append(hosts, port.HostIP)
	}
	return hosts
}

func TestLowerCompatExposurePorts(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		want    []string
		unknown string
		failed  bool
	}{
		{"none", `{}`, nil, "", false},
		{"one binding", `{"HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"80"}]}}}`, []string{"127.0.0.1"}, "", false},
		{"ports in order", `{"HostConfig":{"PortBindings":{"90/tcp":[{"HostIp":"b"}],"80/tcp":[{"HostIp":"a"},{"HostIp":"c"}]}}}`, []string{"a", "c", "b"}, "", false},
		{"publish all is one more on the default address", `{"HostConfig":{"PublishAllPorts":true,"PortBindings":{"80/tcp":[{"HostIp":"a"}]}}}`, []string{"a", ""}, "", false},
		{"publish all false", `{"HostConfig":{"PublishAllPorts":false}}`, nil, "", false},
		{"publish all null", `{"HostConfig":{"PublishAllPorts":null}}`, nil, "", false},
		{"key spelled in another case", `{"HostConfig":{"PortBindings":{"80/tcp":[{"hostip":"1.2.3.4"}]}}}`, []string{"1.2.3.4"}, "", false},
		{"unknown key", `{"HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"1.2.3.4","Zed":1,"Abc":2}]}}}`, []string{"1.2.3.4"}, "Abc", false},
		{"binding list that is null", `{"HostConfig":{"PortBindings":{"80/tcp":null}}}`, nil, "", false},
		{"bindings that aren't an object", `{"HostConfig":{"PortBindings":5}}`, nil, "", true},
		{"publish all that isn't a bool", `{"HostConfig":{"PublishAllPorts":"x"}}`, nil, "", true},
		{"entry that isn't an object", `{"HostConfig":{"PortBindings":{"80/tcp":[5]}}}`, nil, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			it := lowerExposureCompat(t, tc.body)
			if tc.failed {
				if it.DecodeErr == nil {
					t.Fatal("DecodeErr = nil, want a failure")
				}
				return
			}
			if got := portHosts(it); !slices.Equal(got, tc.want) {
				t.Fatalf("ports = %q, want %q", got, tc.want)
			}
			if got := it.unknownPortKey(); got != tc.unknown {
				t.Fatalf("unknown key = %q, want %q", got, tc.unknown)
			}
			if (it.DecodeErr != nil) != tc.failed {
				t.Fatalf("DecodeErr = %v, want failure %v", it.DecodeErr, tc.failed)
			}
		})
	}
}

func TestLowerCompatExposureHostStack(t *testing.T) {
	cases := map[string]string{
		"pasta":                                "",
		"slirp4netns":                          "",
		"bridge":                               "",
		"pasta:-t,0.0.0.0/8080:80":             `network mode "pasta:-t,0.0.0.0/8080:80" carries pasta or slirp4netns options that can publish ports the port gates can't read`,
		" PASTA:x":                             `network mode " PASTA:x" carries pasta or slirp4netns options that can publish ports the port gates can't read`,
		"slirp4netns:allow_host_loopback=true": `network mode "slirp4netns:allow_host_loopback=true" carries pasta or slirp4netns options that can publish ports the port gates can't read`,
	}
	for mode, want := range cases {
		it := lowerExposureCompat(t, `{"HostConfig":{"NetworkMode":`+quoteJSON(mode)+`}}`)
		if it.HostStackReason != want {
			t.Errorf("mode %q: reason = %q, want %q", mode, it.HostStackReason, want)
		}
	}
}

func quoteJSON(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}

func TestLowerLibpodExposure(t *testing.T) {
	const stackValue = `netns "pasta" with a value can forward host ports the port gates can't read`
	cases := []struct {
		name  string
		body  string
		hosts []string
		unk   string
		stack string
		nets  []string
		fail  bool
	}{
		{"empty", `{}`, nil, "", "", nil, false},
		{"mappings and publish", `{"portmappings":[{"host_ip":"1.2.3.4","bad":1},{"container_port":80}],"publish_image_ports":true}`, []string{"1.2.3.4", "", ""}, "bad", "", nil, false},
		{"publish false", `{"publish_image_ports":false}`, nil, "", "", nil, false},
		{"mapping that isn't an object", `{"portmappings":[5]}`, nil, "", "", nil, true},
		{"publish that isn't a bool", `{"publish_image_ports":"x"}`, nil, "", "", nil, true},
		{"networks sorted", `{"networks":{"b":{},"a":{}}}`, nil, "", "", []string{"a", "b"}, false},
		{"pasta with a value", `{"netns":{"nsmode":"pasta","value":"-t,80"}}`, nil, "", stackValue, nil, false},
		{"pasta bare", `{"netns":{"nsmode":"pasta"}}`, nil, "", "", nil, false},
		{"network option", `{"network_options":{"Pasta":["-t","80"]}}`, nil, "", `network_options for "Pasta" can forward host ports the port gates can't read`, nil, false},
		{"empty network option", `{"network_options":{"pasta":[],"slirp4netns":null}}`, nil, "", "", nil, false},
		{"smallest option key", `{"network_options":{"slirp4netns":["x"],"pasta":["y"]}}`, nil, "", `network_options for "pasta" can forward host ports the port gates can't read`, nil, false},
		{"options that aren't an object", `{"network_options":5}`, nil, "", "", nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			it := lowerExposureLibpod(t, tc.body)
			if tc.fail {
				if it.DecodeErr == nil {
					t.Fatal("DecodeErr = nil, want a failure")
				}
				return
			}
			if got := portHosts(it); !slices.Equal(got, tc.hosts) {
				t.Fatalf("ports = %q, want %q", got, tc.hosts)
			}
			if got := it.unknownPortKey(); got != tc.unk {
				t.Fatalf("unknown key = %q, want %q", got, tc.unk)
			}
			if it.HostStackReason != tc.stack {
				t.Fatalf("host stack = %q, want %q", it.HostStackReason, tc.stack)
			}
			if !slices.Equal(it.Nets, tc.nets) {
				t.Fatalf("nets = %q, want %q", it.Nets, tc.nets)
			}
			if (it.DecodeErr != nil) != tc.fail {
				t.Fatalf("DecodeErr = %v, want failure %v", it.DecodeErr, tc.fail)
			}
		})
	}
}

func TestExposureNetworkRefs(t *testing.T) {
	t.Run("compat reads the mode first, then the endpoint names in order", func(t *testing.T) {
		it := lowerExposureCompat(t, `{"HostConfig":{"NetworkMode":"zeta"},"NetworkingConfig":{"EndpointsConfig":{"beta":{"NetworkID":"id-b"},"alpha":{},"zeta":{}}}}`)
		refs := compatNetworkRefs(it)
		if want := []string{"zeta", "alpha", "beta"}; !slices.Equal(refs.refs, want) {
			t.Fatalf("refs = %q, want %q", refs.refs, want)
		}
		if refs.bound["beta"] != "id-b" || refs.refusal != "" {
			t.Fatalf("bound = %v, refusal = %q", refs.bound, refs.refusal)
		}
	})
	t.Run("compat keeps an endpoint that isn't an object as a refusal", func(t *testing.T) {
		it := lowerExposureCompat(t, `{"HostConfig":{"NetworkMode":"sandbox"},"NetworkingConfig":{"EndpointsConfig":{"sandbox":7}}}`)
		if got := compatNetworkRefs(it).refusal; got != `endpoint config for "sandbox" could not be decoded` {
			t.Fatalf("refusal = %q", got)
		}
		if got := compatInternalRefs(it).refusal; got != `endpoint config for "sandbox" could not be decoded` {
			t.Fatalf("internal refusal = %q", got)
		}
	})
	t.Run("compat refuses an endpoint NetworkID that isn't a string", func(t *testing.T) {
		for _, value := range []string{`5`, `true`, `{}`, `[]`} {
			it := lowerExposureCompat(t, `{"HostConfig":{"NetworkMode":"sandbox"},"NetworkingConfig":{"EndpointsConfig":{"sandbox":{"NetworkID":`+value+`}}}}`)
			if got := compatNetworkRefs(it).refusal; got != `endpoint config for "sandbox" could not be decoded` {
				t.Fatalf("NetworkID %s: refusal = %q", value, got)
			}
			if got := compatInternalRefs(it).refusal; got != `endpoint config for "sandbox" could not be decoded` {
				t.Fatalf("NetworkID %s: internal refusal = %q", value, got)
			}
		}
		for _, value := range []string{`null`, `"id-s"`, `""`} {
			it := lowerExposureCompat(t, `{"HostConfig":{"NetworkMode":"sandbox"},"NetworkingConfig":{"EndpointsConfig":{"sandbox":{"NetworkID":`+value+`}}}}`)
			if got := compatNetworkRefs(it).refusal; got != "" {
				t.Fatalf("NetworkID %s: refusal = %q, want none", value, got)
			}
		}
	})
	t.Run("compat internal refuses an unnamed endpoint", func(t *testing.T) {
		it := lowerExposureCompat(t, `{"HostConfig":{"NetworkMode":"sandbox"},"NetworkingConfig":{"EndpointsConfig":{"":{}}}}`)
		if got := compatInternalRefs(it).refusal; got != "an endpoint config has an empty network name, so it can't be shown to be internal" {
			t.Fatalf("refusal = %q", got)
		}
	})
	t.Run("libpod joins the keys, cni_networks, or the default network", func(t *testing.T) {
		it := lowerExposureLibpod(t, `{"networks":{"b":{},"a":{}}}`)
		it.NetCNI = []string{"c", "a"}
		if want := []string{"a", "b", "c"}; !slices.Equal(libpodNetworkRefs(it).refs, want) {
			t.Fatalf("refs = %q, want %q", libpodNetworkRefs(it).refs, want)
		}
		if want := []string{"podman"}; !slices.Equal(libpodNetworkRefs(lowerExposureLibpod(t, `{}`)).refs, want) {
			t.Fatalf("default refs = %q, want %q", libpodNetworkRefs(lowerExposureLibpod(t, `{}`)).refs, want)
		}
	})
	t.Run("libpod refuses a pod join and a namespace it can't verify", func(t *testing.T) {
		if got := libpodNetworkRefs(lowerExposureLibpod(t, `{"pod":"p"}`)).refusal; got != "joining a pod shares the pod's network namespace, which allowed_networks can't verify" {
			t.Fatalf("pod refusal = %q", got)
		}
		if got := libpodNetworkRefs(lowerExposureLibpod(t, `{"netns":{"nsmode":"container","value":"x"}}`)).refusal; got != `network mode "container" joins a namespace allowed_networks can't verify` {
			t.Fatalf("netns refusal = %q", got)
		}
		if refs := libpodNetworkRefs(lowerExposureLibpod(t, `{"netns":{"nsmode":"host"}}`)); !slices.Equal(refs.refs, []string{"host"}) {
			t.Fatalf("host refs = %q", refs.refs)
		}
	})
}
