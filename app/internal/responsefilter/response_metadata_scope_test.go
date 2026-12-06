package responsefilter

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"
)

func filterJSONForTest(t *testing.T, opts Options, method, path, body string) any {
	t.Helper()
	resp := newResponseForTest(t, method, path, body)
	if err := New(opts).ModifyResponse(resp); err != nil {
		t.Fatalf("ModifyResponse: %v", err)
	}
	var got any
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	return got
}

func mustJSONValue(t *testing.T, text string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestContainerConfiguredAddressRedaction(t *testing.T) {
	t.Parallel()

	const in = `{
	  "HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"192.0.2.10","HostPort":"8080"}],"53/udp":[{"HostIp":"2001:db8::1","HostPort":"53"}],"22/tcp":null,"9/tcp":[{"HostIp":"","HostPort":"9"}]}},
	  "NetworkSettings":{"Networks":{"app":{
	    "IPAMConfig":{"IPv4Address":"172.20.0.5","IPv6Address":"2001:db8::5","LinkLocalIPs":["169.254.1.1"]},
	    "IPAddress":"172.20.0.5"
	  },"plain":{"IPAMConfig":null},"bare":{}}}
	}`
	const want = `{
	  "HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"}],"53/udp":[{"HostIp":"::","HostPort":"53"}],"22/tcp":null,"9/tcp":[{"HostIp":"","HostPort":"9"}]}},
	  "NetworkSettings":{"Networks":{"app":{
	    "IPAMConfig":{"IPv4Address":"","IPv6Address":"","LinkLocalIPs":[]},
	    "IPAddress":""
	  },"plain":{"IPAMConfig":null},"bare":{}}}
	}`

	for _, path := range []string{"/v1.45/containers/sample/json", "/libpod/containers/sample/json"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			got := filterJSONForTest(t, Options{RedactNetworkTopology: true}, http.MethodGet, path, in)
			if !reflect.DeepEqual(got, mustJSONValue(t, want)) {
				t.Errorf("response = %#v", got)
			}
			// Topology redaction off leaves the body alone.
			off := filterJSONForTest(t, Options{}, http.MethodGet, path, in)
			if !reflect.DeepEqual(off, mustJSONValue(t, in)) {
				t.Errorf("redaction off changed the body: %#v", off)
			}
		})
	}
}

func TestContainerConfiguredAddressShapesFailClosed(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{
		"port bindings array": `{"HostConfig":{"PortBindings":[]}}`,
		"port binding entry":  `{"HostConfig":{"PortBindings":{"80/tcp":["x"]}}}`,
		"bind address not ip": `{"HostConfig":{"PortBindings":{"80/tcp":[{"HostIp":"nope"}]}}}`,
		"ipam config array":   `{"NetworkSettings":{"Networks":{"a":{"IPAMConfig":[]}}}}`,
		"ipam address number": `{"NetworkSettings":{"Networks":{"a":{"IPAMConfig":{"IPv4Address":4}}}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resp := newResponseForTest(t, http.MethodGet, "/containers/sample/json", body)
			err := New(Options{RedactNetworkTopology: true}).ModifyResponse(resp)
			if !errors.Is(err, ErrResponseRejected) {
				t.Errorf("ModifyResponse error = %v, want %v", err, ErrResponseRejected)
			}
		})
	}
}

func TestContainerListConfiguredAddressUntouchedWithoutHostConfig(t *testing.T) {
	t.Parallel()
	// List entries carry no HostConfig.PortBindings or endpoint IPAMConfig; the
	// existing summary redaction still applies.
	got := filterJSONForTest(t, Options{RedactNetworkTopology: true}, http.MethodGet, "/containers/json",
		`[{"Id":"a","Ports":[{"IP":"192.0.2.1","PrivatePort":80}],"NetworkSettings":{"Networks":{"n":{"IPAMConfig":{"IPv4Address":"10.0.0.2"}}}}}]`)
	want := mustJSONValue(t, `[{"Id":"a","Ports":[{"IP":"0.0.0.0","PrivatePort":80}],"NetworkSettings":{"Networks":{"n":{"IPAMConfig":{"IPv4Address":""}}}}}]`)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("response = %#v", got)
	}
}

func TestNetworkDriverOptionsRedaction(t *testing.T) {
	t.Parallel()

	const network = `{"Name":"n","Options":{
	  "com.docker.network.bridge.name":"br-private0",
	  "com.docker.network.bridge.host_binding_ipv4":"192.0.2.1",
	  "com.docker.network.bridge.enable_icc":"false",
	  "com.docker.network.driver.mtu":"1400",
	  "parent":"eth0",
	  "macvlan_mode":"bridge",
	  "vendor.setting":"anything"}}`
	const redacted = `{"Name":"n","Options":{
	  "com.docker.network.bridge.name":"<redacted>",
	  "com.docker.network.bridge.host_binding_ipv4":"<redacted>",
	  "com.docker.network.bridge.enable_icc":"false",
	  "com.docker.network.driver.mtu":"1400",
	  "parent":"<redacted>",
	  "macvlan_mode":"bridge",
	  "vendor.setting":"<redacted>"}}`

	for _, route := range []struct{ name, path, in, want string }{
		{"inspect", "/networks/n", network, redacted},
		{"list", "/networks", "[" + network + "]", "[" + redacted + "]"},
	} {
		t.Run(route.name, func(t *testing.T) {
			t.Parallel()
			got := filterJSONForTest(t, Options{RedactNetworkTopology: true}, http.MethodGet, route.path, route.in)
			if !reflect.DeepEqual(got, mustJSONValue(t, route.want)) {
				t.Errorf("response = %#v", got)
			}
			off := filterJSONForTest(t, Options{}, http.MethodGet, route.path, route.in)
			if !reflect.DeepEqual(off, mustJSONValue(t, route.in)) {
				t.Errorf("redaction off changed the body: %#v", off)
			}
		})
	}

	for name, body := range map[string]string{
		"null options":  `{"Name":"n","Options":null}`,
		"empty options": `{"Name":"n","Options":{}}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := filterJSONForTest(t, Options{RedactNetworkTopology: true}, http.MethodGet, "/networks/n", body)
			if !reflect.DeepEqual(got, mustJSONValue(t, body)) {
				t.Errorf("response = %#v", got)
			}
		})
	}

	resp := newResponseForTest(t, http.MethodGet, "/networks/n", `{"Options":[]}`)
	if err := New(Options{RedactNetworkTopology: true}).ModifyResponse(resp); !errors.Is(err, ErrResponseRejected) {
		t.Errorf("array Options error = %v, want %v", err, ErrResponseRejected)
	}
}

func TestSecretDriverOptionsRedaction(t *testing.T) {
	t.Parallel()

	const spec = `"Spec":{"Name":"s","Labels":{"a":"b"},"Driver":{"Name":"shell","Options":{"list":"/usr/local/bin/list-secrets","path":"/srv/secrets"}}}`
	const want = `"Spec":{"Name":"s","Labels":{"a":"b"},"Driver":{"Name":"shell","Options":{"list":"<redacted>","path":"<redacted>"}}}`
	for _, route := range []struct{ name, path, in, want string }{
		{"compat inspect", "/secrets/s", `{"ID":"1",` + spec + `}`, `{"ID":"1",` + want + `}`},
		{"compat list", "/secrets", `[{"ID":"1",` + spec + `}]`, `[{"ID":"1",` + want + `}]`},
		{"libpod inspect", "/libpod/secrets/s/json", `{"ID":"1",` + spec + `}`, `{"ID":"1",` + want + `}`},
		{"libpod list", "/libpod/secrets/json", `[{"ID":"1",` + spec + `}]`, `[{"ID":"1",` + want + `}]`},
	} {
		t.Run(route.name, func(t *testing.T) {
			t.Parallel()
			got := filterJSONForTest(t, Options{RedactSensitiveData: true}, http.MethodGet, route.path, route.in)
			if !reflect.DeepEqual(got, mustJSONValue(t, route.want)) {
				t.Errorf("response = %#v", got)
			}
			off := filterJSONForTest(t, Options{}, http.MethodGet, route.path, route.in)
			if !reflect.DeepEqual(off, mustJSONValue(t, route.in)) {
				t.Errorf("redaction off changed the body: %#v", off)
			}
		})
	}

	for name, body := range map[string]string{
		"no driver":    `{"Spec":{"Name":"s"}}`,
		"null driver":  `{"Spec":{"Driver":null}}`,
		"null options": `{"Spec":{"Driver":{"Name":"x","Options":null}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := filterJSONForTest(t, Options{RedactSensitiveData: true}, http.MethodGet, "/secrets/s", body)
			if !reflect.DeepEqual(got, mustJSONValue(t, body)) {
				t.Errorf("response = %#v", got)
			}
		})
	}
	resp := newResponseForTest(t, http.MethodGet, "/secrets/s", `{"Spec":{"Driver":{"Options":[]}}}`)
	if err := New(Options{RedactSensitiveData: true}).ModifyResponse(resp); !errors.Is(err, ErrResponseRejected) {
		t.Errorf("array Options error = %v, want %v", err, ErrResponseRejected)
	}
}
