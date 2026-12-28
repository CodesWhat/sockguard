package filter

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestContainerCreateNetworkModeOptions(t *testing.T) {
	create := func(p containerCreatePolicy, hostConfig, networking string) string {
		t.Helper()
		body := `{"Image":"busybox:1","HostConfig":` + hostConfig + `,"NetworkingConfig":` + networking + `}`
		r := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))
		reason, err := p.inspect(nil, r, "/containers/create")
		if err != nil {
			t.Fatalf("inspect(%s) error = %v", body, err)
		}
		return reason
	}
	const denied = "container create denied: endpoint "
	noAliases := EndpointConfigOptions{DenyAliases: true}
	for _, tc := range []struct {
		name, mode string
		opts       EndpointConfigOptions
		want       string
	}{
		{"address", "app:ip=10.0.0.5", EndpointConfigOptions{}, denied + "static IP configuration is not allowed"},
		{"IPv6 address", "app:alias=web,ip6=fd00::5", EndpointConfigOptions{}, denied + "static IP configuration is not allowed"},
		{"address on the default network", "bridge:ip=10.0.0.5", EndpointConfigOptions{}, denied + "static IP configuration is not allowed"},
		{"address allowed", "app:ip=10.0.0.5", EndpointConfigOptions{AllowStaticAddressing: true}, ""},
		{"MAC", "app:mac=02:42:0a:00:00:05", EndpointConfigOptions{}, denied + "MAC address is not allowed"},
		{"MAC allowed", "app:mac=02:42:0a:00:00:05", EndpointConfigOptions{AllowMACPinning: true}, ""},
		{"interface name", "app:interface_name=eth9", EndpointConfigOptions{}, denied + "driver options are not allowed"},
		{"unknown option", "app:isolate=true", EndpointConfigOptions{}, denied + "driver options are not allowed"},
		{"alias by default", "app:alias=web", EndpointConfigOptions{}, ""},
		{"alias denied", "app:alias=web", noAliases, denied + "aliases are not allowed"},
		{"no options", "app", noAliases, ""},
		{"network named like a mode", "Pasta:ip=10.0.0.5", EndpointConfigOptions{}, denied + "static IP configuration is not allowed"},
		{"network named service", "service:alias=web", noAliases, denied + "aliases are not allowed"},
		{"empty options", "app:", noAliases, ""},
		{"pasta options", "pasta:-t,8080", noAliases, ""},
		{"slirp4netns options", "slirp4netns:mtu=1500", noAliases, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hostConfig := `{"NetworkMode":"` + tc.mode + `"}`
			if got := create(containerCreatePolicy{endpointConfig: tc.opts}, hostConfig, `{}`); got != tc.want {
				t.Errorf("reason = %q, want %q", got, tc.want)
			}
			if got := create(containerCreatePolicy{allowEndpointConfig: true}, hostConfig, `{}`); got != "" {
				t.Errorf("allow_endpoint_config: reason = %q, want none", got)
			}
		})
	}

	const dnsNames = `{"EndpointsConfig":{"bridge":{"DNSNames":["web"]}}}`
	if got, want := create(containerCreatePolicy{endpointConfig: noAliases}, `{}`, dnsNames), denied+"aliases are not allowed"; got != want {
		t.Errorf("DNSNames: reason = %q, want %q", got, want)
	}
	if got := create(containerCreatePolicy{}, `{}`, dnsNames); got != "" {
		t.Errorf("DNSNames with aliases allowed: reason = %q, want none", got)
	}
	got := denyEndpointConfigReason(networkEndpointConfig{DNSNames: []string{"web"}}, false, noAliases, "network connect")
	if want := "network connect denied: endpoint aliases are not allowed"; got != want {
		t.Errorf("connect DNSNames: reason = %q, want %q", got, want)
	}
}
