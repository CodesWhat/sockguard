package filter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

var testContainerNames = ContainerNameOptions{Allowed: []string{"web", "app-*", "*_proj-web-*", "Svc.Internal"}}

func containerNamesGuardOptions() ResourceLimitGuardOptions {
	var opts ResourceLimitGuardOptions
	opts.ContainerNames = testContainerNames
	// The stored-network host check isn't under test here.
	opts.Service.AllowHostNetwork = true
	return opts
}

// refusedName is the refusal of one name, without the subject in front.
func refusedName(kind, quoted string) string {
	return " denied: " + kind + " " + quoted + " is not allowed by request_body.container_names.allowed"
}

type containerNamesCase struct {
	name string
	path string
	body string
	// want is a substring of the refusal. Empty means the request is forwarded.
	want   string
	status int
}

func runContainerNamesCases(t *testing.T, opts ResourceLimitGuardOptions, cases []containerNamesCase) {
	t.Helper()
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			out := runResourceGuardRequest(t, opts, http.MethodPost, tt.path, tt.body, "")
			if tt.want == "" {
				if out.forwarded != 1 || out.forwardedBody != tt.body {
					t.Fatalf("status=%d forwarded=%d body=%q, want the request forwarded unchanged; reason: %s", out.status, out.forwarded, out.forwardedBody, out.body)
				}
				return
			}
			status := tt.status
			if status == 0 {
				status = http.StatusForbidden
			}
			if out.status != status || out.forwarded != 0 || !strings.Contains(out.meta.Reason, tt.want) {
				t.Fatalf("status=%d forwarded=%d reason=%q, want %d with %q", out.status, out.forwarded, out.meta.Reason, status, tt.want)
			}
		})
	}
}

func TestContainerNamesDockerCreate(t *testing.T) {
	const create = "/containers/create"
	endpoint := func(fields string) string {
		return `{"NetworkingConfig":{"EndpointsConfig":{"shared":{` + fields + `}}}}`
	}
	runContainerNamesCases(t, containerNamesGuardOptions(), []containerNamesCase{
		{name: "no names", path: create, body: `{"Image":"a"}`},
		{name: "empty body", path: create},
		{name: "empty names", path: create + "?name=", body: `{"Hostname":"","NetworkingConfig":{"EndpointsConfig":{"n":{"Aliases":null},"m":null}}}`},
		{name: "allowed name", path: create + "?name=web", body: `{}`},
		{name: "upper case name", path: "/v1.45" + create + "?name=WEB", body: `{}`},
		{name: "one leading slash", path: create + "?name=%2Fweb", body: `{}`},
		{name: "two leading slashes", path: create + "?name=%2F%2Fweb", body: `{}`, want: "container create" + refusedName("name", `"//web"`)},
		{name: "refused name", path: create + "?name=db", body: `{}`, want: "container create" + refusedName("name", `"db"`)},
		{name: "refused name, versioned", path: "/v1.45" + create + "?name=db", body: `{}`, want: refusedName("name", `"db"`)},
		{name: "trailing dot", path: create + "?name=web.", body: `{}`, want: refusedName("name", `"web."`)},
		{name: "repeated name", path: create + "?name=web&name=db", body: `{}`, want: "ambiguous name query parameter"},
		{name: "miscased name parameter", path: create + "?Name=db", body: `{}`, want: "ambiguous name query parameter"},
		{name: "compose service and container name", path: create + "?name=1a2b3c4d5e6f_proj-web-1", body: endpoint(`"Aliases":["1a2b3c4d5e6f_proj-web-1","web"]`)},

		{name: "allowed hostname", path: create, body: `{"Hostname":"app-1"}`},
		{name: "refused hostname", path: create, body: `{"Hostname":"db"}`, want: "container create" + refusedName("hostname", `"db"`)},
		{name: "lower case hostname key", path: create, body: `{"hostname":"db"}`, want: refusedName("hostname", `"db"`)},
		{name: "hostname with a trailing dot", path: create, body: `{"Hostname":"web."}`, want: refusedName("hostname", `"web."`)},
		{name: "hostname template", path: create, body: `{"Hostname":"{{.Node.Hostname}}"}`, want: refusedName("hostname", `"{{.Node.Hostname}}"`)},
		{name: "domain name is not a DNS name", path: create, body: `{"Domainname":"db"}`},
		{name: "links are the container's own lookups", path: create, body: endpoint(`"Links":["db:db"]`)},

		{name: "allowed aliases", path: create, body: endpoint(`"Aliases":["web","APP-2"]`)},
		{name: "one refused alias", path: create, body: endpoint(`"Aliases":["web","db","app-1"]`), want: "container create" + refusedName("alias", `"db"`)},
		{name: "refused alias on a second network", path: create, body: `{"NetworkingConfig":{"EndpointsConfig":{"a":{"Aliases":["web"]},"b":{"Aliases":["db"]}}}}`, want: refusedName("alias", `"db"`)},
		{name: "lower case endpoint keys", path: create, body: `{"networkingconfig":{"endpointsconfig":{"a":{"aliases":["db"]}}}}`, want: refusedName("alias", `"db"`)},
		{name: "DNS names", path: create, body: endpoint(`"DNSNames":["db"]`), want: refusedName("DNS name", `"db"`)},
		{name: "allowed DNS names", path: create, body: endpoint(`"DNSNames":["web"]`)},

		{name: "Podman network option alias", path: create, body: `{"HostConfig":{"NetworkMode":"shared:alias=db"}}`, want: refusedName("alias", `"db"`)},
		{name: "Podman bridge option alias", path: create, body: `{"HostConfig":{"NetworkMode":"bridge:interface_name=eth0,alias=web,alias=db"}}`, want: refusedName("alias", `"db"`)},
		{name: "allowed Podman option alias", path: create, body: `{"HostConfig":{"NetworkMode":"shared:alias=web,interface_name=eth0"}}`},
		{name: "named network mode", path: create, body: `{"HostConfig":{"NetworkMode":"shared"}}`},
		{name: "container network mode", path: create, body: `{"HostConfig":{"NetworkMode":"container:alias=db"}}`},
		{name: "another container's UTS namespace", path: create, body: `{"HostConfig":{"UTSMode":"container:db"}}`, want: "container create denied: joining another container's UTS namespace takes its hostname"},
		{name: "another container's UTS namespace with a hostname", path: create, body: `{"Hostname":"web","HostConfig":{"UTSMode":"container:db"}}`, want: "container create denied: joining another container's UTS namespace takes its hostname"},
		{name: "host UTS namespace", path: create, body: `{"HostConfig":{"UTSMode":"host"}}`},

		{name: "name with dots", path: create, body: `{"Hostname":"svc.internal"}`},
		{name: "star stops at a dot", path: create, body: `{"Hostname":"app-x.example.com"}`, want: refusedName("hostname", `"app-x.example.com"`)},
		{name: "Kelvin sign", path: create, body: "{\"Hostname\":\"app-\u212a\"}", want: refusedName("hostname", `"app-\u212a"`)},
		{name: "comma", path: create, body: endpoint(`"Aliases":["app-1,db"]`), want: refusedName("alias", `"app-1,db"`)},
		{name: "space", path: create, body: `{"Hostname":"web "}`, want: refusedName("hostname", `"web "`)},

		{name: "undecodable hostname", path: create, body: `{"Hostname":5}`, want: "could not be decoded"},
		{name: "repeated key", path: create, body: `{"Hostname":"db","hostname":"web"}`, want: "could read two ways", status: http.StatusBadRequest},
	})
}

func TestContainerNamesRename(t *testing.T) {
	cases := []containerNamesCase{
		{name: "compat greedy name", path: "/containers/a/b/rename?name=db", want: "container rename" + refusedName("name", `"db"`)},
		{name: "no name is the engine's error", path: "/containers/abc/rename"},
		{name: "padded", path: "/containers/abc/rename?name=%20web", want: refusedName("name", `" web"`)},
	}
	for _, prefix := range []string{"", "/v1.45", "/libpod", "/v5.0.0/libpod"} {
		path := prefix + "/containers/abc/rename"
		cases = append(cases,
			containerNamesCase{name: prefix + " allowed", path: path + "?name=Web"},
			containerNamesCase{name: prefix + " refused", path: path + "?name=db", want: "container rename" + refusedName("name", `"db"`)},
			containerNamesCase{name: prefix + " repeated", path: path + "?name=web&name=db", want: "ambiguous name query parameter"},
		)
	}
	runContainerNamesCases(t, containerNamesGuardOptions(), cases)
}

func TestContainerNamesNetworkConnect(t *testing.T) {
	var cases []containerNamesCase
	for _, prefix := range []string{"", "/v1.45"} {
		path := prefix + "/networks/shared/connect"
		cases = append(cases,
			containerNamesCase{name: prefix + " no aliases", path: path, body: `{"Container":"c"}`},
			containerNamesCase{name: prefix + " allowed", path: path, body: `{"Container":"c","EndpointConfig":{"Aliases":["web"]}}`},
			containerNamesCase{name: prefix + " alias", path: path, body: `{"Container":"c","EndpointConfig":{"Aliases":["web","db"]}}`, want: "network connect" + refusedName("alias", `"db"`)},
			containerNamesCase{name: prefix + " DNS name", path: path, body: `{"Container":"c","EndpointConfig":{"DNSNames":["db"]}}`, want: refusedName("DNS name", `"db"`)},
		)
	}
	for _, prefix := range []string{"/libpod", "/v5.0.0/libpod"} {
		path := prefix + "/networks/shared/connect"
		cases = append(cases,
			containerNamesCase{name: prefix + " no aliases", path: path, body: `{"container":"c"}`},
			containerNamesCase{name: prefix + " allowed", path: path, body: `{"container":"c","aliases":["web"],"static_ips":["10.0.0.2"],"static_mac":"02:42:ac:11:00:02","interface_name":"eth0","options":{}}`},
			containerNamesCase{name: prefix + " alias", path: path, body: `{"container":"c","aliases":["web","db"]}`, want: "network connect" + refusedName("alias", `"db"`)},
			containerNamesCase{name: prefix + " upper case key", path: path, body: `{"container":"c","ALIASES":["db"]}`, want: refusedName("alias", `"db"`)},
			containerNamesCase{name: prefix + " unknown key", path: path, body: `{"container":"c","extra":1}`, want: `network connect denied: unknown network option "extra"`},
		)
	}
	runContainerNamesCases(t, containerNamesGuardOptions(), cases)
}

func TestContainerNamesLibpodCreate(t *testing.T) {
	var cases []containerNamesCase
	for _, prefix := range []string{"/libpod", "/v5.0.0/libpod"} {
		path := prefix + "/containers/create"
		cases = append(cases,
			containerNamesCase{name: prefix + " no names", path: path, body: `{"image":"a"}`},
			containerNamesCase{name: prefix + " allowed", path: path, body: `{"name":"web","hostname":"app-1","networks":{"shared":{"aliases":["web"],"static_ips":["10.0.0.2"]}}}`},
			containerNamesCase{name: prefix + " name", path: path, body: `{"name":"db"}`, want: "libpod container create" + refusedName("name", `"db"`)},
			containerNamesCase{name: prefix + " hostname", path: path, body: `{"name":"web","hostname":"db"}`, want: refusedName("hostname", `"db"`)},
			containerNamesCase{name: prefix + " alias", path: path, body: `{"networks":{"a":{"aliases":["web"]},"b":{"aliases":["app-1","db"]}}}`, want: refusedName("alias", `"db"`)},
			containerNamesCase{name: prefix + " upper case alias key", path: path, body: `{"networks":{"a":{"Aliases":["db"]}}}`, want: refusedName("alias", `"db"`)},
			containerNamesCase{name: prefix + " unknown network option", path: path, body: `{"networks":{"a":{"extra":1}}}`, want: `unknown network option "extra"`},
			containerNamesCase{name: prefix + " container UTS", path: path, body: `{"utsns":{"nsmode":"container","value":"db"}}`, want: "another container's UTS namespace"},
			containerNamesCase{name: prefix + " container UTS with hostname", path: path, body: `{"hostname":"web","utsns":{"nsmode":"container","value":"db"}}`, want: "another container's UTS namespace"},
			containerNamesCase{name: prefix + " pod UTS", path: path, body: `{"utsns":{"nsmode":"pod"},"pod":"p"}`},
			containerNamesCase{name: prefix + " pod member with its own bridge", path: path, body: `{"pod":"p","netns":{"nsmode":"bridge"}}`, want: "takes the pod's hostname"},
			containerNamesCase{name: prefix + " pod member with its own networks", path: path, body: `{"pod":"p","networks":{"a":{}}}`, want: "takes the pod's hostname"},
			containerNamesCase{name: prefix + " pod member with its own network and a hostname", path: path, body: `{"pod":"p","hostname":"web","netns":{"nsmode":"bridge"}}`, want: "takes the pod's hostname"},
			containerNamesCase{name: prefix + " pod member with its own network and UTS", path: path, body: `{"pod":"p","hostname":"web","netns":{"nsmode":"bridge"},"utsns":{"nsmode":"private"}}`},
			containerNamesCase{name: prefix + " pod member with its own UTS and a refused hostname", path: path, body: `{"pod":"p","hostname":"db","netns":{"nsmode":"bridge"},"utsns":{"nsmode":"private"}}`, want: refusedName("hostname", `"db"`)},
		)
	}
	runContainerNamesCases(t, containerNamesGuardOptions(), cases)
}

func TestContainerNamesPodCreate(t *testing.T) {
	var cases []containerNamesCase
	for _, prefix := range []string{"/libpod", "/v5.0.0/libpod"} {
		path := prefix + "/pods/create"
		cases = append(cases,
			containerNamesCase{name: prefix + " no names", path: path, body: `{}`},
			containerNamesCase{name: prefix + " allowed", path: path, body: `{"name":"web","hostname":"web","infra_name":"app-infra","networks":{"a":{"aliases":["web"]}}}`},
			containerNamesCase{name: prefix + " name", path: path, body: `{"name":"db"}`, want: "libpod pod create" + refusedName("name", `"db"`)},
			containerNamesCase{name: prefix + " hostname", path: path, body: `{"hostname":"db"}`, want: refusedName("hostname", `"db"`)},
			containerNamesCase{name: prefix + " infra name", path: path, body: `{"name":"web","infra_name":"db"}`, want: refusedName("name", `"db"`)},
			containerNamesCase{name: prefix + " alias", path: path, body: `{"networks":{"a":{"aliases":["db"]}}}`, want: refusedName("alias", `"db"`)},
		)
	}
	runContainerNamesCases(t, containerNamesGuardOptions(), cases)
}

func TestContainerNamesService(t *testing.T) {
	var cases []containerNamesCase
	for _, path := range []string{"/services/create", "/v1.45/services/create", "/services/svc/update?version=3", "/v1.45/services/svc/update?version=3"} {
		cases = append(cases,
			containerNamesCase{name: path + " allowed", path: path, body: `{"Name":"web","TaskTemplate":{"ContainerSpec":{"Hostname":"app-1"},"Networks":[{"Target":"n","Aliases":["web"]}]},"Networks":[{"Target":"n","Aliases":["app-2"]}]}`},
			containerNamesCase{name: path + " name", path: path, body: `{"Name":"db"}`, want: "service" + refusedName("name", `"db"`)},
			containerNamesCase{name: path + " hostname", path: path, body: `{"Name":"web","TaskTemplate":{"ContainerSpec":{"Hostname":"db"}}}`, want: refusedName("hostname", `"db"`)},
			containerNamesCase{name: path + " hostname template", path: path, body: `{"TaskTemplate":{"ContainerSpec":{"Hostname":"{{.Service.Name}}"}}}`, want: refusedName("hostname", `"{{.Service.Name}}"`)},
			containerNamesCase{name: path + " task alias", path: path, body: `{"TaskTemplate":{"Networks":[{"Aliases":["web","db"]}]}}`, want: refusedName("alias", `"db"`)},
			containerNamesCase{name: path + " spec alias", path: path, body: `{"Networks":[{"Aliases":["db"]}]}`, want: refusedName("alias", `"db"`)},
		)
	}
	runContainerNamesCases(t, containerNamesGuardOptions(), cases)
}

func TestContainerNamesServiceRollback(t *testing.T) {
	bad := []requestedName{{nameKindAlias, "db"}}
	good := []requestedName{{nameKindName, "web"}}
	tests := []struct {
		name    string
		path    string
		body    string
		current ServiceInspectResult
		err     error
		want    int
	}{
		{name: "manual rollback to a refused name", path: "/services/svc/update?version=3&rollback=previous", body: `{}`, current: ServiceInspectResult{Version: 3, HasPreviousSpec: true, specNames: good, previousSpecNames: bad}, want: http.StatusForbidden},
		{name: "manual rollback to allowed names ignores the body", path: "/services/svc/update?version=3&rollback=previous", body: `{"Name":"db"}`, current: ServiceInspectResult{Version: 3, HasPreviousSpec: true, specNames: bad, previousSpecNames: good}, want: guardedRequestAllowedStatus},
		{name: "manual rollback with no previous spec", path: "/services/svc/update?version=3&rollback=previous", body: `{}`, current: ServiceInspectResult{Version: 3}, want: guardedRequestAllowedStatus},
		{name: "manual rollback without a version", path: "/services/svc/update?rollback=previous", body: `{}`, current: ServiceInspectResult{Version: 3}, want: http.StatusBadRequest},
		{name: "stale version", path: "/services/svc/update?version=2&rollback=previous", body: `{}`, current: ServiceInspectResult{Version: 3}, want: http.StatusConflict},
		{name: "lookup failure", path: "/services/svc/update?version=3&rollback=previous", body: `{}`, err: errors.New("down"), want: http.StatusBadGateway},
		{name: "automatic rollback to a refused name", path: "/services/svc/update?version=3", body: `{"Name":"web","UpdateConfig":{"FailureAction":"rollback"}}`, current: ServiceInspectResult{Version: 3, specNames: bad}, want: http.StatusForbidden},
		{name: "automatic rollback to allowed names", path: "/services/svc/update?version=3", body: `{"UpdateConfig":{"FailureAction":"rollback"}}`, current: ServiceInspectResult{Version: 3, specNames: good}, want: guardedRequestAllowedStatus},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := containerNamesGuardOptions()
			opts.InspectService = func(context.Context, string) (ServiceInspectResult, bool, error) {
				return tt.current, tt.err == nil, tt.err
			}
			out := runResourceGuardRequest(t, opts, http.MethodPost, tt.path, tt.body, "")
			if out.status != tt.want {
				t.Fatalf("status = %d, want %d; reason: %s", out.status, tt.want, out.meta.Reason)
			}
		})
	}
}

func TestContainerNamesStoredServiceSpec(t *testing.T) {
	const inspected = `{"Version":{"Index":3},
		"Spec":{"Name":"web","TaskTemplate":{"ContainerSpec":{"Hostname":"app-1"},"Networks":[{"Aliases":["web"]}]}},
		"PreviousSpec":{"Name":"web","TaskTemplate":{"ContainerSpec":{"Hostname":"db"}},"Networks":[{"Aliases":["cache"]}]}}`
	inspect := NewDockerServiceInspectorWithRoundTripper(serviceInspectBody(inspected))
	result, found, err := inspect(context.Background(), "svc")
	if err != nil || !found {
		t.Fatalf("inspect = %v, %v", found, err)
	}
	if got := testContainerNames.refusal("service", result.specNames); got != "" {
		t.Fatalf("Spec refusal = %q, want none", got)
	}
	if got, want := testContainerNames.refusal("service", result.previousSpecNames), "service"+refusedName("hostname", `"db"`); got != want {
		t.Fatalf("PreviousSpec refusal = %q, want %q", got, want)
	}
}

func TestContainerNamesUninspectedRoutes(t *testing.T) {
	paths := []string{
		"/libpod/containers/abc/restore?import=true&name=web",
		"/v5.0.0/libpod/containers/abc/restore",
		"/libpod/quadlets",
		"/v5.0.0/libpod/quadlets",
		"/libpod/play/kube",
		"/libpod/kube/play",
		"/v5.0.0/libpod/play/kube",
	}
	var cases []containerNamesCase
	for _, path := range paths {
		cases = append(cases, containerNamesCase{name: path, path: path, want: "can't be held to request_body.container_names.allowed"})
	}
	runContainerNamesCases(t, containerNamesGuardOptions(), cases)

	for _, path := range paths {
		if out := runResourceGuardRequest(t, ResourceLimitGuardOptions{}, http.MethodPost, path, "", ""); out.forwarded != 1 {
			t.Errorf("%s with no list: status = %d, want forwarded", path, out.status)
		}
	}
}

func TestContainerNamesBuild(t *testing.T) {
	const named = "can't be held to request_body.container_names.allowed"
	nsoptions := func(path string) string {
		return "nsoptions=" + strings.ReplaceAll(`[{"Name":"network","Host":false,"Path":"`+path+`"}]`, `"`, "%22")
	}
	var cases []containerNamesCase
	for _, prefix := range []string{"", "/v1.45"} {
		path := prefix + "/build"
		for _, mode := range []string{"", "default", "bridge", "none", "host", "container:db"} {
			cases = append(cases, containerNamesCase{name: path + " " + mode, path: path + "?networkmode=" + mode})
		}
		cases = append(cases,
			containerNamesCase{name: path + " named network", path: path + "?networkmode=shared", want: named},
			containerNamesCase{name: path + " repeated", path: path + "?networkmode=none&networkmode=shared", want: "ambiguous networkmode query parameter"},
			containerNamesCase{name: path + " nsoptions", path: path + "?" + nsoptions("shared"), want: named},
		)
	}
	for _, path := range []string{"/libpod/build", "/v5.0.0/libpod/build", "/libpod/local/build"} {
		cases = append(cases,
			// Podman's own client sends the network policy number here.
			containerNamesCase{name: path + " network policy", path: path + "?networkmode=0"},
			containerNamesCase{name: path + " no network name", path: path + "?" + nsoptions("")},
			containerNamesCase{name: path + " nsoptions", path: path + "?" + nsoptions("shared"), want: named},
			containerNamesCase{name: path + " repeated nsoptions", path: path + "?" + nsoptions("") + "&" + nsoptions("shared"), want: "ambiguous nsoptions query parameter"},
			containerNamesCase{name: path + " malformed nsoptions", path: path + "?nsoptions=x", want: "malformed nsoptions"},
		)
	}
	runContainerNamesCases(t, containerNamesGuardOptions(), cases)
}

func TestContainerNamesEmptyListChangesNothing(t *testing.T) {
	runContainerNamesCases(t, ResourceLimitGuardOptions{}, []containerNamesCase{
		{name: "create", path: "/containers/create?name=db&name=x", body: `{"Hostname":5}`},
		{name: "rename", path: "/containers/abc/rename?name=db"},
		{name: "libpod create", path: "/libpod/containers/create", body: `{"name":"db","networks":{"a":{"extra":1}}}`},
		{name: "build", path: "/build?networkmode=shared"},
	})
}

func TestContainerNamesRolloutModes(t *testing.T) {
	for _, mode := range []string{"warn", "audit"} {
		for path, body := range map[string]string{
			"/containers/create?name=db":     `{}`,
			"/containers/abc/rename?name=db": "",
			"/networks/n/connect":            `{"EndpointConfig":{"Aliases":["db"]}}`,
			"/libpod/quadlets":               "",
		} {
			out := runResourceGuardRequest(t, containerNamesGuardOptions(), http.MethodPost, path, body, mode)
			if out.forwarded != 1 || out.forwardedBody != body || out.meta.Reason == "" {
				t.Errorf("%s %s: forwarded=%d status=%d reason=%q, want pass-through with a reason", mode, path, out.forwarded, out.status, out.meta.Reason)
			}
		}
	}
}

func TestContainerNamesProfile(t *testing.T) {
	profile := "names"
	opts := ResourceLimitGuardOptions{
		Profiles:       map[string]Policy{profile: {PolicyConfig: PolicyConfig{ContainerNames: ContainerNameOptions{Allowed: []string{"web"}}}}},
		ResolveProfile: func(*http.Request) (string, bool) { return profile, true },
	}
	// The default policy's list doesn't apply to the profile.
	opts.ContainerNames = ContainerNameOptions{Allowed: []string{"db"}}
	runContainerNamesCases(t, opts, []containerNamesCase{
		{name: "profile allows", path: "/containers/create?name=web", body: `{}`},
		{name: "profile refuses", path: "/containers/create?name=db", body: `{}`, want: refusedName("name", `"db"`)},
	})
}

func TestContainerNamesGlobs(t *testing.T) {
	tests := []struct {
		pattern, name string
		want          bool
	}{
		{"web", "web", true},
		{"WEB", "web", true},
		{"web", "webs", false},
		{"web*", "web", true},
		{"*", "anything_at-all", true},
		{"*", "a.b", false},
		{"*.*", "a.b", true},
		{"*.internal", "db.internal", true},
		{"*.internal", "internal", false},
		{"*.internal", "a.b.internal", false},
		{"*", "a.", false},
		{"*", ".a", false},
		{"*.*", "a..", false},
	}
	for _, tt := range tests {
		opts := ContainerNameOptions{Allowed: []string{tt.pattern}}
		got := opts.refusal("x", []requestedName{{nameKindAlias, tt.name}}) == ""
		if got != tt.want {
			t.Errorf("%q matches %q = %v, want %v", tt.pattern, tt.name, got, tt.want)
		}
	}
}

func serviceInspectBody(body string) http.RoundTripper {
	return networkRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})
}

// The list judges the body that is forwarded, so a mutation rule can't set a
// name past it.
func TestContainerNamesApplyAfterMutation(t *testing.T) {
	network := "shared:alias=db"
	guard := ResourceLimitGuardWithOptions(testLogger(), containerNamesGuardOptions())
	forwarded := 0
	handler := mutationMiddleware(t, setFieldsOptions("enforce", ContainerFieldsMutationOptions{NetworkMode: &network}),
		guard(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			forwarded++
			w.WriteHeader(guardedRequestAllowedStatus)
		})))
	meta := &logging.RequestMeta{}
	req := httptest.NewRequest(http.MethodPost, "/v1.53/containers/create", strings.NewReader(`{"Image":"a","HostConfig":{"NetworkMode":"shared"}}`))
	req = req.WithContext(logging.WithMeta(req.Context(), meta))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || forwarded != 0 || !strings.Contains(meta.Reason, refusedName("alias", `"db"`)) {
		t.Fatalf("status=%d forwarded=%d reason=%q, want the mutated alias refused", rec.Code, forwarded, meta.Reason)
	}
}

// fuzzContainerNames checks that a body the list admits holds no other name at
// any of paths. A "*" in a path matches every key or entry, and the rest match
// a key in any letter case, the way the engines bind them.
func fuzzContainerNames(t *testing.T, read requestNames, body []byte, paths ...[]string) {
	t.Helper()
	const only = "web"
	if rejectAmbiguousBodyKeys(body) != nil {
		return
	}
	names, reason, err := read(url.Values{}, body)
	if err != nil || reason != "" || (ContainerNameOptions{Allowed: []string{only}}).refusal("fuzz", names) != "" {
		return
	}
	var decoded any
	if json.Unmarshal(body, &decoded) != nil {
		return
	}
	var walk func(value any, path []string)
	walk = func(value any, path []string) {
		if len(path) == 0 {
			if name, ok := value.(string); ok && name != "" && !strings.EqualFold(strings.TrimPrefix(name, "/"), only) {
				t.Fatalf("container_names.allowed admitted %q: %q", name, body)
			}
			return
		}
		switch node := value.(type) {
		case map[string]any:
			for key, child := range node {
				if path[0] == "*" || strings.EqualFold(key, path[0]) {
					walk(child, path[1:])
				}
			}
		case []any:
			if path[0] == "*" {
				for _, child := range node {
					walk(child, path[1:])
				}
			}
		}
	}
	for _, path := range paths {
		walk(decoded, path)
	}
}

var (
	fuzzDockerCreateNamePaths = [][]string{
		{"hostname"},
		{"networkingconfig", "endpointsconfig", "*", "aliases", "*"},
		{"networkingconfig", "endpointsconfig", "*", "dnsnames", "*"},
	}
	fuzzDockerConnectNamePaths = [][]string{{"endpointconfig", "aliases", "*"}, {"endpointconfig", "dnsnames", "*"}}
	fuzzLibpodCreateNamePaths  = [][]string{{"name"}, {"hostname"}, {"networks", "*", "aliases", "*"}}
	fuzzLibpodPodNamePaths     = [][]string{{"name"}, {"hostname"}, {"infra_name"}, {"networks", "*", "aliases", "*"}}
)
