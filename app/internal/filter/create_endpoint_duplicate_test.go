package filter

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// duplicateEndpointBodies are create bodies whose endpoint map names one network
// twice, once with a value that isn't an object. encoding/json keeps the last
// duplicate, so the bad value is only visible if the decoder remembers it.
func duplicateEndpointBodies(shape string) map[string]string {
	wrap := func(entries string) string {
		if shape == "libpod" {
			return `{"image":"alpine","Networks":{` + entries + `}}`
		}
		return `{"Image":"alpine","NetworkingConfig":{"EndpointsConfig":{` + entries + `}}}`
	}
	bodies := map[string]string{}
	for name, bad := range map[string]string{"array": `[]`, "number": `5`, "string": `"x"`, "bool": `true`} {
		bodies[name+" then object"] = wrap(`"sandbox":` + bad + `,"sandbox":{}`)
		bodies["object then "+name] = wrap(`"sandbox":{},"sandbox":` + bad)
		bodies[name+" then null"] = wrap(`"sandbox":` + bad + `,"sandbox":null`)
		bodies[name+" between objects"] = wrap(`"sandbox":{},"sandbox":` + bad + `,"sandbox":{}`)
	}
	bodies["array then escaped twin"] = wrap(`"sandbox":[],"sa\u006edbox":{}`)
	bodies["nested braces and escaped quotes around the twin"] = wrap(`"sandbox":[],"x\"}":{"Aliases":["a:b"]},"sandbox":{}`)
	return bodies
}

func TestInspectorRefusesUndecodableEndpointBehindDuplicate(t *testing.T) {
	for _, tc := range []struct {
		shape, path, want string
		inspect           func(*http.Request) (string, error)
	}{
		{"compat", "/containers/create", "container create denied: malformed JSON request body", func(r *http.Request) (string, error) {
			return newContainerCreatePolicy(ContainerCreateOptions{}).inspect(nil, r, "/containers/create")
		}},
		{"libpod", "/libpod/containers/create", "libpod container create denied: malformed JSON request body", func(r *http.Request) (string, error) {
			return newLibpodContainerCreatePolicy(LibpodContainerCreateOptions{}).inspect(nil, r, "/libpod/containers/create")
		}},
	} {
		for name, body := range duplicateEndpointBodies(tc.shape) {
			t.Run(tc.shape+"/"+name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(body))
				reason, err := tc.inspect(req)
				if got := inspectorDenyReason(t, reason, err); got != tc.want {
					t.Fatalf("reason = %q, want %q; body: %s", got, tc.want, body)
				}
			})
		}
	}
}

func TestExposureGuardRefusesUndecodableEndpointBehindDuplicate(t *testing.T) {
	for _, tc := range []struct {
		shape, path string
		apply       func(*ResourceLimitGuardOptions, NetworkExposureOptions, bool)
	}{
		{"compat", "/containers/create", applyDocker},
		{"libpod", "/libpod/containers/create", applyLibpod},
	} {
		var cases []exposureCase
		for name, body := range duplicateEndpointBodies(tc.shape) {
			cases = append(cases, exposureCase{name: tc.shape + "/" + name, path: tc.path, body: body, opts: nets("sandbox"), wantStatus: deny})
		}
		checkExposureCases(t, cases, tc.apply)
	}
}

func TestEndpointConfigMapKeepsValidDuplicates(t *testing.T) {
	var req containerCreateRequest
	body := `{"NetworkingConfig":{"EndpointsConfig":{"a":{"NetworkID":"x"},"a":{"NetworkID":"y"},"b":null}}}`
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatal(err)
	}
	ep := req.NetworkingConfig.EndpointsConfig
	if len(ep) != 2 || ep["a"] == nil || ep["a"].Undecodable || ep["a"].NetworkID.Value != "y" || ep["b"] != nil {
		t.Fatalf("endpoints = %+v", ep)
	}
}
