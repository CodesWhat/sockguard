package filter

import (
	"bytes"
	"net/url"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproxy"
)

const buildPushRegistry = "registry.invalid"

// inspectBuildQuery runs the build inspector with every RUN, network and remote
// context gate open, so only the checks that always run can refuse.
func inspectBuildQuery(t *testing.T, target string) string {
	t.Helper()
	policy := newBuildPolicy(BuildOptions{
		AllowRunInstructions: true,
		AllowRemoteContext:   true,
		AllowHostNetwork:     true,
		AllowBlindWrites:     true,
	})
	path, _, _ := strings.Cut(target, "?")
	body := mustBuildContextTar(t, "Dockerfile", "FROM scratch\n")
	reason, err := policy.inspect(testLogger(), boundedRequest(t, "POST", target, bytes.NewReader(body)), path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(reason, buildPushRegistry) {
		t.Fatalf("reason echoes the registry: %q", reason)
	}
	return reason
}

// dockerd runs the exporter `outputs` names, so a push there is a registry
// write that no other check on the classic build path sees.
func TestBuildOutputs(t *testing.T) {
	t.Parallel()
	const (
		pushReason  = "build denied: POST /build can't push to a registry: remove push from outputs and push the image separately, or build through request_body.buildkit, where control.solve.allowed_exporter_registries names the registries a build may push to"
		malformed   = "build denied: malformed outputs"
		unsupported = "build denied: unsupported outputs exporter type"
	)
	ambiguous := ambiguousQueryReason("build", "outputs")
	param := func(value string) string { return "outputs=" + url.QueryEscape(value) }
	name := `"name":"` + buildPushRegistry + `/x:latest"`
	image := func(exporter, attrs string) string {
		return param(`[{"Type":"` + exporter + `","Attrs":{` + attrs + `}}]`)
	}

	for _, tc := range []struct {
		name, query, want string
	}{
		{name: "image push", query: param(`[{"type":"image","attrs":{"push":"true",` + name + `}}]`), want: pushReason},
		{name: "moby push", query: image("moby", `"push":"true",`+name), want: pushReason},
		{name: "push spelled 1", query: image("image", `"push":"1"`), want: pushReason},
		{name: "push empty", query: image("image", `"push":""`), want: pushReason},
		{name: "push null", query: image("image", `"push":null`), want: pushReason},
		{name: "push not a boolean", query: image("image", `"push":"yes"`), want: pushReason},
		{name: "struct keys in another case", query: param(`[{"TYPE":"image","ATTRS":{"push":"true"}}]`), want: pushReason},
		{name: "every key in another case", query: param(`[{"TYPE":"image","ATTRS":{"PUSH":"true"}}]`), want: pushReason},
		{name: "second entry pushes", query: param(`[{"Type":"local"},{"Type":"image","Attrs":{"push":"true"}}]`), want: pushReason},
		{name: "unknown type", query: image("registry", name), want: unsupported},
		{name: "type in another case", query: image("Image", `"push":"true"`), want: unsupported},
		{name: "type with a space", query: image("image ", `"push":"true"`), want: unsupported},
		{name: "entry without a type", query: param(`[{}]`), want: unsupported},
		{name: "second entry unknown", query: param(`[{"Type":"local"},{"Type":"` + buildPushRegistry + `"}]`), want: unsupported},
		{name: "not JSON", query: param("type=image,push=true," + buildPushRegistry), want: malformed},
		{name: "not an array", query: param(`{"Type":"image"}`), want: malformed},
		{name: "attribute not a string", query: image("image", `"push":true`), want: malformed},
		{name: "trailing data", query: param(`[{"Type":"local"}] x`), want: malformed},
		{name: "repeated", query: "outputs=&" + image("image", `"push":"true"`), want: ambiguous},
		{name: "another spelling", query: "Outputs=" + url.QueryEscape(`[{"Type":"local"}]`), want: ambiguous},
		{name: "both spellings", query: "outputs=&OUTPUTS=", want: ambiguous},

		{name: "absent", query: "t=" + buildPushRegistry + "/x"},
		{name: "empty", query: "outputs="},
		{name: "empty array", query: param(`[]`)},
		{name: "null", query: param(`null`)},
		{name: "local", query: image("local", "")},
		{name: "tar", query: image("tar", "")},
		{name: "oci", query: image("oci", "")},
		{name: "docker", query: image("docker", name)},
		{name: "cacheonly", query: image("cacheonly", "")},
		{name: "image without push", query: image("image", name)},
		{name: "image push false", query: image("image", `"push":"false",`+name)},
		{name: "moby without push", query: image("moby", name)},
		{name: "moby push false", query: image("moby", `"push":"0"`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, route := range []string{"/build", "/libpod/build"} {
				if got := inspectBuildQuery(t, route+"?version=2&"+tc.query); got != tc.want {
					t.Fatalf("%s reason = %q, want %q", route, got, tc.want)
				}
			}
		})
	}
}

// Podman pushes build cache to the repository `cacheto` names.
func TestBuildCacheToRefused(t *testing.T) {
	t.Parallel()
	const want = "build denied: cacheto is not supported: it pushes build cache to a registry"
	for _, route := range []string{"/build", "/libpod/build", "/libpod/local/build"} {
		for _, key := range []string{"cacheto", "CacheTo"} {
			for _, value := range []string{buildPushRegistry + "/cache", ""} {
				if got := inspectBuildQuery(t, route+"?"+key+"="+url.QueryEscape(value)); got != want {
					t.Fatalf("%s %s=%q reason = %q, want %q", route, key, value, got, want)
				}
			}
		}
		if got := inspectBuildQuery(t, route+"?t=app"); got != "" {
			t.Fatalf("%s without cacheto denied: %q", route, got)
		}
	}
}

// The classic build gate and the mediated exporter check share
// ExporterPushRequested. buildkitproxy holds checkSolveExporters to it over the
// same cases; this holds POST /build to it.
func TestBuildOutputsAgreesWithExporterPushRequested(t *testing.T) {
	t.Parallel()
	for _, exporter := range []string{"image", "moby"} {
		for _, attrs := range []map[string]string{
			nil,
			{"push": "true"},
			{"push": "T"},
			{"push": "1"},
			{"push": "false"},
			{"push": "0"},
			{"push": ""},
			{"push": "yes"},
			{"push-by-digest": "true"},
		} {
			pairs := make([]string, 0, len(attrs))
			for key, value := range attrs {
				pairs = append(pairs, `"`+key+`":"`+value+`"`)
			}
			outputs := `[{"Type":"` + exporter + `","Attrs":{` + strings.Join(pairs, ",") + `}}]`
			push, ok := buildkitproxy.ExporterPushRequested(exporter, attrs)
			got := inspectBuildQuery(t, "/build?outputs="+url.QueryEscape(outputs))
			if refused := got != ""; refused != (push || !ok) {
				t.Fatalf("%s: reason = %q, shared decision push=%v ok=%v", outputs, got, push, ok)
			}
		}
	}
}
