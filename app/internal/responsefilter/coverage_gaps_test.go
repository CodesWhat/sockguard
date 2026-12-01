package responsefilter

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestScopeVolumeSummaryRejectsMalformedObjects(t *testing.T) {
	t.Parallel()
	for name, in := range map[string]string{
		"not an object":       `[1]`,
		"not json":            `{`,
		"usage not an object": `{"Name":"v","UsageData":"oops"}`,
	} {
		if out, err := ScopeVolumeSummary(json.RawMessage(in)); err == nil {
			t.Errorf("%s: err = nil, out = %s, want a decode error", name, out)
		}
	}
}

func TestScopeImageListEdgeCases(t *testing.T) {
	t.Parallel()
	if out, err := ScopeImageList([]byte("  \n")); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("blank body = %q, %v, want it passed through", out, err)
	}
	for name, in := range map[string]string{
		"null is not an array": `null`,
		"object not array":     `{"Id":"a"}`,
		"item not an object":   `[1]`,
		"item bad manifests":   `[{"Manifests":"oops"}]`,
	} {
		if out, err := ScopeImageList([]byte(in)); err == nil {
			t.Errorf("%s: err = nil, out = %s, want an error", name, out)
		}
	}
}

func TestImageMetadataProjectionRoutes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		path, what string
		ok         bool
	}{
		{"/images/json", "image list", true},
		{LibpodPathPrefix + "/images/json", "image list", true},
		{"/images/library/nginx/json", "image inspect", true},
		{LibpodPathPrefix + "/images/abc/json", "image inspect", true},
		{"/images//json", "", false},
		{"/containers/json", "", false},
	} {
		project, what, ok := ImageMetadataProjection(tc.path)
		if ok != tc.ok || what != tc.what || (project != nil) != tc.ok {
			t.Errorf("%s: what = %q ok = %v, want %q %v", tc.path, what, ok, tc.what, tc.ok)
		}
	}
	project, _, _ := ImageMetadataProjection("/images/web/json")
	out, err := project([]byte(`{"Id":"a","Manifests":[{"ImageData":{"Containers":["x"]}}]}`))
	if err != nil {
		t.Fatalf("inspect projection: %v", err)
	}
	jsonEqual(t, string(out), `{"Id":"a","Manifests":[{"ImageData":{"Containers":[]}}]}`)
}

func TestFilterSystemDataUsageArrayProjectionError(t *testing.T) {
	t.Parallel()
	keep := func(json.RawMessage) (bool, error) { return true, nil }
	project := func(json.RawMessage) (json.RawMessage, error) { return nil, errTestProjection }
	_, _, err := filterSystemDataUsageArray(json.RawMessage(`[{"Id":"a"}]`), "Images", keep, project)
	if err == nil || !strings.Contains(err.Error(), "project") {
		t.Fatalf("err = %v, want a projection failure", err)
	}
}

type testErr string

func (e testErr) Error() string { return string(e) }

const errTestProjection = testErr("projection failed")

func TestRedactorsFailClosedOnMalformedShapes(t *testing.T) {
	t.Parallel()
	secrets := New(Options{RedactSensitiveData: true})
	topology := New(Options{RedactNetworkTopology: true})

	for name, run := range map[string]func() error{
		"cluster volume spec wrong type": func() error {
			return secrets.redactVolume(map[string]any{"ClusterVolume": map[string]any{"Spec": "oops"}})
		},
		"cluster volume secrets wrong type": func() error {
			return secrets.redactVolume(map[string]any{"ClusterVolume": map[string]any{"Spec": map[string]any{"Secrets": "oops"}}})
		},
		"service hosts wrong type": func() error {
			return topology.redactContainerSpec(map[string]any{"Hosts": "oops"})
		},
		"service dns config wrong type": func() error {
			return topology.redactContainerSpec(map[string]any{"DNSConfig": "oops"})
		},
		"service dns nameservers wrong type": func() error {
			return topology.redactContainerSpec(map[string]any{"DNSConfig": map[string]any{"Nameservers": "oops"}})
		},
		"host config devices wrong type": func() error {
			return redactHostConfigMountSources(map[string]any{"HostConfig": map[string]any{"Devices": "oops"}})
		},
	} {
		if err := run(); err == nil {
			t.Errorf("%s: err = nil, want a fail-closed error", name)
		}
	}
}

func TestRedactLegacyBuildCommandWithoutCmd(t *testing.T) {
	t.Parallel()
	for _, payload := range []map[string]any{
		{"ContainerConfig": map[string]any{}},
		{"ContainerConfig": map[string]any{"Cmd": nil}},
	} {
		if err := redactLegacyBuildCommand(payload); err != nil {
			t.Fatalf("err = %v, want nil for an absent Cmd", err)
		}
		if cmd := payload["ContainerConfig"].(map[string]any)["Cmd"]; cmd != nil {
			t.Fatalf("Cmd = %v, want it left absent", cmd)
		}
	}
}

func TestStripClassicMetadataShellRequiresTokenStart(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, want string }{
		{"/bin/sh -c #(nop) ENV A=b", "ENV A=b"},
		{"echo#(nop) ENV A=b", "echo#(nop) ENV A=b"},
		{"RUN make", "RUN make"},
		{"echo#(nop)", "echo#(nop)"},
	} {
		if got := stripClassicMetadataShell(tc.in); got != tc.want {
			t.Errorf("stripClassicMetadataShell(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
