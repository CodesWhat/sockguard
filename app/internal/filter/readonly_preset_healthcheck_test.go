package filter_test

import (
	"net/http"
	"testing"
)

// GET /libpod/containers/{name}/healthcheck runs the container's healthcheck
// command inside the container, so the read-only preset has to refuse it even
// though its method is a read. Other libpod reads stay readable.
func TestReadonlyPresetDeniesLibpodHealthcheck(t *testing.T) {
	handler := buildDrydockPresetHandler(t, "readonly.yaml")
	for _, prefix := range []string{"", "/v5.8.1", "/v1.24"} {
		for _, c := range []presetCase{
			{"healthcheck", http.MethodGet, prefix + "/libpod/containers/abc/healthcheck", "", false},
			{"healthcheck-query", http.MethodGet, prefix + "/libpod/containers/abc/healthcheck?x=1", "", false},
			{"healthcheck-repeated-slash", http.MethodGet, prefix + "//libpod//containers//abc//healthcheck", "", false},
			{"libpod-inspect", http.MethodGet, prefix + "/libpod/containers/abc/json", "", true},
			{"libpod-list", http.MethodGet, prefix + "/libpod/containers/json", "", true},
		} {
			c.name = prefix + " " + c.name
			fireDrydockCase(t, handler, c)
		}
	}
}

// podman-readonly.yaml lists its libpod container reads one by one, so
// healthcheck stays out of it without a deny; this pins that it stays out.
func TestPodmanReadonlyPresetDoesNotAdmitLibpodHealthcheck(t *testing.T) {
	handler := buildDrydockPresetHandler(t, "podman-readonly.yaml")
	for _, prefix := range []string{"", "/v5.8.1"} {
		c := presetCase{"healthcheck", http.MethodGet, prefix + "/libpod/containers/abc/healthcheck", "", false}
		c.name = prefix + " " + c.name
		fireDrydockCase(t, handler, c)
	}
}
