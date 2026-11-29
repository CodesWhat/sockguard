package filter_test

import (
	"net/http"
	"testing"
)

// The read-only preset admits every GET, but GET /containers/{id}/attach/ws
// upgrades to a WebSocket whose inbound frames become the container process's
// standard input, so it must be refused while logs and inspect stay readable.
func TestReadonlyPresetDeniesWebSocketAttach(t *testing.T) {
	handler := buildDrydockPresetHandler(t, "readonly.yaml")
	for _, prefix := range []string{"", "/v1.45", "/v1.24"} {
		for _, c := range []presetCase{
			{"attach-ws", http.MethodGet, prefix + "/containers/abc/attach/ws", "", false},
			{"attach-ws-query", http.MethodGet, prefix + "/containers/abc/attach/ws?stream=1&stdin=1&stdout=1", "", false},
			{"attach-ws-slash-name", http.MethodGet, prefix + "/containers/team/web/attach/ws", "", false},
			{"attach-ws-repeated-slash", http.MethodGet, prefix + "//containers//abc//attach//ws", "", false},
			{"attach-post", http.MethodPost, prefix + "/containers/abc/attach", "", false},
			{"inspect", http.MethodGet, prefix + "/containers/abc/json", "", true},
			{"logs", http.MethodGet, prefix + "/containers/abc/logs", "", true},
			{"list", http.MethodGet, prefix + "/containers/json", "", true},
			{"version", http.MethodGet, prefix + "/version", "", true},
		} {
			c.name = prefix + " " + c.name
			fireDrydockCase(t, handler, c)
		}
	}
}
