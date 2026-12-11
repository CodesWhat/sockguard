package apipath

import (
	"net/http"
	"testing"
)

// Kills the `i > 0` boundary on the checkpoints split in DockerContainerRoute:
// a remainder that starts with "/checkpoints/" has an empty container name, so
// it is not a checkpoint delete and falls through to generic deletion with the
// whole remainder as the name.
func TestDockerContainerRouteDeleteCheckpointsBoundary(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		path       string
		wantName   string
		wantAction string
	}{
		{"empty container name falls through", "/containers//checkpoints/cp1", "/checkpoints/cp1", ""},
		{"one char container name is a checkpoint delete", "/containers/a/checkpoints/cp1", "a", "checkpoints"},
		{"empty checkpoint name falls through", "/containers/a/checkpoints/", "a/checkpoints/", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			name, action, ok := DockerContainerRoute(http.MethodDelete, tt.path)
			if !ok || name != tt.wantName || action != tt.wantAction {
				t.Fatalf("DockerContainerRoute(DELETE, %q) = (%q, %q, %v), want (%q, %q, true)",
					tt.path, name, action, ok, tt.wantName, tt.wantAction)
			}
		})
	}
}
