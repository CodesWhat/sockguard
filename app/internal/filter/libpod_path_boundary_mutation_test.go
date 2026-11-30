package filter

import "testing"

func TestLibpodRemovePathPrefixBoundary(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		path          string
		wantContainer bool
		wantPod       bool
	}{
		{name: "containers prefix only", path: "/libpod/containers/"},
		{name: "pods prefix only", path: "/libpod/pods/"},
		{name: "containers without the trailing slash", path: "/libpod/containers"},
		{name: "pods without the trailing slash", path: "/libpod/pods"},
		{name: "one char container name", path: "/libpod/containers/a", wantContainer: true},
		{name: "one char pod name", path: "/libpod/pods/a", wantPod: true},
		{name: "container name with a slash", path: "/libpod/containers/a/b", wantContainer: true},
		{name: "pod name with a slash", path: "/libpod/pods/a/b", wantPod: true},
		{name: "container path is not a pod path", path: "/libpod/containers/a/json", wantContainer: true},
		{name: "other libpod group", path: "/libpod/images/a"},
		{name: "empty", path: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := isLibpodContainerRemovePath(tt.path); got != tt.wantContainer {
				t.Fatalf("isLibpodContainerRemovePath(%q) = %v, want %v", tt.path, got, tt.wantContainer)
			}
			if got := isLibpodPodRemovePath(tt.path); got != tt.wantPod {
				t.Fatalf("isLibpodPodRemovePath(%q) = %v, want %v", tt.path, got, tt.wantPod)
			}
		})
	}
}
