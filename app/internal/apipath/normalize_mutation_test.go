package apipath

import "testing"

func TestNormalizePodmanRoutePathTrailingSlash(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"root stays root", "/", "/"},
		{"no trailing slash", "/libpod/images/scp/x/push", "/libpod/images/scp/x/push"},
		{"trailing slash kept", "/libpod/images/scp/x/push/", "/libpod/images/scp/x/push/"},
		{"versioned trailing slash kept", "/v1.45/libpod/images/scp/x/push/", "/libpod/images/scp/x/push/"},
		{"versioned no trailing slash", "/v1.45/libpod/images/scp/x/push", "/libpod/images/scp/x/push"},
		{"two char path with slash", "/a/", "/a/"},
		{"one segment no slash", "/a", "/a"},
		{"double trailing slash collapses to one", "/a//", "/a/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := NormalizePodmanRoutePath(tt.in); got != tt.want {
				t.Fatalf("NormalizePodmanRoutePath(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestNormalizePodmanRoutePathDiffersFromNormalizePathOnlyByTrailingSlash(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"/libpod/images/x/push/", "/containers/json/", "/a/", "/"} {
		plain := NormalizePath(in)
		podman := NormalizePodmanRoutePath(in)
		if podman != plain && podman != plain+"/" {
			t.Errorf("NormalizePodmanRoutePath(%q) = %q, NormalizePath = %q", in, podman, plain)
		}
	}
	if NormalizePodmanRoutePath("/a") != NormalizePath("/a") {
		t.Error("a path without a trailing slash must normalize identically")
	}
}
