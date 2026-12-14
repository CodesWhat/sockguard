package filter

import (
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// hookIs returns a predicate for paths that dispatch to hook on method.
func hookIs(method string, hook route.Hook) func(string) bool {
	return func(p string) bool { return hookOf(method, p) == hook }
}

func TestInspectHookFor(t *testing.T) {
	tests := []struct {
		method, path string
		want         route.Hook
	}{
		{"POST", "/containers/create", route.HookContainerCreate},
		{"POST", "/exec/abc/start", route.HookExec},
		{"POST", "/exec/abc/resize", route.HookExec},
		// moby registers the exec ID greedy, so a nested ID is inspected.
		{"POST", "/exec/a/b/start", route.HookExec},
		{"POST", "/exec/a/b/resize", route.HookExec},
		// Wider than the table, on purpose.
		{"DELETE", "/libpod/containers/a/b", route.HookContainerRemove},
		{"DELETE", "/libpod/pods/a/b", route.HookContainerRemove},
		{"POST", "/libpod/manifests/a/b/push", route.HookImagePush},
		{"POST", "/plugins/set", route.HookPlugin},
		{"POST", "/moby.buildkit.v1.Control/NotInTheTable", route.HookBuildkitTunnel},
		// No inspector.
		{"GET", "/containers/json", route.HookNone},
		{"POST", "/containers/abc/stop", route.HookNone},
	}
	for _, tt := range tests {
		if got := hookOf(tt.method, tt.path); got != tt.want {
			t.Errorf("hookOf(%s %s) = %d, want %d", tt.method, tt.path, got, tt.want)
		}
	}
}

func TestRequestHookIgnoresStampForAnotherPath(t *testing.T) {
	m, ok := route.Lookup("POST", "/containers/create")
	if !ok {
		t.Fatal("no route for POST /containers/create")
	}
	meta := &logging.RequestMeta{NormPath: "/containers/create", Route: m, RouteFound: true}
	if got := requestHook(meta, "POST", "/containers/create"); got != route.HookContainerCreate {
		t.Errorf("stamped path: hook = %d, want HookContainerCreate", got)
	}
	// The SCP route path differs from the stamped decoded path.
	if got := requestHook(meta, "POST", "/volumes/create"); got != route.HookVolume {
		t.Errorf("other path: hook = %d, want HookVolume", got)
	}
}
