package filter

import (
	"fmt"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"github.com/codeswhat/sockguard/v3/app/internal/route/routetest"
)

// unboundHooks lists the route.Hook values no filter inspector serves, each
// with why. Every other Hook must be bound to an inspector in
// compileRuntimePolicy.
var unboundHooks = map[route.Hook]string{}

// boundHooks is the set of Hooks compileRuntimePolicy binds an inspector to.
func boundHooks() map[route.Hook]bool {
	bound := map[route.Hook]bool{}
	policy := compileRuntimePolicy(nil, PolicyConfig{}, nil)
	for _, policies := range policy.inspectPoliciesByMethod {
		for _, p := range policies {
			bound[p.hook] = true
		}
	}
	return bound
}

// TestInspectorsCoverEveryHook fails when a Hook is added to the route table
// without an inspector bound to it, or marked unbound, and when an inspector
// carries a Hook no table row has.
func TestInspectorsCoverEveryHook(t *testing.T) {
	bound := boundHooks()
	for _, h := range route.Hooks() {
		_, unbound := unboundHooks[h]
		switch {
		case bound[h] && unbound:
			t.Errorf("Hook %d is bound to an inspector and also listed in unboundHooks", h)
		case !bound[h] && !unbound:
			t.Errorf("Hook %d has no filter inspector; bind one in compileRuntimePolicy or list it in unboundHooks with a reason", h)
		}
	}
	inTable := map[route.Hook]bool{}
	for _, e := range route.Entries() {
		inTable[e.Hook] = true
	}
	for h := range bound {
		if h == route.HookNone {
			t.Errorf("an inspector is bound to HookNone, which dispatches to nothing")
		} else if !inTable[h] {
			t.Errorf("an inspector is bound to Hook %d, which no table row carries", h)
		}
	}
}

// TestRouteParity runs the inspector dispatch over every route.Sample and
// holds the Hooks it picks to the route table's.
func TestRouteParity(t *testing.T) {
	found := routetest.Found{}
	for _, s := range route.Samples() {
		norm := NormalizePath(s.Path)
		want := route.HookNone
		if m, ok := route.Lookup(s.Method, norm); ok {
			want = m.Entry().Hook
		}
		got := hookOf(s.Method, norm)
		if got != want {
			found.Add(s, "hook", norm+": filter runs "+hookName(got)+", table says "+hookName(want))
		}
	}
	routetest.Compare(t, found, knownRouteDrift)
}

func hookName(h route.Hook) string {
	if h == route.HookNone {
		return "none"
	}
	return fmt.Sprintf("Hook %d", h)
}

// knownRouteDrift is every current disagreement between filter's inspector
// dispatch and the route table, each with why it exists.
//
// All of it is filter reading a path more widely than the route it names, to
// inspect more rather than less, except exec start and resize, where the daemon
// accepts more than filter does.
var knownRouteDrift = routetest.Drift{
	"POST /exec/{name:.*}/start | hook":  "isExecStartPath and execActionIdentifier take one segment; moby registers {name:.*}, so POST /exec/a/b/start reaches the handler uninspected",
	"POST /exec/{name:.*}/resize | hook": "isExecResizePath takes one segment; moby registers {name:.*}, so POST /exec/a/b/resize reaches the handler uninspected",

	"DELETE /libpod/containers/{name} | hook": "isLibpodContainerRemovePath matches any longer path on purpose: a name sockguard sees decoded into two segments is one {name} to the daemon, so the remove gates apply to it",
	"DELETE /libpod/pods/{name} | hook":       "isLibpodPodRemovePath matches any longer path on purpose, for the same reason as the container remove route",

	"POST /libpod/manifests/{name}/push | hook": "classifyPushRoutes reads any /libpod/manifests/<name>/push as a push, though Podman routes a nested name to the bare manifest route; every applicable reading is enforced on purpose",
}
