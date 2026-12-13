package filter

import (
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"github.com/codeswhat/sockguard/v3/app/internal/route/routetest"
)

// hookByMatcher binds each request-inspector path matcher in
// compileRuntimePolicy's list to the route.Hook that stands for it. Several
// inspectors can share a matcher (the admission-mutation entries); they share
// the Hook too.
var hookByMatcher = map[string]route.Hook{
	"matchesContainerCreateInspection":       route.HookContainerCreate,
	"matchesLibpodContainerCreateInspection": route.HookLibpodContainerCreate,
	"matchesContainerStartInspection":        route.HookContainerStart,
	"matchesExecInspection":                  route.HookExec,
	"matchesImagePullInspection":             route.HookImagePull,
	"matchesDistributionInspection":          route.HookDistribution,
	"matchesImagePushInspection":             route.HookImagePush,
	"matchesBuildInspection":                 route.HookBuild,
	"matchesContainerUpdateInspection":       route.HookContainerUpdate,
	"matchesContainerRemoveInspection":       route.HookContainerRemove,
	"matchesLibpodPodPruneInspection":        route.HookLibpodPodPrune,
	"matchesContainerArchiveInspection":      route.HookContainerArchive,
	"matchesImageLoadInspection":             route.HookImageLoad,
	"matchesVolumeInspection":                route.HookVolume,
	"matchesVolumeUpdateInspection":          route.HookVolumeUpdate,
	"matchesNetworkInspection":               route.HookNetwork,
	"matchesSecretInspection":                route.HookSecret,
	"matchesConfigInspection":                route.HookConfig,
	"matchesServiceInspection":               route.HookService,
	"matchesSwarmInspection":                 route.HookSwarm,
	"matchesNodeInspection":                  route.HookNode,
	"matchesPluginInspection":                route.HookPlugin,
	"matchesLibpodPlayKubeInspection":        route.HookLibpodPlayKube,
	"matchesLibpodPodCreateInspection":       route.HookLibpodPodCreate,
	"matchesLibpodVolumeInspection":          route.HookLibpodVolume,
	"matchesLibpodNetworkInspection":         route.HookLibpodNetwork,
	"matchesLibpodSecretInspection":          route.HookLibpodSecret,
	"matchesLibpodImagePullInspection":       route.HookLibpodImagePull,
	"matchesLibpodImageImportInspection":     route.HookLibpodImageImport,
	"matchesLibpodContainerUpdateInspection": route.HookLibpodContainerUpdate,
	"matchesBuildkitTunnelInspection":        route.HookBuildkitTunnel,
}

type hookMatcher struct {
	method  string
	hook    route.Hook
	matches func(string) bool
}

// inspectorMatchers reads the real inspector list out of compileRuntimePolicy,
// so a new inspector cannot be added without being bound to a Hook here.
func inspectorMatchers(t *testing.T) []hookMatcher {
	t.Helper()
	var out []hookMatcher
	policy := compileRuntimePolicy(nil, PolicyConfig{}, nil)
	for method, policies := range policy.inspectPoliciesByMethod {
		for _, p := range policies {
			full := runtime.FuncForPC(reflect.ValueOf(p.matches).Pointer()).Name()
			name := full[strings.LastIndexByte(full, '.')+1:]
			hook, ok := hookByMatcher[name]
			if !ok {
				t.Fatalf("inspector matcher %s has no route.Hook; bind it in hookByMatcher and the route table", name)
			}
			out = append(out, hookMatcher{method: method, hook: hook, matches: p.matches})
		}
	}
	return out
}

// TestInspectorMatchersCoverEveryHook keeps the Hook enum and filter's
// inspector list in step: a Hook no inspector uses is dead, and an inspector
// matcher with no Hook fails inspectorMatchers.
func TestInspectorMatchersCoverEveryHook(t *testing.T) {
	bound := map[route.Hook]bool{}
	for _, m := range inspectorMatchers(t) {
		bound[m.hook] = true
	}
	for name, hook := range hookByMatcher {
		if !bound[hook] {
			t.Errorf("hookByMatcher binds %s to Hook %d, but compileRuntimePolicy has no such matcher", name, hook)
		}
	}
	for _, e := range route.Entries() {
		if e.Hook != route.HookNone && !bound[e.Hook] {
			t.Errorf("%s %s carries Hook %d, which no filter inspector serves", e.Method, e.Pattern, e.Hook)
		}
	}
}

// TestRouteParity runs the inspector dispatch over every route.Sample and
// holds the Hooks it picks to the route table's.
func TestRouteParity(t *testing.T) {
	matchers := inspectorMatchers(t)
	found := routetest.Found{}
	for _, s := range route.Samples() {
		norm := NormalizePath(s.Path)
		want := route.HookNone
		if m, ok := route.Lookup(s.Method, norm); ok {
			want = m.Entry().Hook
		}
		var got []route.Hook
		for _, m := range matchers {
			if m.method == s.Method && m.matches(norm) {
				got = append(got, m.hook)
			}
		}
		got = uniqueHooks(got)
		switch {
		case want == route.HookNone && len(got) == 0:
		case len(got) == 1 && got[0] == want:
		default:
			found.Add(s, "hook", norm+": filter runs "+hookNames(got)+", table says "+hookNames([]route.Hook{want}))
		}
	}
	routetest.Compare(t, found, knownRouteDrift)
}

func uniqueHooks(hooks []route.Hook) []route.Hook {
	sort.Slice(hooks, func(i, j int) bool { return hooks[i] < hooks[j] })
	out := hooks[:0]
	for i, h := range hooks {
		if i == 0 || h != hooks[i-1] {
			out = append(out, h)
		}
	}
	return out
}

func hookNames(hooks []route.Hook) string {
	names := make([]string, 0, len(hooks))
	for _, h := range hooks {
		for name, bound := range hookByMatcher {
			if bound == h {
				names = append(names, strings.TrimSuffix(strings.TrimPrefix(name, "matches"), "Inspection"))
				break
			}
		}
		if h == route.HookNone {
			names = append(names, "none")
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, "+")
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
