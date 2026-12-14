package filter

import (
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// requestHook returns the inspector Hook for a request. It uses the route the
// filter middleware stamped on meta when that stamp is for normPath, and looks
// the path up otherwise. normPath can differ from meta.NormPath: a libpod image
// SCP request is evaluated on its escaped route path.
func requestHook(meta *logging.RequestMeta, method, normPath string) route.Hook {
	if meta != nil && meta.RouteFound && meta.NormPath == normPath {
		return inspectHookFor(method, normPath, meta.Route, true)
	}
	return inspectHookFor(method, normPath, route.Match{}, false)
}

// hookOf is the Hook a method and normalized path dispatch to. Inspectors that
// check their own route use it, so the check and the dispatch cannot disagree.
func hookOf(method, normPath string) route.Hook {
	return inspectHookFor(method, normPath, route.Match{}, false)
}

// inspectHookFor resolves the inspector Hook for a method and normalized path.
// m and found are the route table lookup for the path when the caller already
// has it.
//
// Two readings stay as filter has always had them, and the route parity test
// records each as drift:
//   - POST /exec/{name}/start and /resize take one segment here, though moby
//     registers a greedy name, so a nested name runs no inspector. This is the
//     route.OverrideSingleSegment override for route.ConsumerFilter.
//   - Some routes read a longer path than the table has a row for, to inspect
//     more rather than less: a nested name on the container, pod and manifest
//     routes is one {name} to the daemon, and these gates apply to it. When the
//     table gives no Hook, wideHook decides.
func inspectHookFor(method, normPath string, m route.Match, found bool) route.Hook {
	if !found {
		m, found = route.Lookup(method, normPath)
	}
	if found {
		if hook := m.Class().Hook; hook != route.HookNone {
			if route.Legacy(route.ConsumerFilter, m.ID) == route.OverrideSingleSegment &&
				strings.Contains(m.Name(normPath), "/") {
				return route.HookNone
			}
			return hook
		}
	}
	return wideHook(method, normPath)
}

// wideHook is the Hook for the paths filter reads more widely than the route
// table: the remove routes (DELETE of a libpod container or pod with a nested
// name), the push routes (a manifest named with slashes), the plugin upgrade
// and set routes (whose prefix and suffix tests also take /plugins/upgrade and
// /plugins/set, which have no name) and any
// moby.buildkit.v1.Control method, not just the ones the table lists. Once
// request_body.buildkit is configured, a rule can admit a Control method the
// table does not name, so the tunnel inspector has to deny it here.
func wideHook(method, normPath string) route.Hook {
	switch method {
	case "DELETE":
		if _, ok := containerRemoveRouteFor(normPath); ok {
			return route.HookContainerRemove
		}
	case "POST":
		if classifyPushRoutes(normPath) != 0 {
			return route.HookImagePush
		}
		if isPluginUpgradePath(normPath) || isPluginSetPath(normPath) {
			return route.HookPlugin
		}
		if strings.HasPrefix(normPath, "/moby.buildkit.v1.Control/") {
			return route.HookBuildkitTunnel
		}
	}
	return route.HookNone
}
