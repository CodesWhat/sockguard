package metrics

import (
	"regexp"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"github.com/codeswhat/sockguard/v3/app/internal/route/routetest"
)

var routeParam = regexp.MustCompile(`\{[^{}]+\}`)

// wantCategory is the metrics label the route table implies for a matched
// route: the template with its first parameter written as the family's id slot
// ({id}, or {name} for plugins). The label is what RouteCategory documents:
// low cardinality, one label per route.
func wantCategory(e route.Entry) string {
	slot := "{id}"
	if e.Kind == route.KindPlugin {
		slot = "{name}"
	}
	first := true
	return routeParam.ReplaceAllStringFunc(e.Pattern, func(string) string {
		if first {
			first = false
			return slot
		}
		return "{destination}"
	})
}

// TestRouteParity runs RouteCategory over every route.Sample, on the
// normalized path the middleware hands it, and holds the label to the one the
// route table implies. Only paths the table owns are compared: the label for
// a path that is no route is not a table question.
func TestRouteParity(t *testing.T) {
	found := routetest.Found{}
	for _, s := range route.Samples() {
		norm := apipath.NormalizePath(s.Path)
		m, ok := route.Lookup(s.Method, norm)
		if !ok {
			continue
		}
		want := wantCategory(m.Entry())
		if got := RouteCategory(norm); got != want {
			found.Add(s, "category", norm+": got "+got+", want "+want)
		}
	}
	routetest.Compare(t, found, knownDrift)
}

// libpodDriftRows are the libpod rows the table lists and RouteCategory has no
// family for. The list is checked in, so a new libpod row shows up as a new
// disagreement until someone reviews it and adds it here.
var libpodDriftRows = []string{
	"GET /libpod/_ping",
	"HEAD /libpod/_ping",
	"GET /libpod/artifacts/json",
	"POST /libpod/artifacts/add",
	"POST /libpod/artifacts/local/add",
	"POST /libpod/artifacts/pull",
	"DELETE /libpod/artifacts/remove",
	"GET /libpod/artifacts/{name:.*}/extract",
	"GET /libpod/artifacts/{name:.*}/json",
	"POST /libpod/artifacts/{name:.*}/push",
	"DELETE /libpod/artifacts/{name:.*}",
	"POST /libpod/autoupdate",
	"POST /libpod/build",
	"POST /libpod/commit",
	"GET /libpod/containers/json",
	"GET /libpod/containers/showmounted",
	"GET /libpod/containers/stats",
	"POST /libpod/containers/create",
	"POST /libpod/containers/prune",
	"GET /libpod/containers/{name}/archive",
	"GET /libpod/containers/{name}/changes",
	"GET /libpod/containers/{name}/exists",
	"GET /libpod/containers/{name}/export",
	"GET /libpod/containers/{name}/json",
	"GET /libpod/containers/{name}/logs",
	"GET /libpod/containers/{name}/stats",
	"GET /libpod/containers/{name}/top",
	"HEAD /libpod/containers/{name}/archive",
	"POST /libpod/containers/{name}/attach",
	"POST /libpod/containers/{name}/checkpoint",
	"POST /libpod/containers/{name}/exec",
	"POST /libpod/containers/{name}/init",
	"POST /libpod/containers/{name}/kill",
	"POST /libpod/containers/{name}/mount",
	"POST /libpod/containers/{name}/pause",
	"POST /libpod/containers/{name}/rename",
	"POST /libpod/containers/{name}/resize",
	"POST /libpod/containers/{name}/restart",
	"POST /libpod/containers/{name}/restore",
	"POST /libpod/containers/{name}/start",
	"POST /libpod/containers/{name}/stop",
	"POST /libpod/containers/{name}/unmount",
	"POST /libpod/containers/{name}/unpause",
	"POST /libpod/containers/{name}/update",
	"POST /libpod/containers/{name}/wait",
	"PUT /libpod/containers/{name}/archive",
	"DELETE /libpod/containers/{name}",
	"GET /libpod/containers/{name:.*}/healthcheck",
	"GET /libpod/events",
	"GET /libpod/exec/{id}/json",
	"POST /libpod/exec/{id}/kill",
	"POST /libpod/exec/{id}/remove",
	"POST /libpod/exec/{id}/resize",
	"POST /libpod/exec/{id}/start",
	"GET /libpod/generate/kube",
	"GET /libpod/generate/{name:.*}/systemd",
	"GET /libpod/images/export",
	"GET /libpod/images/json",
	"GET /libpod/images/search",
	"POST /libpod/images/import",
	"POST /libpod/images/load",
	"POST /libpod/images/prune",
	"POST /libpod/images/pull",
	"DELETE /libpod/images/remove",
	"GET /libpod/images/{name}/changes",
	"GET /libpod/images/{name:.*}/history",
	"GET /libpod/images/{name:.*}/resolve",
	"GET /libpod/images/{name:.*}/exists",
	"POST /libpod/images/{name:.*}/untag",
	"GET /libpod/images/{name:.*}/json",
	"GET /libpod/images/{name:.*}/tree",
	"POST /libpod/images/{name:.*}/push",
	"GET /libpod/images/{name:.*}/get",
	"POST /libpod/images/{name:.*}/tag",
	"POST /libpod/images/scp/{name:.*}",
	"DELETE /libpod/images/{name:.*}",
	"GET /libpod/info",
	"GET /libpod/kube/generate",
	"POST /libpod/kube/apply",
	"POST /libpod/kube/play",
	"DELETE /libpod/kube/play",
	"POST /libpod/local/build",
	"POST /libpod/local/images/load",
	"POST /libpod/manifests/create",
	"POST /libpod/manifests/{name}/push",
	"POST /libpod/manifests/{name:.*}/registry/{destination:.*}",
	"GET /libpod/manifests/{name:.*}/exists",
	"GET /libpod/manifests/{name:.*}/json",
	"POST /libpod/manifests/{name:.*}/add",
	"POST /libpod/manifests/{name:.*}",
	"PUT /libpod/manifests/{name:.*}",
	"DELETE /libpod/manifests/{name:.*}",
	"GET /libpod/networks/json",
	"POST /libpod/networks/create",
	"POST /libpod/networks/prune",
	"GET /libpod/networks/{name}",
	"GET /libpod/networks/{name}/exists",
	"GET /libpod/networks/{name}/json",
	"POST /libpod/networks/{name}/connect",
	"POST /libpod/networks/{name}/disconnect",
	"POST /libpod/networks/{name}/update",
	"DELETE /libpod/networks/{name}",
	"POST /libpod/play/kube",
	"DELETE /libpod/play/kube",
	"GET /libpod/pods/json",
	"GET /libpod/pods/stats",
	"POST /libpod/pods/create",
	"POST /libpod/pods/prune",
	"GET /libpod/pods/{name}/exists",
	"GET /libpod/pods/{name}/json",
	"GET /libpod/pods/{name}/top",
	"POST /libpod/pods/{name}/kill",
	"POST /libpod/pods/{name}/pause",
	"POST /libpod/pods/{name}/restart",
	"POST /libpod/pods/{name}/start",
	"POST /libpod/pods/{name}/stop",
	"POST /libpod/pods/{name}/unpause",
	"DELETE /libpod/pods/{name}",
	"GET /libpod/quadlets/json",
	"POST /libpod/quadlets",
	"DELETE /libpod/quadlets",
	"GET /libpod/quadlets/{name}/exists",
	"GET /libpod/quadlets/{name}/file",
	"DELETE /libpod/quadlets/{name}",
	"GET /libpod/secrets/json",
	"POST /libpod/secrets/create",
	"GET /libpod/secrets/{name}/exists",
	"GET /libpod/secrets/{name}/json",
	"DELETE /libpod/secrets/{name}",
	"GET /libpod/swagger",
	"GET /libpod/system/df",
	"POST /libpod/system/check",
	"POST /libpod/system/prune",
	"GET /libpod/version",
	"GET /libpod/volumes/json",
	"POST /libpod/volumes/create",
	"POST /libpod/volumes/prune",
	"GET /libpod/volumes/{name}/exists",
	"GET /libpod/volumes/{name}/export",
	"GET /libpod/volumes/{name}/json",
	"POST /libpod/volumes/{name}/import",
	"POST /libpod/volumes/{name}/rename",
	"DELETE /libpod/volumes/{name}",
}

// noFamilyDriftRows are the non-libpod rows whose first segment RouteCategory
// has no family for. Same rule: a new row is a review, not an automatic pass.
var noFamilyDriftRows = []string{
	"POST /auth",
	"POST /commit",
	"GET /distribution/{name:.*}/json",
	"POST /session",
	"POST /grpc",
	"GET /tasks",
	"GET /tasks/{id}",
	"GET /tasks/{id}/logs",
	"GET /debug/pprof/",
	"GET /debug/pprof/cmdline",
	"GET /debug/pprof/profile",
	"GET /debug/pprof/symbol",
	"GET /debug/pprof/trace",
	"GET /debug/vars",
	"POST /debug/pprof/symbol",
	"GET /debug/pprof/{name}",
	"POST /containerd.services.content.v1.Content/Abort",
	"POST /containerd.services.content.v1.Content/Delete",
	"POST /containerd.services.content.v1.Content/Info",
	"POST /containerd.services.content.v1.Content/List",
	"POST /containerd.services.content.v1.Content/ListStatuses",
	"POST /containerd.services.content.v1.Content/Read",
	"POST /containerd.services.content.v1.Content/Status",
	"POST /containerd.services.content.v1.Content/Update",
	"POST /containerd.services.content.v1.Content/Write",
	"POST /grpc.health.v1.Health/Check",
	"POST /grpc.health.v1.Health/Watch",
	"POST /moby.buildkit.secrets.v1.Secrets/GetSecret",
	"POST /moby.buildkit.v1.Control/DiskUsage",
	"POST /moby.buildkit.v1.Control/Info",
	"POST /moby.buildkit.v1.Control/ListWorkers",
	"POST /moby.buildkit.v1.Control/ListenBuildHistory",
	"POST /moby.buildkit.v1.Control/Prune",
	"POST /moby.buildkit.v1.Control/Session",
	"POST /moby.buildkit.v1.Control/Solve",
	"POST /moby.buildkit.v1.Control/Status",
	"POST /moby.buildkit.v1.Control/UpdateBuildHistory",
	"POST /moby.buildkit.v1.frontend.LLBBridge/Evaluate",
	"POST /moby.buildkit.v1.frontend.LLBBridge/ExecProcess",
	"POST /moby.buildkit.v1.frontend.LLBBridge/Inputs",
	"POST /moby.buildkit.v1.frontend.LLBBridge/NewContainer",
	"POST /moby.buildkit.v1.frontend.LLBBridge/Ping",
	"POST /moby.buildkit.v1.frontend.LLBBridge/ReadDir",
	"POST /moby.buildkit.v1.frontend.LLBBridge/ReadDirContainer",
	"POST /moby.buildkit.v1.frontend.LLBBridge/ReadFile",
	"POST /moby.buildkit.v1.frontend.LLBBridge/ReadFileContainer",
	"POST /moby.buildkit.v1.frontend.LLBBridge/ReleaseContainer",
	"POST /moby.buildkit.v1.frontend.LLBBridge/ResolveImageConfig",
	"POST /moby.buildkit.v1.frontend.LLBBridge/ResolveSourceMeta",
	"POST /moby.buildkit.v1.frontend.LLBBridge/Return",
	"POST /moby.buildkit.v1.frontend.LLBBridge/Solve",
	"POST /moby.buildkit.v1.frontend.LLBBridge/StatFile",
	"POST /moby.buildkit.v1.frontend.LLBBridge/StatFileContainer",
	"POST /moby.buildkit.v1.frontend.LLBBridge/Warn",
	"POST /moby.buildkit.v1.sourcepolicy.policysession.PolicyVerifier/CheckPolicy",
	"POST /moby.exporter.v1.Exporter/FinalizeExport",
	"POST /moby.exporter.v1.Exporter/FindExporters",
	"POST /moby.filesync.v1.Auth/Credentials",
	"POST /moby.filesync.v1.Auth/FetchToken",
	"POST /moby.filesync.v1.Auth/GetTokenAuthority",
	"POST /moby.filesync.v1.Auth/VerifyTokenAuthority",
	"POST /moby.filesync.v1.FileSend/DiffCopy",
	"POST /moby.filesync.v1.FileSync/DiffCopy",
	"POST /moby.filesync.v1.FileSync/TarStream",
	"POST /moby.sshforward.v1.SSH/CheckAgent",
	"POST /moby.sshforward.v1.SSH/ForwardAgent",
	"POST /moby.upload.v1.Upload/Pull",
	"POST /opentelemetry.proto.collector.trace.v1.TraceService/Export",
}

// driftRows keys each row of rows for the category facet with one reason.
func driftRows(rows []string, reason string) routetest.Drift {
	out := routetest.Drift{}
	for _, row := range rows {
		out[row+" | category"] = reason
	}
	return out
}

// knownDrift is every current disagreement between RouteCategory and the route
// table, each with why it exists. Every row is listed by key; nothing is
// selected by a predicate, so a new row that disagrees fails until reviewed.
var knownDrift = func() routetest.Drift {
	const facet = "category"
	libpod := driftRows(libpodDriftRows, "metrics has no libpod families, so every /libpod route reads unknown")
	noFamily := driftRows(noFamilyDriftRows, "RouteCategory has no family for this path and labels it unknown, which keeps the label set small; the table lists it as a route")

	const slashName = "a name with a slash reads as an action: routeWithID takes the last segment as the action, so /volumes/a/b is /volumes/{id}/{action}"
	const staticTail = "staticTail ignores the method, so a resource named like a collection action (/configs/create) reads as that action"
	const pluginName = "pluginRoute does not join a multi-segment plugin name, so /plugins/a/b/disable reads /plugins/{name}/{action}"
	const noAction = "the family's action list lacks this suffix, so it reads {action}"
	listed := routetest.Drift{}
	for _, row := range []string{
		"DELETE /containers/{name:.*}", "DELETE /images/{name:.*}", "DELETE /networks/{id:.*}",
		"DELETE /volumes/{name:.*}", "GET /networks/{id:.+}", "GET /volumes/{name:.*}", "PUT /volumes/{name:.*}",
		"DELETE /plugins/{name:.*}",
	} {
		listed[row+" | "+facet] = slashName
	}
	for _, row := range []string{
		"DELETE /configs/{id}", "GET /configs/{id}", "DELETE /secrets/{id}", "GET /secrets/{id}",
		"DELETE /services/{id}", "GET /services/{id}",
	} {
		listed[row+" | "+facet] = staticTail
	}
	for _, row := range []string{
		"GET /plugins/{name:.*}/json", "POST /plugins/{name:.*}/disable", "POST /plugins/{name:.*}/enable",
		"POST /plugins/{name:.*}/push", "POST /plugins/{name:.*}/set", "POST /plugins/{name:.*}/upgrade",
	} {
		listed[row+" | "+facet] = pluginName
	}
	for _, row := range []string{
		"GET /containers/{name:.*}/attach/ws", "GET /images/{name:.*}/attestations", "POST /swarm/unlock",
	} {
		listed[row+" | "+facet] = noAction
	}
	listed["POST /build/prune | "+facet] = "the build case returns /build for every path under it, so /build/prune is not distinguished"
	return routetest.Merge(libpod, noFamily, listed)
}()
