package cmd

import (
	"net/http"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/buildkitproxy"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"github.com/codeswhat/sockguard/v3/app/internal/route/routetest"
)

// listedEndpoint is one entry of a cmd endpoint list, whichever list it is on.
type listedEndpoint struct {
	method string
	path   string
	shape  catalogIdentifierShape
}

// listedRoute resolves a list entry to its table row. The catalog spells every
// parameter "sockguard-test"; an entry whose shape is a path stands for a name
// that may carry slashes, so it is resolved with one that does, which is the
// spelling that distinguishes a greedy route from a one-segment one.
func (l listedEndpoint) listedRoute() (route.Match, bool) {
	identifier := "sockguard-test"
	if l.shape != catalogIdentifierSegment {
		identifier = "a/b"
	}
	norm := apipath.NormalizePath(strings.ReplaceAll(l.path, "sockguard-test", identifier))
	m, ok := route.Lookup(l.method, norm)
	if !ok {
		return route.Match{}, false
	}
	// A greedy route swallows a longer path whole. If the name it read is not
	// the identifier put in, the entry is a different route that happens to
	// sit under it, and the table has no row for it.
	if e := m.Entry(); (e.Name == route.NameSegment || e.Name == route.NameGreedy) && m.Name(norm) != identifier {
		return route.Match{}, false
	}
	return m, true
}

func writeListed() []listedEndpoint {
	out := make([]listedEndpoint, 0, len(bodySensitiveWriteEndpoints))
	for _, e := range bodySensitiveWriteEndpoints {
		out = append(out, listedEndpoint{e.method, e.path, e.identifierShape})
	}
	return out
}

func exfilListed() []listedEndpoint {
	out := make([]listedEndpoint, 0, len(sensitiveExfilEndpoints))
	for _, e := range sensitiveExfilEndpoints {
		out = append(out, listedEndpoint{e.method, e.path, e.identifierShape})
	}
	return out
}

func tunnelListed() []listedEndpoint {
	out := make([]listedEndpoint, 0, len(buildkitTunnelEndpoints))
	for _, e := range buildkitTunnelEndpoints {
		out = append(out, listedEndpoint{e.method, e.path, catalogIdentifierSegment})
	}
	return out
}

func isWriteEffect(e route.Effect) bool {
	switch e {
	case route.EffectCreate, route.EffectMutate, route.EffectDelete, route.EffectUpgrade:
		return true
	default:
		return false
	}
}

// isBuildkitRPC reports whether a table pattern is a BuildKit or containerd
// gRPC method, the shape classifyWriteRoute sends to the default-deny registry.
func isBuildkitRPC(pattern string) bool {
	service, _, ok := buildkitproxy.ParseGRPCPath(pattern)
	return ok && strings.Contains(service, ".")
}

// writesBody reports whether a row's inspector reads a request body. The
// inspectors left out run on routes that carry no body: a lifecycle verb
// (start), a removal, a prune, a registry push whose risk is the exfil list's,
// a distribution lookup, and the BuildKit tunnels, which have their own list.
func writesBody(e route.Entry) bool {
	switch e.Hook {
	case route.HookNone, route.HookContainerStart, route.HookContainerRemove, route.HookLibpodPodPrune,
		route.HookImagePush, route.HookDistribution, route.HookBuildkitTunnel:
		return false
	default:
		return e.Method != http.MethodGet
	}
}

// TestRouteParity holds the three endpoint lists in rules.go to the route
// table in both directions. Each list entry has to resolve to a row whose
// Effect and identifier shape agree with the list it sits on, and each row
// whose Effect puts it on a list has to be there. A disagreement is keyed by
// the list entry's own spelling when the entry has no row, and by the row
// otherwise.
func TestRouteParity(t *testing.T) {
	found := routetest.Found{}
	add := func(method, pattern, facet, detail string) {
		key := routetest.Key(method, pattern, facet)
		if _, ok := found[key]; !ok {
			found[key] = detail
		}
	}

	check := func(name string, list []listedEndpoint, effectOK func(route.Effect) bool, effectWant string) {
		for _, l := range list {
			m, ok := l.listedRoute()
			if !ok {
				add(l.method, l.path, name+"-no-row", "no table row for this entry")
				continue
			}
			e := m.Entry()
			if !effectOK(e.Effect) {
				add(e.Method, e.Pattern, name+"-effect", routetest.Detail(effectName(e.Effect), effectWant))
			}
			if e.Name == route.NameSegment || e.Name == route.NameGreedy {
				listedGreedy := l.shape != catalogIdentifierSegment
				if listedGreedy != (e.Name == route.NameGreedy) {
					add(e.Method, e.Pattern, name+"-shape", routetest.Detail(shapeText(listedGreedy), shapeText(e.Name == route.NameGreedy)))
				}
			}
		}
	}
	check("write", writeListed(), func(e route.Effect) bool { return e != route.EffectRead }, "a write effect or an exfil")
	check("exfil", exfilListed(), func(e route.Effect) bool { return e == route.EffectExfil }, "exfil")
	tunnelIDs := map[route.ID]bool{}
	for _, l := range tunnelListed() {
		m, ok := l.listedRoute()
		if !ok {
			add(l.method, l.path, "tunnel-no-row", "no table row for this entry")
			continue
		}
		tunnelIDs[m.ID] = true
		if e := m.Entry(); e.Hook != route.HookBuildkitTunnel {
			add(e.Method, e.Pattern, "tunnel-hook", "listed as a BuildKit tunnel but the row has no tunnel hook")
		}
	}

	exfilListedIDs := map[route.ID]bool{}
	for _, l := range exfilListed() {
		if m, ok := l.listedRoute(); ok {
			exfilListedIDs[m.ID] = true
		}
	}
	writeListedIDs := map[route.ID]bool{}
	for _, l := range writeListed() {
		if m, ok := l.listedRoute(); ok {
			writeListedIDs[m.ID] = true
		}
	}

	for i, e := range route.Entries() {
		id := route.ID(i)
		if e.Effect == route.EffectExfil && !exfilListedIDs[id] {
			add(e.Method, e.Pattern, "exfil-listed", "Effect is exfil but the route is not on sensitiveExfilEndpoints")
		}
		if writesBody(e) && !writeListedIDs[id] && !exfilListedIDs[id] {
			add(e.Method, e.Pattern, "write-listed", "the row has a body inspector but is not on bodySensitiveWriteEndpoints")
		}
		if e.Hook == route.HookBuildkitTunnel && !tunnelIDs[id] {
			add(e.Method, e.Pattern, "tunnel-listed", "the row has the tunnel hook but is not on buildkitTunnelEndpoints")
		}
		if (e.Method == http.MethodGet || e.Method == http.MethodHead) && isWriteEffect(e.Effect) &&
			!writeListedIDs[id] && !exfilListedIDs[id] && !tunnelIDs[id] {
			// A write behind a read method. TestKnownWriteRoutesAreClassified
			// only walks the catalog's write methods, so nothing else asks.
			add(e.Method, e.Pattern, "read-method-write", "a "+e.Method+" route that changes state is on no cmd list")
		}
		if isBuildkitRPC(e.Pattern) {
			if e.Method != http.MethodPost || !isWriteEffect(e.Effect) || e.Kind != route.KindNone {
				add(e.Method, e.Pattern, "grpc-row", "a BuildKit RPC is a POST write on no Docker resource")
			}
		} else if e.Source == "app/internal/buildkitproxy/registry.go" {
			add(e.Method, e.Pattern, "grpc-row", "sourced from the buildkit registry but not a gRPC path")
		}
	}
	routetest.Compare(t, found, knownDrift)
}

func shapeText(greedy bool) string {
	if greedy {
		return "a path (greedy)"
	}
	return "one segment"
}

func effectName(e route.Effect) string {
	return [...]string{"read", "exfil", "create", "mutate", "delete", "upgrade"}[e]
}

// knownDrift is every current disagreement between the cmd endpoint lists and
// the route table, each with why it exists.
//
// Most are places the lists probe less than the table knows: a route a rule
// could admit that no entry stands for. Two are routes the table does not have.
// The last group is the artifact push and the healthcheck, which other work
// owns.
var knownDrift = routetest.Merge(
	routetest.Drift{
		"GET /containers/sockguard-test/checkpoints | exfil-no-row":                   checkpoints,
		"POST /containers/sockguard-test/checkpoints | write-no-row":                  checkpoints,
		"DELETE /containers/sockguard-test/checkpoints/sockguard-test | write-no-row": checkpoints,
	},
	routetest.Drift{
		"GET /debug/pprof/cmdline | exfil-listed": pprofLiteral,
		"GET /debug/pprof/profile | exfil-listed": pprofLiteral,
		"GET /debug/pprof/symbol | exfil-listed":  pprofLiteral,
		"GET /debug/pprof/trace | exfil-listed":   pprofLiteral,
		"POST /debug/pprof/symbol | exfil-listed": pprofLiteral + " (the POST form is also in reviewedWriteRoutes, which only says it is reviewed)",
	},
	routetest.Drift{
		"POST /containers/{name:.*}/update | write-shape": greedyListedAsSegment,
		"PUT /containers/{name:.*}/archive | write-shape": greedyListedAsSegment,
		"POST /exec/{name:.*}/start | write-shape":        greedyListedAsSegment,
		"POST /plugins/{name:.*}/upgrade | write-shape":   greedyListedAsSegment,
	},
	routetest.Drift{
		"POST /moby.buildkit.v1.Control/DiskUsage | tunnel-listed":          tunnelRepresentative,
		"POST /moby.buildkit.v1.Control/Info | tunnel-listed":               tunnelRepresentative,
		"POST /moby.buildkit.v1.Control/ListWorkers | tunnel-listed":        tunnelRepresentative,
		"POST /moby.buildkit.v1.Control/ListenBuildHistory | tunnel-listed": tunnelRepresentative,
		"POST /moby.buildkit.v1.Control/Prune | tunnel-listed":              tunnelRepresentative,
		"POST /moby.buildkit.v1.Control/Session | tunnel-listed":            tunnelRepresentative,
		"POST /moby.buildkit.v1.Control/Status | tunnel-listed":             tunnelRepresentative,
		"POST /moby.buildkit.v1.Control/UpdateBuildHistory | tunnel-listed": tunnelRepresentative,
	},
	routetest.Drift{
		"POST /containers/create | write-listed":       "the Docker-compat create inspector always runs with fail-closed defaults, so reviewedWriteRoutes covers it; its libpod twin is on the list, though it is inspected on the same terms",
		"POST /exec/{name:.*}/resize | write-listed":   "terminal size query only; the exec inspector is keyed to the route but reads no body, and the owner check resolves the session's container",
		"POST /libpod/exec/{id}/resize | write-listed": "terminal size query only; the exec inspector is keyed to the route but reads no body, and the owner check resolves the session's container",
	},
	routetest.Drift{
		"POST /libpod/artifacts/{name:.*}/push | exfil-listed":             "a registry push of local artifact content, the same exfiltration shape as the image, plugin and manifest pushes on the list, but not on it. Owner isolation refuses it as an unscopeable write, so only a deployment without owner isolation is exposed. Another worker owns the fix",
		"GET /libpod/containers/{name:.*}/healthcheck | read-method-write": "a GET that runs the container's healthcheck command and records the result. Nothing classifies it: the write walk skips reads, and it is on no exfil list. Another worker owns the fix",
	},
)

const (
	checkpoints           = "the experimental checkpoint routes are on the list but not in the catalog or the table, which are built from the stable API; moby registers them only with --experimental"
	pprofLiteral          = "the list probes /debug/pprof/{name} with one name, so a rule that admits only this literal route is never matched against it; the validator does not see the route as reachable"
	greedyListedAsSegment = "moby registers this as {name:.*}, but the list spells one segment, so a rule constrained below one literal segment is not probed as reaching it (the other container entries carry the path shape)"
	tunnelRepresentative  = "the list probes only Control/Solve for the native gRPC service, since the h2c-less listener cannot carry one today; the other Control methods are held by the buildkitproxy registry"
)
