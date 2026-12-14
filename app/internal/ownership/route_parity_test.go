package ownership

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/filter"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"github.com/codeswhat/sockguard/v3/app/internal/route/routetest"
)

// execKind stands in for dockerresource.Kind where ownership resolves an exec
// session instead of inspecting a resource.
const execKind = "exec"

// ownershipOutcome is what the path classifier did with one request: the
// resource it asked the daemon about first, or that it refused or ignored the
// request without asking.
type ownershipOutcome struct {
	kind       string
	identifier string
	refused    bool
}

func (o ownershipOutcome) String() string {
	switch {
	case o.refused:
		return "refused"
	case o.kind == "":
		return "no check"
	default:
		return o.kind + " " + o.identifier
	}
}

// classifyOwnership runs the production path dispatch with recording
// inspectors and reports the first resource it looked up. Every inspector
// answers "found, owned", so the dispatch is never cut short by a denial.
func classifyOwnership(method, normPath, routePath string) ownershipOutcome {
	opts := Options{Owner: "owner", LabelKey: "owner.label"}
	var out ownershipOutcome
	record := func(kind, identifier string) {
		if out.kind == "" {
			out.kind, out.identifier = kind, identifier
		}
	}
	inspectResource := func(_ context.Context, kind dockerresource.Kind, identifier string) (map[string]string, bool, error) {
		record(string(kind), identifier)
		return map[string]string{opts.LabelKey: opts.Owner}, true, nil
	}
	inspectExec := func(_ context.Context, id string) (string, bool, error) {
		record(execKind, id)
		return "container", true, nil
	}
	// The push and tag routes need the references the request pass reads from
	// the query; give them a plausible one so the path identifier is reached.
	refs := &ownershipRequestReferences{
		imagePushTag: "pushed",
		imageTag:     &imageTagOwnershipReference{target: "repo:tagged"},
	}
	verdict, _, err := allowPathOwnershipRequest(context.Background(), method, normPath, routePath, opts, inspectResource, inspectExec, refs)
	if err == nil && verdict.denied() && out.kind == "" {
		out.refused = true
	}
	if out.kind == string(dockerresource.KindImage) && method == http.MethodPost && strings.HasSuffix(normPath, "/push") {
		out.identifier = strings.TrimSuffix(out.identifier, ":pushed")
	}
	return out
}

// ownershipKind maps a table kind onto the name the dispatch reports it under.
func ownershipKind(k route.Kind) string {
	switch k {
	case route.KindContainer:
		return string(dockerresource.KindContainer)
	case route.KindExec:
		return execKind
	case route.KindImage:
		return string(dockerresource.KindImage)
	case route.KindNetwork:
		return string(dockerresource.KindNetwork)
	case route.KindVolume:
		return string(dockerresource.KindVolume)
	case route.KindPod:
		return string(dockerresource.KindLibpodPod)
	case route.KindSecret:
		return string(dockerresource.KindSecret)
	case route.KindConfig:
		return string(dockerresource.KindConfig)
	case route.KindService:
		return string(dockerresource.KindService)
	case route.KindTask:
		return string(dockerresource.KindTask)
	case route.KindNode:
		return string(dockerresource.KindNode)
	case route.KindSwarm:
		return string(dockerresource.KindSwarm)
	default:
		return ""
	}
}

// wantOwnership is what the table says the path classifier should do: check
// the named resource of a scopable kind, and ignore a route that names no
// resource in its path. A swarm-wide route is the one nameless check: the
// swarm is a singleton, so every route on it that acts on the existing swarm
// resolves against it.
func wantOwnership(e route.Entry, name string) ownershipOutcome {
	if !routetest.Scopable(e.Kind) {
		return ownershipOutcome{}
	}
	switch {
	case e.Kind == route.KindSwarm && e.Effect != route.EffectCreate:
		return ownershipOutcome{kind: ownershipKind(e.Kind)}
	case e.Name == route.NameSegment || e.Name == route.NameGreedy:
		return ownershipOutcome{kind: ownershipKind(e.Kind), identifier: name}
	default:
		return ownershipOutcome{}
	}
}

// wantOwnerFilter reports whether the table row is a collection read, a prune
// or the event stream: the routes whose upstream query gets the owner label
// injected.
func wantOwnerFilter(e route.Entry) bool {
	return routetest.CollectionRead(e) || routetest.Prune(e) || routetest.Events(e)
}

func TestRouteParity(t *testing.T) {
	found := routetest.Found{}
	for _, s := range route.Samples() {
		norm := apipath.NormalizePath(s.Path)
		m, matched := route.Lookup(s.Method, norm)
		if !matched || m.ID != s.ID {
			// Another row owns this path; its own samples cover it.
			continue
		}
		e := m.Entry()
		name := m.Name(norm)
		routePath := filter.NormalizePodmanRoutePath((&url.URL{Path: s.Path}).EscapedPath())

		if got, want := needsOwnerFilter(s.Method, norm) || libpodNeedsOwnerFilter(s.Method, norm), wantOwnerFilter(e); got != want {
			found.Add(s, "owner-filter", routetest.Detail(boolText(got), boolText(want)))
		}

		got := classifyOwnership(s.Method, norm, routePath)
		if got.refused {
			found.Add(s, "refused", norm+" is refused outright")
		} else {
			want := wantOwnership(e, name)
			switch {
			case got.kind != want.kind:
				found.Add(s, "kind", routetest.Detail(got.String(), want.String()))
			case got.identifier != want.identifier:
				found.Add(s, "identifier", routetest.Detail(got.String(), want.String()))
			}
		}

		// The image extractors are also read directly: on DELETE the dispatch
		// refuses before it names an identifier, so the extractor's answer is
		// otherwise never seen.
		// The image SCP route is read from the route view instead, which the
		// dispatch above already covers.
		if e.Kind == route.KindImage && e.Name == route.NameGreedy && !strings.HasPrefix(e.Pattern, "/libpod/images/scp/") {
			extract := imageIdentifier
			if e.Flavor == route.FlavorLibpod {
				extract = libpodID(route.KindImage)
			}
			if id, ok := extract(s.Method, norm); !ok || id != name {
				found.Add(s, "image-extractor", routetest.Detail(id, name))
			}
		}
	}
	routetest.Compare(t, found, knownDrift)
}

func boolText(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// knownDrift is every current disagreement between ownership and the route
// table, each with why it exists.
//
// Three groups. Greedy names that ownership cuts at the first slash (volume and
// exec, the healthcheck row), which is the design's drift item 1. The Docker
// image extractor trimming an action suffix on a DELETE, which is item 2. And
// routes ownership refuses or leaves to another layer on purpose.
var knownDrift = routetest.Merge(
	routetest.Drift{
		"DELETE /volumes/{name:.*} | identifier": volumeGreedy,
		"GET /volumes/{name:.*} | identifier":    volumeGreedy,
		"PUT /volumes/{name:.*} | identifier":    volumeGreedy,

		"GET /exec/{id:.*}/json | identifier":                       execGreedy,
		"POST /exec/{name:.*}/resize | identifier":                  execGreedy,
		"POST /exec/{name:.*}/start | identifier":                   execGreedy,
		"GET /libpod/containers/{name:.*}/healthcheck | identifier": "Podman registers healthcheck as {name:.*} while every other libpod container route takes one segment; ownership cuts the name at the first slash (route.OverrideSingleSegment), so a slash-bearing name is checked as its first segment",

		"DELETE /images/{name:.*} | image-extractor": "ownership trims /json, /history, /push, /tag, /get and /attestations for every method, so DELETE /images/foo/json reads as image foo; moby's {name:.*} makes the whole path the name. Masked today because imageEffectDenial refuses every DELETE before the identifier is used (design drift item 2)",

		"POST /libpod/images/scp/{name:.*} | identifier": "the route view keeps a trailing slash in the SCP name (gorilla's {name:.*} swallows it), so ownership checks sockguard-test/ where the table reads the normalized path and says sockguard-test",
	},
	routetest.Drift{
		"DELETE /images/{name:.*} | refused":        "imageEffectDenial refuses every Docker image removal: recursive removal effects cannot be authorized from one image inspect",
		"DELETE /libpod/images/{name:.*} | refused": "libpod image removal is refused for the same reason as the Docker one",
		"GET /images/{name:.*}/get | refused":       "multi-platform export names more than the one image an inspect authorizes, so ownership refuses it outright",
		"GET /libpod/secrets/json | owner-filter":   "refused under owner isolation instead of filtered: Podman's secret list cannot take the owner label (filter.LibpodSecretListDenyReason)",
		"POST /libpod/pods/prune | owner-filter":    "pod prune takes no parameters, so there is nothing to inject the label into; filter.LibpodPodPruneDenyReason refuses it",
	},
	routetest.Drift{
		"POST /swarm/join | kind":   swarmEntry,
		"POST /swarm/unlock | kind": swarmEntry,
	},
)

const (
	volumeGreedy = "moby registers /volumes/{name:.*}, so a volume named a/b is addressable; ownership reads the name as its first segment (route.OverrideSingleSegment) and checks volume a (design drift item 1: filter treats it as greedy, ownership takes the first segment, visibility and responsefilter take one segment and skip)"
	execGreedy   = "moby registers exec routes as {name:.*}; ownership reads the exec name as its first segment (route.OverrideSingleSegment). Exec IDs are hex, so no real client sends a slash"
	swarmEntry   = "join and unlock act on this node's own swarm membership rather than an existing swarm resource; the swarm body inspector and the rules gate them"
)
