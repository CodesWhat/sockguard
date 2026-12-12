package visibility

import (
	"context"
	"net/http"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"github.com/codeswhat/sockguard/v3/app/internal/route/routetest"
)

// execKind stands in for dockerresource.Kind where visibility resolves an exec
// session to its container instead of inspecting a resource.
const execKind = "exec"

// visibilityOutcome is the first resource the gate looked up for a request, or
// the empty outcome when the request is not gated.
type visibilityOutcome struct {
	kind       string
	identifier string
}

func (o visibilityOutcome) String() string {
	if o.kind == "" {
		return "no check"
	}
	return o.kind + " " + o.identifier
}

// classifyVisibility runs the production gate with recording inspectors. The
// method gate is the middleware's own: reads reach the inspect check, and a
// POST only when it is one of the data-disclosing posts.
func classifyVisibility(method, normPath string) visibilityOutcome {
	switch method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost:
		if !isLibpodContainerDataPost(normPath) && !isContainerAttachPost(normPath) {
			return visibilityOutcome{}
		}
	default:
		return visibilityOutcome{}
	}
	policy, err := compilePolicy([]string{"visible=yes"}, nil, nil, nil)
	if err != nil {
		panic(err)
	}
	var out visibilityOutcome
	record := func(kind, identifier string) {
		if out.kind == "" {
			out.kind, out.identifier = kind, identifier
		}
	}
	deps := visibilityDeps{
		inspectResource: func(_ context.Context, kind dockerresource.Kind, identifier string) (map[string]string, bool, error) {
			record(string(kind), identifier)
			return map[string]string{"visible": "yes"}, true, nil
		},
		inspectExec: func(_ context.Context, id string) (string, bool, error) {
			record(execKind, id)
			return "container", true, nil
		},
	}
	if _, _, err := requestVisibilityWithPolicy(context.Background(), normPath, &policy, deps); err != nil {
		panic(err)
	}
	return out
}

// visibilityKind maps a table row onto the name the gate reports its kind
// under. Podman's native pods and networks have their own inspect shapes, so
// they carry their own kinds.
func visibilityKind(e route.Entry) string {
	switch e.Kind {
	case route.KindContainer:
		return string(dockerresource.KindContainer)
	case route.KindExec:
		return execKind
	case route.KindImage:
		return string(dockerresource.KindImage)
	case route.KindNetwork:
		if e.Flavor == route.FlavorLibpod {
			return string(dockerresource.KindLibpodNetwork)
		}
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

// wantVisibility is what the table says the gate should do. Visibility is
// read-side: it hides a scopable resource from the reads that name it, and
// from the one write that discloses its data, a container POST that streams
// content out (attach, checkpoint, mount). Every other write is ownership's.
func wantVisibility(e route.Entry, name string) visibilityOutcome {
	if !routetest.Scopable(e.Kind) {
		return visibilityOutcome{}
	}
	read := e.Method == http.MethodGet || e.Method == http.MethodHead
	dataPost := e.Method == http.MethodPost && e.Effect == route.EffectExfil && e.Kind == route.KindContainer
	if !read && !dataPost {
		return visibilityOutcome{}
	}
	switch {
	case e.Kind == route.KindSwarm:
		return visibilityOutcome{kind: visibilityKind(e)}
	case e.Name == route.NameSegment || e.Name == route.NameGreedy:
		return visibilityOutcome{kind: visibilityKind(e), identifier: name}
	default:
		return visibilityOutcome{}
	}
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

		// The list filter: the label selector injected into a collection read
		// and the compat event stream. Podman's event stream takes its own path
		// (libpod_events.go), because its repeated filter values widen rather
		// than narrow.
		if s.Method == http.MethodGet {
			wantList := routetest.CollectionRead(e) || (routetest.Events(e) && e.Flavor != route.FlavorLibpod)
			if got := needsVisibilityLabelFilter(norm); got != wantList {
				found.Add(s, "list-filter", routetest.Detail(boolText(got), boolText(wantList)))
			}
		}

		got := classifyVisibility(s.Method, norm)
		want := wantVisibility(e, m.Name(norm))
		switch {
		case got.kind != want.kind:
			found.Add(s, "kind", routetest.Detail(got.String(), want.String()))
		case got.identifier != want.identifier:
			found.Add(s, "identifier", routetest.Detail(got.String(), want.String()))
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

// knownDrift is every current disagreement between visibility and the route
// table, each with why it exists.
var knownDrift = routetest.Drift{
	"GET /volumes/{name:.*} | kind": "moby registers /volumes/{name:.*}, so a volume named a/b is addressable; volumeInspectIdentifier takes one segment and skips the check on a slash-bearing name (design drift item 1: filter treats it as greedy, ownership takes the first segment, visibility and responsefilter take one segment and skip)",

	"GET /exec/{id:.*}/json | kind": "moby registers the exec inspect route as {id:.*}; execInspectIdentifier takes one segment and skips a slash-bearing id. Exec IDs are hex, so no real client sends one",

	"GET /libpod/images/{name:.*}/resolve | kind": "deliberately ungated: resolve expands a short name against registries.conf and answers for names no local image has, so there is no stored image for a selector to match (see libpodImageReadIdentifier)",

	"GET /libpod/secrets/json | list-filter": "refused as filter.LibpodSecretListPath instead of filtered: Podman's secret filter grammar rejects a label key, so injecting the selector broke the endpoint",
}
