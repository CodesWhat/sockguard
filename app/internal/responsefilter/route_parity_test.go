package responsefilter

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/apipath"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
	"github.com/codeswhat/sockguard/v3/app/internal/route/routetest"
)

// redacts reports whether the filter takes a request's response in hand. The
// probe is a 200 whose body is not JSON: a route with a redactor refuses a
// body it cannot decode, and a route without one hands it back untouched, so
// the refusal is the redactor having run. Every redaction option is on.
func redacts(method, path string) bool {
	f := New(Options{
		RedactContainerEnv:    true,
		RedactMountPaths:      true,
		RedactNetworkTopology: true,
		RedactSensitiveData:   true,
		RedactHostTopology:    true,
	})
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader("not json")),
		Request:    &http.Request{Method: method, URL: &url.URL{Path: path}},
	}
	return f.ModifyResponse(resp) != nil
}

// lastSegment is the final path segment of a pattern.
func lastSegment(pattern string) string {
	return pattern[strings.LastIndex(pattern, "/")+1:]
}

// wantRedaction is what the table says: the response is a resource body or a
// list of resources of a kind the filter has a redactor for. Which kinds those
// are, and which of a kind's routes return the resource itself rather than a
// side view of it (a container's changes, an image's tree), is the filter's
// contract, written here once.
func wantRedaction(e route.Entry) bool {
	switch {
	case e.Method == http.MethodGet && e.Kind == route.KindSwarm:
		return true
	case e.Method == http.MethodGet && (e.Pattern == "/info" || e.Pattern == "/system/df" || e.Pattern == "/plugins"):
		return true
	case e.Method == http.MethodPost && e.Effect == route.EffectCreate && e.Name == route.NameNone && strings.HasSuffix(e.Pattern, "/create"):
		// A create that answers with the resource it made.
		return e.Kind == route.KindVolume || e.Kind == route.KindNetwork
	case e.Method != http.MethodGet || e.Effect != route.EffectRead:
		return false
	}
	switch e.Kind {
	case route.KindContainer, route.KindNetwork, route.KindVolume, route.KindService, route.KindTask,
		route.KindSecret, route.KindConfig, route.KindNode, route.KindPod, route.KindPlugin:
	case route.KindImage:
		if e.Name == route.NameNone {
			return false
		}
		return lastSegment(e.Pattern) == "json" || lastSegment(e.Pattern) == "history"
	default:
		return false
	}
	if routetest.CollectionRead(e) {
		// Podman's pod and container lists carry nothing this filter rewrites.
		return e.Kind != route.KindPod && (e.Kind != route.KindContainer || e.Flavor != route.FlavorLibpod)
	}
	if e.Name == route.NameNone {
		return false
	}
	// An inspect: the resource's own route, either "/<collection>/{name}" or
	// "/<collection>/{name}/json".
	last := lastSegment(e.Pattern)
	return last == "json" || strings.HasPrefix(last, "{")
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
		got, want := redacts(s.Method, s.Path), wantRedaction(m.Entry())
		if got != want {
			found.Add(s, "redaction", routetest.Detail(boolText(got), boolText(want)))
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

// knownDrift is every current disagreement between responsefilter and the
// route table, each with why it exists.
//
// Two shapes. The inspect predicates (container, image, volume and the libpod
// ones) never look at the method, so a write whose name spells another route's
// tail (json, x/json) reads as an inspect, and /volumes/{x} claims every
// method. And the volume greedy name, which is the design's drift item 1.
var knownDrift = routetest.Merge(
	routetest.Drift{
		"DELETE /containers/{name:.*} | redaction":      methodless,
		"DELETE /images/{name:.*} | redaction":          methodless,
		"DELETE /libpod/images/{name:.*} | redaction":   methodless,
		"DELETE /libpod/networks/{name} | redaction":    methodless,
		"DELETE /libpod/secrets/{name} | redaction":     methodless,
		"DELETE /libpod/volumes/{name} | redaction":     methodless,
		"POST /libpod/images/scp/{name:.*} | redaction": methodless,
	},
	routetest.Drift{
		"DELETE /volumes/{name:.*} | redaction": volumeAnyMethod,
		"PUT /volumes/{name:.*} | redaction":    volumeAnyMethod + "; a cluster volume update that answers 200 with no body is rejected as undecodable JSON when redaction is on",
		"POST /volumes/prune | redaction":       volumeAnyMethod + ", including the collection action names (prune answers with a deletion report, not a volume)",
	},
	routetest.Drift{
		"GET /volumes/{name:.*} | redaction": "moby registers /volumes/{name:.*}, so a volume named a/b is addressable; isVolumeInspectPath takes one segment and leaves a slash-bearing name unredacted (design drift item 1: filter treats it as greedy, ownership takes the first segment, visibility and responsefilter take one segment and skip)",
	},
)

const (
	methodless      = "the inspect predicate has no method check, so a request whose name makes the path read as another route's inspect (json, x/json) has its 2xx body, a removal or transfer report here, decoded and redacted as that resource"
	volumeAnyMethod = "isVolumeInspectPath matches /volumes/{x} for every method, so a write's 2xx body is decoded and redacted as a volume"
)
