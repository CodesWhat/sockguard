package visibility

import (
	"net/http"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/dockerresource"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// route_target.go resolves which resource a request names, for the visibility
// gate, from the route table. A read of a scopable resource (a container, an
// image, a network and the rest) is checked against the policy on the name the
// route carries, and so is the one write that discloses a container's data: a
// POST that streams content out (attach, and on Podman checkpoint and mount).
// Every other write is ownership's.
//
// The gate has always classified a path without looking at the request method:
// it runs on GET, HEAD and those POSTs, and a path that only a POST route owns
// (GET /containers/x/attach) is checked like the POST. So a path resolves as a
// GET first and as a POST second, whatever the request method was.

// visibilityTarget is the resource a request names.
type visibilityTarget struct {
	// ok is false when the request names nothing the gate checks.
	ok bool
	// kind is the resource to inspect. It is empty for an exec session, which
	// resolves to its container (exec).
	kind dockerresource.Kind
	exec bool
	// patterns is true for the kinds the name and image pattern axes apply to:
	// containers, images and exec sessions.
	patterns   bool
	identifier string
	libpod     bool
	// tail is the literal last segment of the matched route: "json", "logs",
	// "exists", or "" when the route ends in the name.
	tail string
	// post is true when the route is a data-disclosing POST.
	post bool
}

// rowInfo is what the gate reads off each table row, indexed by route.ID.
type rowInfo struct {
	tail     string
	dataPost bool
}

var rows = func() []rowInfo {
	entries := route.Entries()
	out := make([]rowInfo, len(entries))
	for i, e := range entries {
		out[i] = rowInfo{
			tail:     e.Tail(),
			dataPost: e.Method == http.MethodPost && e.Effect == route.EffectExfil && e.Kind == route.KindContainer && e.Name != route.NameNone,
		}
	}
	return out
}()

// requestTarget resolves the resource a request names, preferring the route
// the filter middleware stamped on the request metadata for the request's own
// method and path.
func requestTarget(w http.ResponseWriter, r *http.Request, normPath string) visibilityTarget {
	meta := logging.MetaForRequest(w, r)
	stamped := meta != nil && meta.RouteFound && meta.NormPath == normPath
	if r.Method == http.MethodGet && stamped {
		if t := readFromMatch(meta.Route, normPath); t.ok {
			return t
		}
	} else if t := readTarget(normPath); t.ok {
		return t
	}
	if r.Method == http.MethodPost && stamped {
		return postFromMatch(meta.Route, normPath)
	}
	return postTarget(normPath)
}

// pathTarget resolves a normalized path with no request.
func pathTarget(normPath string) visibilityTarget {
	if t := readTarget(normPath); t.ok {
		return t
	}
	return postTarget(normPath)
}

// readTarget resolves a path as a GET (or HEAD) read.
func readTarget(normPath string) visibilityTarget {
	if m, ok := route.Lookup(http.MethodGet, normPath); ok {
		return readFromMatch(m, normPath)
	}
	if t := checkpointListing(normPath); t.ok {
		return t
	}
	return greedyLibpodRead(normPath)
}

// checkpointListing resolves GET /containers/{name:.*}/checkpoints, the
// experimental checkpoint listing. Moby registers it only on an experimental
// daemon, so the route catalog and the table have no row for it, but the gate
// has always checked it like any other read of the container.
func checkpointListing(normPath string) visibilityTarget {
	rest, ok := strings.CutPrefix(normPath, "/containers/")
	if !ok {
		return visibilityTarget{}
	}
	name, ok := strings.CutSuffix(rest, "/checkpoints")
	if !ok || name == "" {
		return visibilityTarget{}
	}
	return visibilityTarget{ok: true, kind: dockerresource.KindContainer, patterns: true, identifier: name, tail: "checkpoints"}
}

// postTarget resolves a path as a data-disclosing POST.
func postTarget(normPath string) visibilityTarget {
	m, ok := route.Lookup(http.MethodPost, normPath)
	if !ok {
		return visibilityTarget{}
	}
	return postFromMatch(m, normPath)
}

func postFromMatch(m route.Match, normPath string) visibilityTarget {
	if !rows[m.ID].dataPost {
		return visibilityTarget{}
	}
	t := targetFromMatch(m, normPath)
	t.post = true
	return t
}

func readFromMatch(m route.Match, normPath string) visibilityTarget {
	switch route.Legacy(route.ConsumerVisibility, m.ID) {
	case route.OverrideUngated:
		return visibilityTarget{}
	case route.OverrideSingleSegment:
		// Moby registers these names greedy, and the gate takes one segment,
		// so a name with a slash is checked as nothing (design drift items 1
		// and 4).
		if strings.Contains(m.Name(normPath), "/") {
			return visibilityTarget{}
		}
	}
	return targetFromMatch(m, normPath)
}

// greedyLibpodRead resolves a /libpod container or image read whose name has a
// slash. Podman's {name} is one segment, so no row owns the path, but the gate
// has always read the name as everything before the tail and checked it. The
// row is found with the name collapsed to one segment.
func greedyLibpodRead(normPath string) visibilityTarget {
	for _, prefix := range [...]string{libpodPrefix + "containers/", libpodPrefix + "images/"} {
		rest, ok := strings.CutPrefix(normPath, prefix)
		if !ok {
			continue
		}
		i := strings.LastIndexByte(rest, '/')
		if i <= 0 || !strings.Contains(rest[:i], "/") {
			return visibilityTarget{}
		}
		m, ok := route.Lookup(http.MethodGet, prefix+"x"+rest[i:])
		if !ok || route.Legacy(route.ConsumerVisibility, m.ID) != route.OverrideGreedyName {
			return visibilityTarget{}
		}
		t := targetFromMatch(m, prefix+"x"+rest[i:])
		t.identifier = rest[:i]
		return t
	}
	return visibilityTarget{}
}

// targetFromMatch reads the checked resource off a row: the kind it acts on
// and the name it carries.
func targetFromMatch(m route.Match, normPath string) visibilityTarget {
	c := m.Class()
	t := visibilityTarget{
		ok:         true,
		identifier: m.Name(normPath),
		libpod:     c.Flavor == route.FlavorLibpod,
		tail:       rows[m.ID].tail,
	}
	switch c.Kind {
	case route.KindContainer:
		t.kind, t.patterns = dockerresource.KindContainer, true
	case route.KindImage:
		t.kind, t.patterns = dockerresource.KindImage, true
	case route.KindExec:
		t.exec, t.patterns = true, true
	case route.KindNetwork:
		t.kind = dockerresource.KindNetwork
		if t.libpod {
			t.kind = dockerresource.KindLibpodNetwork
		}
	case route.KindVolume:
		t.kind = dockerresource.KindVolume
	case route.KindPod:
		t.kind = dockerresource.KindLibpodPod
	case route.KindSecret:
		t.kind = dockerresource.KindSecret
	case route.KindConfig:
		t.kind = dockerresource.KindConfig
	case route.KindService:
		t.kind = dockerresource.KindService
	case route.KindTask:
		t.kind = dockerresource.KindTask
	case route.KindNode:
		t.kind = dockerresource.KindNode
	case route.KindSwarm:
		// Swarm-wide state names no resource, so there is no identifier.
		t.kind = dockerresource.KindSwarm
		t.identifier = ""
		return t
	default:
		return visibilityTarget{}
	}
	if c.Name != route.NameSegment && c.Name != route.NameGreedy {
		return visibilityTarget{}
	}
	return t
}

// pinPrefix is the route prefix in front of the identifier for the kinds an
// identity pin binds: containers, images and secrets. It is empty for any other
// kind.
func (t visibilityTarget) pinPrefix() string {
	switch {
	case t.kind == dockerresource.KindContainer && t.libpod:
		return libpodPrefix + "containers/"
	case t.kind == dockerresource.KindContainer:
		return "/containers/"
	case t.kind == dockerresource.KindImage && t.libpod:
		return libpodPrefix + "images/"
	case t.kind == dockerresource.KindImage:
		return "/images/"
	case t.kind == dockerresource.KindSecret && t.libpod:
		return libpodPrefix + "secrets/"
	case t.kind == dockerresource.KindSecret:
		return "/secrets/"
	}
	return ""
}
