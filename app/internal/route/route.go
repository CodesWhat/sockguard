// Package route is the single table of Docker and Podman API routes.
//
// Each Entry is one method and one path template written in the upstream
// router's own grammar (moby's gorilla/mux templates such as
// "/containers/{name:.*}/logs", Podman's "/libpod/containers/{name}/logs"),
// plus what sockguard knows about the route: which kind of resource it names,
// how the name is spelled, what the request does, whether it holds a
// connection open, and which request-body inspector the filter runs on it.
// Lookup resolves a normalized request path to its Entry without allocating.
//
// route is a leaf. It imports only the standard library and no other internal
// package, so every layer that classifies a path (apipath, filter, ownership,
// visibility, responsefilter, proxy, metrics, approvals, cmd) can import it
// without an import cycle. Kind, Hook and Stream are enums rather than
// references to those layers' own types for the same reason: each consumer maps
// them onto what it owns, and the table never encodes policy.
//
// Callers hand Lookup a path that has already been through the canonical
// normalization (apipath.NormalizePath): version prefix stripped, cleaned, no
// second percent-decode. Lookup does no cleaning of its own.
package route

import "strings"

// Flavor names which engines serve a route.
type Flavor uint8

const (
	// FlavorDocker is a route only dockerd registers.
	FlavorDocker Flavor = iota
	// FlavorLibpod is a Podman-native route under /libpod.
	FlavorLibpod
	// FlavorCompat is a route both dockerd and Podman's compat layer serve.
	// The template uses dockerd's grammar, which is the wider of the two.
	FlavorCompat
)

// Kind is the resource family a route acts on.
type Kind uint8

const (
	KindNone Kind = iota
	KindContainer
	KindImage
	KindNetwork
	KindVolume
	KindExec
	KindPod
	KindSecret
	KindConfig
	KindService
	KindTask
	KindNode
	KindSwarm
	KindPlugin
	KindManifest
	KindArtifact
	KindQuadlet
)

// NameRule says how a route spells the identifier of the resource it names.
type NameRule uint8

const (
	// NameNone: the route names no single resource.
	NameNone NameRule = iota
	// NameSegment: the name is one path segment ({name}, {id}).
	NameSegment
	// NameGreedy: the name is a non-empty run of segments ({name:.*}), so it
	// may itself contain slashes.
	NameGreedy
	// NameQuery: the name travels in the query string or body, not the path.
	NameQuery
)

// Effect is what a request on the route does to the daemon.
type Effect uint8

const (
	// EffectRead only reads state.
	EffectRead Effect = iota
	// EffectExfil reads content out of the daemon or sends it elsewhere: file
	// archives, exports, logs, registry pushes, host disclosure.
	EffectExfil
	// EffectCreate creates a resource or ingests content.
	EffectCreate
	// EffectMutate changes an existing resource or runs it.
	EffectMutate
	// EffectDelete removes resources, including prunes.
	EffectDelete
	// EffectUpgrade replaces an installed plugin's image.
	EffectUpgrade
)

// Stream is how a route holds its connection, as proxy/timeout.go and
// proxy/streaming.go read it today.
type Stream uint8

const (
	// StreamNever is an ordinary bounded request.
	StreamNever Stream = iota
	// StreamAlways streams or blocks whatever the query says: events, wait,
	// attach/ws.
	StreamAlways
	// StreamUpgrade hijacks the connection: container attach, exec start.
	StreamUpgrade
	// StreamQueryFollow streams when ?follow is true: logs.
	StreamQueryFollow
	// StreamQueryStreamDefTrue streams unless ?stream is false: stats.
	StreamQueryStreamDefTrue
	// StreamQueryStream streams only when ?stream is true: top.
	StreamQueryStream
	// StreamGraceBound is bounded by the ?t stop grace period: stop, restart.
	StreamGraceBound
	// StreamHeaderOnly lifts only the response-header deadline: system df.
	StreamHeaderOnly
	// StreamLongFinite is long but finite. The upstream deadline is lifted,
	// but the request still counts against the concurrency caps.
	StreamLongFinite
)

// Hook names the request inspector the filter package runs on a route. It is
// an enum so route never imports filter; filter maps each value onto its own
// inspector. HookNone means no inspector runs: either the route has no body to
// inspect, or none exists (a blind write that needs
// insecure_allow_body_blind_writes).
type Hook uint8

const (
	HookNone Hook = iota
	HookContainerCreate
	HookLibpodContainerCreate
	HookContainerStart
	HookExec
	HookImagePull
	HookLibpodImagePull
	HookLibpodImageImport
	HookDistribution
	HookImagePush
	HookBuild
	HookContainerUpdate
	HookLibpodContainerUpdate
	HookContainerRemove
	HookLibpodPodPrune
	HookContainerArchive
	HookImageLoad
	HookVolume
	HookVolumeUpdate
	HookNetwork
	HookSecret
	HookConfig
	HookService
	HookSwarm
	HookNode
	HookPlugin
	HookLibpodPlayKube
	HookLibpodManifest
	HookLibpodPodCreate
	HookLibpodVolume
	HookLibpodNetwork
	HookLibpodSecret
	HookBuildkitTunnel

	// hookEnd is one past the last Hook. Not a value a row carries.
	hookEnd
)

// Hooks returns every Hook a row can carry, in enum order. HookNone is left
// out: it stands for no inspector. A consumer that binds Hooks to its own
// inspectors tests against this list, so a Hook added without a binding fails.
func Hooks() []Hook {
	out := make([]Hook, 0, int(hookEnd)-1)
	for h := HookNone + 1; h < hookEnd; h++ {
		out = append(out, h)
	}
	return out
}

// Entry is one method and path template.
type Entry struct {
	// Method is the HTTP method.
	Method string
	// Pattern is the template in the upstream router's grammar. "{x}" is one
	// non-empty segment; "{x:.*}" and "{x:.+}" are a non-empty run of segments.
	Pattern string
	Flavor  Flavor
	Kind    Kind
	Name    NameRule
	Effect  Effect
	Stream  Stream
	Hook    Hook
	// Order is the row's registration order, assigned from its position in the
	// table. It only matters between templates that can match the same path:
	// the lower Order wins, like gorilla/mux's first-registered-wins.
	Order int16
	// BodySensitive marks a write whose request body or query decides what it
	// does and that sockguard cannot bound without a body inspector: a create
	// that carries a spec, an exec, an archive upload, a build or an image
	// load. A config that allows one needs the matching request_body block or
	// insecure_allow_body_blind_writes. It is not set on lifecycle verbs,
	// removals or prunes, whose effect is the path and the owner check.
	BodySensitive bool
	// Escaped marks routes whose upstream router matches the escaped path
	// (Podman's UseEncodedPath), so the decoded and escaped views can disagree
	// about which route a request is. Today: image SCP, push, tag and untag.
	Escaped bool
	// Source names the upstream router file that registers the route. It may
	// be empty.
	Source string
}

// Tail is the literal last segment of the pattern ("json" for
// /containers/{name:.*}/json), or "" when the pattern ends in a parameter or
// has no segments.
func (e Entry) Tail() string {
	tail := e.Pattern[strings.LastIndexByte(e.Pattern, '/')+1:]
	if strings.HasPrefix(tail, "{") {
		return ""
	}
	return tail
}

// ID identifies an Entry by its position in the table.
type ID uint16

// Entry returns the table row for id.
func (id ID) Entry() Entry { return table[id] }

// Entries returns a copy of the table in registration order.
func Entries() []Entry { return append([]Entry(nil), table...) }

// Match is the result of a Lookup. It is a small value; resolving the route's
// name takes the path again so the match itself carries no string.
type Match struct {
	ID     ID
	nameLo int
	nameHi int
}

// Entry returns the matched table row.
func (m Match) Entry() Entry { return m.ID.Entry() }

// IsPing reports whether normPath is the daemon liveness probe, Docker's
// /_ping or Podman's /libpod/_ping, on any method. Rate limiting exempts it
// whatever the verb, so the lookup asks as GET and does not depend on which
// ping rows list which methods.
func IsPing(normPath string) bool {
	// Every other request fails this suffix test, so the lookup is paid only
	// by a ping.
	if !strings.HasSuffix(normPath, "/_ping") {
		return false
	}
	m, ok := Lookup("GET", normPath)
	if !ok {
		return false
	}
	p := table[m.ID].Pattern
	return p == "/_ping" || p == "/libpod/_ping"
}

// Class is the part of a row that the per-request classifiers read.
type Class struct {
	Stream Stream
	Kind   Kind
	Name   NameRule
	Flavor Flavor
	Hook   Hook
}

// Class returns the matched row's classifying fields without copying the row.
func (m Match) Class() Class {
	e := &table[m.ID]
	return Class{Stream: e.Stream, Kind: e.Kind, Name: e.Name, Flavor: e.Flavor, Hook: e.Hook}
}

// Name returns the resource name the route carries in the path: the first
// template parameter. p must be the path that was passed to Lookup. The result
// is a substring of p, so it allocates nothing. It is empty for routes with no
// name in the path (NameNone, NameQuery) and when p is shorter than the path
// that produced the match.
func (m Match) Name(p string) string {
	if m.nameHi > len(p) {
		return ""
	}
	return p[m.nameLo:m.nameHi]
}

// Lookup resolves a method and a normalized path to the table row that
// handles it. It reports false when no row matches. It does not allocate and
// does not split the path.
//
// Resolution order, which mirrors gorilla/mux's first-registered-wins for the
// templates the table holds:
//  1. an exact literal path;
//  2. a fixed-arity template (every parameter is one segment), literals
//     checked by position;
//  3. a greedy template (prefix literal, a non-empty run of segments, suffix
//     literal), in Order.
func Lookup(method, normPath string) (Match, bool) {
	return compiled.lookup(method, normPath)
}
