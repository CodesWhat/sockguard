package ownership

import (
	"net/http"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/logging"
	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// docker_route.go resolves which Docker-compat resource a request names from
// the route table. Podman's native /libpod families and the image SCP route
// are resolved in libpod_route.go.
//
// The table is read as it stands, with the per-consumer overrides that keep
// ownership's old answers where the table records the upstream router instead:
// route.OverrideSingleSegment for the exec names,
// route.OverrideCheckpointDelete for the container checkpoint delete. An image
// name is the row's own Name capture for its method. A request
// the table has no row for still names a resource, checked fail closed, see
// unroutedResource.

// dockerResource returns the resource kind and identifier a Docker-compat
// request names. ok is false when the request names no resource this owner
// check scopes: a collection route, a create, a prune, a libpod route.
func dockerResource(method, normPath string) (kind route.Kind, identifier string, ok bool) {
	m, found := route.Lookup(method, normPath)
	return dockerResourceAt(m, found, method, normPath)
}

// dockerResourceAt is dockerResource for a caller that already looked the row
// up. found is false when the table has no row for the method and path.
func dockerResourceAt(m route.Match, found bool, method, normPath string) (route.Kind, string, bool) {
	if !found {
		return unroutedResource(method, normPath)
	}
	c := m.Class()
	if c.Flavor == route.FlavorLibpod {
		return route.KindNone, "", false
	}
	switch c.Kind {
	case route.KindSwarm:
		if route.Legacy(route.ConsumerOwnership, m.ID) == route.OverrideUngated {
			return route.KindNone, "", false
		}
		return route.KindSwarm, "", true
	case route.KindContainer, route.KindExec, route.KindNetwork, route.KindVolume, route.KindImage,
		route.KindService, route.KindTask, route.KindSecret, route.KindConfig, route.KindNode:
	default:
		return route.KindNone, "", false
	}
	if c.Name != route.NameSegment && c.Name != route.NameGreedy {
		return route.KindNone, "", false
	}
	name := m.Name(normPath)
	switch route.Legacy(route.ConsumerOwnership, m.ID) {
	case route.OverrideSingleSegment:
		name, _, _ = strings.Cut(name, "/")
	case route.OverrideCheckpointDelete:
		name = checkpointDeleteName(name)
	}
	if name == "" {
		return route.KindNone, "", false
	}
	return c.Kind, name, true
}

// dockerIdentifierOf is the identifier of a Docker-compat request when it names
// a resource of kind.
func dockerIdentifierOf(kind route.Kind, method, normPath string) (string, bool) {
	k, identifier, ok := dockerResource(method, normPath)
	if !ok || k != kind {
		return "", false
	}
	return identifier, true
}

// imageActionSuffixes are the registered image actions whose name precedes
// them, for the unrouted-path reading only. A request the table routes takes the
// row's name as it stands, so DELETE /images/foo/json names the image foo/json
// and POST /images/foo/json/push pushes foo/json.
//
// "/get" exports a single image as a tarball (GET /images/{name}/get), a
// data-exfiltration path that must be owner-checked against {name}. Without it
// here the identifier would be "{name}/get", the ownership inspect would 404,
// and the fail-closed lookup would deny even an owned image instead of
// authorizing the actual target.
//
// "/attestations" (GET /images/{name}/attestations, Engine API 1.55+) lists an
// image's signer and predicate metadata and is owner-checked against {name} for
// the same reason.
var imageActionSuffixes = []string{"/json", "/history", "/push", "/tag", "/get", "/attestations"}

func trimImageSuffix(rest string) string {
	for _, suffix := range imageActionSuffixes {
		if name, ok := strings.CutSuffix(rest, suffix); ok {
			return name
		}
	}
	return rest
}

// checkpointDeleteName is the container name in a path remainder that may be
// "{name}/checkpoints/{checkpoint}". dockerd registers that delete with a
// single-segment name, so a slash-bearing name before /checkpoints/ never
// matches it and the whole remainder is the name.
func checkpointDeleteName(rest string) string {
	if i := strings.LastIndex(rest, "/checkpoints/"); i > 0 && !strings.Contains(rest[:i], "/") {
		if cp := rest[i+len("/checkpoints/"):]; cp != "" && !strings.Contains(cp, "/") {
			return rest[:i]
		}
	}
	return rest
}

// containerIdentifier extracts the container name from a Docker-compat path.
// dockerd registers every container route as /containers/{name:.*}/<action>,
// so the name can hold slashes (a legacy link registers "/A/x" as an alias of
// the linked container). The whole name before the registered action suffix is
// authorized, never just the first segment, or a request for "A/x" would be
// checked as "A". Podman's own grammar stays single-segment, see
// libpodContainerIdentifier.
func containerIdentifier(method, normPath string) (string, bool) {
	return dockerIdentifierOf(route.KindContainer, method, normPath)
}

// execIdentifier, taskIdentifier and nodeIdentifier read the identifier whatever
// the method: dockerd registers none of these families' names differently per
// method, so the lookup asks as GET and an unrouted method falls through to
// unroutedResource.
func execIdentifier(normPath string) (string, bool) {
	return dockerIdentifierOf(route.KindExec, http.MethodGet, normPath)
}

// networkIdentifier extracts the network name from a Docker-compat path.
// dockerd registers the network routes as /networks/{id:.*}, with connect and
// disconnect as /networks/{id:.*}/{action}, so a network named "a/b" is
// addressable and the whole name is authorized, never just its first segment.
// Podman's native /libpod/networks routes keep their single-segment grammar
// and are handled by the libpod extractors.
func networkIdentifier(method, normPath string) (string, bool) {
	return dockerIdentifierOf(route.KindNetwork, method, normPath)
}

func volumeIdentifier(method, normPath string) (string, bool) {
	return dockerIdentifierOf(route.KindVolume, method, normPath)
}

func imageIdentifier(method, normPath string) (string, bool) {
	return dockerIdentifierOf(route.KindImage, method, normPath)
}

func serviceIdentifier(method, normPath string) (string, bool) {
	return dockerIdentifierOf(route.KindService, method, normPath)
}

func taskIdentifier(normPath string) (string, bool) {
	return dockerIdentifierOf(route.KindTask, http.MethodGet, normPath)
}

func secretIdentifier(method, normPath string) (string, bool) {
	return dockerIdentifierOf(route.KindSecret, method, normPath)
}

func configIdentifier(method, normPath string) (string, bool) {
	return dockerIdentifierOf(route.KindConfig, method, normPath)
}

func nodeIdentifier(normPath string) (string, bool) {
	return dockerIdentifierOf(route.KindNode, http.MethodGet, normPath)
}

// swarmRow is the Swarm-state route a path names on any method: inspect, the
// unlock key read, leave and update. A route that creates or rejoins a swarm
// instead of acting on an existing one is not.
func swarmRow(normPath string) (route.Match, bool) {
	for _, method := range [...]string{http.MethodGet, http.MethodPost} {
		m, ok := route.Lookup(method, normPath)
		if ok && m.Class().Kind == route.KindSwarm && route.Legacy(route.ConsumerOwnership, m.ID) != route.OverrideUngated {
			return m, true
		}
	}
	return route.Match{}, false
}

// isSwarmPath matches the Swarm-state operations that act on the swarm itself:
// inspect, the unlock key read and leave. Leave with force=1 takes a manager
// out of the swarm, so none of them can be left to a path rule alone.
func isSwarmPath(normPath string) bool {
	m, ok := swarmRow(normPath)
	return ok && m.Entry().Tail() != "update"
}

func isSwarmUpdatePath(normPath string) bool {
	m, ok := swarmRow(normPath)
	return ok && m.Entry().Tail() == "update"
}

// postRoute is the row a POST resolves to, read once per request by the
// predicates that pick the body mutation. The zero value is a request that is
// not a POST or that no row owns.
type postRoute struct {
	flavor route.Flavor
	kind   route.Kind
	tail   string
	name   route.NameRule
	hook   route.Hook
	effect route.Effect
}

// postRouteFor resolves the row for r, which must be a POST, from the route the
// filter middleware stamped on the request metadata for normPath, or the table
// otherwise.
//
// Any other method resolves only the rows route.OverrideAnyMethod names: the
// libpod network connect and disconnect and the libpod commit have always been
// recognized from the path alone, whatever the method.
func postRouteFor(r *http.Request, normPath string) postRoute {
	if r.Method != http.MethodPost {
		m, found := route.Lookup(http.MethodPost, normPath)
		if found && route.Legacy(route.ConsumerOwnership, m.ID) == route.OverrideAnyMethod {
			return postRouteOf(m, true)
		}
		return postRoute{}
	}
	if meta := logging.Meta(r.Context()); meta != nil && meta.RouteFound && meta.NormPath == normPath {
		return postRouteOf(meta.Route, true)
	}
	return postRouteOf(route.Lookup(http.MethodPost, normPath))
}

func postRouteOf(m route.Match, found bool) postRoute {
	if !found {
		return postRoute{}
	}
	e := m.Entry()
	return postRoute{flavor: e.Flavor, kind: e.Kind, tail: e.Tail(), name: e.Name, hook: e.Hook, effect: e.Effect}
}

func postRouteOfPath(normPath string) postRoute {
	return postRouteOf(route.Lookup(http.MethodPost, normPath))
}

// networkMembershipChange matches POST connect and disconnect on both
// spellings.
func (p postRoute) networkMembershipChange() bool {
	return p.kind == route.KindNetwork && (p.tail == "connect" || p.tail == "disconnect")
}

// commit matches both spellings of the container-commit endpoint, see
// isCommitPath.
func (p postRoute) commit() bool {
	return p.kind == route.KindContainer && p.name == route.NameQuery && p.tail == "commit"
}

// libpodRestore matches POST /libpod/containers/{name}/restore.
func (p postRoute) libpodRestore() bool {
	return p.flavor == route.FlavorLibpod && p.kind == route.KindContainer && p.tail == "restore"
}

// containerCreate matches POST /containers/create.
func (p postRoute) containerCreate() bool {
	return p.hook == route.HookContainerCreate && p.effect == route.EffectCreate
}

// secretCreate matches POST /secrets/create.
func (p postRoute) secretCreate() bool {
	return p.hook == route.HookSecret && p.effect == route.EffectCreate
}

// volumeCreate matches POST /volumes/create.
func (p postRoute) volumeCreate() bool {
	return p.hook == route.HookVolume && p.effect == route.EffectCreate
}

// libpodVolumeCreate matches POST /libpod/volumes/create.
func (p postRoute) libpodVolumeCreate() bool {
	return p.hook == route.HookLibpodVolume && p.effect == route.EffectCreate
}

// networkCreate matches POST /networks/create.
func (p postRoute) networkCreate() bool {
	return p.hook == route.HookNetwork && p.effect == route.EffectCreate
}

// configCreate matches POST /configs/create.
func (p postRoute) configCreate() bool {
	return p.hook == route.HookConfig && p.effect == route.EffectCreate
}

// serviceCreate matches POST /services/create.
func (p postRoute) serviceCreate() bool {
	return p.hook == route.HookService && p.effect == route.EffectCreate
}

// compatBuild matches Docker's POST /build. The libpod build rows carry the
// same hook but are their own routes, read by their own comparisons.
func (p postRoute) compatBuild() bool {
	return p.hook == route.HookBuild && p.flavor == route.FlavorCompat
}

func (p postRoute) serviceUpdate() bool { return p.kind == route.KindService && p.tail == "update" }

func (p postRoute) nodeUpdate() bool { return p.kind == route.KindNode && p.tail == "update" }

func (p postRoute) swarmUpdate() bool { return p.kind == route.KindSwarm && p.tail == "update" }

// secretOrConfigUpdate matches POST /secrets/{id}/update and
// POST /configs/{id}/update, the labels-only updates dockerd registers for
// both. Their body is the full spec, whose Labels replace the stored ones.
func (p postRoute) secretOrConfigUpdate() bool {
	return (p.kind == route.KindSecret || p.kind == route.KindConfig) && p.tail == "update"
}

func isNetworkMembershipChangePath(normPath string) bool {
	return postRouteOfPath(normPath).networkMembershipChange()
}

// isCommitPath matches both spellings of the container-commit endpoint.
//
// The endpoint is not a resource route in either family: Docker registers POST
// /commit (moby's container router, versioned and unversioned), Podman
// registers the same compat path onto compat.CommitContainer and its own POST
// /libpod/commit onto libpod.CommitContainer, and none of the three names a
// container in the path. The container is a query parameter, so commit is
// classified from the query rather than from a path identifier, see
// commitOwnershipReferences.
func isCommitPath(normPath string) bool {
	return postRouteOfPath(normPath).commit()
}

func isNodeUpdatePath(normPath string) bool { return postRouteOfPath(normPath).nodeUpdate() }

func isSecretOrConfigUpdatePath(normPath string) bool {
	return postRouteOfPath(normPath).secretOrConfigUpdate()
}
