package ownership

import (
	"net/http"
	"strings"
)

// libpod_paths.go is paths.go's counterpart for Podman's native /libpod/
// API family (#148 PR5). Every matcher here is exact-prefix-guarded on
// libpodPrefix so a Docker-compat path can never satisfy a libpod predicate
// and vice versa, mirroring internal/filter/libpod_normalize.go's own
// exact-prefix-guard convention for the same reason (see that file's doc
// comment on isLibpodPath).
const libpodPrefix = "/libpod/"

const (
	libpodContainerCreatePath = libpodPrefix + "containers/create"
	libpodPodCreatePath       = libpodPrefix + "pods/create"
	libpodNetworkCreatePath   = libpodPrefix + "networks/create"
	libpodVolumeCreatePath    = libpodPrefix + "volumes/create"
	libpodSecretCreatePath    = libpodPrefix + "secrets/create"
)

// isLibpodOwnershipPath reports whether normPath falls under the /libpod/
// route family, for the sole purpose of deciding whether a denial reason
// should carry the "libpod " prefix convention (#148 design doc, item 5) —
// matching the human-readable-reason style internal/filter's libpod_*.go
// inspectors already use ("libpod container create denied: ...").
func isLibpodOwnershipPath(normPath string) bool {
	return strings.HasPrefix(normPath, libpodPrefix)
}

// libpodNeedsOwnerFilter mirrors needsOwnerFilter for libpod's list and prune
// endpoints, and takes the method for the same reason its Docker-compat
// counterpart does: the two families are reached by different methods and a
// path alone cannot say which.
//
// The POST half is the prune family. Podman documents a JSON-encoded
// `filters` query parameter taking `label` on all four routes and reads it
// through util.PrepareFilters in each handler at v5.8.1:
// POST /libpod/containers/prune is registered onto compat.PruneContainers —
// literally the same handler as the Docker-compat route (register_containers.go),
// POST /libpod/networks/prune onto libpod.Prune, POST /libpod/volumes/prune
// onto libpod.PruneVolumes, and POST /libpod/images/prune onto
// libpod.PruneImages. Without the injection each one deletes every prunable
// resource on the host, which is the same host-wide write the Docker-compat
// entries in needsOwnerFilter have been scoped against since owner isolation
// shipped.
//
// libpod.PruneImages is the one that constrains how the filter is written: it
// flattens the decoded filter map with `fmt.Sprintf("%s=%s", k, v[0])`, so
// only the FIRST value under `label` reaches libimage. addOwnerLabelFilter
// writes the owner label first and appends proxy-injected visibility
// selectors after it, so the owner selector is the one that survives that
// truncation. Nothing injects visibility selectors into a prune today —
// needsVisibilityLabelFilter covers lists and events only — so the case is
// hypothetical, and the ordering keeps it fail-closed for the owner boundary
// if it stops being.
//
// POST /libpod/pods/prune is deliberately absent: it takes no parameters at
// all, so there is nothing to inject. It is refused instead, through
// filter.LookupLibpodUnscopeableWrite.
//
// Podman consistently suffixes every /libpod/ list endpoint with
// "/json" (unlike the Docker-compat API's mixed /networks vs /containers/json
// convention), so every list entry here follows that one shape.
//
// /libpod/events is the exception to that shape and belongs here all the
// same, as the libpod spelling of the "/events" entry in needsOwnerFilter.
// Podman registers /events and /libpod/events on ONE handler
// (pkg/api/server/register_events.go at v5.8.1 wires both to
// compat.GetEvents), so both accept the identical JSON-encoded
// map[string][]string `filters` parameter, and both match a `label=` filter
// against the labels Podman stamps onto each container event
// (libpod/events.go sets Details.Attributes = c.Labels(), and events.Event
// embeds Details, so the LABEL filter's e.Attributes is that map). No other
// event type carries a container label: pod, volume, secret and system
// events set no attributes at all, and a network create/remove event sets
// only {"driver": ...}, so every one of them fails an owner-label filter and
// is dropped — the fail-closed direction.
//
// addOwnerLabelFilter dropping every client label value on event paths is what
// makes this safe on the event endpoint specifically. Podman's event filter is disjunctive within
// a key (libpod/events/filters.go: "Filters under the same key are disjunctive
// while each key must match"), so a client-supplied `label` value left beside
// the injected one would OR with it; dropping them leaves exactly the enforced values, for
// which disjunctive and conjunctive evaluation are the same thing. Every other
// filter key the endpoint accepts is ANDed, so a client can only narrow the
// stream further.
//
// GET /libpod/secrets/json was in this list until v2.1 and is now refused
// instead. Podman filters that endpoint with utils.IfPassesSecretsFilter
// (pkg/domain/utils/secrets_filters.go at v5.8.1), whose switch accepts only
// "name" and "id" and returns an error on any other key, and
// compat.ListSecrets turns that error into a 500, so the injected owner label
// did not narrow the list, it broke every request. See
// filter.LibpodSecretListDenyReason for why the path is refused rather than
// forwarded unfiltered.
func libpodNeedsOwnerFilter(method, normPath string) bool {
	if method == http.MethodPost {
		switch normPath {
		case libpodPrefix + "containers/prune", libpodPrefix + "images/prune", libpodPrefix + "networks/prune", libpodPrefix + "volumes/prune":
			return true
		default:
			return false
		}
	}
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	switch normPath {
	case libpodPrefix + "events",
		libpodPrefix + "containers/json",
		libpodPrefix + "images/json",
		libpodPrefix + "pods/json",
		libpodPrefix + "networks/json",
		libpodPrefix + "volumes/json":
		return true
	default:
		return false
	}
}
