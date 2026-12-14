package visibility

import "strings"

// libpod_paths.go is patterns.go/middleware.go's counterpart for Podman's
// native /libpod/ API family (#148 PR5). The routes it gates come from the
// route table (route_target.go); what stays here is the list-filter set and the
// deny-reason prefix.
const libpodPrefix = "/libpod/"

// needsLibpodVisibilityLabelFilter mirrors needsVisibilityLabelFilter for
// libpod's list endpoints. Podman consistently suffixes every /libpod/ list
// endpoint with "/json" (unlike the Docker-compat API's mixed /networks vs
// /containers/json convention).
//
// GET /libpod/events is deliberately absent even though it is the libpod
// spelling of the Docker-compat /events entry in needsVisibilityLabelFilter:
// Podman evaluates several values under one event filter key disjunctively,
// so the append-style injection addVisibilityLabelFilters performs would
// widen the response rather than narrow it. It is handled by
// libpod_events.go instead — see servePodmanEvents.
//
// GET /libpod/secrets/json is absent for a harder reason: Podman's secret
// filter grammar (utils.IfPassesSecretsFilter at v5.8.1) accepts only "name"
// and "id" and errors on any other key, which compat.ListSecrets turns into a
// 500, so injecting a `label` selector here broke the endpoint rather than
// scoping it. It is refused as filter.LibpodSecretListPath instead; see
// filter.LibpodSecretListDenyReason.
func needsLibpodVisibilityLabelFilter(normPath string) bool {
	switch normPath {
	case libpodPrefix + "containers/json",
		libpodPrefix + "images/json",
		libpodPrefix + "pods/json",
		libpodPrefix + "networks/json",
		libpodPrefix + "volumes/json":
		return true
	default:
		return false
	}
}

// isLibpodVisibilityPath reports whether normPath falls under the /libpod/
// route family, for the sole purpose of applying the "libpod " deny-reason
// prefix convention (#148 design doc item 5) to the hidden-resource 404.
func isLibpodVisibilityPath(normPath string) bool {
	return strings.HasPrefix(normPath, libpodPrefix)
}
