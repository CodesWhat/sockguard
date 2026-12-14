package route

// Consumer names a package that classifies requests from the table.
type Consumer uint8

const (
	// ConsumerProxy is internal/proxy: the upstream deadline, the stream cap
	// class and the hijack check.
	ConsumerProxy Consumer = iota + 1
	// ConsumerFilter is internal/filter: the request-body inspector dispatch.
	ConsumerFilter
	// ConsumerResponseFilter is internal/responsefilter: which responses get
	// redacted.
	ConsumerResponseFilter
	// ConsumerVisibility is internal/visibility: which reads need a visibility
	// check, and on which identifier.
	ConsumerVisibility
	// ConsumerOwnership is internal/ownership: which resource a request names,
	// for the owner check.
	ConsumerOwnership

	consumerEnd
)

// Override says how a consumer still reads one row differently from the table.
// Each is a drift the consumer carries from before it moved onto the table: the
// table records what the upstream router does, and the override keeps the
// consumer's old answer until a slice fixes the drift and deletes the entry.
type Override uint8

const (
	// OverrideNone: the consumer reads the row as the table says.
	OverrideNone Override = iota
	// OverrideLibpodGrammar: the consumer applies this Docker row to /libpod
	// paths too. A /libpod request that matches no row is looked up again with
	// the prefix cut, and a hit on a row with this override counts, so a nested
	// name such as /libpod/containers/a/b/logs is classified although Podman's
	// single-segment name never routes it. Every Docker or compat row has it
	// except the connection-upgrade rows, which the hijack layer has always
	// matched on the full path.
	OverrideLibpodGrammar
	// OverrideUnprefixedLibpod: the consumer also reads this /libpod row
	// without the prefix. proxy cut /libpod before matching, so POST
	// /images/pull classified like POST /libpod/images/pull although neither
	// Docker nor Podman serves the bare path.
	OverrideUnprefixedLibpod
	// OverrideSingleSegment: the consumer reads the row's name as one segment
	// although the route is greedy, so a name with a slash is no match.
	OverrideSingleSegment
	// OverrideLegacyAPIVersion: the consumer treats the route as its own only
	// for the API versions that register it. The legacy manifest push exists
	// below API v4, and from v4 the same path is a manifest create.
	OverrideLegacyAPIVersion
	// OverrideGreedyName: the consumer reads a single-segment name as every
	// segment up to the route's literal tail, so /libpod/containers/a/b/logs
	// names a container "a/b" although Podman's {name} never routes it. A
	// consumer that does this matches the row through the path with the name
	// collapsed to one segment.
	OverrideGreedyName
	// OverrideUngated: the consumer deliberately takes no action on the row
	// although its kind and name say it should.
	OverrideUngated
	// OverrideImageSuffixTrim: the consumer cuts a registered image action
	// suffix (/json, /history, /push, /tag, /get, /attestations) off the name
	// whatever the method, so DELETE /images/foo/json names image foo although
	// moby's {name:.*} makes the whole path the name (design drift item 2).
	OverrideImageSuffixTrim
	// OverrideCheckpointDelete: the consumer reads DELETE
	// /containers/{name}/checkpoints/{checkpoint} as a checkpoint delete on the
	// single-segment container before it. The table has no checkpoint rows, so
	// the greedy container delete would otherwise take the whole remainder.
	OverrideCheckpointDelete
	// OverrideAnyMethod: the consumer reads a POST row for every method. The
	// libpod network connect and disconnect and the libpod commit have always
	// been recognized from the path alone, so a GET or DELETE on them is read
	// as the POST route, although Podman registers each for POST only.
	OverrideAnyMethod
)

type legacyRow struct {
	consumer Consumer
	method   string
	pattern  string
	override Override
}

// legacyRows are the per-row overrides, keyed by method and pattern so a
// reordered table cannot shift them. Every row named here must exist
// (TestLegacyRowsExist). OverrideLibpodGrammar and OverrideGreedyName are not
// listed: they are derived for every row they apply to in init.
var legacyRows = []legacyRow{
	{ConsumerProxy, "POST", "/libpod/images/pull", OverrideUnprefixedLibpod},
	{ConsumerProxy, "GET", "/libpod/images/export", OverrideUnprefixedLibpod},
	{ConsumerProxy, "POST", "/libpod/play/kube", OverrideUnprefixedLibpod},
	{ConsumerProxy, "POST", "/libpod/pods/prune", OverrideUnprefixedLibpod},
	{ConsumerProxy, "POST", "/libpod/pods/{name}/stop", OverrideUnprefixedLibpod},
	{ConsumerProxy, "POST", "/libpod/pods/{name}/restart", OverrideUnprefixedLibpod},
	{ConsumerProxy, "POST", "/libpod/system/prune", OverrideUnprefixedLibpod},
	{ConsumerProxy, "POST", "/exec/{name:.*}/start", OverrideSingleSegment},
	{ConsumerProxy, "POST", "/libpod/manifests/{name}/push", OverrideLegacyAPIVersion},
	// filter takes one segment for the exec start and resize inspectors, so POST
	// /exec/a/b/start reaches the daemon uninspected.
	{ConsumerFilter, "POST", "/exec/{name:.*}/start", OverrideSingleSegment},
	{ConsumerFilter, "POST", "/exec/{name:.*}/resize", OverrideSingleSegment},

	// responsefilter and visibility read the volume and exec names as one
	// segment, although moby registers both greedy (design drift items 1 and 4).
	{ConsumerResponseFilter, "GET", "/volumes/{name:.*}", OverrideSingleSegment},
	{ConsumerVisibility, "GET", "/volumes/{name:.*}", OverrideSingleSegment},
	{ConsumerVisibility, "GET", "/exec/{id:.*}/json", OverrideSingleSegment},
	// resolve expands a short name against registries.conf and answers for
	// names no local image has, so there is no stored image to check.
	{ConsumerVisibility, "GET", "/libpod/images/{name:.*}/resolve", OverrideUngated},

	// ownership reads the volume and exec names as the first segment, although
	// moby registers all of them greedy (design drift items 1 and 4).
	{ConsumerOwnership, "GET", "/volumes/{name:.*}", OverrideSingleSegment},
	{ConsumerOwnership, "PUT", "/volumes/{name:.*}", OverrideSingleSegment},
	{ConsumerOwnership, "DELETE", "/volumes/{name:.*}", OverrideSingleSegment},
	{ConsumerOwnership, "POST", "/exec/{name:.*}/resize", OverrideSingleSegment},
	{ConsumerOwnership, "POST", "/exec/{name:.*}/start", OverrideSingleSegment},
	{ConsumerOwnership, "GET", "/exec/{id:.*}/json", OverrideSingleSegment},
	{ConsumerOwnership, "DELETE", "/images/{name:.*}", OverrideImageSuffixTrim},
	{ConsumerOwnership, "DELETE", "/containers/{name:.*}", OverrideCheckpointDelete},
	// Podman registers healthcheck as {name:.*}; ownership has always read the
	// libpod container name as the first segment, as for every other libpod
	// container route.
	{ConsumerOwnership, "GET", "/libpod/containers/{name:.*}/healthcheck", OverrideSingleSegment},
	{ConsumerOwnership, "POST", "/libpod/networks/{name}/connect", OverrideAnyMethod},
	{ConsumerOwnership, "POST", "/libpod/networks/{name}/disconnect", OverrideAnyMethod},
	{ConsumerOwnership, "POST", "/libpod/commit", OverrideAnyMethod},
	// Swarm init, join and unlock create or rejoin a swarm instead of acting on
	// an existing one; the swarm body inspector and the rules gate them.
	{ConsumerOwnership, "POST", "/swarm/init", OverrideUngated},
	{ConsumerOwnership, "POST", "/swarm/join", OverrideUngated},
	{ConsumerOwnership, "POST", "/swarm/unlock", OverrideUngated},
}

// legacyByConsumer holds each consumer's overrides indexed by row ID.
var legacyByConsumer [consumerEnd][]Override

func init() {
	for c := range legacyByConsumer {
		legacyByConsumer[c] = make([]Override, len(table))
	}
	index := make(map[[2]string]ID, len(table))
	for i, e := range table {
		index[[2]string{e.Method, e.Pattern}] = ID(i)
	}
	for i, e := range table {
		if e.Flavor != FlavorLibpod && e.Stream != StreamUpgrade {
			legacyByConsumer[ConsumerProxy][i] = OverrideLibpodGrammar
		}
	}
	for i, e := range table {
		// visibility has always read Podman's container and image names as
		// the whole run before the tail, on every read the table lists.
		if e.Flavor == FlavorLibpod && (e.Kind == KindContainer || e.Kind == KindImage) &&
			e.Name == NameSegment && (e.Method == "GET" || e.Method == "HEAD") {
			legacyByConsumer[ConsumerVisibility][i] = OverrideGreedyName
		}
	}
	for _, l := range legacyRows {
		id, ok := index[[2]string{l.method, l.pattern}]
		if !ok {
			panic("route: legacy override names no table row: " + l.method + " " + l.pattern)
		}
		legacyByConsumer[l.consumer][id] = l.override
	}
}

// Legacy returns the override consumer still applies to the row id, or
// OverrideNone. It does not allocate.
func Legacy(consumer Consumer, id ID) Override {
	if consumer == 0 || consumer >= consumerEnd || int(id) >= len(legacyByConsumer[consumer]) {
		return OverrideNone
	}
	return legacyByConsumer[consumer][id]
}
