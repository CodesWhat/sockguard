package route

// Consumer names a package that classifies requests from the table.
type Consumer uint8

const (
	// ConsumerProxy is internal/proxy: the upstream deadline, the stream cap
	// class and the hijack check.
	ConsumerProxy Consumer = iota + 1
	// ConsumerFilter is internal/filter: the request-body inspector dispatch.
	ConsumerFilter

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
)

type legacyRow struct {
	consumer Consumer
	method   string
	pattern  string
	override Override
}

// legacyRows are the per-row overrides, keyed by method and pattern so a
// reordered table cannot shift them. Every row named here must exist
// (TestLegacyRowsExist). OverrideLibpodGrammar is not listed: it is derived for
// every row it applies to in init.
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
