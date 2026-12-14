package route

// catalogAliases lists the catalog rows that carry Podman's spelling of a
// Docker route the table keeps once, in moby's grammar. Podman's compat layer
// registers {name} (or {id}) as one segment where moby registers the greedy
// {name:.*}, and calls the secret identifier {name} where moby calls it {id}.
// FlavorCompat rows use dockerd's grammar, the wider of the two, so one table
// row stands for both engines.
//
// The Docker rows are not aliased: the generator takes them from moby's router
// files with their parameter grammar intact, and TestTableMatchesCatalog
// compares them exactly. TestTableMatchesCatalog requires each alias to name a
// real catalog row, to target a table row that is also a catalog row in moby's
// own spelling, and to differ from that row only by a single-segment parameter
// where the target has a greedy one, or by a parameter name. An alias outlives
// neither a catalog refresh nor a table edit.
var catalogAliases = []struct{ Method, Catalog, Table string }{
	{"DELETE", "/containers/{name}", "/containers/{name:.*}"},
	{"GET", "/containers/{name}/archive", "/containers/{name:.*}/archive"},
	{"HEAD", "/containers/{name}/archive", "/containers/{name:.*}/archive"},
	{"PUT", "/containers/{name}/archive", "/containers/{name:.*}/archive"},
	{"POST", "/containers/{name}/attach", "/containers/{name:.*}/attach"},
	{"GET", "/containers/{name}/changes", "/containers/{name:.*}/changes"},
	{"POST", "/containers/{name}/exec", "/containers/{name:.*}/exec"},
	{"GET", "/containers/{name}/export", "/containers/{name:.*}/export"},
	{"GET", "/containers/{name}/json", "/containers/{name:.*}/json"},
	{"POST", "/containers/{name}/kill", "/containers/{name:.*}/kill"},
	{"GET", "/containers/{name}/logs", "/containers/{name:.*}/logs"},
	{"POST", "/containers/{name}/pause", "/containers/{name:.*}/pause"},
	{"POST", "/containers/{name}/rename", "/containers/{name:.*}/rename"},
	{"POST", "/containers/{name}/resize", "/containers/{name:.*}/resize"},
	{"POST", "/containers/{name}/restart", "/containers/{name:.*}/restart"},
	{"POST", "/containers/{name}/start", "/containers/{name:.*}/start"},
	{"GET", "/containers/{name}/stats", "/containers/{name:.*}/stats"},
	{"POST", "/containers/{name}/stop", "/containers/{name:.*}/stop"},
	{"GET", "/containers/{name}/top", "/containers/{name:.*}/top"},
	{"POST", "/containers/{name}/unpause", "/containers/{name:.*}/unpause"},
	{"POST", "/containers/{name}/update", "/containers/{name:.*}/update"},
	{"POST", "/containers/{name}/wait", "/containers/{name:.*}/wait"},
	{"GET", "/exec/{id}/json", "/exec/{id:.*}/json"},
	{"POST", "/exec/{id}/resize", "/exec/{name:.*}/resize"},
	{"POST", "/exec/{id}/start", "/exec/{name:.*}/start"},
	{"DELETE", "/networks/{name}", "/networks/{id:.*}"},
	{"GET", "/networks/{name}", "/networks/{id:.+}"},
	{"POST", "/networks/{name}/connect", "/networks/{id:.*}/connect"},
	{"POST", "/networks/{name}/disconnect", "/networks/{id:.*}/disconnect"},
	{"DELETE", "/secrets/{name}", "/secrets/{id}"},
	{"GET", "/secrets/{name}", "/secrets/{id}"},
	{"POST", "/secrets/{name}/update", "/secrets/{id}/update"},
	{"DELETE", "/volumes/{name}", "/volumes/{name:.*}"},
	{"GET", "/volumes/{name}", "/volumes/{name:.*}"},
}

// catalogOnly lists the catalog rows the table holds no row for, each with the
// reason. TestTableMatchesCatalog requires every entry to be a real catalog row
// and to have no table row, so an entry goes when the table grows the route.
var catalogOnly = []struct{ Method, Path, Reason string }{
	{"GET", "/networks/", "the trailing-slash twin of GET /networks; the normalized path Lookup receives has no trailing slash"},
	{"DELETE", "/containers/{name}/checkpoints/{checkpoint}", "experimental: a daemon started with --experimental registers it ahead of the container router; ownership reads it through OverrideCheckpointDelete and the cmd refusal lists carry it by hand, so the table holds no row"},
	{"GET", "/containers/{name:.*}/checkpoints", "experimental, as above; it lists a caller-chosen daemon-host directory and sits on cmd's sensitive-exfil list by hand"},
	{"POST", "/containers/{name:.*}/checkpoints", "experimental, as above; sits on cmd's body-sensitive write list by hand"},
	{"OPTIONS", "/{anyroute:.*}", "moby's CORS preflight handler answers any path; the table models no OPTIONS method"},
}
