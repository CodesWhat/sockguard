package route

// catalogAliases lists every catalog row whose spelling differs from the table
// row that stands for it. Each is one of two cases:
//
//   - the catalog took a parameter spelling from swagger ({id}) or Podman's
//     compat layer ({name}, one segment) where moby registers a greedy
//     {name:.*} or {id:.*}, so the table keeps moby's grammar;
//   - the catalog lists a Docker route twice, once as {id} and once as {name},
//     and the table keeps one row for the pair, since Lookup cannot tell the
//     two engines apart.
//
// TestTableMatchesCatalog requires every row here to name a real catalog row
// and a real table row, so an alias outlives neither a catalog refresh nor a
// table edit. Slice 13 (generate the catalog from moby's router files)
// shrinks this list.
var catalogAliases = []struct{ Method, Catalog, Table string }{
	{"DELETE", "/containers/{id}", "/containers/{name:.*}"},
	{"GET", "/containers/{id}/archive", "/containers/{name:.*}/archive"},
	{"HEAD", "/containers/{id}/archive", "/containers/{name:.*}/archive"},
	{"PUT", "/containers/{id}/archive", "/containers/{name:.*}/archive"},
	{"POST", "/containers/{id}/attach", "/containers/{name:.*}/attach"},
	{"GET", "/containers/{id}/attach/ws", "/containers/{name:.*}/attach/ws"},
	{"GET", "/containers/{id}/changes", "/containers/{name:.*}/changes"},
	{"POST", "/containers/{id}/exec", "/containers/{name:.*}/exec"},
	{"GET", "/containers/{id}/export", "/containers/{name:.*}/export"},
	{"GET", "/containers/{id}/json", "/containers/{name:.*}/json"},
	{"POST", "/containers/{id}/kill", "/containers/{name:.*}/kill"},
	{"GET", "/containers/{id}/logs", "/containers/{name:.*}/logs"},
	{"POST", "/containers/{id}/pause", "/containers/{name:.*}/pause"},
	{"POST", "/containers/{id}/rename", "/containers/{name:.*}/rename"},
	{"POST", "/containers/{id}/resize", "/containers/{name:.*}/resize"},
	{"POST", "/containers/{id}/restart", "/containers/{name:.*}/restart"},
	{"POST", "/containers/{id}/start", "/containers/{name:.*}/start"},
	{"GET", "/containers/{id}/stats", "/containers/{name:.*}/stats"},
	{"POST", "/containers/{id}/stop", "/containers/{name:.*}/stop"},
	{"GET", "/containers/{id}/top", "/containers/{name:.*}/top"},
	{"POST", "/containers/{id}/unpause", "/containers/{name:.*}/unpause"},
	{"POST", "/containers/{id}/update", "/containers/{name:.*}/update"},
	{"POST", "/containers/{id}/wait", "/containers/{name:.*}/wait"},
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
	{"DELETE", "/networks/{id}", "/networks/{id:.*}"},
	{"GET", "/networks/{id}", "/networks/{id:.+}"},
	{"POST", "/networks/{id}/connect", "/networks/{id:.*}/connect"},
	{"POST", "/networks/{id}/disconnect", "/networks/{id:.*}/disconnect"},
	{"DELETE", "/networks/{name}", "/networks/{id:.*}"},
	{"GET", "/networks/{name}", "/networks/{id:.+}"},
	{"POST", "/networks/{name}/connect", "/networks/{id:.*}/connect"},
	{"POST", "/networks/{name}/disconnect", "/networks/{id:.*}/disconnect"},
	{"DELETE", "/secrets/{name}", "/secrets/{id}"},
	{"GET", "/secrets/{name}", "/secrets/{id}"},
	{"POST", "/secrets/{name}/update", "/secrets/{id}/update"},
	{"DELETE", "/volumes/{name}", "/volumes/{name:.*}"},
	{"GET", "/volumes/{name}", "/volumes/{name:.*}"},
	{"PUT", "/volumes/{name}", "/volumes/{name:.*}"},
}
