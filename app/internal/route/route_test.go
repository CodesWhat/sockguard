package route

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

type routeKey struct{ method, pattern string }

func (k routeKey) String() string { return k.method + " " + k.pattern }

func loadCatalogKeys(t *testing.T) []routeKey {
	t.Helper()
	routes, err := Catalog()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	rows := make([]routeKey, 0, len(routes))
	for _, r := range routes {
		rows = append(rows, routeKey{r.Method, r.Path})
	}
	return rows
}

// grammarPart is the parameter part of one template segment, or "" for a
// literal segment.
func grammarPart(seg string) string {
	if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
		return seg
	}
	return ""
}

// podmanSpelling reports whether catalog is Podman's spelling of the moby row
// table: the same literal segments, and each parameter either identical, or a
// single segment ({name}, {id}) where moby's is greedy, or renamed.
func podmanSpelling(catalog, table string) bool {
	cs, ts := strings.Split(catalog, "/"), strings.Split(table, "/")
	if len(cs) != len(ts) {
		return false
	}
	for i := range cs {
		cp, tp := grammarPart(cs[i]), grammarPart(ts[i])
		if (cp == "") != (tp == "") {
			return false
		}
		if cp == "" {
			if cs[i] != ts[i] {
				return false
			}
			continue
		}
		if strings.Contains(cp, ":") {
			return false // Podman's spelling is the bare one-segment form
		}
	}
	return true
}

// TestTableMatchesCatalog is the guard that a catalog refresh cannot add a
// route without a table row. The catalog records each route's parameter
// grammar as the upstream router registers it (moby's {name:.*} greedy, {id:.+}
// greedy and non-empty, {id} one segment), and the table spells them the same
// way, so the two sets compare exactly. The only differences allowed are the
// Podman aliases and the catalogOnly rows, each of which the test checks.
func TestTableMatchesCatalog(t *testing.T) {
	catalog := loadCatalogKeys(t)
	catalogSet := make(map[routeKey]struct{}, len(catalog))
	for _, k := range catalog {
		if _, dup := catalogSet[k]; dup {
			t.Fatalf("catalog lists %s twice", k)
		}
		catalogSet[k] = struct{}{}
	}
	tableSet := make(map[routeKey]struct{}, len(table))
	for _, e := range table {
		tableSet[routeKey{e.Method, e.Pattern}] = struct{}{}
	}

	aliases := make(map[routeKey]routeKey, len(catalogAliases))
	for _, a := range catalogAliases {
		from := routeKey{a.Method, a.Catalog}
		to := routeKey{a.Method, a.Table}
		if _, dup := aliases[from]; dup {
			t.Errorf("alias for %s listed twice", from)
		}
		aliases[from] = to
		if _, ok := catalogSet[from]; !ok {
			t.Errorf("alias %s -> %s: the catalog has no row %s", from, to, from)
		}
		if _, ok := tableSet[to]; !ok {
			t.Errorf("alias %s -> %s: the table has no row %s", from, to, to)
		}
		if _, ok := catalogSet[to]; !ok {
			t.Errorf("alias %s -> %s: the target is not a catalog row, so the alias hides a grammar the catalog does not record", from, to)
		}
		if !podmanSpelling(a.Catalog, a.Table) {
			t.Errorf("alias %s -> %s: not Podman's one-segment spelling of the table row", from, to)
		}
		if _, ok := tableSet[from]; ok {
			t.Errorf("alias %s -> %s: the table already has a row with the catalog spelling", from, to)
		}
	}

	only := make(map[routeKey]struct{}, len(catalogOnly))
	for _, c := range catalogOnly {
		k := routeKey{c.Method, c.Path}
		only[k] = struct{}{}
		if _, ok := catalogSet[k]; !ok {
			t.Errorf("catalogOnly %s: the catalog has no such row", k)
		}
		if _, ok := tableSet[k]; ok {
			t.Errorf("catalogOnly %s: the table has the row, so drop the entry", k)
		}
	}

	mapped := make(map[routeKey]struct{}, len(catalog))
	for _, k := range catalog {
		if _, ok := only[k]; ok {
			continue
		}
		if to, ok := aliases[k]; ok {
			k = to
		}
		mapped[k] = struct{}{}
	}

	var missing, extra []string
	for k := range mapped {
		if _, ok := tableSet[k]; !ok {
			missing = append(missing, k.String())
		}
	}
	for k := range tableSet {
		if _, ok := mapped[k]; !ok {
			extra = append(extra, k.String())
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 {
		t.Errorf("catalog routes with no table row (add one, or an alias if it is Podman's spelling of a moby row):\n  %s", strings.Join(missing, "\n  "))
	}
	if len(extra) > 0 {
		t.Errorf("table rows with no catalog route (the grammar must match the catalog exactly):\n  %s", strings.Join(extra, "\n  "))
	}
	t.Logf("catalog rows %d, aliases %d, catalog-only %d, table rows %d", len(catalog), len(catalogAliases), len(catalogOnly), len(table))
}

// sample fills a template's parameters. The first parameter takes name; any
// other takes "dest".
func sample(pattern, name string) string {
	first := true
	return paramRE.ReplaceAllStringFunc(pattern, func(string) string {
		if first {
			first = false
			return name
		}
		return "dest"
	})
}

func TestEveryRowResolvesToItself(t *testing.T) {
	for i, e := range table {
		path := sample(e.Pattern, "sockguard-test")
		m, ok := Lookup(e.Method, path)
		if !ok {
			t.Errorf("%s %s: sample %q does not resolve", e.Method, e.Pattern, path)
			continue
		}
		if m.ID != ID(i) {
			t.Errorf("%s %s: sample %q resolves to %s %s", e.Method, e.Pattern, path, m.Entry().Method, m.Entry().Pattern)
			continue
		}
		want := ""
		if e.Name == NameSegment || e.Name == NameGreedy {
			want = "sockguard-test"
		}
		if got := m.Name(path); got != want {
			t.Errorf("%s %s: Name(%q) = %q, want %q", e.Method, e.Pattern, path, got, want)
		}
		if m.Entry().Order != int16(i) {
			t.Errorf("%s %s: Order = %d, want position %d", e.Method, e.Pattern, m.Entry().Order, i)
		}
	}
}

func TestEntriesAreConsistent(t *testing.T) {
	for _, e := range table {
		name := e.Method + " " + e.Pattern
		p, err := parsePattern(e.Pattern)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		switch e.Name {
		case NameSegment:
			if p.params == 0 || p.greedy {
				t.Errorf("%s: NameSegment needs a one-segment parameter", name)
			}
		case NameGreedy:
			if !p.greedy {
				t.Errorf("%s: NameGreedy needs a greedy parameter", name)
			}
		case NameNone, NameQuery:
			if p.params != 0 {
				t.Errorf("%s: %v with a path parameter", name, e.Name)
			}
		default:
			t.Errorf("%s: unknown NameRule %d", name, e.Name)
		}
		if p.params > 0 && e.Name != NameSegment && e.Name != NameGreedy {
			t.Errorf("%s: has a parameter but Name is not Segment or Greedy", name)
		}
		if (e.Flavor == FlavorLibpod) != strings.HasPrefix(e.Pattern, "/libpod/") {
			t.Errorf("%s: Flavor %d disagrees with the /libpod prefix", name, e.Flavor)
		}
		if e.Kind > KindQuadlet || e.Effect > EffectUpgrade || e.Stream > StreamLongFinite || e.Flavor > FlavorCompat {
			t.Errorf("%s: enum out of range", name)
		}
		if (e.Stream == StreamAlways || e.Stream == StreamUpgrade) && e.Effect == EffectRead && e.Pattern != "/events" && e.Pattern != "/libpod/events" && !strings.HasSuffix(e.Pattern, "/attach/ws") {
			t.Errorf("%s: a streaming read other than events and attach/ws", name)
		}
	}
}

// TestEveryHookIsBound keeps the Hook enum and the table in step: a Hook no
// row carries is either dead or a row someone forgot to annotate.
func TestEveryHookIsBound(t *testing.T) {
	bound := make(map[Hook]int)
	for _, e := range table {
		bound[e.Hook]++
	}
	for h := HookNone + 1; h < hookEnd; h++ {
		if bound[h] == 0 {
			t.Errorf("Hook %d is bound to no row", h)
		}
	}
}

func TestEscapedRows(t *testing.T) {
	want := map[routeKey]bool{
		{"POST", "/libpod/images/scp/{name:.*}"}:   true,
		{"POST", "/libpod/images/{name:.*}/push"}:  true,
		{"POST", "/libpod/images/{name:.*}/tag"}:   true,
		{"POST", "/libpod/images/{name:.*}/untag"}: true,
	}
	for _, e := range table {
		if got := e.Escaped; got != want[routeKey{e.Method, e.Pattern}] {
			t.Errorf("%s %s: Escaped = %v", e.Method, e.Pattern, got)
		}
	}
}

func TestLookupGreedyNames(t *testing.T) {
	cases := []struct {
		method, path string
		pattern      string
		name         string
	}{
		// moby registers every container route greedy, so a legacy link
		// alias such as a/b is a name.
		{"GET", "/containers/a/b/json", "/containers/{name:.*}/json", "a/b"},
		{"GET", "/containers/a/b/logs", "/containers/{name:.*}/logs", "a/b"},
		{"POST", "/containers/a/b/c/stop", "/containers/{name:.*}/stop", "a/b/c"},
		{"DELETE", "/containers/a/b", "/containers/{name:.*}", "a/b"},
		{"DELETE", "/containers/abc", "/containers/{name:.*}", "abc"},
		// A literal route beats the greedy template that could swallow it.
		{"GET", "/containers/json", "/containers/json", ""},
		{"POST", "/containers/create", "/containers/create", ""},
		{"POST", "/containers/prune", "/containers/prune", ""},
		// A name that happens to spell a literal route is still a name once
		// there is an action after it.
		{"GET", "/containers/json/json", "/containers/{name:.*}/json", "json"},
		{"POST", "/containers/create/start", "/containers/{name:.*}/start", "create"},
		// Images: json is both the listing and the inspect suffix.
		{"GET", "/images/json", "/images/json", ""},
		{"GET", "/images/x/json", "/images/{name:.*}/json", "x"},
		{"GET", "/images/json/json", "/images/{name:.*}/json", "json"},
		{"GET", "/images/docker.io/library/nginx/json", "/images/{name:.*}/json", "docker.io/library/nginx"},
		{"GET", "/images/get", "/images/get", ""},
		{"GET", "/images/x/get", "/images/{name:.*}/get", "x"},
		{"DELETE", "/images/docker.io/library/nginx", "/images/{name:.*}", "docker.io/library/nginx"},
		{"POST", "/images/create", "/images/create", ""},
		{"POST", "/images/reg:5000/img/push", "/images/{name:.*}/push", "reg:5000/img"},
		// Exec: moby registers start, resize and json greedy.
		{"POST", "/exec/abc/start", "/exec/{name:.*}/start", "abc"},
		{"POST", "/exec/a/b/start", "/exec/{name:.*}/start", "a/b"},
		{"POST", "/exec/abc/resize", "/exec/{name:.*}/resize", "abc"},
		{"GET", "/exec/abc/json", "/exec/{id:.*}/json", "abc"},
		{"POST", "/containers/web/exec", "/containers/{name:.*}/exec", "web"},
		{"POST", "/libpod/containers/web/exec", "/libpod/containers/{name}/exec", "web"},
		{"POST", "/libpod/exec/abc/start", "/libpod/exec/{id}/start", "abc"},
		// Plugins: greedy names, and the literal plugin routes win.
		{"GET", "/plugins/privileges", "/plugins/privileges", ""},
		{"GET", "/plugins/a/b/json", "/plugins/{name:.*}/json", "a/b"},
		{"POST", "/plugins/pull", "/plugins/pull", ""},
		{"POST", "/plugins/create", "/plugins/create", ""},
		{"POST", "/plugins/vendor/p/upgrade", "/plugins/{name:.*}/upgrade", "vendor/p"},
		{"POST", "/plugins/vendor/p/set", "/plugins/{name:.*}/set", "vendor/p"},
		{"POST", "/plugins/vendor/p/push", "/plugins/{name:.*}/push", "vendor/p"},
		{"DELETE", "/plugins/vendor/p", "/plugins/{name:.*}", "vendor/p"},
		// Networks: connect and disconnect are greedy, GET needs a name.
		{"GET", "/networks", "/networks", ""},
		{"GET", "/networks/a/b", "/networks/{id:.+}", "a/b"},
		{"POST", "/networks/a/b/connect", "/networks/{id:.*}/connect", "a/b"},
		{"POST", "/networks/create", "/networks/create", ""},
		{"POST", "/networks/prune", "/networks/prune", ""},
		{"DELETE", "/networks/a/b", "/networks/{id:.*}", "a/b"},
		// Volumes: greedy for GET, PUT and DELETE.
		{"GET", "/volumes", "/volumes", ""},
		{"GET", "/volumes/a/b", "/volumes/{name:.*}", "a/b"},
		{"PUT", "/volumes/a/b", "/volumes/{name:.*}", "a/b"},
		{"DELETE", "/volumes/a/b", "/volumes/{name:.*}", "a/b"},
		{"POST", "/volumes/create", "/volumes/create", ""},
		// Swarm resources take exactly one segment.
		{"GET", "/services/abc", "/services/{id}", "abc"},
		{"GET", "/services/abc/logs", "/services/{id}/logs", "abc"},
		{"POST", "/services/create", "/services/create", ""},
		{"POST", "/services/abc/update", "/services/{id}/update", "abc"},
		{"GET", "/secrets/abc", "/secrets/{id}", "abc"},
		{"GET", "/debug/pprof/", "/debug/pprof/", ""},
		// Normalization drops the trailing slash, so the slashless form is the
		// one a normalized request carries.
		{"GET", "/debug/pprof", "/debug/pprof/", ""},
		{"GET", "/debug/pprof/heap", "/debug/pprof/{name}", "heap"},
		{"GET", "/debug/pprof/cmdline", "/debug/pprof/cmdline", ""},
		// distribution
		{"GET", "/distribution/docker.io/library/nginx/json", "/distribution/{name:.*}/json", "docker.io/library/nginx"},
	}
	for _, c := range cases {
		m, ok := Lookup(c.method, c.path)
		if !ok {
			t.Errorf("%s %s: no match, want %s", c.method, c.path, c.pattern)
			continue
		}
		e := m.Entry()
		if e.Pattern != c.pattern || e.Method != c.method {
			t.Errorf("%s %s: matched %s %s, want %s", c.method, c.path, e.Method, e.Pattern, c.pattern)
			continue
		}
		if got := m.Name(c.path); got != c.name {
			t.Errorf("%s %s: name %q, want %q", c.method, c.path, got, c.name)
		}
	}
}

// TestLookupCollisionGroups pins one resolution per group of templates that
// can match the same path. The first listed row wins; the paths are chosen so
// that both readings are possible.
func TestLookupCollisionGroups(t *testing.T) {
	cases := []struct {
		method, path string
		pattern      string
		name         string
	}{
		// the experimental checkpoint delete takes one segment before and after
		// /checkpoints/; any other depth is the greedy container delete.
		{"DELETE", "/containers/x/checkpoints/y", "/containers/{name}/checkpoints/{checkpoint}", "x"},
		{"DELETE", "/containers/a/b/checkpoints/y", "/containers/{name:.*}", "a/b/checkpoints/y"},
		{"DELETE", "/containers/x/checkpoints/y/z", "/containers/{name:.*}", "x/checkpoints/y/z"},
		{"GET", "/containers/a/b/checkpoints", "/containers/{name:.*}/checkpoints", "a/b"},
		{"POST", "/containers/a/b/checkpoints", "/containers/{name:.*}/checkpoints", "a/b"},
		// libpod image push, tag and untag are registered ahead of the SCP
		// catch-all, so a nested push path is a push of "scp/x".
		{"POST", "/libpod/images/scp/x/push", "/libpod/images/{name:.*}/push", "scp/x"},
		{"POST", "/libpod/images/scp/x/tag", "/libpod/images/{name:.*}/tag", "scp/x"},
		{"POST", "/libpod/images/scp/x/untag", "/libpod/images/{name:.*}/untag", "scp/x"},
		{"POST", "/libpod/images/scp/x", "/libpod/images/scp/{name:.*}", "x"},
		{"POST", "/libpod/images/scp/x/y", "/libpod/images/scp/{name:.*}", "x/y"},
		{"POST", "/libpod/images/scp/push", "/libpod/images/{name:.*}/push", "scp"},
		// libpod images: literal routes beat the greedy ones that could take
		// the same words.
		{"GET", "/libpod/images/json", "/libpod/images/json", ""},
		{"GET", "/libpod/images/x/json", "/libpod/images/{name:.*}/json", "x"},
		{"GET", "/libpod/images/export", "/libpod/images/export", ""},
		{"GET", "/libpod/images/export/get", "/libpod/images/{name:.*}/get", "export"},
		{"DELETE", "/libpod/images/remove", "/libpod/images/remove", ""},
		{"DELETE", "/libpod/images/a/b", "/libpod/images/{name:.*}", "a/b"},
		{"GET", "/libpod/images/x/changes", "/libpod/images/{name}/changes", "x"},
		// manifests: the registry push is registered ahead of the bare
		// manifest route, and the single-segment push beats it too.
		{"POST", "/libpod/manifests/create", "/libpod/manifests/create", ""},
		{"POST", "/libpod/manifests/list/registry/quay.io/img", "/libpod/manifests/{name:.*}/registry/{destination:.*}", "list"},
		{"POST", "/libpod/manifests/a/b/registry/quay.io/img", "/libpod/manifests/{name:.*}/registry/{destination:.*}", "a/b"},
		{"POST", "/libpod/manifests/a/registry/add", "/libpod/manifests/{name:.*}/registry/{destination:.*}", "a"},
		{"POST", "/libpod/manifests/x/push", "/libpod/manifests/{name}/push", "x"},
		{"POST", "/libpod/manifests/a/b/push", "/libpod/manifests/{name:.*}", "a/b/push"},
		{"POST", "/libpod/manifests/a/b/add", "/libpod/manifests/{name:.*}/add", "a/b"},
		{"POST", "/libpod/manifests/a/b", "/libpod/manifests/{name:.*}", "a/b"},
		{"PUT", "/libpod/manifests/a/b", "/libpod/manifests/{name:.*}", "a/b"},
		{"DELETE", "/libpod/manifests/a/b", "/libpod/manifests/{name:.*}", "a/b"},
		{"GET", "/libpod/manifests/a/b/json", "/libpod/manifests/{name:.*}/json", "a/b"},
		// libpod containers take one segment, except healthcheck.
		{"GET", "/libpod/containers/x/json", "/libpod/containers/{name}/json", "x"},
		{"GET", "/libpod/containers/json", "/libpod/containers/json", ""},
		{"GET", "/libpod/containers/stats", "/libpod/containers/stats", ""},
		{"GET", "/libpod/containers/a/b/healthcheck", "/libpod/containers/{name:.*}/healthcheck", "a/b"},
		{"GET", "/libpod/containers/x/healthcheck", "/libpod/containers/{name:.*}/healthcheck", "x"},
		{"DELETE", "/libpod/containers/x", "/libpod/containers/{name}", "x"},
		// libpod networks: json is a listing, a name, and a suffix.
		{"GET", "/libpod/networks/json", "/libpod/networks/json", ""},
		{"GET", "/libpod/networks/x", "/libpod/networks/{name}", "x"},
		{"GET", "/libpod/networks/json/json", "/libpod/networks/{name}/json", "json"},
		{"GET", "/libpod/networks/x/exists", "/libpod/networks/{name}/exists", "x"},
		// libpod generate: kube is literal, systemd is greedy.
		{"GET", "/libpod/generate/kube", "/libpod/generate/kube", ""},
		{"GET", "/libpod/generate/a/b/systemd", "/libpod/generate/{name:.*}/systemd", "a/b"},
		// libpod artifacts
		{"DELETE", "/libpod/artifacts/remove", "/libpod/artifacts/remove", ""},
		{"DELETE", "/libpod/artifacts/a/b", "/libpod/artifacts/{name:.*}", "a/b"},
		{"GET", "/libpod/artifacts/json", "/libpod/artifacts/json", ""},
		{"GET", "/libpod/artifacts/a/json", "/libpod/artifacts/{name:.*}/json", "a"},
		// libpod pods, volumes, quadlets, secrets
		{"GET", "/libpod/pods/json", "/libpod/pods/json", ""},
		{"GET", "/libpod/pods/x/json", "/libpod/pods/{name}/json", "x"},
		{"DELETE", "/libpod/quadlets", "/libpod/quadlets", ""},
		{"DELETE", "/libpod/quadlets/x", "/libpod/quadlets/{name}", "x"},
		{"POST", "/libpod/quadlets", "/libpod/quadlets", ""},
		{"GET", "/libpod/volumes/json", "/libpod/volumes/json", ""},
		{"GET", "/libpod/volumes/x/json", "/libpod/volumes/{name}/json", "x"},
		{"DELETE", "/libpod/secrets/x", "/libpod/secrets/{name}", "x"},
		// kube: both spellings, both methods.
		{"POST", "/libpod/play/kube", "/libpod/play/kube", ""},
		{"DELETE", "/libpod/kube/play", "/libpod/kube/play", ""},
		{"GET", "/libpod/kube/generate", "/libpod/kube/generate", ""},
		// A path that names a libpod route is not a Docker route.
		{"GET", "/libpod/_ping", "/libpod/_ping", ""},
		{"HEAD", "/_ping", "/_ping", ""},
	}
	for _, c := range cases {
		m, ok := Lookup(c.method, c.path)
		if !ok {
			t.Errorf("%s %s: no match, want %s", c.method, c.path, c.pattern)
			continue
		}
		e := m.Entry()
		if e.Pattern != c.pattern || e.Method != c.method {
			t.Errorf("%s %s: matched %s %s, want %s", c.method, c.path, e.Method, e.Pattern, c.pattern)
			continue
		}
		if got := m.Name(c.path); got != c.name {
			t.Errorf("%s %s: name %q, want %q", c.method, c.path, got, c.name)
		}
	}
}

func TestLookupMisses(t *testing.T) {
	cases := []struct{ method, path string }{
		{"GET", ""},
		{"GET", "/"},
		{"GET", "containers/json"},
		{"PATCH", "/containers/json"},
		{"OPTIONS", "/containers/json"},
		{"get", "/containers/json"},
		{"GET", "/containers/json/"},
		{"GET", "/containers"},
		{"GET", "/containers/"},
		{"POST", "/containers/start"},
		{"GET", "/containers/create"},
		{"GET", "/containers//json"},
		{"GET", "/unknown"},
		{"GET", "/libpod"},
		{"GET", "/libpod/"},
		{"GET", "/libpodx/info"},
		{"GET", "/libpod/containers/a/b/json"},
		{"GET", "/libpod/networks/a/b"},
		{"POST", "/libpod/pods/a/b/start"},
		{"POST", "/libpod/containers/a/b/start"},
		{"GET", "/services/a/b"},
		{"GET", "/services/a/b/logs"},
		{"POST", "/exec//start"},
		{"POST", "/libpod/exec/a/b/start"},
		{"GET", "/images/json/get/x"},
		{"POST", "/libpod/manifests/"},
		{"POST", "/libpod/images/scp/"},
		{"DELETE", "/containers/"},
		{"GET", "/volumes/"},
		{"GET", "/networks/"},
	}
	for _, c := range cases {
		if m, ok := Lookup(c.method, c.path); ok {
			t.Errorf("%s %q: matched %s %s, want no match", c.method, c.path, m.Entry().Method, m.Entry().Pattern)
		}
	}
}

func TestNameOutOfRange(t *testing.T) {
	m, ok := Lookup("GET", "/containers/abcdef/json")
	if !ok {
		t.Fatal("no match")
	}
	if got := m.Name("/containers/a"); got != "" {
		t.Errorf("Name on a shorter path = %q, want empty", got)
	}
}

// TestLookupAgainstOracle compares the compiled matcher with a regexp
// implementation over a corpus built from every row: its sample with several
// kinds of name, the row's literal head glued to every other row's tail (the
// shapes that make two templates match one path), and near misses.
func TestLookupAgainstOracle(t *testing.T) {
	o := newOracle(table)
	names := []string{"sockguard-test", "a\nb", "x\n/json", "a/b", "json", "create", "x/json", "scp/x", "registry/y", "a/registry/b", "x/push", "libpod"}

	type probe struct{ method, path string }
	corpus := make(map[probe]struct{})
	add := func(method, path string) { corpus[probe{method, path}] = struct{}{} }

	heads := make([]string, len(table))
	tails := make([]string, len(table))
	for i, e := range table {
		heads[i] = e.Pattern
		if at := strings.IndexByte(e.Pattern, '{'); at >= 0 {
			heads[i] = e.Pattern[:at]
		}
		tails[i] = strings.TrimPrefix(sample(e.Pattern, "sockguard-test"), heads[i])
		for _, n := range names {
			p := sample(e.Pattern, n)
			add(e.Method, p)
			add(e.Method, p+"/")
			add(e.Method, p+"/x")
			add(e.Method, strings.TrimSuffix(p, p[strings.LastIndexByte(p, '/'):]))
		}
	}
	for i, a := range table {
		for j, b := range table {
			if a.Method != b.Method || i == j {
				continue
			}
			if familyKey(heads[i]) != familyKey(heads[j]) {
				continue
			}
			add(a.Method, heads[i]+tails[j])
			add(a.Method, heads[i]+"x/"+tails[j])
		}
	}

	overlaps := make(map[[2]ID]struct{})
	for p := range corpus {
		wantID, wantName, wantOK := o.lookup(p.method, p.path)
		m, ok := Lookup(p.method, p.path)
		if ok != wantOK {
			t.Errorf("%s %q: matched=%v, oracle matched=%v", p.method, p.path, ok, wantOK)
			continue
		}
		if !ok {
			continue
		}
		if m.ID != wantID {
			t.Errorf("%s %q: matched %s, oracle %s", p.method, p.path, m.Entry().Pattern, table[wantID].Pattern)
			continue
		}
		if wantName != "" && m.Name(p.path) != wantName {
			t.Errorf("%s %q (%s): name %q, oracle %q", p.method, p.path, m.Entry().Pattern, m.Name(p.path), wantName)
		}
		ids, _ := o.matching(p.method, p.path)
		for _, other := range ids[1:] {
			overlaps[[2]ID{wantID, other}] = struct{}{}
		}
	}
	var got []string
	for pair := range overlaps {
		w, sh := table[pair[0]], table[pair[1]]
		got = append(got, w.Method+" "+w.Pattern+" beats "+sh.Pattern)
	}
	sort.Strings(got)
	t.Logf("corpus %d paths, %d (winner, shadowed) pairs overlap", len(corpus), len(got))
	if strings.Join(got, "\n") != strings.Join(knownOverlaps, "\n") {
		t.Errorf("the set of overlapping templates changed. Pin the new pair here and in TestLookupCollisionGroups:\n%s", strings.Join(got, "\n"))
	}
}

// knownOverlaps is every pair of templates, found by TestLookupAgainstOracle's
// corpus, that can match one path, with the one Lookup returns first. A new
// route that overlaps an old one fails the test until it is listed here and
// has a case in TestLookupCollisionGroups. Order decides all but the literal
// and one-segment pairs: those win because Lookup checks literals and fixed
// templates before greedy ones.
var knownOverlaps = []string{
	"DELETE /containers/{name}/checkpoints/{checkpoint} beats /containers/{name:.*}",
	"DELETE /libpod/artifacts/remove beats /libpod/artifacts/{name:.*}",
	"DELETE /libpod/images/remove beats /libpod/images/{name:.*}",
	"GET /debug/pprof/cmdline beats /debug/pprof/{name}",
	"GET /debug/pprof/profile beats /debug/pprof/{name}",
	"GET /debug/pprof/symbol beats /debug/pprof/{name}",
	"GET /debug/pprof/trace beats /debug/pprof/{name}",
	"GET /libpod/networks/json beats /libpod/networks/{name}",
	"POST /libpod/images/{name:.*}/push beats /libpod/images/scp/{name:.*}",
	"POST /libpod/images/{name:.*}/tag beats /libpod/images/scp/{name:.*}",
	"POST /libpod/images/{name:.*}/untag beats /libpod/images/scp/{name:.*}",
	"POST /libpod/manifests/create beats /libpod/manifests/{name:.*}",
	"POST /libpod/manifests/{name:.*}/add beats /libpod/manifests/{name:.*}",
	"POST /libpod/manifests/{name:.*}/registry/{destination:.*} beats /libpod/manifests/{name:.*}",
	"POST /libpod/manifests/{name:.*}/registry/{destination:.*} beats /libpod/manifests/{name:.*}/add",
	"POST /libpod/manifests/{name}/push beats /libpod/manifests/{name:.*}",
}

func TestCompileRejects(t *testing.T) {
	cases := []struct {
		name    string
		entries []Entry
	}{
		{"unknown method", []Entry{{Method: "TRACE", Pattern: "/x"}}},
		{"duplicate", []Entry{{Method: "GET", Pattern: "/x"}, {Method: "GET", Pattern: "/x"}}},
		{"no leading slash", []Entry{{Method: "GET", Pattern: "x"}}},
		{"unbalanced brace", []Entry{{Method: "GET", Pattern: "/x/{name"}}},
		{"partial segment", []Entry{{Method: "GET", Pattern: "/x/a{name}"}}},
		{"parameter then text", []Entry{{Method: "GET", Pattern: "/x/{name}a"}}},
		{"other expression", []Entry{{Method: "GET", Pattern: "/x/{name:[a-z]+}"}}},
		{"mixed parameters", []Entry{{Method: "GET", Pattern: "/x/{a}/y/{b:.*}"}}},
		{"mixed parameters reversed", []Entry{{Method: "GET", Pattern: "/x/{a:.*}/y/{b}"}}},
		{"colon in text hides a mixed pair", []Entry{{Method: "GET", Pattern: "/x/{a}/api:port/{b:.*}"}}},
		{"three greedy", []Entry{{Method: "GET", Pattern: "/x/{a:.*}/y/{b:.*}/z/{c:.*}"}}},
		{"empty segment", []Entry{{Method: "GET", Pattern: "/x//{a}"}}},
		{"no family", []Entry{{Method: "GET", Pattern: "/{a}/x"}}},
		{"libpod without family", []Entry{{Method: "GET", Pattern: "/libpod/{a}"}}},
		{"unknown hook", []Entry{{Method: "GET", Pattern: "/x", Hook: hookEnd}}},
	}
	for _, c := range cases {
		if _, err := compile(c.entries); err == nil {
			t.Errorf("%s: compile accepted %+v", c.name, c.entries)
		}
	}
	if _, err := compile([]Entry{{Method: "GET", Pattern: "/a/{x}/b"}, {Method: "POST", Pattern: "/a/{x:.*}"}, {Method: "GET", Pattern: "/c"}}); err != nil {
		t.Errorf("compile refused a valid table: %v", err)
	}
	if _, err := compile([]Entry{{Method: "GET", Pattern: "/x/{a:.*}/api:port/{b:.*}"}}); err != nil {
		t.Errorf("compile refused two greedy parameters around a colon in the text: %v", err)
	}
}

func TestEntriesReturnsACopy(t *testing.T) {
	got := Entries()
	if len(got) != len(table) {
		t.Fatalf("Entries() has %d rows, table has %d", len(got), len(table))
	}
	got[0].Pattern = "/changed"
	if table[0].Pattern == "/changed" {
		t.Error("mutating the result of Entries changed the table")
	}
}

// TestRouteIsALeaf holds the package to the standard library, so no consumer
// can ever hit an import cycle through it.
func TestRouteIsALeaf(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			first, _, _ := strings.Cut(path, "/")
			if strings.Contains(first, ".") {
				t.Errorf("%s imports %q: route must use the standard library only", name, path)
			}
		}
	}
}

// lookupSamples is a spread of real request shapes: literal, fixed-arity,
// greedy with a suffix, bare greedy, a libpod family, a name with slashes, and
// a miss.
var lookupSamples = []struct{ method, path string }{
	{"GET", "/_ping"},
	{"GET", "/containers/json"},
	{"POST", "/containers/create"},
	{"GET", "/containers/web/json"},
	{"GET", "/containers/a/b/logs"},
	{"POST", "/containers/web/start"},
	{"POST", "/containers/web/exec"},
	{"POST", "/exec/0123456789abcdef/start"},
	{"DELETE", "/containers/web"},
	{"GET", "/images/json"},
	{"GET", "/images/docker.io/library/nginx/json"},
	{"POST", "/images/create"},
	{"DELETE", "/images/docker.io/library/nginx"},
	{"GET", "/networks/bridge"},
	{"POST", "/networks/a/b/connect"},
	{"GET", "/volumes/data"},
	{"GET", "/services/abc/logs"},
	{"GET", "/libpod/_ping"},
	{"GET", "/libpod/containers/json"},
	{"GET", "/libpod/containers/web/json"},
	{"POST", "/libpod/containers/web/start"},
	{"GET", "/libpod/images/docker.io/library/nginx/json"},
	{"POST", "/libpod/images/scp/host/img"},
	{"POST", "/libpod/images/reg/img/push"},
	{"POST", "/libpod/manifests/list/registry/quay.io/img"},
	{"DELETE", "/libpod/pods/web"},
	{"GET", "/libpod/generate/web/systemd"},
	{"GET", "/libpod/containers/a/b/json"},
	{"GET", "/no/such/route"},
	{"PATCH", "/containers/json"},
}

// sink keeps the lookups from being optimized away.
var sink int

func TestLookupDoesNotAllocate(t *testing.T) {
	allocs := testing.AllocsPerRun(200, func() {
		for _, s := range lookupSamples {
			if m, ok := Lookup(s.method, s.path); ok {
				sink += int(m.ID) + len(m.Name(s.path))
			}
		}
	})
	if allocs != 0 {
		t.Errorf("Lookup allocated %v times per %d lookups, want 0", allocs, len(lookupSamples))
	}
}

func BenchmarkLookup(b *testing.B) {
	b.ReportAllocs()
	n := 0
	for i := 0; i < b.N; i++ {
		s := lookupSamples[i%len(lookupSamples)]
		if m, ok := Lookup(s.method, s.path); ok {
			n += int(m.ID) + len(m.Name(s.path))
		}
	}
	sink = n
}

// TestBodySensitiveRowsAreWrites keeps the flag on rows that write: a read
// method or a read-only effect cannot be a body-sensitive write.
func TestBodySensitiveRowsAreWrites(t *testing.T) {
	n := 0
	for _, e := range table {
		if !e.BodySensitive {
			continue
		}
		n++
		if e.Method == "GET" || e.Method == "HEAD" || e.Effect == EffectRead {
			t.Errorf("%s %s is flagged BodySensitive but is not a write", e.Method, e.Pattern)
		}
	}
	if n == 0 {
		t.Error("no row is flagged BodySensitive")
	}
}

func TestMatchClass(t *testing.T) {
	m, ok := Lookup("GET", "/libpod/containers/web/logs")
	if !ok {
		t.Fatal("no route for GET /libpod/containers/web/logs")
	}
	e := m.Entry()
	if got, want := m.Class(), (Class{Stream: e.Stream, Kind: e.Kind, Name: e.Name, Flavor: e.Flavor}); got != want {
		t.Errorf("Class() = %+v, want %+v", got, want)
	}
	if m.Class().Stream != StreamQueryFollow {
		t.Errorf("libpod logs stream = %d, want StreamQueryFollow", m.Class().Stream)
	}
}

func TestEntryTail(t *testing.T) {
	for pattern, want := range map[string]string{
		"/containers/{name:.*}/json": "json",
		"/networks/{id:.+}":          "",
		"/libpod/networks/{name}":    "",
		"/containers/json":           "json",
		"/debug/pprof/":              "",
		"/":                          "",
	} {
		if got := (Entry{Pattern: pattern}).Tail(); got != want {
			t.Errorf("Tail(%q) = %q, want %q", pattern, got, want)
		}
	}
}
