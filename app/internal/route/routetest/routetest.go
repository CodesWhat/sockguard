// Package routetest holds the helpers the per-package route parity tests share.
// It is imported only from _test.go files.
//
// A parity test runs a package's own classifier over every route.Sample,
// compares the answer with the route table, and collects each disagreement
// under a key of the form "METHOD pattern | facet". Compare then holds the
// collected set to the package's knownDrift map: a disagreement with no entry
// fails, and so does an entry that no longer disagrees, so the map can only
// shrink.
package routetest

import (
	"sort"
	"strings"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

// Found collects disagreements. The first detail seen for a key is kept as the
// example shown when the key is not in knownDrift.
type Found map[string]string

// Add records one disagreement for the sample's row under facet.
func (f Found) Add(s route.Sample, facet, detail string) {
	e := s.ID.Entry()
	key := e.Method + " " + e.Pattern + " | " + facet
	if _, ok := f[key]; !ok {
		f[key] = "sample " + s.Method + " " + s.Path + ": " + detail
	}
}

// Drift maps a disagreement key to why it exists. A reason is required.
type Drift map[string]string

// Merge returns the union of sets. A key listed twice is a mistake, and panics
// so the test binary fails to start.
func Merge(sets ...Drift) Drift {
	out := Drift{}
	for _, set := range sets {
		for k, v := range set {
			if _, dup := out[k]; dup {
				panic("routetest: drift key listed twice: " + k)
			}
			out[k] = v
		}
	}
	return out
}

// Rows builds one Drift entry per table row that pick selects, for a facet
// that disagrees for a whole class of rows rather than one at a time.
func Rows(facet, reason string, pick func(route.Entry) bool) Drift {
	out := Drift{}
	for _, e := range route.Entries() {
		if pick(e) {
			out[e.Method+" "+e.Pattern+" | "+facet] = reason
		}
	}
	return out
}

// T is the part of *testing.T that Compare uses, so a test can check Compare
// itself against a recorder.
type T interface {
	Helper()
	Errorf(format string, args ...any)
	Logf(format string, args ...any)
}

// Compare fails the test for every disagreement not in drift, for every drift
// entry with no disagreement, and for a drift entry with no reason.
func Compare(t T, found Found, drift Drift) {
	t.Helper()
	var added, stale []string
	for key, detail := range found {
		if _, ok := drift[key]; !ok {
			added = append(added, key+"\n      "+detail)
		}
	}
	for key, reason := range drift {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("drift entry %q has no reason", key)
		}
		if _, ok := found[key]; !ok {
			stale = append(stale, key)
		}
	}
	sort.Strings(added)
	sort.Strings(stale)
	if len(added) > 0 {
		t.Errorf("%d new disagreement(s) with the route table. Fix the classifier or the table, or record the drift with a reason:\n  %s", len(added), strings.Join(added, "\n  "))
	}
	if len(stale) > 0 {
		t.Errorf("%d knownDrift entr(ies) no longer disagree. Delete them:\n  %s", len(stale), strings.Join(stale, "\n  "))
	}
	t.Logf("%d disagreements, %d known drift entries", len(found), len(drift))
}

// Key spells a drift key for a row and facet.
func Key(method, pattern, facet string) string { return method + " " + pattern + " | " + facet }

// Scopable reports whether kind is a resource family the owner and visibility
// layers scope to a caller: the ones a label or an owner can sit on. Plugins,
// manifests, artifacts and quadlets carry no label, and a route with no kind
// names nothing to scope.
func Scopable(kind route.Kind) bool {
	switch kind {
	case route.KindContainer, route.KindExec, route.KindImage, route.KindNetwork,
		route.KindVolume, route.KindPod, route.KindSecret, route.KindConfig,
		route.KindService, route.KindTask, route.KindNode, route.KindSwarm:
		return true
	default:
		return false
	}
}

// Detail spells a facet disagreement the way the parity tests report it.
func Detail(got, want string) string { return "got " + got + ", want " + want }

// collectionParts splits a route's pattern into its segments with the /libpod
// prefix dropped, for a row that names no resource and belongs to a kind that
// has a collection. ok is false for every other row.
func collectionParts(e route.Entry) (parts []string, ok bool) {
	if e.Name != route.NameNone {
		return nil, false
	}
	switch e.Kind {
	case route.KindContainer, route.KindImage, route.KindNetwork, route.KindVolume, route.KindPod,
		route.KindSecret, route.KindConfig, route.KindService, route.KindTask, route.KindNode:
	default:
		return nil, false
	}
	return strings.Split(strings.TrimPrefix(strings.TrimPrefix(e.Pattern, "/libpod"), "/"), "/"), true
}

// CollectionRead reports whether e lists a collection: a GET with no resource
// name whose path is the collection root or its /json twin, on a kind that has
// a collection.
func CollectionRead(e route.Entry) bool {
	parts, ok := collectionParts(e)
	return ok && e.Method == "GET" && e.Effect == route.EffectRead &&
		(len(parts) == 1 || (len(parts) == 2 && parts[1] == "json"))
}

// Prune reports whether e is a POST that deletes a whole collection's
// unused members: /<collection>/prune on a kind that has a collection.
func Prune(e route.Entry) bool {
	parts, ok := collectionParts(e)
	return ok && e.Method == "POST" && e.Effect == route.EffectDelete && len(parts) == 2 && parts[1] == "prune"
}

// Events reports whether e is the event stream, in either spelling.
func Events(e route.Entry) bool {
	return e.Method == "GET" && (e.Pattern == "/events" || e.Pattern == "/libpod/events")
}
