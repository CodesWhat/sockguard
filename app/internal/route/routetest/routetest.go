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
