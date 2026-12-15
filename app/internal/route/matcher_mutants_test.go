package route

import (
	"fmt"
	"testing"
)

func TestFamilyKey(t *testing.T) {
	cases := []struct{ path, want string }{
		{"", ""},
		{"/", ""},
		{"a/b", ""},
		{"/a", "/a"},
		{"/a/b", "/a"},
		{"//x", "/"},
		{"/containers/json", "/containers"},
		{"/libpod", "/libpod"},
		{"/libpod/x", "/libpod/x"},
		{"/libpod//x", "/libpod/"},
		{"/libpod/containers/json", "/libpod/containers"},
		{"/libpod/containers/a/b/json", "/libpod/containers"},
	}
	for _, c := range cases {
		if got := familyKey(c.path); got != c.want {
			t.Errorf("familyKey(%q) = %q, want %q", c.path, got, c.want)
		}
	}
}

func TestGreedyTemplateOneParameterRejectsLeadingLineFeed(t *testing.T) {
	tpl := greedyTemplate{lits: []string{"/x/", "/json"}}
	if lo, hi, ok := tpl.match("/x/ab/json"); !ok || lo != 3 || hi != 5 {
		t.Fatalf("match(/x/ab/json) = %d, %d, %v; want 3, 5, true", lo, hi, ok)
	}
	// The name is the run before the suffix; an LF anywhere in it, including
	// its first byte, is a path no route owns.
	for _, p := range []string{"/x/\nab/json", "/x/a\nb/json", "/x/ab\n/json"} {
		if _, _, ok := tpl.match(p); ok {
			t.Errorf("match(%q) accepted a name holding a line feed", p)
		}
	}
	if _, _, ok := tpl.match("/x//json"); ok {
		t.Error("match(/x//json) accepted an empty name")
	}
}

func TestGreedyTemplateTwoParameters(t *testing.T) {
	tpl := greedyTemplate{lits: []string{"/x/", "/to/", ""}}
	cases := []struct {
		path   string
		lo, hi int
		ok     bool
	}{
		{"/x/a/to/b", 3, 4, true},
		// The first parameter takes as much as it can: the last separator that
		// still leaves a second parameter wins.
		{"/x/a/to/b/to/c", 3, 9, true},
		// The last separator would leave the second parameter empty, so the
		// match falls back to the one before it.
		{"/x/a/to/b/to/", 3, 4, true},
		{"/x//to/b", 0, 0, false},
		{"/x/a/to/", 0, 0, false},
		{"/x/to/b", 0, 0, false},
		{"/x/\na/to/b", 0, 0, false},
		{"/x/a/to/b\n", 0, 0, false},
		{"/y/a/to/b", 0, 0, false},
	}
	for _, c := range cases {
		lo, hi, ok := tpl.match(c.path)
		if ok != c.ok || (ok && (lo != c.lo || hi != c.hi)) {
			t.Errorf("match(%q) = %d, %d, %v; want %d, %d, %v", c.path, lo, hi, ok, c.lo, c.hi, c.ok)
		}
	}

	tailed := greedyTemplate{lits: []string{"/x/", "/to/", "/end"}}
	if lo, hi, ok := tailed.match("/x/a/to/b/end"); !ok || lo != 3 || hi != 4 {
		t.Errorf("tailed match = %d, %d, %v; want 3, 4, true", lo, hi, ok)
	}
	if _, _, ok := tailed.match("/x/a/to/b"); ok {
		t.Error("tailed match accepted a path without the tail")
	}
	if _, _, ok := tailed.match("/x/a/to//end"); ok {
		t.Error("tailed match accepted an empty second parameter")
	}
	if _, _, ok := tailed.match("/x/\na/to/b/end"); ok {
		t.Error("tailed match accepted a line feed in the first byte")
	}
}

func TestLits0(t *testing.T) {
	cases := []struct{ pattern, want string }{
		{"/a/{x}", "/a/"},
		{"{x}", ""},
		{"/a/b", "/a/b"},
		{"/a/{x}/b/{y}", "/a/"},
	}
	for _, c := range cases {
		if got := (parsed{}).lits0(c.pattern); got != c.want {
			t.Errorf("lits0(%q) = %q, want %q", c.pattern, got, c.want)
		}
	}
}

func TestSortGreedyOrdersByRegistration(t *testing.T) {
	ids := func(ts []greedyTemplate) []ID {
		out := make([]ID, len(ts))
		for i := range ts {
			out[i] = ts[i].id
		}
		return out
	}
	same := func(a, b []ID) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i] != b[i] {
				return false
			}
		}
		return true
	}

	ts := []greedyTemplate{{id: 30, order: 3}, {id: 20, order: 2}, {id: 10, order: 1}, {id: 40, order: 4}}
	sortGreedy(ts)
	if got, want := ids(ts), []ID{10, 20, 30, 40}; !same(got, want) {
		t.Errorf("sortGreedy reverse input = %v, want %v", got, want)
	}

	// Equal orders keep their arrival order.
	ts = []greedyTemplate{{id: 1, order: 5}, {id: 2, order: 5}, {id: 3, order: 5}}
	sortGreedy(ts)
	if got, want := ids(ts), []ID{1, 2, 3}; !same(got, want) {
		t.Errorf("sortGreedy equal orders = %v, want %v", got, want)
	}

	sortGreedy(nil)
	one := []greedyTemplate{{id: 7, order: 1}}
	sortGreedy(one)
	if one[0].id != 7 {
		t.Error("sortGreedy changed a one-element list")
	}
}

func TestCompileGreedyFamilyFollowsRegistrationOrder(t *testing.T) {
	// Both rows match /x/a/json; the lower Order is registered first and wins,
	// whatever order the entries arrive in the family list.
	m, err := compile([]Entry{
		{Method: "GET", Pattern: "/x/{n:.*}"},
		{Method: "GET", Pattern: "/x/{n:.*}/json"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := m.lookup("GET", "/x/a/json"); !ok || got.ID != 0 {
		t.Errorf("lookup = %+v, %v; want row 0", got, ok)
	}
}

func TestCompileRowLimit(t *testing.T) {
	build := func(n int) []Entry {
		entries := make([]Entry, n)
		for i := range entries {
			entries[i] = Entry{Method: "GET", Pattern: fmt.Sprintf("/r/%d", i)}
		}
		return entries
	}
	if _, err := compile(build(1 << 15)); err != nil {
		t.Errorf("compile of %d rows failed: %v", 1<<15, err)
	}
	if _, err := compile(build(1<<15 + 1)); err == nil {
		t.Errorf("compile of %d rows succeeded, want an error", 1<<15+1)
	}
}

func TestFillTemplateParameters(t *testing.T) {
	cases := []struct{ pattern, want string }{
		{"{a}/b/{c}", "v/b/dest"},
		{"/a/{x}", "/a/v"},
		{"/a/{x:.*}/b/{y:.*}", "/a/v/b/dest"},
		{"/a/b", "/a/b"},
	}
	for _, c := range cases {
		if got := fill(c.pattern, "v"); got != c.want {
			t.Errorf("fill(%q) = %q, want %q", c.pattern, got, c.want)
		}
	}
}

func TestVisibilityGreedyNameOverrideScope(t *testing.T) {
	overridden := map[string]bool{}
	for _, l := range legacyRows {
		if l.consumer == ConsumerVisibility {
			overridden[l.method+" "+l.pattern] = true
		}
	}
	var greedy, wrongKind, wrongMethod int
	for i, e := range table {
		if e.Flavor != FlavorLibpod || e.Name != NameSegment || overridden[e.Method+" "+e.Pattern] {
			continue
		}
		got := Legacy(ConsumerVisibility, ID(i))
		readable := e.Method == "GET" || e.Method == "HEAD"
		kind := e.Kind == KindContainer || e.Kind == KindImage
		switch {
		case readable && kind:
			greedy++
			if got != OverrideGreedyName {
				t.Errorf("%s %s: visibility override = %v, want OverrideGreedyName", e.Method, e.Pattern, got)
			}
		default:
			if !readable && kind {
				wrongMethod++
			}
			if readable && !kind {
				wrongKind++
			}
			if got == OverrideGreedyName {
				t.Errorf("%s %s (kind %v): visibility override = OverrideGreedyName, want none", e.Method, e.Pattern, e.Kind)
			}
		}
	}
	if greedy == 0 || wrongKind == 0 || wrongMethod == 0 {
		t.Fatalf("table no longer exercises every case: greedy=%d wrongKind=%d wrongMethod=%d", greedy, wrongKind, wrongMethod)
	}
}

func TestHooksListsEveryHookOnceWithExactCapacity(t *testing.T) {
	got := Hooks()
	if len(got) != int(hookEnd)-1 {
		t.Fatalf("len(Hooks()) = %d, want %d", len(got), int(hookEnd)-1)
	}
	// The slice is sized for exactly the Hooks it holds.
	if cap(got) != len(got) {
		t.Errorf("cap(Hooks()) = %d, want %d", cap(got), len(got))
	}
	if got[0] != HookNone+1 {
		t.Errorf("first Hook = %d, want %d", got[0], HookNone+1)
	}
	if last := got[len(got)-1]; last != hookEnd-1 {
		t.Errorf("last Hook = %d, want %d", last, hookEnd-1)
	}
	for i, h := range got {
		if h != HookNone+1+Hook(i) {
			t.Errorf("Hooks()[%d] = %d, want %d", i, h, HookNone+1+Hook(i))
		}
	}
}

func TestParsePatternParameterExpressions(t *testing.T) {
	for _, expr := range []string{".*", ".+"} {
		p, err := parsePattern("/x/{a:" + expr + "}/json")
		if err != nil {
			t.Errorf("expr %q: unexpected error %v", expr, err)
			continue
		}
		if !p.greedy || p.nGreedy != 1 || p.params != 1 {
			t.Errorf("expr %q: greedy=%v nGreedy=%d params=%d, want true 1 1", expr, p.greedy, p.nGreedy, p.params)
		}
	}
	for _, expr := range []string{".", "*", ".?", "[a-z]+", ".*x", "+."} {
		if _, err := parsePattern("/x/{a:" + expr + "}/json"); err == nil {
			t.Errorf("expr %q: accepted an unsupported parameter expression", expr)
		}
	}
	p, err := parsePattern("/x/{a}/json")
	if err != nil || p.greedy || p.nGreedy != 0 {
		t.Errorf("plain parameter: greedy=%v nGreedy=%d err=%v, want false 0 nil", p.greedy, p.nGreedy, err)
	}
}
