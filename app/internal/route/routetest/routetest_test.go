package routetest

import (
	"fmt"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/route"
)

type recorder struct{ errors []string }

func (r *recorder) Helper()             {}
func (r *recorder) Logf(string, ...any) {}
func (r *recorder) Errorf(f string, args ...any) {
	r.errors = append(r.errors, fmt.Sprintf(f, args...))
}

func TestCompare(t *testing.T) {
	e := route.Entries()[0]
	key := Key(e.Method, e.Pattern, "facet")

	t.Run("match", func(t *testing.T) {
		r := &recorder{}
		Compare(r, Found{key: "x"}, Drift{key: "because"})
		if len(r.errors) != 0 {
			t.Errorf("unexpected failures: %v", r.errors)
		}
	})
	t.Run("new disagreement", func(t *testing.T) {
		r := &recorder{}
		Compare(r, Found{key: "example detail"}, Drift{})
		if len(r.errors) != 1 || !strings.Contains(r.errors[0], key) || !strings.Contains(r.errors[0], "example detail") {
			t.Errorf("failures = %v", r.errors)
		}
	})
	t.Run("stale entry", func(t *testing.T) {
		r := &recorder{}
		Compare(r, Found{}, Drift{key: "because"})
		if len(r.errors) != 1 || !strings.Contains(r.errors[0], "no longer disagree") {
			t.Errorf("failures = %v", r.errors)
		}
	})
	t.Run("missing reason", func(t *testing.T) {
		r := &recorder{}
		Compare(r, Found{key: "x"}, Drift{key: " "})
		if len(r.errors) != 1 || !strings.Contains(r.errors[0], "no reason") {
			t.Errorf("failures = %v", r.errors)
		}
	})
}

func TestFoundAddKeepsTheFirstExample(t *testing.T) {
	samples := route.Samples()
	f := Found{}
	f.Add(samples[0], "facet", "first")
	f.Add(samples[0], "facet", "second")
	if len(f) != 1 {
		t.Fatalf("len = %d, want 1", len(f))
	}
	for _, detail := range f {
		if !strings.HasSuffix(detail, "first") {
			t.Errorf("detail = %q, want the first example", detail)
		}
	}
}

func TestRowsAndMerge(t *testing.T) {
	libpod := Rows("f", "reason", func(e route.Entry) bool { return e.Flavor == route.FlavorLibpod })
	if len(libpod) == 0 {
		t.Fatal("no libpod rows")
	}
	other := Drift{"POST /x | g": "reason"}
	merged := Merge(libpod, other)
	if len(merged) != len(libpod)+1 {
		t.Errorf("merged %d, want %d", len(merged), len(libpod)+1)
	}
	defer func() {
		if recover() == nil {
			t.Error("Merge accepted a key listed twice")
		}
	}()
	Merge(other, other)
}

func TestScopable(t *testing.T) {
	for _, k := range []route.Kind{route.KindContainer, route.KindExec, route.KindImage, route.KindNetwork, route.KindVolume, route.KindPod, route.KindSecret, route.KindConfig, route.KindService, route.KindTask, route.KindNode, route.KindSwarm} {
		if !Scopable(k) {
			t.Errorf("Scopable(%d) = false, want true", k)
		}
	}
	for _, k := range []route.Kind{route.KindNone, route.KindPlugin, route.KindManifest, route.KindArtifact, route.KindQuadlet} {
		if Scopable(k) {
			t.Errorf("Scopable(%d) = true, want false", k)
		}
	}
	if got := Detail("a", "b"); got != "got a, want b" {
		t.Errorf("Detail = %q", got)
	}
}

func TestCollectionShapes(t *testing.T) {
	byKey := map[string]route.Entry{}
	for _, e := range route.Entries() {
		byKey[e.Method+" "+e.Pattern] = e
	}
	for key, want := range map[string][3]bool{
		// collection read, prune, events
		"GET /containers/json":           {true, false, false},
		"GET /networks":                  {true, false, false},
		"GET /libpod/pods/json":          {true, false, false},
		"POST /libpod/volumes/prune":     {false, true, false},
		"POST /build/prune":              {false, false, false},
		"POST /containers/prune":         {false, true, false},
		"GET /events":                    {false, false, true},
		"GET /libpod/events":             {false, false, true},
		"GET /swarm":                     {false, false, false},
		"GET /containers/{name:.*}/json": {false, false, false},
		"GET /plugins":                   {false, false, false},
		"POST /containers/create":        {false, false, false},
	} {
		e, ok := byKey[key]
		if !ok {
			t.Fatalf("no row %q", key)
		}
		if got := [3]bool{CollectionRead(e), Prune(e), Events(e)}; got != want {
			t.Errorf("%s: (collection, prune, events) = %v, want %v", key, got, want)
		}
	}
}
