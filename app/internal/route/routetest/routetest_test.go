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
