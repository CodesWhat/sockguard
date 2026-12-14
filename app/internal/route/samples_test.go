package route

import (
	"strings"
	"testing"
)

func TestSamples(t *testing.T) {
	samples := Samples()
	perRow := make(map[ID]int)
	seen := make(map[[2]string]bool)
	for _, s := range samples {
		perRow[s.ID]++
		key := [2]string{s.Method, s.Path}
		if seen[key] && !strings.Contains(table[s.ID].Pattern, "{") {
			t.Errorf("duplicate sample %s %s", s.Method, s.Path)
		}
		seen[key] = true
		e := table[s.ID]
		if s.Method != e.Method {
			t.Errorf("sample %s: method %q, row has %q", s.Path, s.Method, e.Method)
		}
		if !strings.HasPrefix(s.Path, s.Prefix+"/") && s.Prefix != "" {
			t.Errorf("sample %s does not start with prefix %q", s.Path, s.Prefix)
		}
		if s.TrailingSlash != strings.HasSuffix(s.Path, "/") && !strings.HasSuffix(e.Pattern, "/") {
			t.Errorf("sample %s: TrailingSlash = %v", s.Path, s.TrailingSlash)
		}
		if strings.Contains(e.Pattern, "{") {
			if s.Identifier == "" || !strings.Contains(s.Path, s.Identifier) {
				t.Errorf("sample %s lacks identifier %q", s.Path, s.Identifier)
			}
		} else if s.Identifier != "" {
			t.Errorf("sample %s: identifier %q on a row with no parameter", s.Path, s.Identifier)
		}
		if strings.ContainsAny(s.Path, "{}") {
			t.Errorf("sample %s still has a template parameter", s.Path)
		}
	}
	perVariant := len(SamplePrefixes) * 2
	for i, e := range table {
		want := perVariant
		if strings.Contains(e.Pattern, "{") {
			want *= len(SampleIdentifiers)
		}
		if perRow[ID(i)] != want {
			t.Errorf("%s %s: %d samples, want %d", e.Method, e.Pattern, perRow[ID(i)], want)
		}
	}
}

func TestSamplesFillSecondParameter(t *testing.T) {
	for _, s := range Samples() {
		e := table[s.ID]
		if e.Pattern != "/libpod/manifests/{name:.*}/registry/{destination:.*}" || s.Prefix != "" || s.TrailingSlash || s.Identifier != "a/b" {
			continue
		}
		if s.Path != "/libpod/manifests/a/b/registry/dest" {
			t.Errorf("path = %q", s.Path)
		}
		return
	}
	t.Fatal("registry push sample not found")
}
