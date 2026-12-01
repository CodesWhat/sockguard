package responsefilter

import (
	"encoding/json"
	"reflect"
	"testing"
)

func jsonEqual(t *testing.T, got, want string) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal([]byte(got), &g); err != nil {
		t.Fatalf("decode got %q: %v", got, err)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("decode want %q: %v", want, err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestScopeImageSummary(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, in, want string }{
		{"count and manifests", `{"Id":"a","Containers":4,"Manifests":[{"ImageData":{"Containers":["x","y"],"Size":{"Total":1}}},{"Kind":"attestation"}]}`,
			`{"Id":"a","Containers":-1,"Manifests":[{"ImageData":{"Containers":[],"Size":{"Total":1}}},{"Kind":"attestation"}]}`},
		{"already unavailable stays", `{"Id":"a","Containers":-1}`, `{"Id":"a","Containers":-1}`},
		{"null fields untouched", `{"Id":"a","Containers":null,"Manifests":null}`, `{"Id":"a","Containers":null,"Manifests":null}`},
		{"no fields untouched", `{"Id":"a"}`, `{"Id":"a"}`},
		{"empty body passes", ``, ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ScopeImageSummary(json.RawMessage(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			if tc.in == "" {
				if len(got) != 0 {
					t.Fatalf("got %q", got)
				}
				return
			}
			jsonEqual(t, string(got), tc.want)
		})
	}
	for name, in := range map[string]string{
		"not an object":       `[1]`,
		"manifests not array": `{"Manifests":{}}`,
		"image data not map":  `{"Manifests":[{"ImageData":[]}]}`,
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			t.Parallel()
			if _, err := ScopeImageSummary(json.RawMessage(in)); err == nil {
				t.Fatal("want error")
			}
		})
	}
}

func TestScopeImageInspectKeepsNoCountField(t *testing.T) {
	t.Parallel()
	got, err := ScopeImageInspect([]byte(`{"Id":"a","Containers":4,"Manifests":[{"ImageData":{"Containers":["x"]}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	// The inspect shape has no top-level Containers count, so one is never rewritten.
	jsonEqual(t, string(got), `{"Id":"a","Containers":4,"Manifests":[{"ImageData":{"Containers":[]}}]}`)
}

func TestScopeVolumeSummary(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, in, want string }{
		{"refcount replaced", `{"Name":"v","UsageData":{"Size":10,"RefCount":5}}`, `{"Name":"v","UsageData":{"Size":10,"RefCount":-1}}`},
		{"null usage", `{"Name":"v","UsageData":null}`, `{"Name":"v","UsageData":null}`},
		{"no usage", `{"Name":"v"}`, `{"Name":"v"}`},
		{"no refcount", `{"Name":"v","UsageData":{"Size":1}}`, `{"Name":"v","UsageData":{"Size":1}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ScopeVolumeSummary(json.RawMessage(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			jsonEqual(t, string(got), tc.want)
		})
	}
	if _, err := ScopeVolumeSummary(json.RawMessage(`{"UsageData":[]}`)); err == nil {
		t.Error("malformed UsageData must error")
	}
}

func TestImagePathMatchers(t *testing.T) {
	t.Parallel()
	for path, want := range map[string][2]bool{
		"/images/json":                 {true, false},
		"/libpod/images/json":          {true, false},
		"/images/team/app:1/json":      {false, true},
		"/libpod/images/app/json":      {false, true},
		"/images/search":               {false, false},
		"/images//json":                {false, false},
		"/images/app/history":          {false, false},
		"/containers/json":             {false, false},
		"/libpod/images/app/tree":      {false, false},
		"/libpod/images/json?foo=json": {false, false},
	} {
		if got := IsImageListPath(path); got != want[0] {
			t.Errorf("IsImageListPath(%q) = %v", path, got)
		}
		if got := IsImageInspectPath(path); got != want[1] {
			t.Errorf("IsImageInspectPath(%q) = %v", path, got)
		}
	}
}

func TestImageMetadataProjectionDispatch(t *testing.T) {
	t.Parallel()
	if _, _, ok := ImageMetadataProjection("/containers/json"); ok {
		t.Error("unrelated path must not project")
	}
	project, what, ok := ImageMetadataProjection("/images/json")
	if !ok || what == "" {
		t.Fatalf("list not matched: %q %v", what, ok)
	}
	out, err := project([]byte(`[{"Containers":2}]`))
	if err != nil {
		t.Fatal(err)
	}
	jsonEqual(t, string(out), `[{"Containers":-1}]`)
	if _, err := project([]byte(`{}`)); err == nil {
		t.Error("non-array list must error")
	}
}
