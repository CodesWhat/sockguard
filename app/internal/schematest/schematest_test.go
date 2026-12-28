package schematest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func decode(t *testing.T, doc string) any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(doc))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestValidatorKeywords(t *testing.T) {
	schema := decode(t, `{
		"type": "object",
		"properties": {"kind": {"const": "a"}, "n": {"type": "integer"}, "why": {"type": "string"}},
		"required": ["kind"],
		"anyOf": [{"required": ["n"]}, {"properties": {"why": {"enum": ["x"]}}}]
	}`).(map[string]any)

	for _, tc := range []struct {
		name, doc string
		strict    bool
		want      string
	}{
		{name: "valid", doc: `{"kind":"a","n":1}`, strict: true},
		{name: "first branch frees the second", doc: `{"kind":"a","n":1,"why":"free"}`, strict: true},
		{name: "missing required", doc: `{}`, want: "kind: required key is missing"},
		{name: "const", doc: `{"kind":"b"}`, want: "kind: value b is not a"},
		{name: "fraction is no integer", doc: `{"kind":"a","n":1.5}`, want: "n: got json.Number"},
		{name: "no branch", doc: `{"kind":"a","why":"y"}`, want: "matches no anyOf branch"},
		{name: "unknown key open", doc: `{"kind":"a","extra":1}`},
		{name: "unknown key strict", doc: `{"kind":"a","extra":1}`, strict: true, want: "extra: unknown key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := Validator{Root: schema, Strict: tc.strict}
			v.Validate("", schema, decode(t, tc.doc))
			got := strings.Join(v.Problems, "\n")
			if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
				t.Errorf("problems = %q, want %q", got, tc.want)
			}
		})
	}
}

type sample struct {
	// Name doc.
	Name  string   `json:"name"`
	Count int      `json:"count,omitempty"`
	Tags  []string `json:"tags"`
	Skip  string   `json:"-"`
}

type mapped struct {
	Keys   map[string][]string `json:"keys,omitempty"`
	Listed []string            `json:"listed,omitzero"`
}

func TestObjectMapsAndOmitzero(t *testing.T) {
	got, err := Object(reflect.TypeFor[mapped](), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := decode(t, `{"type":"object","required":[],"properties":{
		"keys":{"type":"object","additionalProperties":{"type":"array","items":{"type":"string"}}},
		"listed":{"type":"array","items":{"type":"string"}}}}`)
	if !reflect.DeepEqual(any(got), want) {
		t.Errorf("Object = %#v, want %#v", got, want)
	}
}

func TestDef(t *testing.T) {
	root := decode(t, `{"$defs":{"n":{"type":"object","properties":{"v":{"type":"integer"}}}}}`).(map[string]any)
	schema, err := Def(root, "n")
	if err != nil {
		t.Fatal(err)
	}
	if got := Check(schema, []byte(`{"v":1}`)); len(got) != 0 {
		t.Errorf("valid body: %v", got)
	}
	if len(Check(schema, []byte(`{"other":1}`))) == 0 {
		t.Error("an unknown key was accepted")
	}
	if _, err := Def(root, "missing"); err == nil {
		t.Error("a missing entry was accepted")
	}
}

func TestObject(t *testing.T) {
	got, err := Object(reflect.TypeFor[sample](), map[string]string{"sample.Name": "Name doc."},
		map[string][]string{"sample.Name": {"a"}})
	if err != nil {
		t.Fatal(err)
	}
	want := decode(t, `{"type":"object","required":["name","tags"],"properties":{
		"name":{"type":"string","enum":["a"],"description":"Name doc."},
		"count":{"type":"integer"},
		"tags":{"type":"array","items":{"type":"string"}}}}`)
	if !reflect.DeepEqual(any(got), want) {
		t.Errorf("Object = %#v, want %#v", got, want)
	}
	if _, err := Object(reflect.TypeFor[struct {
		M map[int]string `json:"m"`
	}](), nil, nil); err == nil {
		t.Error("a map with non-string keys was accepted")
	}
}

func TestConstantsReadsThisPackage(t *testing.T) {
	got, err := Constants(".", func(name, _ string) bool { return name == "Draft" })
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{Draft}) {
		t.Errorf("Constants = %v", got)
	}
}

func TestLoadAndCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	if err := os.WriteFile(path, []byte(`{"type":"object","properties":{"n":{"type":"integer"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	schema, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := Check(schema, []byte(`{"n":2}`)); len(got) != 0 {
		t.Errorf("valid body: %v", got)
	}
	for _, body := range []string{`{"n":"2"}`, `{"m":2}`, `not json`, `{"n":2}garbage`, `{"n":2}{"n":2}`} {
		if len(Check(schema, []byte(body))) == 0 {
			t.Errorf("%s was accepted", body)
		}
	}
}
