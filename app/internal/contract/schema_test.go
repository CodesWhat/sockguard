package contract_test

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// configSchema describes input, not output, so only its top-level keys are
// listed.
const configSchema = "sockguard.schema.json"

// unreadKeywords can declare fields the walk below doesn't visit.
var unreadKeywords = []string{"dependentSchemas", "else", "if", "patternProperties", "prefixItems", "then", "unevaluatedProperties"}

type schemaWalk struct {
	t    *testing.T
	file string
	defs map[string]any
	// fields maps each property path to whether it's required wherever the
	// schema declares it.
	fields map[string]bool
	// types maps each property path to the JSON types it can have.
	types map[string]map[string]bool
	// values maps each property path to the JSON values an enum or const
	// limits it to.
	values map[string]map[string]bool
}

func newSchemaWalk(t *testing.T, file string, defs map[string]any) *schemaWalk {
	return &schemaWalk{
		t: t, file: file, defs: defs,
		fields: map[string]bool{},
		types:  map[string]map[string]bool{},
		values: map[string]map[string]bool{},
	}
}

// typeNames returns the JSON types node allows, sorted and joined with "|", or
// "any". A null sits beside the type of a value that can be null.
func (s *schemaWalk) typeNames(path string) string {
	names := slices.Sorted(maps.Keys(s.types[path]))
	if len(names) == 0 {
		return "any"
	}
	return strings.Join(names, "|")
}

func (s *schemaWalk) addTypes(path string, node any) {
	s.t.Helper()
	if s.types[path] == nil {
		s.types[path] = map[string]bool{}
		s.values[path] = map[string]bool{}
	}
	addValue := func(value any) {
		text, err := json.Marshal(value)
		if err != nil {
			s.t.Fatal(err)
		}
		s.values[path][string(text)] = true
	}
	for _, schema := range s.expand(node) {
		switch declared := schema["type"].(type) {
		case string:
			s.types[path][declared] = true
		case []any:
			for _, name := range declared {
				s.types[path][name.(string)] = true
			}
		}
		if value, ok := schema["const"]; ok {
			addValue(value)
		}
		values, _ := schema["enum"].([]any)
		for _, value := range values {
			addValue(value)
		}
	}
}

func (s *schemaWalk) def(ref string) any {
	s.t.Helper()
	def, ok := s.defs[strings.TrimPrefix(ref, "#/$defs/")]
	if !ok {
		s.t.Fatalf("%s: the scan can't follow $ref %q", s.file, ref)
	}
	return def
}

// expand returns node and every schema that applies to the same value.
func (s *schemaWalk) expand(node any) []map[string]any {
	s.t.Helper()
	schema, ok := node.(map[string]any)
	if !ok {
		return nil
	}
	for _, keyword := range unreadKeywords {
		if _, ok := schema[keyword]; ok {
			s.t.Fatalf("%s: teach the scan %q", s.file, keyword)
		}
	}
	out := []map[string]any{schema}
	if ref, ok := schema["$ref"].(string); ok {
		out = append(out, s.expand(s.def(ref))...)
	}
	for _, key := range []string{"allOf", "anyOf", "oneOf"} {
		branches, _ := schema[key].([]any)
		for _, branch := range branches {
			out = append(out, s.expand(branch)...)
		}
	}
	return out
}

// required returns the properties that every value matching node has.
func (s *schemaWalk) required(node any) map[string]bool {
	s.t.Helper()
	schema, _ := node.(map[string]any)
	out := map[string]bool{}
	names, _ := schema["required"].([]any)
	for _, name := range names {
		out[name.(string)] = true
	}
	if ref, ok := schema["$ref"].(string); ok {
		maps.Copy(out, s.required(s.def(ref)))
	}
	all, _ := schema["allOf"].([]any)
	for _, branch := range all {
		maps.Copy(out, s.required(branch))
	}
	// A choice of branches only guarantees what all of them require.
	for _, key := range []string{"anyOf", "oneOf"} {
		branches, _ := schema[key].([]any)
		if len(branches) == 0 {
			continue
		}
		common := s.required(branches[0])
		for _, branch := range branches[1:] {
			other := s.required(branch)
			maps.DeleteFunc(common, func(name string, _ bool) bool { return !other[name] })
		}
		maps.Copy(out, common)
	}
	return out
}

// walk records the property paths under node. Array items are written "[]" and
// the values of a map "*".
func (s *schemaWalk) walk(node any, prefix string, depth int) {
	s.t.Helper()
	if depth > 32 {
		s.t.Fatalf("%s: the schema nests without end at %s", s.file, prefix)
	}
	required := s.required(node)
	for _, schema := range s.expand(node) {
		properties, _ := schema["properties"].(map[string]any)
		for name, child := range properties {
			path := prefix + name
			before, seen := s.fields[path]
			s.fields[path] = required[name] && (before || !seen)
			s.addTypes(path, child)
			s.walk(child, path+".", depth+1)
		}
		if items, ok := schema["items"]; ok {
			path := strings.TrimSuffix(prefix, ".") + "[]"
			s.addTypes(path, items)
			s.walk(items, path+".", depth+1)
		}
		if values, ok := schema["additionalProperties"].(map[string]any); ok {
			s.addTypes(prefix+"*", values)
			s.walk(values, prefix+"*.", depth+1)
		}
	}
}

// Every published schema lists its property paths. A file that holds several
// responses, and so has no properties of its own, lists them per $defs entry as
// file#name.
func TestSchemaFields(t *testing.T) {
	dir := filepath.Join(repo, "website", "public", "schema")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var lines, values []string
	add := func(s *schemaWalk, label, path string) {
		presence := " element"
		if required, isProperty := s.fields[path]; required {
			presence = " required"
		} else if isProperty {
			presence = " optional"
		}
		lines = append(lines, "schema_field "+label+" "+path+" "+s.typeNames(path)+presence)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatalf("%s: %v", entry.Name(), err)
		}
		defs, _ := doc["$defs"].(map[string]any)

		if entry.Name() == configSchema {
			s := newSchemaWalk(t, entry.Name(), defs)
			keys, _ := doc["properties"].(map[string]any)
			if len(keys) == 0 {
				t.Fatalf("%s: the scan finds no fields", entry.Name())
			}
			required := s.required(doc)
			for name, child := range keys {
				s.addTypes(name, child)
				s.fields[name] = required[name]
				add(s, entry.Name(), name)
			}
			continue
		}

		roots := map[string]any{entry.Name(): doc}
		if _, ok := doc["properties"]; !ok && len(defs) > 0 {
			roots = map[string]any{}
			for name, def := range defs {
				roots[entry.Name()+"#"+name] = def
			}
		}
		for label, root := range roots {
			s := newSchemaWalk(t, label, defs)
			s.walk(root, "", 0)
			if len(s.fields) == 0 {
				t.Fatalf("%s: the scan finds no fields", label)
			}
			for path := range s.types {
				add(s, label, path)
				for value := range s.values[path] {
					values = append(values, "schema_value "+label+" "+path+" "+value)
				}
			}
		}
	}
	if len(lines) == 0 {
		t.Fatal("no schema fields found")
	}
	check(t, lines, "schema_field")
	check(t, values, "schema_value")
}
