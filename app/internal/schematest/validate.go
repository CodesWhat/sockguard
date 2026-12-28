package schematest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Validator checks a decoded document against the subset of JSON Schema the
// generators emit: type, properties, additionalProperties, required, items,
// enum, const, anyOf, pattern and local $ref. No third-party validator is a
// dependency here.
type Validator struct {
	Root map[string]any
	// Strict reports a key the schema doesn't declare on an object that lists
	// its properties and says nothing about additionalProperties. Published
	// output schemas stay open for consumers, and a test still has to notice a
	// field the schema doesn't know. It doesn't apply inside anyOf branches,
	// which narrow an object rather than describe it.
	Strict bool
	// FoldKeys lowercases a key before looking up its property, the way the
	// config loader reads YAML.
	FoldKeys bool
	Problems []string
}

// Validate appends to Problems everything about value that schema rejects.
// path names value in those messages; pass "" for the document root.
func (v *Validator) Validate(path string, schema map[string]any, value any) {
	if ref, ok := schema["$ref"].(string); ok {
		defs := v.Root["$defs"].(map[string]any)
		schema = defs[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any)
	}
	if want, ok := schema["const"]; ok && !reflect.DeepEqual(want, value) {
		v.addf(path, "value %v is not %v", value, want)
		return
	}
	if enum, ok := schema["enum"].([]any); ok {
		if !slices.ContainsFunc(enum, func(e any) bool { return reflect.DeepEqual(e, value) }) {
			v.addf(path, "value %v is not one of %v", value, enum)
			return
		}
	}
	if pattern, ok := schema["pattern"].(string); ok {
		if s, isString := value.(string); isString && !regexp.MustCompile(pattern).MatchString(s) {
			v.addf(path, "value %q does not match %s", s, pattern)
		}
	}
	types := schemaTypes(schema["type"])
	if len(types) > 0 && !typeMatches(types, value) {
		v.addf(path, "got %T, want %v", value, types)
		return
	}
	if branches, ok := schema["anyOf"].([]any); ok {
		v.validateAnyOf(path, branches, value)
	}
	switch val := value.(type) {
	case map[string]any:
		v.validateObject(path, schema, val)
	case []any:
		if items, ok := schema["items"].(map[string]any); ok {
			for i, item := range val {
				v.Validate(fmt.Sprintf("%s[%d]", path, i), items, item)
			}
		}
	}
}

func (v *Validator) validateAnyOf(path string, branches []any, value any) {
	var rejected []string
	for _, branch := range branches {
		sub := Validator{Root: v.Root, FoldKeys: v.FoldKeys}
		sub.Validate(path, branch.(map[string]any), value)
		if len(sub.Problems) == 0 {
			return
		}
		rejected = append(rejected, strings.Join(sub.Problems, ", "))
	}
	v.addf(path, "matches no anyOf branch (%s)", strings.Join(rejected, "; "))
}

func (v *Validator) validateObject(path string, schema, value map[string]any) {
	if required, ok := schema["required"].([]any); ok {
		for _, name := range required {
			if _, present := value[name.(string)]; !present {
				v.addf(joinPath(path, name.(string)), "required key is missing")
			}
		}
	}
	props, declared := schema["properties"].(map[string]any)
	for _, key := range slices.Sorted(maps.Keys(value)) {
		child := joinPath(path, key)
		name := key
		if v.FoldKeys {
			name = strings.ToLower(key)
		}
		if sub, ok := props[name].(map[string]any); ok {
			v.Validate(child, sub, value[key])
			continue
		}
		switch extra := schema["additionalProperties"].(type) {
		case map[string]any:
			v.Validate(child, extra, value[key])
		case bool:
			if !extra {
				v.addf(child, "unknown key")
			}
		case nil:
			if v.Strict && declared {
				v.addf(child, "unknown key")
			}
		}
	}
}

func (v *Validator) addf(path, format string, args ...any) {
	if path == "" {
		path = "(root)"
	}
	v.Problems = append(v.Problems, path+": "+fmt.Sprintf(format, args...))
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func schemaTypes(raw any) []string {
	switch t := raw.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			out = append(out, e.(string))
		}
		return out
	}
	return nil
}

func typeMatches(types []string, value any) bool {
	return slices.ContainsFunc(types, func(want string) bool {
		switch val := value.(type) {
		case nil:
			return want == "null"
		case bool:
			return want == "boolean"
		case string:
			return want == "string"
		case []any:
			return want == "array"
		case map[string]any:
			return want == "object"
		case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
			return want == "integer" || want == "number"
		case float32, float64:
			return want == "number"
		case json.Number:
			if want == "integer" {
				_, err := strconv.ParseInt(val.String(), 10, 64)
				return err == nil
			}
			return want == "number"
		}
		return false
	})
}

// Load reads a committed schema file.
func Load(path string) (map[string]any, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- schema path named by the calling test.
	if err != nil {
		return nil, err
	}
	var schema map[string]any
	if err := json.Unmarshal(data, &schema); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	return schema, nil
}

// Def returns a schema for the $defs entry name of root, which keeps its
// $defs so that references inside the entry still resolve.
func Def(root map[string]any, name string) (map[string]any, error) {
	defs, _ := root["$defs"].(map[string]any)
	if _, ok := defs[name].(map[string]any); !ok {
		return nil, fmt.Errorf("no $defs entry %q", name)
	}
	return map[string]any{"$ref": "#/$defs/" + name, "$defs": defs}, nil
}

// Check validates one JSON body against schema in strict mode and returns what
// it rejects.
func Check(schema map[string]any, body []byte) []string {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return []string{"(root): not JSON: " + err.Error()}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return []string{"(root): data after the JSON value"}
	}
	v := Validator{Root: schema, Strict: true}
	v.Validate("", schema, value)
	return v.Problems
}
