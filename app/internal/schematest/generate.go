package schematest

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
)

// Update is the -update-schema flag: drift tests rewrite the committed schema
// instead of comparing against it.
var Update = flag.Bool("update-schema", false, "rewrite the committed JSON Schemas under website/public/schema")

// Draft is the dialect every published schema declares.
const Draft = "https://json-schema.org/draft/2020-12/schema"

// Encode renders a schema the way the committed files hold it.
func Encode(root map[string]any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Sync compares got with the file at path, or writes it under -update-schema.
func Sync(path string, got []byte) error {
	if *Update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- a committed website directory, created by tests only.
			return err
		}
		return os.WriteFile(path, got, 0o644) // #nosec G306 -- a committed, published file, written by tests only.
	}
	want, err := os.ReadFile(path) // #nosec G304 -- schema path named by the calling test.
	if err != nil {
		return fmt.Errorf("read %s: %w (regenerate it with -update-schema)", path, err)
	}
	if !bytes.Equal(got, want) {
		return errors.New(path + " is out of date with the Go types (regenerate it with -update-schema)")
	}
	return nil
}

// parseSources parses the non-test Go files of the package in dir.
func parseSources(dir string) ([]*ast.File, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	var files []*ast.File
	fset := token.NewFileSet()
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return nil, err
		}
		files = append(files, file)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no Go sources in %q", dir)
	}
	return files, nil
}

// SourceDocs returns the struct doc comments of the package in dir, keyed by
// "Type" and "Type.Field", with whitespace collapsed to single spaces.
func SourceDocs(dir string) (map[string]string, error) {
	files, err := parseSources(dir)
	if err != nil {
		return nil, err
	}
	docs := map[string]string{}
	for _, file := range files {
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.TYPE {
				continue
			}
			for _, spec := range gen.Specs {
				ts := spec.(*ast.TypeSpec)
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					continue
				}
				typeDoc := ts.Doc
				if typeDoc == nil && len(gen.Specs) == 1 {
					typeDoc = gen.Doc
				}
				docs[ts.Name.Name] = collapseDoc(typeDoc)
				for _, field := range st.Fields.List {
					for _, name := range field.Names {
						docs[ts.Name.Name+"."+name.Name] = collapseDoc(field.Doc)
					}
				}
			}
		}
	}
	return docs, nil
}

func collapseDoc(g *ast.CommentGroup) string {
	if g == nil {
		return ""
	}
	return strings.Join(strings.Fields(g.Text()), " ")
}

// Constants returns the sorted values of the string constants in the package in
// dir that match selects by name and declared type ("" when untyped). A test
// compares them with a published enum, so a new constant can't be left out.
func Constants(dir string, match func(name, typeName string) bool) ([]string, error) {
	files, err := parseSources(dir)
	if err != nil {
		return nil, err
	}
	var values []string
	for _, file := range files {
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				vs := spec.(*ast.ValueSpec)
				typeName := ""
				if ident, ok := vs.Type.(*ast.Ident); ok {
					typeName = ident.Name
				}
				for i, name := range vs.Names {
					if !match(name.Name, typeName) {
						continue
					}
					var lit *ast.BasicLit
					if i < len(vs.Values) {
						lit, _ = vs.Values[i].(*ast.BasicLit)
					}
					if lit == nil || lit.Kind != token.STRING {
						return nil, fmt.Errorf("constant %s is not a string literal", name.Name)
					}
					values = append(values, constant.StringVal(constant.MakeFromLiteral(lit.Value, lit.Kind, 0)))
				}
			}
		}
	}
	slices.Sort(values)
	return values, nil
}

// Object returns the schema of a struct as encoding/json writes it. A field
// without omitempty or omitzero is required. Field descriptions come from docs, and enums
// holds the closed value sets, both keyed "Type.Field". Additional properties
// are left open so a consumer keeps working when a field is added.
func Object(t reflect.Type, docs map[string]string, enums map[string][]string) (map[string]any, error) {
	props := map[string]any{}
	required := []any{}
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			return nil, fmt.Errorf("%s.%s has no json name", t.Name(), f.Name)
		}
		key := t.Name() + "." + f.Name
		prop, err := typeSchema(f.Type, docs, enums)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		if values, ok := enums[key]; ok {
			prop["enum"] = Values(values)
		}
		if doc := docs[key]; doc != "" {
			prop["description"] = doc
		}
		props[name] = prop
		tags := strings.Split(opts, ",")
		if !slices.Contains(tags, "omitempty") && !slices.Contains(tags, "omitzero") {
			required = append(required, name)
		}
	}
	return map[string]any{"type": "object", "properties": props, "required": required}, nil
}

// Values converts strings to the form a decoded JSON array takes.
func Values(values []string) []any {
	out := make([]any, len(values))
	for i, v := range values {
		out[i] = v
	}
	return out
}

func typeSchema(t reflect.Type, docs map[string]string, enums map[string][]string) (map[string]any, error) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Bool:
		return map[string]any{"type": "boolean"}, nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}, nil
	case reflect.String:
		return map[string]any{"type": "string"}, nil
	case reflect.Slice:
		items, err := typeSchema(t.Elem(), docs, enums)
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": "array", "items": items}, nil
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			break
		}
		values, err := typeSchema(t.Elem(), docs, enums)
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": "object", "additionalProperties": values}, nil
	case reflect.Struct:
		// time.Time writes itself as an RFC 3339 string.
		if t == reflect.TypeFor[time.Time]() {
			return map[string]any{"type": "string", "format": "date-time"}, nil
		}
		return Object(t, docs, enums)
	}
	return nil, fmt.Errorf("unsupported type %s (kind %s)", t, t.Kind())
}
