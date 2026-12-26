package config

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The JSON Schema for the YAML config file is generated from the Config
// struct tree (mapstructure tags, Go field doc comments, and the closed value
// sets in enums.go) and committed under website/public/schema/, which the
// marketing site serves at https://getsockguard.com/schema/sockguard.schema.json.
// TestConfigJSONSchemaIsCurrent fails when the committed file drifts.
//
// Regenerate with:
//
//	cd app && go test ./internal/config/ -run TestConfigJSONSchemaIsCurrent -update-schema

var updateSchema = flag.Bool("update-schema", false, "rewrite website/public/schema/sockguard.schema.json from the Config struct tree")

const (
	schemaID         = "https://getsockguard.com/schema/sockguard.schema.json"
	schemaRelPath    = "website/public/schema/sockguard.schema.json"
	schemaRegenHint  = "cd app && go test ./internal/config/ -run TestConfigJSONSchemaIsCurrent -update-schema"
	goDurationRegexp = `^(|off|[-+]?0|[-+]?(([0-9]+(\.[0-9]*)?|\.[0-9]+)(ns|us|µs|μs|ms|s|m|h))+)$`
)

// enumFields lists the config fields whose validation accepts a closed set of
// strings. The sets themselves live in enums.go or beside the validation they
// belong to, never here. An empty string is listed where validation accepts it.
var enumFields = map[string][]string{
	"RuleConfig.Action":                                    ruleActions,
	"LogConfig.Level":                                      logLevels,
	"LogConfig.Format":                                     logFormats,
	"ResponseConfig.DenyVerbosity":                         denyVerbosities,
	"ClientProfileResponseConfig.DenyVerbosity":            append([]string{""}, denyVerbosities...),
	"ImageTrustConfig.Mode":                                append([]string{""}, imageTrustModes...),
	"ListenConfig.HeaderCredentials":                       {"", HeaderCredentialsOptional, HeaderCredentialsRequired},
	"ContainerCreateRequestBodyConfig.UnknownFields":       {"", UnknownFieldsAllow, UnknownFieldsWarn, UnknownFieldsDeny},
	"LibpodContainerCreateRequestBodyConfig.UnknownFields": {"", UnknownFieldsAllow, UnknownFieldsWarn, UnknownFieldsDeny},
}

// durationFields lists the string fields that validation parses with
// time.ParseDuration. They are plain strings in Config, so the schema cannot
// learn this from the type. The pattern also admits "", "off" and a bare 0
// (YAML reads it as an integer) because several of these fields accept them.
var durationFields = map[string]bool{
	"ServerConfig.ShutdownGrace":             true,
	"UpstreamConfig.RequestTimeout":          true,
	"UpstreamConfig.ResponseHeaderTimeout":   true,
	"UpstreamConfig.HijackInactivityTimeout": true,
	"HealthWatchdogConfig.Interval":          true,
	"HealthWatchdogConfig.ExitAfter":         true,
	"HealthReadinessConfig.Interval":         true,
	"HealthReadinessConfig.Timeout":          true,
	"ReloadConfig.Debounce":                  true,
	"ReloadConfig.PollInterval":              true,
	"PolicyBundleConfig.VerifyTimeout":       true,
	"ImageTrustConfig.VerifyTimeout":         true,
	"ApprovalsConfig.Wait":                   true,
	"ApprovalsConfig.AskTTL":                 true,
	"ApprovalsConfig.GrantTTL":               true,
}

type schemaBuilder struct {
	t    *testing.T
	defs map[string]any
	docs map[string]string
	busy map[string]bool
	seen map[string]bool
}

func TestConfigJSONSchemaIsCurrent(t *testing.T) {
	got := generateConfigSchema(t)
	path := filepath.Join("..", "..", "..", filepath.FromSlash(schemaRelPath))

	if *updateSchema {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}

	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v\nregenerate it with: %s", schemaRelPath, err, schemaRegenHint)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is out of date with the Config struct tree.\nregenerate it with: %s", schemaRelPath, schemaRegenHint)
	}
}

func generateConfigSchema(t *testing.T) []byte {
	t.Helper()
	b := &schemaBuilder{t: t, defs: map[string]any{}, docs: sourceDocs(t), busy: map[string]bool{}, seen: map[string]bool{}}
	root := b.structSchema(reflect.TypeFor[Config]())
	root["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	root["$id"] = schemaID
	root["title"] = "Sockguard configuration"
	root["description"] = "Configuration file for sockguard, a Docker socket proxy. Generated from the Config struct in app/internal/config; do not edit by hand."
	root["$defs"] = b.defs
	for key := range enumFields {
		if !b.seen[key] {
			t.Fatalf("enumFields names %s, which is not a config field", key)
		}
	}
	for key := range durationFields {
		if !b.seen[key] {
			t.Fatalf("durationFields names %s, which is not a config field", key)
		}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(root); err != nil {
		t.Fatal(err)
	}
	return nullableTypePair.ReplaceAll(buf.Bytes(), []byte(`"type": ["$1", "null"]`))
}

// nullableTypePair folds the two-element type arrays the encoder spreads over
// four lines back onto one, which keeps the committed file readable and small.
var nullableTypePair = regexp.MustCompile(`"type": \[\s+"(\w+)",\s+"null"\s+\]`)

// structSchema returns the object schema for a struct type, inline.
func (b *schemaBuilder) structSchema(t reflect.Type) map[string]any {
	props := map[string]any{}
	b.collectFields(t, props)
	return map[string]any{
		"type":                 "object",
		"properties":           props,
		"additionalProperties": false,
	}
}

func (b *schemaBuilder) collectFields(t reflect.Type, props map[string]any) {
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		tag, ok := f.Tag.Lookup("mapstructure")
		if !ok {
			b.t.Fatalf("%s.%s has no mapstructure tag; the schema generator needs one", t.Name(), f.Name)
		}
		name, opts, _ := strings.Cut(tag, ",")
		if name == "-" {
			continue
		}
		if slices.Contains(strings.Split(opts, ","), "squash") {
			b.collectFields(f.Type, props)
			continue
		}
		if name == "" {
			b.t.Fatalf("%s.%s has an empty mapstructure name", t.Name(), f.Name)
		}
		key := t.Name() + "." + f.Name
		b.seen[key] = true
		prop := b.typeSchema(f.Type)
		if slices.Contains(resourceCeilingKeys(t), name) {
			prop["minimum"] = 0
		}
		if durationFields[key] {
			prop = map[string]any{"type": []string{"string", "integer", "null"}, "pattern": goDurationRegexp}
		}
		if values, ok := enumFields[key]; ok {
			enum := make([]any, 0, len(values)+1)
			for _, v := range values {
				enum = append(enum, v)
			}
			prop["enum"] = append(enum, nil)
		}
		if doc := b.docs[key]; doc != "" {
			prop["description"] = doc
		}
		props[name] = prop
	}
}

// typeSchema maps a Go type to a schema. Every value is nullable because the
// loader treats an empty YAML value (key: with nothing after it) as the zero
// value rather than an error.
func (b *schemaBuilder) typeSchema(t reflect.Type) map[string]any {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Bool:
		return map[string]any{"type": []string{"boolean", "null"}}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": []string{"integer", "null"}}
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": []string{"number", "null"}}
	case reflect.String:
		return map[string]any{"type": []string{"string", "null"}}
	case reflect.Interface:
		return map[string]any{}
	case reflect.Slice, reflect.Array:
		return map[string]any{"type": []string{"array", "null"}, "items": b.typeSchema(t.Elem())}
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			b.t.Fatalf("map %s has a non-string key", t)
		}
		if t.Elem().Kind() == reflect.Interface {
			return map[string]any{"type": []string{"object", "null"}}
		}
		return map[string]any{"type": []string{"object", "null"}, "additionalProperties": b.typeSchema(t.Elem())}
	case reflect.Struct:
		name := t.Name()
		if _, done := b.defs[name]; !done && !b.busy[name] {
			b.busy[name] = true
			def := b.structSchema(t)
			def["type"] = []string{"object", "null"}
			if doc := b.docs[name]; doc != "" {
				def["description"] = doc
			}
			b.defs[name] = def
			delete(b.busy, name)
		}
		return map[string]any{"$ref": "#/$defs/" + name}
	}
	b.t.Fatalf("unsupported config type %s (kind %s)", t, t.Kind())
	return nil
}

// sourceDocs reads the package's non-test sources and returns doc comments
// keyed by "Type" and "Type.Field", with whitespace collapsed to single spaces.
func sourceDocs(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	docs := map[string]string{}
	fset := token.NewFileSet()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, file, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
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
	return docs
}

func collapseDoc(g *ast.CommentGroup) string {
	if g == nil {
		return ""
	}
	return strings.Join(strings.Fields(g.Text()), " ")
}

// TestPresetsAndExamplesMatchConfigSchema walks every bundled preset and every
// example sockguard config through the generated schema. The main value is
// catching a key the loader would only warn about.
func TestPresetsAndExamplesMatchConfigSchema(t *testing.T) {
	var schema map[string]any
	if err := json.Unmarshal(generateConfigSchema(t), &schema); err != nil {
		t.Fatal(err)
	}

	root := filepath.Join("..", "..", "..")
	var paths []string
	presets, err := filepath.Glob(filepath.Join(root, "app", "configs", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	paths = append(paths, presets...)
	err = filepath.WalkDir(filepath.Join(root, "examples"), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasPrefix(d.Name(), "sockguard") && strings.HasSuffix(d.Name(), ".yaml") {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(presets) == 0 || len(paths) == len(presets) {
		t.Fatalf("found %d presets and %d total configs; expected presets and examples", len(presets), len(paths))
	}

	for _, path := range paths {
		rel, _ := filepath.Rel(root, path)
		t.Run(filepath.ToSlash(rel), func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := decodeConfigYAML(data)
			if err != nil {
				t.Fatal(err)
			}
			v := schemaValidator{root: schema}
			v.validate("", schema, doc)
			for _, problem := range v.problems {
				t.Error(problem)
			}
		})
	}
}

func TestConfigSchemaValidatorFlagsTypos(t *testing.T) {
	var schema map[string]any
	if err := json.Unmarshal(generateConfigSchema(t), &schema); err != nil {
		t.Fatal(err)
	}
	doc, err := decodeConfigYAML([]byte("log:\n  lvl: info\n  format: xml\nrules:\n  - match: {method: GET, path: /_ping}\n    action: permit\nserver:\n  shutdown_grace: soon\nbogus: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	v := schemaValidator{root: schema}
	v.validate("", schema, doc)
	joined := strings.Join(v.problems, "\n")
	for _, want := range []string{"log.lvl", "log.format", "rules[0].action", "server.shutdown_grace", "bogus"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected a problem mentioning %q, got:\n%s", want, joined)
		}
	}
}

// schemaValidator checks a decoded YAML document against the subset of JSON
// Schema the generator emits: type, properties, additionalProperties, items,
// enum, pattern-free $ref. No third-party validator is a dependency here.
type schemaValidator struct {
	root     map[string]any
	problems []string
}

func (v *schemaValidator) validate(path string, schema map[string]any, value any) {
	if ref, ok := schema["$ref"].(string); ok {
		defs := v.root["$defs"].(map[string]any)
		schema = defs[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any)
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
	switch val := value.(type) {
	case map[string]any:
		props, _ := schema["properties"].(map[string]any)
		for _, key := range sortedKeys(val) {
			child := joinPath(path, key)
			if sub, ok := props[strings.ToLower(key)].(map[string]any); ok {
				v.validate(child, sub, val[key])
				continue
			}
			switch extra := schema["additionalProperties"].(type) {
			case map[string]any:
				v.validate(child, extra, val[key])
			case bool:
				if !extra {
					v.addf(child, "unknown key")
				}
			}
		}
	case []any:
		if items, ok := schema["items"].(map[string]any); ok {
			for i, item := range val {
				v.validate(fmt.Sprintf("%s[%d]", path, i), items, item)
			}
		}
	}
}

func (v *schemaValidator) addf(path, format string, args ...any) {
	if path == "" {
		path = "(root)"
	}
	v.problems = append(v.problems, path+": "+fmt.Sprintf(format, args...))
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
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
	for _, want := range types {
		switch want {
		case "null":
			if value == nil {
				return true
			}
		case "boolean":
			if _, ok := value.(bool); ok {
				return true
			}
		case "string":
			if _, ok := value.(string); ok {
				return true
			}
		case "integer":
			switch value.(type) {
			case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
				return true
			}
		case "number":
			switch value.(type) {
			case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
				return true
			}
		case "array":
			if _, ok := value.([]any); ok {
				return true
			}
		case "object":
			if _, ok := value.(map[string]any); ok {
				return true
			}
		}
	}
	return false
}
