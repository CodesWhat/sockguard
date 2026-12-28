package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/schematest"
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

	if err := schematest.Sync(path, got); err != nil {
		t.Fatalf("%v\nregenerate it with: %s", err, schemaRegenHint)
	}
}

func generateConfigSchema(t *testing.T) []byte {
	t.Helper()
	b := &schemaBuilder{t: t, defs: map[string]any{}, docs: configDocs(t), busy: map[string]bool{}, seen: map[string]bool{}}
	root := b.structSchema(reflect.TypeFor[Config]())
	root["$schema"] = schematest.Draft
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

	encoded, err := schematest.Encode(root)
	if err != nil {
		t.Fatal(err)
	}
	return nullableTypePair.ReplaceAll(encoded, []byte(`"type": ["$1", "null"]`))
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

func configDocs(t *testing.T) map[string]string {
	t.Helper()
	docs, err := schematest.SourceDocs(".")
	if err != nil {
		t.Fatal(err)
	}
	return docs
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
			v := schematest.Validator{Root: schema, FoldKeys: true}
			v.Validate("", schema, doc)
			for _, problem := range v.Problems {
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
	v := schematest.Validator{Root: schema, FoldKeys: true}
	v.Validate("", schema, doc)
	joined := strings.Join(v.Problems, "\n")
	for _, want := range []string{"log.lvl", "log.format", "rules[0].action", "server.shutdown_grace", "bogus"} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected a problem mentioning %q, got:\n%s", want, joined)
		}
	}
}
