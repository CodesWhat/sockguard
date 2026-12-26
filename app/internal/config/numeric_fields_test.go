package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-viper/mapstructure/v2"
)

// numberField is one integer or float setting found by walking Config, so a new
// one is covered without touching these tests.
type numberField struct {
	steps  []numberStep
	kind   reflect.Kind
	parent reflect.Type // the struct that declares it
}

type numberStep struct {
	name string
	list bool
}

func numberFields(t *testing.T) []numberField {
	t.Helper()
	var found []numberField
	var walk func(typ, parent reflect.Type, steps []numberStep)
	walk = func(typ, parent reflect.Type, steps []numberStep) {
		switch typ.Kind() {
		case reflect.Pointer:
			walk(typ.Elem(), parent, steps)
		case reflect.Struct:
			for field := range typ.Fields() {
				if !field.IsExported() {
					continue
				}
				name, squash := mapstructureTag(field)
				next := slices.Clone(steps)
				if !squash {
					next = append(next, numberStep{name: name})
				}
				walk(field.Type, typ, next)
			}
		case reflect.Slice:
			// A list of lists holds no numbers today, and render can't write one.
			if steps[len(steps)-1].list {
				if elem := typ.Elem().Kind(); elem != reflect.String {
					t.Fatalf("teach numberFields about the nested list at %v", steps)
				}
				return
			}
			next := slices.Clone(steps)
			next[len(next)-1].list = true
			walk(typ.Elem(), parent, next)
		case reflect.Map:
			elem := typ.Elem()
			if elem.Kind() == reflect.Slice {
				elem = elem.Elem()
			}
			if elem.Kind() != reflect.String {
				t.Fatalf("teach numberFields about the map at %v", steps)
			}
		case reflect.Bool, reflect.String:
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
			reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
			reflect.Float32, reflect.Float64:
			found = append(found, numberField{steps, typ.Kind(), parent})
		default:
			t.Fatalf("teach numberFields about %s at %v", typ, steps)
		}
	}
	walk(reflect.TypeFor[Config](), nil, nil)
	if len(found) < 75 {
		t.Fatalf("found %d numeric fields, expected at least 75", len(found))
	}
	return found
}

func (f numberField) path(index string) string {
	parts := make([]string, len(f.steps))
	for i, step := range f.steps {
		parts[i] = step.name
		if step.list {
			parts[i] += index
		}
	}
	return strings.Join(parts, ".")
}

func (f numberField) leaf() numberStep { return f.steps[len(f.steps)-1] }

func (f numberField) float() bool { return f.kind == reflect.Float32 || f.kind == reflect.Float64 }

func (f numberField) inList() bool {
	return slices.ContainsFunc(f.steps, func(s numberStep) bool { return s.list })
}

func (f numberField) ceiling() bool {
	return slices.Contains(resourceCeilingKeys(f.parent), f.leaf().name)
}

// render writes a document that sets the field to value and nothing else.
func (f numberField) render(value string) string {
	for i := len(f.steps) - 1; i >= 0; i-- {
		if f.steps[i].list {
			value = "[" + value + "]"
		}
		value = "{" + f.steps[i].name + ": " + value + "}"
	}
	return value + "\n"
}

// omitted writes the same document without the field.
func (f numberField) omitted() string {
	value := "{}"
	for i := len(f.steps) - 2; i >= 0; i-- {
		if f.steps[i].list {
			value = "[" + value + "]"
		}
		value = "{" + f.steps[i].name + ": " + value + "}"
	}
	return value + "\n"
}

// read returns the decoded field, or "unset" when it or a parent is absent.
func (f numberField) read(t *testing.T, cfg *Config) string {
	t.Helper()
	value := reflect.ValueOf(cfg).Elem()
	for _, step := range f.steps {
		for value.Kind() == reflect.Pointer {
			if value.IsNil() {
				return "unset"
			}
			value = value.Elem()
		}
		field, ok := taggedField(value, step.name)
		if !ok {
			t.Fatalf("no field %q in %s", step.name, value.Type())
		}
		value = field
		if step.list {
			if value.Len() == 0 {
				return "unset"
			}
			value = value.Index(0)
		}
	}
	for value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return "unset"
		}
		value = value.Elem()
	}
	return fmt.Sprint(value.Interface())
}

func taggedField(value reflect.Value, name string) (reflect.Value, bool) {
	for i := range value.NumField() {
		tag, squash := mapstructureTag(value.Type().Field(i))
		if squash {
			if found, ok := taggedField(value.Field(i), name); ok {
				return found, true
			}
		} else if tag == name {
			return value.Field(i), true
		}
	}
	return reflect.Value{}, false
}

func TestLoadRefusesMisreadNumbers(t *testing.T) {
	t.Parallel()

	for _, field := range numberFields(t) {
		values := map[string]string{`""`: "blank", `"  "`: "blank", "true": "true", "false": "false"}
		expected := "a number"
		if !field.float() {
			values["0.5"], values["-1.5"] = "0.5", "-1.5"
			expected = "an integer"
		}
		for value, found := range values {
			t.Run(field.path("[]")+"/"+value, func(t *testing.T) {
				t.Parallel()
				requireRefused(t, field.render(value),
					fmt.Sprintf("'%s' is %s, expected %s", field.path("[0]"), found, expected))
			})
		}
	}
}

func TestLoadKeepsNumberForms(t *testing.T) {
	t.Parallel()

	for _, field := range numberFields(t) {
		t.Run(field.path("[]"), func(t *testing.T) {
			t.Parallel()
			name := field.leaf().name
			// approvals and mutations decode without weak typing, and a resource
			// ceiling takes no float at all. All stay that way.
			strict := field.steps[0].name == "approvals" || field.steps[0].name == "mutations"
			for _, form := range []struct {
				value, want string
				refused     bool
			}{
				{"0", "0", false},
				{"1", "1", false},
				{`"1"`, "1", strict},
				{"1.0", "1", strict || field.ceiling()},
			} {
				body := field.render(form.value)
				if form.refused {
					requireRefused(t, body, name)
					continue
				}
				requireLoads(t, body)
				cfg, err := LoadBytes([]byte(body))
				if err != nil {
					continue
				}
				if got := field.read(t, cfg); got != form.want {
					t.Errorf("%s loaded %s as %s, want %s", name, form.value, got, form.want)
				}
			}

			// A null list entry has no unset meaning.
			if field.leaf().list {
				requireRefused(t, field.render("null"), name, "entry 1 is blank")
				return
			}
			null, err := LoadBytes([]byte(field.render("null")))
			if err != nil {
				t.Fatalf("null: %v", err)
			}
			omitted, err := LoadBytes([]byte(field.omitted()))
			if err != nil {
				t.Fatalf("omitted: %v", err)
			}
			if got, want := field.read(t, null), field.read(t, omitted); got != want {
				t.Errorf("%s: null loaded as %s, omitted as %s", name, got, want)
			}
		})
	}
}

func TestLoadNumberEnvironment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	write := func(t *testing.T, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, field := range numberFields(t) {
		// No environment variable reaches into a list.
		if field.inList() {
			continue
		}
		t.Run(field.path(""), func(t *testing.T) {
			name := "SOCKGUARD_" + strings.ToUpper(strings.ReplaceAll(field.path(""), ".", "_"))
			check := func(file, env, want string) {
				t.Helper()
				write(t, field.render(file))
				t.Setenv(name, env)
				cfg, err := Load(path)
				switch {
				case want == "" && err == nil:
					t.Errorf("file %s, %s=%q: loaded %s, want it refused", file, name, env, field.read(t, cfg))
				case want == "":
					// A ceiling's own check names the block, then the field.
					named := "'" + field.path("") + "'"
					if field.ceiling() && env != " " && file != `""` {
						parent := strings.TrimSuffix(field.path(""), "."+field.leaf().name)
						named = "'" + parent + "' " + field.leaf().name + " must be a signed 64-bit integer, got " + env
					}
					if !strings.Contains(err.Error(), named) {
						t.Errorf("file %s, %s=%q: error = %v, want it to name the field", file, name, env, err)
					}
				case err != nil:
					t.Errorf("file %s, %s=%q: %v", file, name, env, err)
				case field.read(t, cfg) != want:
					t.Errorf("file %s, %s=%q: got %s, want %s", file, name, env, field.read(t, cfg), want)
				}
			}
			// An empty variable is unset, so the file decides.
			check("7", "", "7")
			check("7", "3", "3")
			check("7", " ", "")
			check("7", "false", "")
			if field.float() {
				check("7", "0.5", "0.5")
			} else {
				check("7", "0.5", "")
			}
			check(`""`, "", "")
			// approvals is also checked from the file alone.
			if field.steps[0].name != "approvals" {
				check(`""`, "3", "3")
			}
		})
	}
}

func TestEnvNeverReachesInsideClientAssignments(t *testing.T) {
	env := map[string]string{
		"SOCKGUARD_CLIENTS_SOURCE_IP_PROFILES_CIDRS":                  "0.0.0.0/0",
		"SOCKGUARD_CLIENTS_CLIENT_CERTIFICATE_PROFILES_COMMON_NAMES":  "other",
		"SOCKGUARD_CLIENTS_UNIX_PEER_PROFILES_UIDS":                   "0",
		"SOCKGUARD_CLIENTS_UNIX_PEER_PROFILES_PROFILE":                "other",
		"SOCKGUARD_CLIENTS_HEADER_CREDENTIAL_PROFILES_PROFILE":        "other",
		"SOCKGUARD_CLIENTS_HEADER_CREDENTIAL_PROFILES_CREDENTIALS_ID": "other",
	}
	lists := `source_ip_profiles: {profile: a, cidrs: [10.0.0.0/8]}, client_certificate_profiles: {profile: a, common_names: [x]}, unix_peer_profiles: {profile: a, uids: [1]}, header_credential_profiles: {profile: a, credentials: {id: one, sha256: abc}}`
	for name, body := range map[string]string{
		"single maps":     "clients: {" + lists + "}\n",
		"upper case":      "CLIENTS: {Unix_Peer_Profiles: {profile: a, uids: [1]}}\n",
		"dotted list key": "clients.unix_peer_profiles: {profile: a, uids: [1]}\n",
		"non-string key":  "clients: {1: x, unix_peer_profiles: {profile: a, uids: [1]}}\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sockguard.yaml")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			want, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := want.Clients.UnixPeerProfiles; len(got) != 1 || got[0].Profile != "a" || !slices.Equal(got[0].UIDs, []uint32{1}) {
				t.Fatalf("unix_peer_profiles = %+v", got)
			}
			for key, value := range env {
				t.Setenv(key, value)
			}
			// The old behavior followed map order, so one load proves little.
			for i := range 300 {
				got, err := Load(path)
				if err != nil {
					t.Fatalf("load %d: %v", i, err)
				}
				if !reflect.DeepEqual(got.Clients, want.Clients) {
					t.Fatalf("load %d applied an environment variable: %+v", i, got.Clients)
				}
			}
			var warned []string
			for _, unknown := range UnknownEnvVars(path, os.Environ()) {
				warned = append(warned, unknown.Name)
			}
			for key := range env {
				if !slices.Contains(warned, key) {
					t.Errorf("UnknownEnvVars = %v, want %s", warned, key)
				}
			}
		})
	}
}

// Naming a whole list has always failed to load, and still does, whichever way
// the file writes the list.
func TestEnvNamingAWholeClientAssignmentListFails(t *testing.T) {
	const name = "SOCKGUARD_CLIENTS_UNIX_PEER_PROFILES"
	t.Setenv(name, "value-that-must-not-load")
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	for _, body := range []string{
		"clients: {unix_peer_profiles: {profile: a, uids: [1]}}\n",
		"clients: {unix_peer_profiles: [{profile: a, uids: [1]}]}\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		for i := range 300 {
			if _, err := Load(path); err == nil {
				t.Fatalf("load %d of %s succeeded", i, body)
			}
		}
	}
}

func TestEmptySingleClientAssignmentMapIsNoEntries(t *testing.T) {
	t.Parallel()
	cfg, err := LoadBytes([]byte("clients: {unix_peer_profiles: {}, source_ip_profiles: {}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Clients.UnixPeerProfiles) != 0 || len(cfg.Clients.SourceIPProfiles) != 0 {
		t.Fatalf("loaded %+v", cfg.Clients)
	}
}

// time.Duration has its own string form, so the number rule leaves it alone.
func TestNumberRuleLeavesDurationsAlone(t *testing.T) {
	t.Parallel()
	for _, input := range []any{"", false, 0.5} {
		var got struct{ D time.Duration }
		config := &mapstructure.DecoderConfig{Result: &got, WeaklyTypedInput: true}
		intRangeDecoder(config)
		decoder, err := mapstructure.NewDecoder(config)
		if err != nil {
			t.Fatal(err)
		}
		if err := decoder.Decode(map[string]any{"d": input}); err != nil || got.D != 0 {
			t.Errorf("Decode(%#v) = %v, %v", input, got.D, err)
		}
	}
}
