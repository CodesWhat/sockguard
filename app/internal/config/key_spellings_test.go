package config

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// schemaSetting is one field of the schema, at any depth.
type schemaSetting struct {
	path    []string
	lists   []bool // lists[i]: path[i] is a list of entries.
	kind    reflect.Type
	inEntry bool
}

func (s schemaSetting) name() string { return strings.Join(s.path, ".") }

// document writes value at the setting, inside one entry of each list above it.
func (s schemaSetting) document(value map[string]any) map[string]any {
	for i := len(s.path) - 2; i >= 0; i-- {
		var held any = value
		if s.lists[i] {
			held = []any{value}
		}
		value = map[string]any{s.path[i]: held}
	}
	return value
}

func schemaSettings(t reflect.Type, above schemaSetting) []schemaSetting {
	var settings []schemaSetting
	for field := range t.Fields() {
		if !field.IsExported() {
			continue
		}
		name, squash := mapstructureTag(field)
		kind := field.Type
		if kind.Kind() == reflect.Pointer {
			kind = kind.Elem()
		}
		if squash {
			settings = append(settings, schemaSettings(kind, above)...)
			continue
		}
		setting := schemaSetting{append(slices.Clone(above.path), name), append(slices.Clone(above.lists), false), kind, above.inEntry}
		settings = append(settings, setting)
		if kind.Kind() == reflect.Slice && kind.Elem().Kind() == reflect.Struct {
			kind = kind.Elem()
			setting.lists[len(setting.lists)-1] = true
			setting.inEntry = true
		}
		if kind.Kind() == reflect.Struct {
			settings = append(settings, schemaSettings(kind, setting)...)
		}
	}
	return settings
}

func TestEverySettingRefusesTwoSpellings(t *testing.T) {
	t.Parallel()

	for _, setting := range schemaSettings(reflect.TypeFor[Config](), schemaSetting{}) {
		leaf := setting.path[len(setting.path)-1]
		raw := setting.document(map[string]any{leaf: nil, strings.ToUpper(leaf): nil})
		if err := checkEntryLists(raw); err == nil || !strings.Contains(err.Error(), "keep one of them") {
			t.Errorf("%s written twice: error = %v", setting.name(), err)
		}

		kind := setting.kind.Kind()
		listed := kind == reflect.Map || kind == reflect.Slice && setting.kind.Elem().Kind() == reflect.Struct
		if setting.inEntry || listed || kind == reflect.Struct {
			continue
		}
		if len(setting.path) > 1 {
			raw = setting.document(map[string]any{leaf: nil})
			raw[setting.name()] = nil
			if err := checkEntryLists(raw); err == nil || !strings.Contains(err.Error(), setting.name()+": set more than once, as ") {
				t.Errorf("%s nested and dotted: error = %v", setting.name(), err)
			}
		}
		past := setting.name() + ".x"
		if err := checkEntryLists(map[string]any{past: nil}); err == nil || !strings.Contains(err.Error(), `dotted key "`+past+`"`) {
			t.Errorf("%s: error = %v", past, err)
		}
	}
}

func TestLoadRefusesASettingSpelledTwice(t *testing.T) {
	t.Parallel()

	for body, want := range map[string]string{
		"mutations: {rules: []}\nMutations: {}\n":                              `mutations: "Mutations" and "mutations" differ only in letter case`,
		"approvals: {enabled: true}\nApprovals: {wait: 5s}\n":                  `approvals: "Approvals" and "approvals" differ`,
		"clients: {profiles: [{name: a}]}\nClients: {default_profile: a}\n":    `clients: "Clients" and "clients" differ`,
		"clients: {profiles: [{name: a, mode: warn, MODE: audit}]}\n":          `clients.profiles[0].mode: "MODE" and "mode" differ`,
		"health: {path: /a}\nhealth.path: /b\n":                                `health.path: set more than once, as "health" > "path" and "health.path"`,
		"listen.tls: {cert_file: a}\nlisten: {tls: {cert_file: b}}\n":          `listen.tls.cert_file: set more than once`,
		"health.path: /a\nhealth.path.x: 1\n":                                  `health.path: dotted key "health.path.x" goes on past this setting`,
		"health: {path.x: 1}\n":                                                `health.path: dotted key "path.x"`,
		"request_body.container_create.max_memory_swap_bytes.x: 1\n":           `request_body.container_create.max_memory_swap_bytes: dotted key`,
		"clients.global_concurrency.max_inflight.x: 1\n":                       `clients.global_concurrency.max_inflight: dotted key`,
		"admin: {listen: {socket: a}}\nadmin.listen.socket: b\n":               `admin.listen.socket: set more than once`,
		"request_body: {Exec: {allow_privileged: true}, exec: {}}\n":           `request_body.exec: "Exec" and "exec" differ`,
		"clients: {profiles: {name: a, request_body: {}, Request_Body: {}}}\n": `clients.profiles[0].request_body: "Request_Body" and "request_body" differ`,
	} {
		requireRefused(t, body, want)
	}

	// Different settings of one block, and keys no setting binds.
	for _, body := range []string{
		"health.nope: 1\nHealth.nope: 2\n",
		"health: {nope: 1, Nope: 2}\nunknown: 1\nUnknown: 2\n",
		"health: {enabled: true}\nhealth.nope.x: 1\n",
	} {
		requireLoads(t, body)
	}
	for body, want := range map[string]string{
		"health: {enabled: false}\nhealth.path: /x\n": "/x",
		"Health: {enabled: false}\nhealth.path: /x\n": "/x",
		"health.enabled: false\nhealth.path: /x\n":    "/x",
	} {
		for range 16 {
			for source, cfg := range loadBoth(t, body) {
				if cfg.Health.Enabled || cfg.Health.Path != want {
					t.Fatalf("%s: health = %+v\n%s", source, cfg.Health, body)
				}
			}
		}
	}
}

// Every block left blank, or given a plain value, beside a dotted key for each
// setting under it.
func TestEveryHollowBlockRefusesADottedKeyIntoIt(t *testing.T) {
	t.Parallel()

	pairs := 0
	for _, setting := range schemaSettings(reflect.TypeFor[Config](), schemaSetting{}) {
		// Dotted keys into these are refused on their own.
		if setting.inEntry && !setting.lists[len(setting.lists)-1] || slices.Contains(setting.lists[:len(setting.lists)-1], true) ||
			setting.kind.Kind() == reflect.Struct || slices.Contains(strictBlocks, setting.path[0]) {
			continue
		}
		for depth := 1; depth < len(setting.path); depth++ {
			block := schemaSetting{path: setting.path[:depth], lists: setting.lists[:depth]}
			for _, hollow := range []any{nil, 5, []any{}} {
				raw := block.document(map[string]any{setting.path[depth-1]: hollow})
				raw[setting.name()] = nil
				if err := checkEntryLists(raw); err == nil || !strings.Contains(err.Error(), block.name()+": ") || !strings.Contains(err.Error(), map[bool]string{true: "is blank, but", false: "expected a block of settings"}[hollow == nil]) {
					t.Errorf("%s: %v beside %s: error = %v", block.name(), hollow, setting.name(), err)
				}
				pairs++
			}
		}
	}
	if pairs < 300 {
		t.Errorf("checked %d pairs, want every setting under a block", pairs)
	}
}

func TestLoadRefusesAHollowBlockBesideADottedKey(t *testing.T) {
	t.Parallel()

	for _, body := range []string{
		"clients:\nclients.allowed_cidrs: [10.0.0.0/8]\n",
		"clients:\nclients.profiles: [{name: a}]\n",
		"listen: {tls: null}\nlisten.tls.client_ca_file: /ca\n",
		"listen:\nlisten.tls: {client_ca_file: /ca}\n",
		"request_body: {exec: null}\nrequest_body.exec.allowed_commands: [[ls]]\n",
	} {
		requireRefused(t, body, "is blank, but")
	}
	// An unknown dotted key hid the plain value on some loads.
	for _, body := range []string{
		"health: 5\n",
		"health: 5\nhealth.path: /x\n",
		"health: 5\nhealth.nope: 1\n",
		"request_body: true\nrequest_body.exce: 1\n",
		"listen: {tls: []}\nlisten.tls.nope: 1\n",
	} {
		requireRefused(t, body, "expected a block of settings")
	}
	for _, body := range []string{
		"clients:\n",
		"clients: {}\nclients.allowed_cidrs: [10.0.0.0/8]\n",
		"health:\nclients.allowed_cidrs: [10.0.0.0/8]\n",
		// Never read as dotted inside a list entry, only reported as unknown.
		"clients: {profiles: [{name: a, mode.x: 1}]}\n",
	} {
		requireLoads(t, body)
	}
}

// An unknown key under a blank block turned the optional block below it on or
// off with map order.
func TestLoadRefusesAHollowBlockBesideAnUnknownKey(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ name, keys, want string }{
		{"map", "clients.global_concurrency: {nope: 1}", `"nope" goes into it, as clients.global_concurrency.nope`},
		{"dotted", "clients.global_concurrency.nope: 1", `"clients.global_concurrency.nope" goes into it`},
		{"past the unknown name", "clients.global_concurrency.nope.x: 1", `as clients.global_concurrency.nope.x`},
		{"nested map", "clients.global_concurrency: {nope: {a: 1}}", `"nope" goes into it`},
		{"empty list", "clients.global_concurrency: {nope: []}", `"nope" goes into it`},
		{"dotted name", "clients.global_concurrency: {a.b: 1}", `as clients.global_concurrency.a.b`},
		{"letter case", "Clients.Global_Concurrency: {Nope: 1}", `"Nope" goes into it`},
		{"empty name", `"clients.global_concurrency.": 1`, `goes into it`},
		{"blank twice", "clients.global_concurrency:\nclients.global_concurrency.nope: 1", `goes into it`},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			for range 60 {
				requireRefused(t, "clients:\n"+test.keys+"\n", `clients: "clients" is blank, but`, test.want)
				if t.Failed() {
					return
				}
			}
		})
	}
}

// These load the same way every time, so an unknown key stays a warning.
func TestLoadKeepsUnknownKeys(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ name, body string }{
		{"no blank block", "clients.global_concurrency.max_inflight: 1\nclients.global_concurrency.nope: 1\n"},
		{"empty block", "clients: {}\nclients.nope: 1\n"},
		{"other blank block", "health:\nclients.nope: 1\n"},
		{"no optional block", "clients:\nclients.nope: 1\n"},
		{"blank value", "clients:\nclients.global_concurrency.nope:\n"},
		{"empty map", "clients:\nclients.global_concurrency: {nope: {}}\n"},
		{"map of blanks", "clients:\nclients.global_concurrency: {nope: {a: }}\n"},
		{"empty optional block", "clients:\nclients.global_concurrency: {}\n"},
		{"blank optional block", "clients:\nclients.global_concurrency:\n"},
		{"required block", "health:\nhealth.nope: 1\n"},
		{"deeper required block", "request_body:\nrequest_body.exec.nope: 1\n"},
		{"blank nested block", "request_body: {exec: }\nrequest_body.exec.nope: 1\n"},
		{"list entry", "clients: {profiles: [{name: a, nope: 1}]}\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var first *Config
			for range 60 {
				for source, cfg := range loadBoth(t, test.body) {
					cfg.fileNotFound = false
					if first == nil {
						first = cfg
					}
					if !reflect.DeepEqual(cfg, first) {
						t.Fatalf("%s: clients = %+v, first load %+v", source, cfg.Clients, first.Clients)
					}
				}
			}
		})
	}
}

func TestLoadKeepsNamesThatDifferOnlyInCase(t *testing.T) {
	t.Parallel()

	rule := "{match: {method: POST, path: /a, query: {Aa: x, aa: y}, body: {Bb: x, bb: y}}, action: deny}"
	body := "rules: [" + rule + "]\nrequest_body: {container_create: {allowed_device_requests: [{driver: d, options: {Cc: x, cc: y}}]}}\n"
	for source, cfg := range loadBoth(t, body) {
		match := cfg.Rules[0].Match
		options := cfg.RequestBody.ContainerCreate.AllowedDeviceRequests[0].Options
		if len(match.Query) != 2 || len(match.Body) != 2 || len(options) != 2 {
			t.Errorf("%s: query %v, body %v, options %v", source, match.Query, match.Body, options)
		}
	}
}

func TestLoadKeepsInjectedLabelCase(t *testing.T) {
	t.Parallel()

	body := "mutations: {rules: {}}\n"
	requireRefused(t, body, strictEntryListError)

	rule := "{id: a, surfaces: [container_create], inject_labels: {labels: {Owner.Id: a, owner.id: b, Com.Example: null, 1: c}}}"
	want := map[string]string{"Owner.Id": "a", "owner.id": "b", "Com.Example": "", "1": "c"}
	for _, document := range []string{"mutations: {rules: [" + rule + "]}\n", "Mutations: {Rules: [" + rule + "]}\n"} {
		for range 16 {
			for source, cfg := range loadBoth(t, document) {
				if got := cfg.Mutations.Rules[0].InjectLabels.Labels; !maps.Equal(got, want) {
					t.Fatalf("%s: labels = %v, want %v", source, got, want)
				}
			}
		}
	}

	// Viper decodes one of the two, so the other has to be checked too.
	mixed := "mutations: {rules: [{id: a, surfaces: [container_create], inject_labels: {labels: {Aa: s3cret, aa: 5}}}]}\n"
	for range 32 {
		for source, err := range loadEveryWay(t, mixed) {
			if err == nil || strings.Contains(err.Error(), "s3cret") {
				t.Fatalf("%s: error = %v, want a refusal without the value", source, err)
			}
		}
	}
}

// A map in the schema holds data in its keys, so each needs
// a decision about letter case: restore it (restoreCaseSensitiveKeys), or
// ignore it as HTTP does for header names.
func TestEveryMapSettingHasACaseDecision(t *testing.T) {
	t.Parallel()

	var got []string
	for _, setting := range schemaSettings(reflect.TypeFor[Config](), schemaSetting{}) {
		if setting.kind.Kind() == reflect.Map {
			got = append(got, setting.name())
		}
	}
	slices.Sort(got)
	want := []string{
		"clients.profiles.request_body.container_create.allowed_device_requests.options", // restored
		"clients.profiles.rules.match.body",                                              // restored
		"clients.profiles.rules.match.query",                                             // restored
		"mutations.rules.inject_labels.labels",                                           // restored
		"mutations.rules.set_container_fields.log_config.config",                         // restored
		"otlp.headers", // header names ignore case
		"request_body.container_create.allowed_device_requests.options", // restored
		"rules.match.body",  // restored
		"rules.match.query", // restored
	}
	if !slices.Equal(got, want) {
		t.Errorf("map settings =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestEnvNamingABlockChangesNothing(t *testing.T) {
	const body = "otlp: {enabled: true, endpoint: 'http://h'}\n" +
		"health: {path: /file}\n" +
		"listen: {address: '127.0.0.1:1', tls: {cert_file: a}}\n" +
		"admin: {listen: {socket: a, tls: {cert_file: b}}}\n" +
		"clients: {profiles: [{name: a}]}\n" +
		"approvals: {enabled: true}\n" +
		"request_body: {network: {endpoint_config: {allow_aliases: false}}}\n"
	path := writeSpellingConfig(t, body)
	want, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// A block left null is a key of its own, which must not make it known.
	nulled := writeSpellingConfig(t, "otlp: null\nclients: {global_concurrency: null}\n")

	for _, name := range slices.Sorted(maps.Keys(blockEnvNames)) {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "x")
			got, err := Load(path)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("%s changed the config, error = %v", name, err)
			}
			for _, file := range []string{"", path, nulled} {
				if unknown := UnknownEnvVars(file, []string{name + "=x"}); len(unknown) != 1 {
					t.Errorf("UnknownEnvVars(%q) = %v, want %s", file, unknown, name)
				}
			}
		})
	}

	t.Run("real setting", func(t *testing.T) {
		t.Setenv("SOCKGUARD_OTLP_ENDPOINT", "http://env")
		t.Setenv("SOCKGUARD_LISTEN_TLS_CERT_FILE", "env")
		cfg, err := Load(path)
		if err != nil || cfg.OTLP.Endpoint != "http://env" || cfg.Listen.TLS.CertFile != "env" {
			t.Errorf("Load() = %v, want the variables applied", err)
		}
	})
}

func TestNoSettingSharesABlockEnvName(t *testing.T) {
	t.Parallel()

	for _, setting := range schemaSettings(reflect.TypeFor[Config](), schemaSetting{}) {
		if !setting.inEntry && setting.kind.Kind() != reflect.Struct && blockEnvNames[envName(setting.name())] {
			t.Errorf("%s can't be set from the environment: a block has the same variable name", setting.name())
		}
	}
}

func writeSpellingConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
