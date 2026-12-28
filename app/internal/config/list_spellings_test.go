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

// loadBoth loads body with Load and with LoadBytes.
func loadBoth(t *testing.T, body string) map[string]*Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	fromFile, err := Load(path)
	if err != nil {
		t.Fatalf("Load:\n%s\n%v", body, err)
	}
	fromBytes, err := LoadBytes([]byte(body))
	if err != nil {
		t.Fatalf("LoadBytes:\n%s\n%v", body, err)
	}
	return map[string]*Config{"Load": fromFile, "LoadBytes": fromBytes}
}

func TestLoadRefusesDottedKeysIntoStrictBlocks(t *testing.T) {
	t.Parallel()

	const rules = "[{id: a, surfaces: [container_create], inject_labels: {labels: {k: v}}}]"
	for _, test := range []struct{ body, want string }{
		{"mutations.rules: " + rules + "\n", `mutations: dotted key "mutations.rules"`},
		{"Mutations.Rules: " + rules + "\n", `mutations: dotted key "Mutations.Rules"`},
		{"mutations.rules.id: a\n", `mutations: dotted key "mutations.rules.id"`},
		{"mutations: {rules: " + rules + "}\nmutations.rules: []\n", `mutations: dotted key "mutations.rules"`},
		{"approvals.enabeld: true\n", `approvals: dotted key "approvals.enabeld"`},
		{"approvals.enabled: true\n", `approvals: dotted key "approvals.enabled"`},
		{"approvals.webhook: {urll: a}\n", `approvals: dotted key "approvals.webhook"`},
	} {
		requireRefused(t, test.body, test.want)
	}

	for source, cfg := range loadBoth(t, "mutations: {rules: "+rules+"}\n") {
		if len(cfg.Mutations.Rules) != 1 {
			t.Errorf("%s: mutation rules = %d, want 1", source, len(cfg.Mutations.Rules))
		}
	}
}

// twice writes value at path under two spellings.
func twice(path []string, value any) map[string]any {
	document := nestAt(path, value).(map[string]any)
	other := strings.Join(path, ".")
	if len(path) == 1 {
		other = strings.ToUpper(other)
	}
	document[other] = value
	return document
}

func TestLoadRefusesAListOrMapWrittenTwice(t *testing.T) {
	t.Parallel()

	for _, path := range slices.Concat(entryListPaths, mapPaths) {
		var value any = []any{map[string]any{}}
		if slices.Contains(mapPaths, path) {
			value = map[string]any{"a": "b"}
		}
		requireRefused(t, yamlDocument(t, twice(strings.Split(path, "."), value)), path+": written more than once, as ")
	}

	requireRefused(t, "clients: {profiles: []}\nClients: {Profiles: []}\n",
		`clients.profiles: written more than once, as "Clients" > "Profiles" and "clients" > "profiles"; keep one of them`)

	// The lists inside an entry, whichever way the entry is written.
	for _, test := range []struct{ body, want string }{
		{"clients: {profiles: [{name: a, Rules: [], RULES: []}]}\n", `clients.profiles[0].rules: written more than once, as "RULES" and "Rules"`},
		{"clients: {profiles: {name: a, rules: [], Rules: []}}\n", `clients.profiles[0].rules: written more than once`},
		{
			"clients: {profiles: [{name: a, request_body: {container_create: {allowed_device_requests: []}}, Request_Body: {container_create: {allowed_device_requests: []}}}]}\n",
			`clients.profiles[0].request_body.container_create.allowed_device_requests: written more than once`,
		},
		{"clients: {header_credential_profiles: [{profile: a, credentials: [], Credentials: []}]}\n", `clients.header_credential_profiles[0].credentials: written more than once`},
	} {
		requireRefused(t, test.body, test.want)
	}
}

func TestLoadKeepsKeyCaseInEveryListSpelling(t *testing.T) {
	t.Parallel()

	const (
		rule   = "{match: {method: POST, path: /a, query: {Signal: SIGKILL}, body: {HostName: x}}, action: deny}"
		device = "{driver: d, options: {Aa: b}}"
	)
	body := "request_body: {container_create: {allowed_device_requests: " + device + "}}\n"
	profile := "{name: a, rules: " + rule + ", request_body: {container_create: {allowed_device_requests: " + device + "}}}"
	listed := "{name: a, rules: [" + rule + "], request_body: {container_create: {allowed_device_requests: [" + device + "]}}}"
	for _, document := range []string{
		"rules: [" + rule + "]\n" + body + "clients: {profiles: [" + listed + "]}\n",
		"rules: " + rule + "\n" + body + "clients: {profiles: [" + profile + "]}\n",
		"rules: " + rule + "\n" + body + "clients: {profiles: " + profile + "}\n",
		"rules: [" + rule + "]\nrequest_body.container_create.allowed_device_requests: [" + device + "]\nclients.profiles: [" + listed + "]\n",
		"rules: [" + rule + "]\nrequest_body.container_create: {allowed_device_requests: " + device + "}\nclients.profiles: " + profile + "\n",
		"rules: [" + rule + "]\nrequest_body: {container_create.allowed_device_requests: [" + device + "]}\nclients.profiles: [" + profile + "]\n",
	} {
		for source, cfg := range loadBoth(t, document) {
			rules := []RuleConfig{cfg.Rules[0], cfg.Clients.Profiles[0].Rules[0]}
			for i, got := range rules {
				if got.Match.Query["Signal"] == nil || got.Match.Body["HostName"] == nil {
					t.Errorf("%s: rule %d lost key case: %v %v\n%s", source, i, got.Match.Query, got.Match.Body, document)
				}
			}
			devices := [][]AllowedDeviceRequest{
				cfg.RequestBody.ContainerCreate.AllowedDeviceRequests,
				cfg.Clients.Profiles[0].RequestBody.ContainerCreate.AllowedDeviceRequests,
			}
			for i, got := range devices {
				if len(got) != 1 || got[0].Options["Aa"] != "b" {
					t.Errorf("%s: device list %d lost key case: %v\n%s", source, i, got, document)
				}
			}
		}
	}
}

// A key that isn't a string, or a map written as a list, took the entry off the
// path that restores letter case.
func TestLoadKeepsKeyCaseBesideNonStringKeys(t *testing.T) {
	t.Parallel()

	for name, rule := range map[string]string{
		"in the query":    "{match: {method: POST, path: /a, query: {Signal: SIGKILL, 1: y}}, action: deny}",
		"in the match":    "{match: {method: POST, path: /a, query: {Signal: SIGKILL}, 1: y}, action: deny}",
		"in the rule":     "{match: {method: POST, path: /a, query: {Signal: SIGKILL}}, action: deny, 1: y}",
		"query as a list": "{match: {method: POST, path: /a, query: [{Signal: SIGKILL}]}, action: deny}",
		"query as maps":   "{match: {method: POST, path: /a, query: [{Signal: SIGKILL}, {b: y}]}, action: deny}",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			document := "rules: [" + rule + "]\nclients: {profiles: [{name: a, 1: x, rules: [" + rule + "]}]}\n"
			for source, cfg := range loadBoth(t, document) {
				for i, got := range []RuleConfig{cfg.Rules[0], cfg.Clients.Profiles[0].Rules[0]} {
					if !slices.Equal(got.Match.Query["Signal"], []string{"SIGKILL"}) {
						t.Errorf("%s: rule %d query = %v, want the Signal key", source, i, got.Match.Query)
					}
				}
			}
		})
	}

	document := "request_body: {container_create: {allowed_device_requests: [{driver: d, 1: x, options: {Aa: b, 2: c}}]}}\n"
	for source, cfg := range loadBoth(t, document) {
		if got := cfg.RequestBody.ContainerCreate.AllowedDeviceRequests[0].Options; got["Aa"] != "b" {
			t.Errorf("%s: device options = %v, want the Aa key", source, got)
		}
	}
}

// A stray "-" under a map field panicked in the decoder.
func TestLoadRefusesABlankEntryInAMap(t *testing.T) {
	t.Parallel()

	rule := func(field, value string) string {
		return "rules:\n  - {match: {method: GET, path: /x, " + field + ": " + value + "}, action: deny}\n"
	}
	for name, body := range map[string]string{
		"query":         rule("query", "[null]"),
		"body":          rule("body", "[null]"),
		"after a map":   rule("query", "[{a: b}, null]"),
		"stray dash":    "rules:\n  - match:\n      method: GET\n      path: /x\n      query:\n        -\n    action: deny\n",
		"device":        "request_body: {container_create: {allowed_device_requests: [{driver: d, options: [null]}]}}\n",
		"inject labels": "mutations: {rules: [{id: a, inject_labels: {labels: [null]}}]}\n",
		"otlp headers":  "otlp: {headers: [null]}\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			requireRefused(t, body, "is blank, expected a map")
			if _, err := UnknownKeysBytes([]byte(body)); err != nil {
				t.Errorf("UnknownKeysBytes() error = %v", err)
			}
		})
	}
}

// The decoder flattens a list in a list, which hid a blank entry and lost keys
// when their case was restored.
func TestLoadRefusesANestedListInAMap(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"[[null]]", "[[{Signal: A}]]", "[{Signal: A}, [{Foo: B}]]", "[[{a: b}, null]]"} {
		for name, body := range map[string]string{
			"query":        "rules: [{match: {method: GET, path: /x, query: " + value + "}, action: allow}]\n",
			"body":         "rules: [{match: {method: POST, path: /x, body: " + value + "}, action: allow}]\n",
			"device":       "request_body: {container_create: {allowed_device_requests: [{driver: d, options: " + value + "}]}}\n",
			"otlp headers": "otlp: {headers: " + value + "}\n",
		} {
			t.Run(name+"/"+value, func(t *testing.T) {
				t.Parallel()
				requireRefused(t, body, "is a list, expected a map")
			})
		}
	}
}

// Headers written as a list of maps skipped the letter case check.
func TestLoadRefusesHeaderCaseCollisionsInAList(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"[{X-Key: a}, {x-key: b}]", "[{X-Key: a, x-key: b}]"} {
		requireRefused(t, "otlp: {headers: "+value+"}\n", `otlp.headers: "X-Key" and "x-key" differ only in letter case`)
	}
	for source, cfg := range loadBoth(t, "otlp: {headers: [{a: s}, {b: c}]}\n") {
		if want := map[string]string{"a": "s", "b": "c"}; !maps.Equal(cfg.OTLP.Headers, want) {
			t.Errorf("%s: headers = %v, want %v", source, cfg.OTLP.Headers, want)
		}
	}
}

func TestValidateRefusesANullMatchKey(t *testing.T) {
	t.Parallel()

	for _, field := range []string{"query", "body"} {
		for _, value := range []string{"{null: a}", "{~: a, Foo: b}"} {
			document := "rules: [{match: {method: POST, path: /x, " + field + ": " + value + "}, action: deny}]\n"
			for source, cfg := range loadBoth(t, document) {
				if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "match."+field+" must not have an empty") {
					t.Errorf("%s: %s: %s: Validate() error = %v, want the empty key refused", source, field, value, err)
				}
			}
		}
	}
}

// The dot made the unknown key decode fail, so validate --strict passed a
// config with a key it doesn't know.
func TestUnknownKeysReportedBesideADottedMapKey(t *testing.T) {
	t.Parallel()

	body := "rules: {match: {method: GET, path: /_ping, query: {a.b: c}}, action: allow, typo: 1}\n"
	for range 50 {
		got, err := UnknownKeysBytes([]byte(body))
		if err != nil || len(got) != 1 || !strings.HasSuffix(got[0], "typo") {
			t.Fatalf("UnknownKeysBytes() = %v, %v, want the typo key", got, err)
		}
	}
}

func TestMapFieldPaths(t *testing.T) {
	t.Parallel()

	// A map field added outside a list is covered by the same handling. This
	// only says which ones there are today.
	if want := []string{"otlp.headers"}; !slices.Equal(mapPaths, want) {
		t.Errorf("map fields = %v, want %v", mapPaths, want)
	}
}

func TestOTLPHeaderNamesWithDotsLoadEveryTime(t *testing.T) {
	t.Parallel()

	body := "otlp: {headers: {x.y: s, x: t, Ab.Cd: u}}\n"
	want := map[string]string{"x.y": "s", "x": "t", "ab.cd": "u"}
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 300 {
		fromFile, fileErr := Load(path)
		fromBytes, bytesErr := LoadBytes([]byte(body))
		unknown, unknownErr := UnknownKeysBytes([]byte(body))
		if fileErr != nil || bytesErr != nil || unknownErr != nil || len(unknown) != 0 {
			t.Fatalf("load %d: Load %v, LoadBytes %v, UnknownKeysBytes %v %v", i, fileErr, bytesErr, unknown, unknownErr)
		}
		if !maps.Equal(fromFile.OTLP.Headers, want) || !maps.Equal(fromBytes.OTLP.Headers, want) {
			t.Fatalf("load %d: headers = %v and %v, want %v", i, fromFile.OTLP.Headers, fromBytes.OTLP.Headers, want)
		}
	}
}

func TestEnvNeverReachesInsideOTLPHeaders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(path, []byte("otlp: {headers: {x_key: file}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const name = "SOCKGUARD_OTLP_HEADERS_X_KEY"
	t.Setenv(name, "from-env")
	for i := range 300 {
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.OTLP.Headers["x_key"]; got != "file" {
			t.Fatalf("load %d applied %s", i, name)
		}
	}
	unknown := UnknownEnvVars(path, []string{name + "=from-env"})
	if len(unknown) != 1 || unknown[0].Name != name {
		t.Errorf("UnknownEnvVars = %v, want %s", unknown, name)
	}
}

func TestOTLPHeaderRefusalsKeepValuesOut(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ body, want string }{
		{"otlp.headers.x: s3cret\n", `otlp.headers: dotted key "otlp.headers.x"`},
		{"otlp: {headers.x: s3cret}\n", `otlp.headers: dotted key "headers.x"`},
		{"otlp: {headers: {a: s3cret}}\notlp.headers.x: s3cret\n", `otlp.headers: dotted key "otlp.headers.x"`},
		{"otlp: {headers: {a: s3cret}, Headers: {b: s3cret}}\n", "otlp.headers: written more than once"},
		{"otlp: {headers: {X-Key: s3cret, x-KEY: s3cret}}\n", `otlp.headers: "X-Key" and "x-KEY" differ only in letter case`},
		{"otlp: {headers: {a: [s3cret]}}\n", "'otlp.headers[a]' expected type 'string'"},
		{"otlp: {headers: {a.b: {c: s3cret}}}\n", "'otlp.headers[a.b]' expected type 'string'"},
		{"otlp: {headers: s3cret}\n", "'otlp.headers' expected type"},
	} {
		requireRefused(t, test.body, test.want)
		for source, err := range loadEveryWay(t, test.body) {
			if err != nil && strings.Contains(err.Error(), "s3cret") {
				t.Errorf("%s printed a header value: %v", source, err)
			}
		}
	}
	// The forms that were stable still load.
	for _, body := range []string{
		"otlp.headers: {a: s}\n",
		"otlp: {headers: [{a: s}, {b: c}]}\n",
		"otlp: {headers: {}}\n",
		"otlp: {headers: null}\n",
	} {
		requireLoads(t, body)
	}
}

// floatFields lists every float in the schema, list entries as name[].
func floatFields(t reflect.Type, prefix string) []string {
	switch t.Kind() {
	case reflect.Pointer:
		return floatFields(t.Elem(), prefix)
	case reflect.Slice:
		return floatFields(t.Elem(), prefix+"[]")
	case reflect.Map:
		return floatFields(t.Elem(), prefix+".*")
	case reflect.Float32, reflect.Float64:
		return []string{prefix}
	case reflect.Struct:
		var found []string
		for field := range t.Fields() {
			if !field.IsExported() {
				continue
			}
			name, squash := mapstructureTag(field)
			path := prefix
			if !squash {
				path = strings.TrimPrefix(prefix+"."+name, ".")
			}
			found = append(found, floatFields(field.Type, path)...)
		}
		return found
	}
	return nil
}

func TestValidateRequiresFiniteFloats(t *testing.T) {
	t.Parallel()

	const profile = "clients: {profiles: [{name: a, rules: [{match: {method: GET, path: /a}, action: allow}], limits: {rate: "
	documents := map[string]string{
		"clients.profiles[].limits.rate.tokens_per_second":     profile + "{tokens_per_second: %}}}]}\n",
		"clients.profiles[].limits.rate.burst":                 profile + "{tokens_per_second: 1, burst: %}}}]}\n",
		"clients.profiles[].limits.rate.endpoint_costs[].cost": profile + "{tokens_per_second: 1, endpoint_costs: [{path: /a, cost: %}]}}}]}\n",
		"otlp.sample_ratio":                                    "otlp: {sample_ratio: %}\n",
	}
	got := slices.Sorted(slices.Values(floatFields(reflect.TypeFor[Config](), "")))
	if want := slices.Sorted(maps.Keys(documents)); !slices.Equal(got, want) {
		t.Fatalf("float fields = %v, want a case for each of %v", got, want)
	}

	for name, document := range documents {
		want := strings.ReplaceAll(name, "[]", "[0]") + " must be a finite number"
		for _, value := range []string{".nan", ".inf", "-.inf", "NaN"} {
			body := strings.Replace(document, "%", value, 1)
			for source, cfg := range loadBoth(t, body) {
				if err := ValidateStructural(cfg); err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("%s %s: error = %v, want %q", source, value, err, want)
				}
			}
		}
	}
}
