package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// strictEntryListError is what a single map gets in place of mutations.rules,
// the one entry list that has never accepted it.
const strictEntryListError = "'rules' source data must be an array or slice"

func TestEntryListPaths(t *testing.T) {
	t.Parallel()

	want := []string{
		"clients.client_certificate_profiles",
		"clients.header_credential_profiles",
		"clients.profiles",
		"clients.source_ip_profiles",
		"clients.unix_peer_profiles",
		"listeners",
		"mutations.rules",
		"policy_bundle.allowed_keyless",
		"policy_bundle.allowed_signing_keys",
		"request_body.container_create.allowed_device_requests",
		"request_body.container_create.image_trust.allowed_keyless",
		"request_body.container_create.image_trust.allowed_signing_keys",
		"request_body.image_push.registry_aliases",
		"request_body.libpod_container_create.image_trust.allowed_keyless",
		"request_body.libpod_container_create.image_trust.allowed_signing_keys",
		"request_body.service.image_trust.allowed_keyless",
		"request_body.service.image_trust.allowed_signing_keys",
		"rules",
		"upstream.endpoints",
	}
	got := slices.Sorted(slices.Values(entryListPaths))
	if !slices.Equal(got, want) {
		t.Errorf("entry lists =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// entrySample fills every field of t, with upper case and dots in the keys of
// its maps so that a form that rewrites them shows.
func entrySample(t reflect.Type) any {
	switch t.Kind() {
	case reflect.Pointer:
		return entrySample(t.Elem())
	case reflect.String:
		return "x"
	case reflect.Bool:
		return true
	case reflect.Slice:
		return []any{entrySample(t.Elem())}
	case reflect.Map:
		return map[string]any{"Some.Key": entrySample(t.Elem())}
	case reflect.Struct:
		fields := map[string]any{}
		for field := range t.Fields() {
			if !field.IsExported() {
				continue
			}
			name, squash := mapstructureTag(field)
			if !squash {
				fields[name] = entrySample(field.Type)
				continue
			}
			for key, value := range entrySample(field.Type).(map[string]any) {
				fields[key] = value
			}
		}
		return fields
	}
	return 1
}

// entryFields lists the path to every field of an entry, without going into
// the lists it holds.
func entryFields(t reflect.Type, prefix []string) [][]string {
	var paths [][]string
	for field := range t.Fields() {
		if !field.IsExported() {
			continue
		}
		name, squash := mapstructureTag(field)
		path := slices.Clone(prefix)
		if !squash {
			path = append(path, name)
			paths = append(paths, path)
		}
		kind := field.Type
		if kind.Kind() == reflect.Pointer {
			kind = kind.Elem()
		}
		if kind.Kind() == reflect.Struct {
			paths = append(paths, entryFields(kind, path)...)
		}
	}
	return paths
}

func nestAt(path []string, value any) any {
	for _, seg := range slices.Backward(path) {
		value = map[string]any{seg: value}
	}
	return value
}

func yamlDocument(t *testing.T, document any) string {
	t.Helper()
	data, err := json.Marshal(document) // JSON is YAML.
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// loadOutcome is everything a load of body decides, or its error.
func loadOutcome(body string) (*Config, string) {
	cfg, err := LoadBytes([]byte(body))
	if err != nil {
		lines := strings.Split(err.Error(), "\n")
		slices.Sort(lines)
		return nil, strings.Join(lines, "\n")
	}
	return cfg, ""
}

func TestSingleMapEntryLoadsAsOneItemList(t *testing.T) {
	t.Parallel()

	for _, path := range entryListPaths {
		if path == strictEntryList {
			requireRefused(t, yamlDocument(t, nestAt(strings.Split(path, "."), map[string]any{"id": "a"})), strictEntryListError)
			continue
		}
		t.Run(path, func(t *testing.T) {
			t.Parallel()

			entry := entryTypes[path]
			entries := []any{entrySample(entry)}
			for _, field := range entryFields(entry, nil) {
				for _, value := range []any{nil, map[string]any{}, []any{}, ""} {
					entries = append(entries, nestAt(field, value))
				}
			}
			for _, item := range entries {
				segs := strings.Split(path, ".")
				single := yamlDocument(t, nestAt(segs, item))
				list := yamlDocument(t, nestAt(segs, []any{item}))
				singleCfg, singleErr := loadOutcome(single)
				listCfg, listErr := loadOutcome(list)
				// An empty map is no entries, not one empty entry.
				if fields, ok := item.(map[string]any); ok && len(fields) == 0 {
					continue
				}
				if singleErr != listErr || !reflect.DeepEqual(singleCfg, listCfg) {
					t.Errorf("%s\n  error %q\n%s\n  error %q\nwant the same result", single, singleErr, list, listErr)
				}
			}
		})
	}
}

func TestEnvNeverReachesInsideEntryLists(t *testing.T) {
	// The fields the three blocks an operator is likeliest to override name,
	// beside the first field of every other list.
	chosen := map[string]string{
		"clients.profiles":   "mode",
		"listeners":          "socket",
		"upstream.endpoints": "address",
		"rules":              "action",
	}
	for _, path := range entryListPaths {
		if path == strictEntryList {
			continue
		}
		t.Run(path, func(t *testing.T) {
			field := chosen[path]
			if field == "" {
				field = entryFields(entryTypes[path], nil)[0][0]
			}
			body := yamlDocument(t, nestAt(strings.Split(path, "."), map[string]any{field: "x"}))
			file := filepath.Join(t.TempDir(), "sockguard.yaml")
			if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			want, err := Load(file)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}

			name := envVarPrefix + strings.ToUpper(strings.ReplaceAll(path+"."+field, ".", "_"))
			t.Setenv(name, "audit")
			for i := range 300 {
				got, err := Load(file)
				if err != nil {
					t.Fatalf("load %d with %s: %v", i, name, err)
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("load %d applied %s", i, name)
				}
			}
			unknown := UnknownEnvVars(file, []string{name + "=audit"})
			if len(unknown) != 1 || unknown[0].Name != name {
				t.Errorf("UnknownEnvVars = %v, want %s", unknown, name)
			}
		})
	}
}

func TestLoadRefusesDottedKeysIntoEntryLists(t *testing.T) {
	t.Parallel()

	for _, path := range entryListPaths {
		if path == strictEntryList {
			continue
		}
		field := entryFields(entryTypes[path], nil)[0][0]
		key := path + "." + field
		requireRefused(t, yamlDocument(t, map[string]any{key: "x"}), path+`: dotted key "`+key+`"`)
	}

	// A dotted key inside an entry written as one map was flattened the same way.
	for _, test := range []struct{ body, want string }{
		{"listeners: {socket: /a.sock, tls.client_ca_file: /ca}\n", `listeners[0]: unknown key "tls.client_ca_file"`},
		{"listeners: {tls: {client_ca_file: /ca}, TLS.Cert_File: /c}\n", `listeners[0]: unknown key "TLS.Cert_File"`},
		{"upstream: {endpoints: {address: a, tls.ca_file: /ca}}\n", `upstream.endpoints[0]: unknown key "tls.ca_file"`},
		{"rules: {match.method: GET, action: allow}\n", `rules[0]: unknown key "match.method"`},
		{"clients: {profiles: {name: a, response.visible_resource_labels: [a=b]}}\n", `clients.profiles[0]: unknown key "response.visible_resource_labels"`},
		{"clients: {profiles: {name: a, request_body: {network.endpoint_config: {}}}}\n", `clients.profiles[0].request_body: unknown key "network.endpoint_config"`},
		{"clients: {profiles: {name: a, rules: {match.path: /a}}}\n", `clients.profiles[0].rules[0]: unknown key "match.path"`},
	} {
		requireRefused(t, test.body, test.want)
	}
}

func TestLoadKeepsDottedKeysThatReachNoEntry(t *testing.T) {
	t.Parallel()

	cfg, err := LoadBytes([]byte("log.level: debug\n" +
		"request_body.image_push: {registry_aliases: {from: a, to: b}}\n" +
		"clients.unix_peer_profiles: [{profile: a, uids: [1]}]\n" +
		"upstream.endpoints: {name: a, address: \"tcp://d:2376\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Log.Level != "debug" || len(cfg.RequestBody.ImagePush.RegistryAliases) != 1 ||
		len(cfg.Clients.UnixPeerProfiles) != 1 || len(cfg.Upstream.Endpoints) != 1 {
		t.Errorf("dotted keys were dropped: %+v", cfg)
	}
	// Keys of a map field aren't paths.
	requireLoads(t, "rules: {action: allow, match: {method: GET, path: /a, query: {a.b: c}}}\n")
	requireLoads(t, "request_body: {container_create: {allowed_device_requests: {driver: d, options: {a.b: c}}}}\n")
}

// The endpoint_config presence pass reads the file a second time. A variable
// naming a block above the key must not hide it there, or an explicit
// allow_aliases: false turns back into the default true.
func TestEnvKeepsWrittenAllowAliasesInProfiles(t *testing.T) {
	const entry = "{name: a, request_body: {network: {endpoint_config: {allow_aliases: false}}}}"
	for _, profiles := range []string{entry, "[" + entry + "]"} {
		file := filepath.Join(t.TempDir(), "sockguard.yaml")
		if err := os.WriteFile(file, []byte("clients: {profiles: "+profiles+"}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SOCKGUARD_CLIENTS_PROFILES_REQUEST_BODY", "x")
		cfg, err := Load(file)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Clients.Profiles[0].RequestBody.Network.EndpointConfig.AllowAliases {
			t.Errorf("profiles %s: allow_aliases = true, want the written false", profiles)
		}
	}
}
