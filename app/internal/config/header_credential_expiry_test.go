package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"go.yaml.in/yaml/v3"
)

const expiryTestDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// expiryYAMLShapes spell the same one-credential config the ways YAML and Viper
// both accept. EXP is the expires value as typed. Every shape has to reach the
// same strict check, so none of them can turn a bare date into midnight UTC.
var expiryYAMLShapes = map[string]string{
	"plain": `clients:
  header_credential_profiles:
    - profile: ci
      credentials:
        - id: team-a
          sha256: ` + expiryTestDigest + `
          expires: EXP
`,
	"merge key": `x-cred: &cred
  id: team-a
  sha256: ` + expiryTestDigest + `
  expires: EXP
clients:
  header_credential_profiles:
    - profile: ci
      credentials:
        - <<: *cred
`,
	"merge key with a local override": `x-base: &base
  id: team-a
  sha256: ` + expiryTestDigest + `
clients:
  header_credential_profiles:
    - profile: ci
      credentials:
        - <<: *base
          expires: EXP
`,
	"anchor and alias on the value": `x-expiry: &expiry EXP
clients:
  header_credential_profiles:
    - profile: ci
      credentials:
        - id: team-a
          sha256: ` + expiryTestDigest + `
          expires: *expiry
`,
	"anchor and alias on the whole entry": `x-entry: &entry
  profile: ci
  credentials:
    - id: team-a
      sha256: ` + expiryTestDigest + `
      expires: EXP
clients:
  header_credential_profiles:
    - *entry
`,
	"dotted key": `clients.header_credential_profiles:
  - profile: ci
    credentials:
      - id: team-a
        sha256: ` + expiryTestDigest + `
        expires: EXP
`,
	"single map in place of a list": `clients:
  header_credential_profiles:
    profile: ci
    credentials:
      id: team-a
      sha256: ` + expiryTestDigest + `
      expires: EXP
`,
	"flow style": `clients: {header_credential_profiles: [{profile: ci, credentials: [{id: team-a, sha256: ` + expiryTestDigest + `, expires: EXP}]}]}
`,
}

// expiryValues are what an operator might type. valid ones must load with the
// text unchanged, the rest must be refused by the one expiry check.
var expiryValues = []struct {
	name  string
	exp   string
	valid bool
}{
	{"unquoted utc", `2027-04-15T00:00:00Z`, true},
	{"quoted utc", `"2027-04-15T00:00:00Z"`, true},
	{"unquoted offset", `2027-04-15T02:00:00+02:00`, true},
	{"unquoted fractional", `2027-04-15T00:00:00.5Z`, true},
	{"unquoted bare date", `2027-04-15`, false},
	{"quoted bare date", `"2027-04-15"`, false},
	{"unquoted space separated", `2027-04-15 00:00:00`, false},
	{"unquoted space separated utc", `2027-04-15 00:00:00Z`, false},
	{"unquoted without an offset", `2027-04-15T00:00:00`, false},
	{"unquoted offset with minutes past 59", `2027-04-15T00:00:00+00:60`, false},
	{"not a time", `tomorrow`, false},
	{"a number", `20270415`, false},
}

// expiryProblems loads cfg and runs the header credential validation the serve,
// validate and reload paths run, returning the entry's expires text and any
// expires error. loadErr is set when the document did not load at all.
func expiryProblems(t *testing.T, load func() (*Config, error)) (expires string, expiresErr error, loadErr error) {
	t.Helper()
	cfg, err := load()
	if err != nil {
		return "", nil, err
	}
	profiles := cfg.Clients.HeaderCredentialProfiles
	if len(profiles) != 1 || len(profiles[0].Credentials) != 1 {
		t.Fatalf("loaded %d profiles, want one entry with one credential: %+v", len(profiles), profiles)
	}
	expires = profiles[0].Credentials[0].Expires
	for _, msg := range validateClientsHeaderCredentialProfiles(cfg, map[string]struct{}{"ci": {}}) {
		if strings.Contains(msg, ".expires ") {
			return expires, &expiryError{msg}, nil
		}
	}
	return expires, nil, nil
}

type expiryError struct{ msg string }

func (e *expiryError) Error() string { return e.msg }

func TestCredentialExpiryIsCheckedAsWrittenOnEveryYAMLRoute(t *testing.T) {
	for shape, template := range expiryYAMLShapes {
		for _, v := range expiryValues {
			body := []byte(strings.ReplaceAll(template, "EXP", v.exp))
			routes := map[string]func() (*Config, error){
				"LoadBytes": func() (*Config, error) { return LoadBytes(body) },
				"Load file": func() (*Config, error) {
					path := filepath.Join(t.TempDir(), "sockguard.yaml")
					if err := os.WriteFile(path, body, 0o600); err != nil {
						t.Fatal(err)
					}
					return Load(path)
				},
			}
			for route, load := range routes {
				t.Run(shape+"/"+v.name+"/"+route, func(t *testing.T) {
					expires, expiresErr, loadErr := expiryProblems(t, load)
					if loadErr != nil {
						t.Fatalf("the document did not load: %v", loadErr)
					}
					want := strings.Trim(v.exp, `"`)
					if expires != want {
						t.Fatalf("expires = %q, want the text as written %q", expires, want)
					}
					switch {
					case v.valid && expiresErr != nil:
						t.Fatalf("a valid expiry was refused: %v", expiresErr)
					case !v.valid && expiresErr == nil:
						t.Fatalf("expires %s was accepted", v.exp)
					case !v.valid && !strings.Contains(expiresErr.Error(), "RFC 3339"):
						t.Fatalf("error = %v, want an RFC 3339 message", expiresErr)
					}
				})
			}
		}
	}
}

func TestCredentialExpiryErrorNeverEchoesTheValue(t *testing.T) {
	const pasted = "sgc1_team-a_" + expiryTestDigest
	body := []byte(strings.ReplaceAll(expiryYAMLShapes["plain"], "EXP", pasted))
	_, expiresErr, loadErr := expiryProblems(t, func() (*Config, error) { return LoadBytes(body) })
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if expiresErr == nil {
		t.Fatal("a credential pasted into expires was accepted")
	}
	if strings.Contains(expiresErr.Error(), pasted) || strings.Contains(expiresErr.Error(), expiryTestDigest) {
		t.Fatalf("the error echoes the pasted value: %v", expiresErr)
	}
}

func TestParseHeaderCredentialExpiryChecksRFC3339Syntax(t *testing.T) {
	t.Parallel()
	for raw, ok := range map[string]bool{
		"2027-04-15T00:00:00Z":        true,
		"2027-04-15T00:00:00+00:00":   true,
		"2027-04-15T00:00:00-05:00":   true,
		"2027-04-15T00:00:00+23:59":   true,
		"2027-04-15T00:00:00-23:59":   true,
		"2027-04-15T00:00:00+05:30":   true,
		"2027-04-15T01:00:00.25Z":     true,
		"2027-04-15T1:00:00Z":         false,
		"2027-04-15T00:00:00,25Z":     false,
		"2027-04-15T00:00:00+00:60":   false,
		"2027-04-15T00:00:00-00:60":   false,
		"2027-04-15T00:00:00+05:99":   false,
		"2027-04-15T00:00:00+24:00":   false,
		"2027-04-15T00:00:00-24:00":   false,
		"2027-04-15T00:00:00+99:00":   false,
		"2027-04-15T00:00:00":         false,
		"2027-04-15":                  false,
		"2027-04-15T00:00:00+0000":    false,
		"2027-04-15T00:00:00.5+00:60": false,
	} {
		_, err := ParseHeaderCredentialExpiry(raw)
		if ok && err != nil {
			t.Errorf("%q refused: %v", raw, err)
		}
		if !ok && err == nil {
			t.Errorf("%q accepted", raw)
		}
	}
}

func TestUnknownKeysBytesKeepsTimestampsAsWritten(t *testing.T) {
	body := []byte(strings.ReplaceAll(expiryYAMLShapes["plain"], "EXP", "2027-04-15"))
	keys, err := UnknownKeysBytes(body)
	if err != nil || len(keys) != 0 {
		t.Fatalf("unknown keys = %v, %v, want none", keys, err)
	}
}

// stockLoadBytesError is the error the plain, unmodified Viper decode gives a
// document: the decode every config went through before header credentials, with
// no pass over any key.
func stockLoadBytesError(t *testing.T, body string) error {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	setLoadDefaults(v, Defaults())
	if err := v.ReadConfig(strings.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	var cfg Config
	return v.Unmarshal(&cfg)
}

// The expires pass must leave every other key on the stock decode. An unquoted
// date under listen.tls.common_names is refused as it always was, not turned
// into a timestamp string, and a strict mutation field keeps rejecting a date.
func TestExpiryPassLeavesEveryOtherKeyOnTheStockDecode(t *testing.T) {
	for name, body := range map[string]string{
		"listen.tls.common_names": "listen:\n  tls:\n    common_names: [2027-04-15]\n",
		"strict mutation field":   "mutations:\n  rules:\n    - id: 2027-04-15\n      inject_labels:\n        labels: {a: b}\n",
		"a date beside a valid credential": `listen:
  tls:
    common_names: [2027-04-15]
clients:
  header_credential_profiles:
    - profile: ci
      credentials:
        - id: team-a
          sha256: ` + expiryTestDigest + `
          expires: 2027-04-15T00:00:00Z
`,
		"an expiry alias shared with another setting": `x-date: &expiry 2027-04-15T00:00:00Z
listen:
  tls:
    common_names: [*expiry]
clients:
  header_credential_profiles:
    - profile: ci
      credentials:
        - id: team-a
          sha256: ` + expiryTestDigest + `
          expires: *expiry
`,
		"an anchored expiry referenced elsewhere": `clients:
  header_credential_profiles:
    - profile: ci
      credentials:
        - id: team-a
          sha256: ` + expiryTestDigest + `
          expires: &expiry 2027-04-15T00:00:00Z
listen:
  tls:
    common_names: [*expiry]
`,
		"an expiry alias shared with a credential profile name": `x-date: &expiry 2027-04-15T00:00:00Z
clients:
  header_credential_profiles:
    - profile: *expiry
      credentials:
        - id: team-a
          sha256: ` + expiryTestDigest + `
          expires: *expiry
`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadBytes([]byte(body))
			if err == nil {
				t.Fatal("the document loaded, want the same refusal the stock decode gives")
			}
			if name == "listen.tls.common_names" {
				if want := stockLoadBytesError(t, body); want == nil || err.Error() != want.Error() {
					t.Fatalf("LoadBytes error = %v, want the stock decode's %v", err, want)
				}
			}
			if !strings.Contains(err.Error(), "time.Time") {
				t.Fatalf("error = %v, want the unconvertible time.Time refusal", err)
			}
		})
	}
}

func TestExpiryPassLeavesDocumentsWithoutATimestampByteForByte(t *testing.T) {
	for _, body := range []string{
		strings.ReplaceAll(expiryYAMLShapes["plain"], "EXP", `"2027-04-15T00:00:00Z"`),
		strings.ReplaceAll(expiryYAMLShapes["plain"], "EXP", "tomorrow"),
		"listen:\n  tls:\n    common_names: [2027-04-15]\n",
		"# only a comment\nlog:\n  level:   debug\n",
	} {
		got, err := sourceHeaderCredentialExpiry([]byte(body))
		if err != nil || string(got) != body {
			t.Fatalf("sourceHeaderCredentialExpiry(%q) = %q, %v, want the bytes untouched", body, got, err)
		}
	}
}

func TestMalformedExplicitTimestampIsRefusedNotRetagged(t *testing.T) {
	for _, exp := range []string{"!!timestamp 2027-13-45", "!!timestamp tomorrow", "!!timestamp sgc1_team-a_" + expiryTestDigest} {
		body := strings.ReplaceAll(expiryYAMLShapes["plain"], "EXP", exp)
		if _, err := LoadBytes([]byte(body)); !errors.Is(err, errMalformedExpiryTimestamp) {
			t.Fatalf("LoadBytes(%q) error = %v, want errMalformedExpiryTimestamp", exp, err)
		} else if strings.Contains(err.Error(), expiryTestDigest) {
			t.Fatalf("the error echoes the value: %v", err)
		}
		path := filepath.Join(t.TempDir(), "sockguard.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); !errors.Is(err, errMalformedExpiryTimestamp) {
			t.Fatalf("Load(%q) error = %v, want errMalformedExpiryTimestamp", exp, err)
		}
		if _, err := UnknownKeysBytes([]byte(body)); !errors.Is(err, errMalformedExpiryTimestamp) {
			t.Fatalf("UnknownKeysBytes(%q) error = %v, want errMalformedExpiryTimestamp", exp, err)
		}
	}

	// A well-formed explicit timestamp is read as the text written.
	body := strings.ReplaceAll(expiryYAMLShapes["plain"], "EXP", "!!timestamp 2027-04-15T00:00:00Z")
	expires, expiresErr, loadErr := expiryProblems(t, func() (*Config, error) { return LoadBytes([]byte(body)) })
	if loadErr != nil || expiresErr != nil || expires != "2027-04-15T00:00:00Z" {
		t.Fatalf("expires = %q, %v, %v, want the text as written", expires, expiresErr, loadErr)
	}
}

func TestCredentialExpiryHonorsYAMLMergePrecedence(t *testing.T) {
	const expires = "2027-04-15T00:00:00Z"
	for name, fields := range map[string]string{
		"explicit value": "<<: {expires: !!timestamp tomorrow}\n          expires: \"" + expires + "\"",
		"earlier merge":  "<<: [{expires: " + expires + "}, {expires: !!timestamp tomorrow}]",
	} {
		t.Run(name, func(t *testing.T) {
			body := strings.ReplaceAll(expiryYAMLShapes["plain"], "expires: EXP", fields)
			got, expiresErr, loadErr := expiryProblems(t, func() (*Config, error) { return LoadBytes([]byte(body)) })
			if loadErr != nil || expiresErr != nil || got != expires {
				t.Fatalf("expires = %q, %v, %v, want %q and no errors", got, expiresErr, loadErr, expires)
			}
		})
	}
}

// A provenance decode failure has to stop the load. Answering it with the zero
// provenance reads as "no allow_aliases written", which turns an explicit
// allow_aliases: false back into true.
func TestEndpointConfigProvenanceErrorsPropagate(t *testing.T) {
	const bad = "clients:\n  profiles:\n    - name: a\n      request_body:\n        network:\n          endpoint_config:\n            allow_aliases: false\n    - name: b\n      request_body:\n        network:\n          endpoint_config: 5\n"
	if _, err := explicitEndpointConfigBytes([]byte(bad)); err == nil {
		t.Fatal("explicitEndpointConfigBytes returned no error for a document it could not decode")
	}
	if _, err := explicitEndpointConfigFile([]byte(bad)); err == nil {
		t.Fatal("explicitEndpointConfigFile returned no error for a document it could not decode")
	}
	if _, err := explicitEndpointConfigBytes([]byte("clients: [unterminated\n")); err == nil {
		t.Fatal("explicitEndpointConfigBytes returned no error for an unreadable document")
	}
	if cfg, err := LoadBytes([]byte(bad)); err == nil || cfg != nil {
		t.Fatalf("LoadBytes = %v, %v, want an error and no config", cfg, err)
	}
}

func TestExplicitlyEmptyExpiryIsRefusedWhileOmittedAndNullAreNot(t *testing.T) {
	for shape, template := range expiryYAMLShapes {
		for _, exp := range []string{`""`, `''`} {
			body := []byte(strings.ReplaceAll(template, "EXP", exp))
			t.Run(shape+"/"+exp, func(t *testing.T) {
				expires, expiresErr, loadErr := expiryProblems(t, func() (*Config, error) { return LoadBytes(body) })
				if loadErr != nil || expires != "" {
					t.Fatalf("expires = %q, load error %v, want an empty value that loaded", expires, loadErr)
				}
				if expiresErr == nil || !strings.Contains(expiresErr.Error(), "must not be empty") {
					t.Fatalf("expires: %s error = %v, want a must-not-be-empty refusal", exp, expiresErr)
				}
			})
		}
	}

	for name, body := range map[string]string{
		"omitted":   strings.ReplaceAll(expiryYAMLShapes["plain"], "          expires: EXP\n", ""),
		"null":      strings.ReplaceAll(expiryYAMLShapes["plain"], "EXP", "null"),
		"bare null": strings.ReplaceAll(expiryYAMLShapes["plain"], "EXP", ""),
		"tilde":     strings.ReplaceAll(expiryYAMLShapes["plain"], "EXP", "~"),
	} {
		t.Run(name, func(t *testing.T) {
			_, expiresErr, loadErr := expiryProblems(t, func() (*Config, error) { return LoadBytes([]byte(body)) })
			if loadErr != nil || expiresErr != nil {
				t.Fatalf("expires %s: load error %v, expiry error %v, want none", name, loadErr, expiresErr)
			}
		})
	}
}

func TestExplicitlyEmptyExpiryIsRefusedOnLoadFile(t *testing.T) {
	body := strings.ReplaceAll(expiryYAMLShapes["plain"], "EXP", `""`)
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, expiresErr, loadErr := expiryProblems(t, func() (*Config, error) { return Load(path) })
	if loadErr != nil || expiresErr == nil || !strings.Contains(expiresErr.Error(), "must not be empty") {
		t.Fatalf("load error %v, expiry error %v, want a must-not-be-empty refusal", loadErr, expiresErr)
	}
}

func TestExpiryWalkVisitsSharedMergeSourceOnce(t *testing.T) {
	const shared = "base: &base {expires: example}\nclients:\n  header_credential_profiles:\n    credentials:\n      <<: [*base, *base]\n"
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(shared), &doc); err != nil {
		t.Fatal(err)
	}
	calls := 0
	if err := forEachExpiryScalar(doc.Content[0], func(*yaml.Node) { calls++ }); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("visited shared expiry %d times, want once", calls)
	}
}

func TestExpiryWalkRejectsActiveMapping(t *testing.T) {
	root := &yaml.Node{Kind: yaml.MappingNode}
	root.Content = []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!merge"}, root}
	err := forEachExpiryScalar(root, func(*yaml.Node) { t.Fatal("unexpected expiry") })
	if err == nil || !strings.Contains(err.Error(), "cyclic YAML merge") {
		t.Fatalf("expiry walk error = %v, want cyclic YAML merge", err)
	}
}
