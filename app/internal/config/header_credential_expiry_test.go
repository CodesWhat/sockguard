package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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

func TestParseHeaderCredentialExpiryChecksOffsetBounds(t *testing.T) {
	t.Parallel()
	for raw, ok := range map[string]bool{
		"2027-04-15T00:00:00Z":        true,
		"2027-04-15T00:00:00+00:00":   true,
		"2027-04-15T00:00:00-05:00":   true,
		"2027-04-15T00:00:00+23:59":   true,
		"2027-04-15T00:00:00-23:59":   true,
		"2027-04-15T00:00:00+05:30":   true,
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
