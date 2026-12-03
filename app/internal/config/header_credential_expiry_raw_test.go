package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func headerCredentialYAML(expires string) []byte {
	line := ""
	if expires != "" {
		line = "        expires: " + expires + "\n"
	}
	return []byte("clients:\n  header_credential_profiles:\n    - profile: ci\n      credentials:\n" +
		"      - id: team-a\n        sha256: " + strings.Repeat("a", 64) + "\n" + line)
}

func TestLoadBytesRequiresAnExplicitOffsetOnCredentialExpiry(t *testing.T) {
	for name, tc := range map[string]struct {
		expires string
		wantErr bool
		want    string
	}{
		"no expires":                    {"", false, ""},
		"quoted utc":                    {`"2027-04-15T00:00:00Z"`, false, "2027-04-15T00:00:00Z"},
		"unquoted utc":                  {`2027-04-15T00:00:00Z`, false, "2027-04-15T00:00:00Z"},
		"quoted offset":                 {`"2027-04-15T02:00:00+02:00"`, false, "2027-04-15T02:00:00+02:00"},
		"unquoted offset":               {`2027-04-15T02:00:00+02:00`, false, "2027-04-15T02:00:00+02:00"},
		"unquoted fractional preserved": {`2027-04-15T00:00:00.5Z`, false, "2027-04-15T00:00:00.5Z"},
		"explicit zero timestamp":       {`"0001-01-01T00:00:00Z"`, false, "0001-01-01T00:00:00Z"},
		"unquoted bare date":            {`2027-04-15`, true, ""},
		"quoted bare date":              {`"2027-04-15"`, true, ""},
		"unquoted without an offset":    {`2027-04-15 00:00:00`, true, ""},
		"quoted without an offset":      {`"2027-04-15T00:00:00"`, true, ""},
		"not a time":                    {`tomorrow`, true, ""},
		"a number":                      {`20270415`, true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := LoadBytes(headerCredentialYAML(tc.expires))
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "expires") || !strings.Contains(err.Error(), "RFC 3339") {
					t.Fatalf("err = %v, want an expires RFC 3339 error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadBytes: %v", err)
			}
			got := cfg.Clients.HeaderCredentialProfiles[0].Credentials[0].Expires
			if got != tc.want {
				t.Fatalf("expires = %q, want %q", got, tc.want)
			}
			if _, err := ParseHeaderCredentialExpiry(got); err != nil {
				t.Fatalf("loaded expires does not parse: %v", err)
			}
		})
	}
}

func TestLoadFileRequiresAnExplicitOffsetOnCredentialExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sockguard.yaml")
	if err := os.WriteFile(path, headerCredentialYAML(`2027-04-15`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "RFC 3339") {
		t.Fatalf("Load err = %v, want an RFC 3339 error for a bare date", err)
	}
}
