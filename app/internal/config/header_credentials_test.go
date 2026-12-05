package config

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
)

func headerCredentialTestConfig(t *testing.T) Config {
	t.Helper()
	cfg := listenerTestConfig(unixListener("local", "/run/local.sock", WildcardProfile))
	cfg.Clients.HeaderCredentialProfiles = []ClientHeaderCredentialProfileConfig{{
		Profile: "ci",
		Credentials: []ClientHeaderCredentialConfig{
			{ID: "ci-1", SHA256: strings.Repeat("a", 64)},
			{ID: "ci-2", SHA256: "sha256:" + strings.Repeat("b", 64), Expires: "2027-04-15T00:00:00Z"},
		},
	}}
	return cfg
}

func TestInvalidHeaderCredentialIDIsRedacted(t *testing.T) {
	t.Parallel()
	const input = "value that should not appear in diagnostics"
	errs := validateHeaderCredential("credential", ClientHeaderCredentialConfig{
		ID: input, SHA256: strings.Repeat("a", 64),
	}, map[string]string{}, map[string]string{})
	if len(errs) != 1 || !strings.Contains(errs[0], "credential.id must be") ||
		strings.Contains(errs[0], input) {
		t.Fatal("want one ID format error with the configured value omitted")
	}
}

func TestValidateHeaderCredentialProfiles(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		tweak   func(*Config)
		wantErr string // empty means valid
	}{
		{"valid", func(*Config) {}, ""},
		{"valid with two entries for one profile", func(c *Config) {
			c.Clients.HeaderCredentialProfiles = append(c.Clients.HeaderCredentialProfiles, ClientHeaderCredentialProfileConfig{
				Profile:     "ci",
				Credentials: []ClientHeaderCredentialConfig{{ID: "ci-3", SHA256: strings.Repeat("c", 64)}},
			})
		}, ""},
		{"expired expiry still loads", func(c *Config) {
			c.Clients.HeaderCredentialProfiles[0].Credentials[1].Expires = "2001-01-01T00:00:00Z"
		}, ""},
		{"expiry with offset", func(c *Config) {
			c.Clients.HeaderCredentialProfiles[0].Credentials[1].Expires = "2027-04-15T00:00:00-05:00"
		}, ""},
		{"empty profile", func(c *Config) { c.Clients.HeaderCredentialProfiles[0].Profile = "" }, "clients.header_credential_profiles[0].profile is required"},
		{"unknown profile", func(c *Config) { c.Clients.HeaderCredentialProfiles[0].Profile = "nope" }, `clients.header_credential_profiles[0].profile must match a configured client profile, got "nope"`},
		{"no credentials", func(c *Config) { c.Clients.HeaderCredentialProfiles[0].Credentials = nil }, "clients.header_credential_profiles[0].credentials must contain at least one credential"},
		{"too many per entry", func(c *Config) {
			var creds []ClientHeaderCredentialConfig
			for i := range MaxHeaderCredentialsPerEntry + 1 {
				creds = append(creds, ClientHeaderCredentialConfig{ID: "c" + string(rune('a'+i)), SHA256: strings.Repeat(string(rune('a'+i)), 64)})
			}
			c.Clients.HeaderCredentialProfiles[0].Credentials = creds
		}, "clients.header_credential_profiles[0].credentials must contain at most 8 credentials, got 9"},
		{"too many in total", func(c *Config) {
			var entries []ClientHeaderCredentialProfileConfig
			for i := range MaxHeaderCredentialsTotal/MaxHeaderCredentialsPerEntry + 1 {
				var creds []ClientHeaderCredentialConfig
				for j := range MaxHeaderCredentialsPerEntry {
					n := i*MaxHeaderCredentialsPerEntry + j
					creds = append(creds, ClientHeaderCredentialConfig{
						ID:     fmt.Sprintf("c%06d", n),
						SHA256: fmt.Sprintf("%064x", n),
					})
				}
				entries = append(entries, ClientHeaderCredentialProfileConfig{Profile: "ci", Credentials: creds})
			}
			c.Clients.HeaderCredentialProfiles = entries
		}, "must hold at most 4096 credentials in total"},
		{"missing id", func(c *Config) { c.Clients.HeaderCredentialProfiles[0].Credentials[0].ID = "" }, "credentials[0].id is required"},
		{"uppercase id", func(c *Config) { c.Clients.HeaderCredentialProfiles[0].Credentials[0].ID = "CI" }, "credentials[0].id"},
		{"id with underscore", func(c *Config) { c.Clients.HeaderCredentialProfiles[0].Credentials[0].ID = "a_b" }, "credentials[0].id"},
		{"id too long", func(c *Config) {
			c.Clients.HeaderCredentialProfiles[0].Credentials[0].ID = strings.Repeat("a", headercredential.MaxIDLen+1)
		}, "credentials[0].id"},
		{"duplicate id", func(c *Config) { c.Clients.HeaderCredentialProfiles[0].Credentials[1].ID = "ci-1" }, `credentials[1].id must be unique across clients.header_credential_profiles, "ci-1" is already used by`},
		{"duplicate digest", func(c *Config) {
			c.Clients.HeaderCredentialProfiles[0].Credentials[1].SHA256 = "sha256:" + strings.Repeat("a", 64)
		}, "credentials[1].sha256 must be unique"},
		{"missing digest", func(c *Config) { c.Clients.HeaderCredentialProfiles[0].Credentials[0].SHA256 = "" }, "credentials[0].sha256 is required"},
		{"short digest", func(c *Config) { c.Clients.HeaderCredentialProfiles[0].Credentials[0].SHA256 = strings.Repeat("a", 63) }, "credentials[0].sha256 must be the SHA-256"},
		{"uppercase digest", func(c *Config) { c.Clients.HeaderCredentialProfiles[0].Credentials[0].SHA256 = strings.Repeat("A", 64) }, "credentials[0].sha256 must be the SHA-256"},
		{"raw credential pasted as digest", func(c *Config) {
			c.Clients.HeaderCredentialProfiles[0].Credentials[0].SHA256 = "sgc1_ci-1_" + strings.Repeat("a", 64)
		}, "credentials[0].sha256 must be the SHA-256"},
		{"expiry without offset", func(c *Config) { c.Clients.HeaderCredentialProfiles[0].Credentials[1].Expires = "2027-04-15T00:00:00" }, "credentials[1].expires must be an RFC 3339 time"},
		{"expiry date only", func(c *Config) { c.Clients.HeaderCredentialProfiles[0].Credentials[1].Expires = "2027-04-15" }, "credentials[1].expires must be an RFC 3339 time"},
		{"no listener can accept", func(c *Config) {
			c.Listeners = []ListenerConfig{tcpListener("remote", "127.0.0.1:2375", WildcardProfile)}
			c.Listeners[0].InsecureAllowPlainTCP = true
		}, "never accepted over plaintext TCP"},
		{"tls tcp listener accepts", func(c *Config) {
			c.Listeners = []ListenerConfig{tcpListener("remote", "127.0.0.1:2376", WildcardProfile)}
			c.Listeners[0].TLS = ListenTLSConfig{CertFile: "c", KeyFile: "k", ClientCAFile: "ca"}
		}, ""},
		{"required with entries", func(c *Config) { c.Listeners[0].HeaderCredentials = HeaderCredentialsRequired }, ""},
		{"optional spelled out", func(c *Config) { c.Listeners[0].HeaderCredentials = HeaderCredentialsOptional }, ""},
		{"unknown mode", func(c *Config) { c.Listeners[0].HeaderCredentials = "always" }, `listeners[0].header_credentials must be optional or required, got "always"`},
		{"required without entries", func(c *Config) {
			c.Clients.HeaderCredentialProfiles = nil
			c.Listeners[0].HeaderCredentials = HeaderCredentialsRequired
		}, "listeners[0].header_credentials: required requires at least one clients.header_credential_profiles credential"},
		{"required on plaintext tcp", func(c *Config) {
			c.Listeners = append(c.Listeners, tcpListener("remote", "127.0.0.1:2375", WildcardProfile))
			c.Listeners[1].HeaderCredentials = HeaderCredentialsRequired
		}, "listeners[1].header_credentials: required requires a unix socket or a TCP listener with TLS"},
		{"admin listener refused", func(c *Config) { c.Admin.Listen.HeaderCredentials = HeaderCredentialsOptional }, "admin.listen.header_credentials is not supported"},
		{"scope all refused", func(c *Config) {
			c.Ownership.Owner = "adm"
			c.Clients.Profiles[0].Ownership = ClientProfileOwnershipConfig{Owner: ptr("adm"), Scope: OwnershipScopeAll}
		}, `scope "all" must not be selected by a header credential (clients.header_credential_profiles[0])`},
		{"owner by header credential is strong", func(c *Config) {
			c.Ownership.Owner = "root"
			c.Clients.Profiles[0].Ownership.Owner = ptr("a")
		}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := headerCredentialTestConfig(t)
			tc.tweak(&cfg)
			errs := strings.Join(validateBasicForTest(&cfg), "\n")
			if tc.wantErr == "" {
				if errs != "" {
					t.Fatalf("unexpected errors: %s", errs)
				}
				return
			}
			if !strings.Contains(errs, tc.wantErr) {
				t.Fatalf("errors = %q, want substring %q", errs, tc.wantErr)
			}
		})
	}
}

// validateBasicForTest runs the clients and listener validators that carry the
// header credential checks, without the unrelated defaults-wide validation.
func validateBasicForTest(cfg *Config) []string {
	var errs []string
	errs = append(errs, validateClientsHeaderCredentialProfiles(cfg, clientProfileNameSet(cfg))...)
	errs = append(errs, validateClientProfileOwnerships(cfg)...)
	return errs
}

func TestValidateHeaderCredentialsRunsInFullValidation(t *testing.T) {
	t.Parallel()
	cfg := headerCredentialTestConfig(t)
	cfg.Clients.HeaderCredentialProfiles[0].Credentials[0].SHA256 = "nope"
	requireValidationContains(t, &cfg, "clients.header_credential_profiles[0].credentials[0].sha256")
	if err := ValidateStructural(&cfg); err == nil {
		t.Fatal("ValidateStructural accepted a bad digest")
	}
}

func TestValidateHeaderCredentialErrorsNeverEchoTheDigest(t *testing.T) {
	t.Parallel()
	cfg := headerCredentialTestConfig(t)
	secretish := "sgc1_ci-1_" + strings.Repeat("d", 64)
	cfg.Clients.HeaderCredentialProfiles[0].Credentials[0].SHA256 = secretish
	err := Validate(&cfg)
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), secretish) || strings.Contains(err.Error(), strings.Repeat("d", 64)) {
		t.Fatalf("validation error echoes the rejected value: %v", err)
	}
}

func TestLoadBytesDecodesHeaderCredentials(t *testing.T) {
	t.Parallel()
	cfg, err := LoadBytes([]byte(`
listeners:
  - name: ci
    socket: /run/ci.sock
    header_credentials: required
    allowed_profiles: ["*"]
clients:
  profiles:
    - name: ci
      rules: [{match: {method: GET, path: /_ping}, action: allow}]
  header_credential_profiles:
    - profile: ci
      credentials:
        - id: ci-1
          sha256: "sha256:` + strings.Repeat("a", 64) + `"
          expires: 2027-04-15T00:00:00Z
`))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	if !cfg.Listeners[0].RequiresHeaderCredentials() {
		t.Error("listener header_credentials: required not decoded")
	}
	got := cfg.Clients.HeaderCredentialProfiles
	if len(got) != 1 || got[0].Profile != "ci" || len(got[0].Credentials) != 1 || got[0].Credentials[0].ID != "ci-1" || got[0].Credentials[0].Expires != "2027-04-15T00:00:00Z" {
		t.Fatalf("header_credential_profiles decoded as %#v", got)
	}
	if keys, err := UnknownKeysBytes([]byte("clients:\n  header_credential_profiles:\n    - profile: ci\n      credentials: [{id: a, sha256: x, expires: y, extra: z}]\n")); err != nil || len(keys) != 1 {
		t.Fatalf("unknown keys = %v, %v, want exactly the extra key", keys, err)
	}
}

func TestLegacyListenHeaderCredentialsKeyIsKnown(t *testing.T) {
	t.Parallel()
	keys, err := UnknownKeysBytes([]byte("listen:\n  socket: /run/x.sock\n  header_credentials: required\n"))
	if err != nil || len(keys) != 0 {
		t.Fatalf("unknown keys = %v, %v, want none", keys, err)
	}
}

func TestParseHeaderCredentialExpiry(t *testing.T) {
	t.Parallel()
	if got, err := ParseHeaderCredentialExpiry(""); err != nil || !got.IsZero() {
		t.Fatalf("empty = %v, %v, want zero time", got, err)
	}
	got, err := ParseHeaderCredentialExpiry("2027-04-15T00:00:00-05:00")
	if err != nil || !got.Equal(time.Date(2027, 4, 15, 5, 0, 0, 0, time.UTC)) {
		t.Fatalf("offset = %v, %v", got, err)
	}
	if _, err := ParseHeaderCredentialExpiry("tomorrow"); err == nil {
		t.Fatal("want an error for a non-RFC 3339 value")
	}
}

func TestHeaderCredentialListenerHelpers(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		l            ListenConfig
		wantAccepts  bool
		wantRequires bool
	}{
		"unix":          {ListenConfig{Socket: "/run/x.sock"}, true, false},
		"plain tcp":     {ListenConfig{Address: "127.0.0.1:2375"}, false, false},
		"tls tcp":       {ListenConfig{Address: "127.0.0.1:2376", TLS: ListenTLSConfig{CertFile: "c", KeyFile: "k", ClientCAFile: "ca"}}, true, false},
		"required unix": {ListenConfig{Socket: "/run/x.sock", HeaderCredentials: HeaderCredentialsRequired}, true, true},
	} {
		if got := tc.l.AcceptsHeaderCredentials(); got != tc.wantAccepts {
			t.Errorf("%s: AcceptsHeaderCredentials = %v, want %v", name, got, tc.wantAccepts)
		}
		if got := tc.l.RequiresHeaderCredentials(); got != tc.wantRequires {
			t.Errorf("%s: RequiresHeaderCredentials = %v, want %v", name, got, tc.wantRequires)
		}
	}
}
