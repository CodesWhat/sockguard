package filter

import (
	"strings"
	"testing"
)

func TestLibpodAllowedSecrets(t *testing.T) {
	list := LibpodContainerCreateOptions{AllowedSecrets: []string{"db-password", " api-* ", "cafe01", "web-?"}}
	none := LibpodContainerCreateOptions{}
	prefix := "libpod container create denied: "
	notListed := func(name, field string) string {
		return prefix + "secret \"" + name + "\" in " + field + " is not in allowed_secrets"
	}
	tests := []struct {
		name string
		opts LibpodContainerCreateOptions
		body string
		want string
	}{
		{"exact name allowed", list, `{"secrets":[{"Source":"db-password","Target":"/run/secrets/db","UID":0,"GID":0,"Mode":384}]}`, ""},
		{"lower case keys", list, `{"secrets":[{"source":"db-password","target":"x"}]}`, ""},
		{"glob allowed", list, `{"secrets":[{"Source":"api-key"},{"Source":"api-"}]}`, ""},
		{"trimmed entry matches", list, `{"secrets":[{"Source":"api-prod"}]}`, ""},
		{"not listed", list, `{"secrets":[{"Source":"db-password"},{"Source":"root-key"}]}`, notListed("root-key", "secrets")},
		{"glob does not match elsewhere", list, `{"secrets":[{"Source":"my-api-key"}]}`, notListed("my-api-key", "secrets")},
		{"question mark is not a glob", list, `{"secrets":[{"Source":"web-1"}]}`, notListed("web-1", "secrets")},
		{"no secrets", list, `{}`, ""},
		{"empty secrets list", list, `{"secrets":[]}`, ""},
		{"null secrets", list, `{"secrets":null}`, ""},
		{"empty list lets any secret through", none, `{"secrets":[{"Source":"anything"}],"secret_env":{"A":"whatever"}}`, ""},
		{"empty list lets malformed through", none, `{"secrets":"x","secret_env":[1]}`, ""},

		{"id-like name needs an exact entry", list, `{"secrets":[{"Source":"cafe01"}]}`, ""},
		{"id-like name is not covered by a glob", LibpodContainerCreateOptions{AllowedSecrets: []string{"*"}}, `{"secrets":[{"Source":"ab12"}]}`, notListed("ab12", "secrets")},
		{"id-like name with a different exact entry", list, `{"secrets":[{"Source":"cafe02"}]}`, notListed("cafe02", "secrets")},
		{"name that isn't a name", LibpodContainerCreateOptions{AllowedSecrets: []string{"*"}}, `{"secrets":[{"Source":"a/b"}]}`, notListed("a/b", "secrets")},
		{"padded source", list, `{"secrets":[{"Source":" db-password"}]}`, notListed(" db-password", "secrets")},
		{"source is case sensitive", list, `{"secrets":[{"Source":"DB-password"}]}`, notListed("DB-password", "secrets")},

		{"malformed non-string source", list, `{"secrets":[{"Source":3}]}`, prefix + "secrets is malformed, so it can't be checked against allowed_secrets"},
		{"malformed object source", list, `{"secrets":[{"Source":{"a":"b"}}]}`, prefix + "secrets is malformed, so it can't be checked against allowed_secrets"},
		{"malformed non-object entry", list, `{"secrets":["db-password"]}`, prefix + "secrets is malformed, so it can't be checked against allowed_secrets"},
		{"malformed secrets is a string", list, `{"secrets":"db-password"}`, prefix + "secrets is malformed, so it can't be checked against allowed_secrets"},
		{"malformed secrets is an object", list, `{"secrets":{"Source":"db-password"}}`, prefix + "secrets is malformed, so it can't be checked against allowed_secrets"},
		{"malformed after a good entry", list, `{"secrets":[{"Source":"db-password"},7]}`, prefix + "secrets is malformed, so it can't be checked against allowed_secrets"},
		{"null entry names no secret", list, `{"secrets":[null]}`, prefix + "a secrets entry names no secret, so it can't be checked against allowed_secrets"},
		{"missing source names no secret", list, `{"secrets":[{"Target":"/x"}]}`, prefix + "a secrets entry names no secret, so it can't be checked against allowed_secrets"},
		{"null source names no secret", list, `{"secrets":[{"Source":null}]}`, prefix + "a secrets entry names no secret, so it can't be checked against allowed_secrets"},
		{"empty source with a star entry", LibpodContainerCreateOptions{AllowedSecrets: []string{"*"}}, `{"secrets":[{"Source":""}]}`, prefix + "a secrets entry names no secret, so it can't be checked against allowed_secrets"},
		{"case-variant duplicate source is refused by the body guard", list, `{"secrets":[{"Source":"db-password","source":"root-key"}]}`, `request body denied: duplicate case-variant JSON keys "Source" and "source"`},

		{"secret_env allowed", list, `{"secret_env":{"DB":"db-password","KEY":"api-key"}}`, ""},
		{"secret_env not listed", list, `{"secret_env":{"DB":"db-password","KEY":"root-key"}}`, notListed("root-key", "secret_env")},
		{"secret_env reports the first offender in order", list, `{"secret_env":{"B":"zeta","A":"alpha"}}`, notListed("alpha", "secret_env")},
		{"secret_env empty object", list, `{"secret_env":{}}`, ""},
		{"secret_env null", list, `{"secret_env":null}`, ""},
		{"secret_env null value", list, `{"secret_env":{"A":null}}`, prefix + "a secret_env entry names no secret, so it can't be checked against allowed_secrets"},
		{"secret_env non-string value", list, `{"secret_env":{"A":5}}`, prefix + "secret_env is malformed, so it can't be checked against allowed_secrets"},
		{"secret_env is a list", list, `{"secret_env":["db-password"]}`, prefix + "secret_env is malformed, so it can't be checked against allowed_secrets"},
		{"secret_env is a string", list, `{"secret_env":"db-password"}`, prefix + "secret_env is malformed, so it can't be checked against allowed_secrets"},
		{"secrets pass and secret_env fails", list, `{"secrets":[{"Source":"db-password"}],"secret_env":{"A":"nope"}}`, notListed("nope", "secret_env")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := inspectLibpod(t, newLibpodContainerCreatePolicy(tt.opts), []byte(secretsCreateBody(tt.body)))
			if got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestValidSecretNamePattern(t *testing.T) {
	for entry, want := range map[string]bool{
		"db":                     true,
		"db-password":            true,
		"web.*":                  true,
		"*":                      true,
		"A_b-c.9":                true,
		"":                       false,
		" db":                    false,
		"db ":                    false,
		"a/b":                    false,
		"a,b":                    false,
		"a?":                     false,
		"a[b]":                   false,
		"dé":                     false,
		"a\x00":                  false,
		strings.Repeat("a", 254): false,
	} {
		if got := ValidSecretNamePattern(entry); got != want {
			t.Errorf("ValidSecretNamePattern(%q) = %v, want %v", entry, got, want)
		}
	}
}

// secretsCreateBody adds the fields a create needs to pass the other gates to
// body, a JSON object holding the ones under test.
func secretsCreateBody(body string) string {
	rest := strings.TrimSpace(strings.TrimPrefix(body, "{"))
	if rest == "}" {
		return `{"image":"a","systemd":"false"}`
	}
	return `{"image":"a","systemd":"false",` + rest
}
