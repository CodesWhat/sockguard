package filter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
)

// podmanSecretIDLength is the length of a Podman secret ID, that many
// lowercase hex digits. Podman's Lookup matches a reference against a name and
// then against an ID or an ID prefix.
const podmanSecretIDLength = 25

// ValidSecretNamePattern reports whether entry is usable as an allowed_secrets
// entry: non-empty, at most 253 bytes, and made of ASCII letters, digits, '.',
// '-', '_' and the '*' glob. Podman secret names use the same charset, so a
// name can't carry a character the glob or a path could abuse.
func ValidSecretNamePattern(entry string) bool {
	return validSecretText(entry, true)
}

func validSecretText(s string, glob bool) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
		case c == '*' && glob:
		default:
			return false
		}
	}
	return true
}

// couldBeSecretID reports whether Podman's Lookup could read name as a secret
// ID or an ID prefix: lowercase hex, no longer than an ID.
func couldBeSecretID(name string) bool {
	if name == "" || len(name) > podmanSecretIDLength {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// secretAllowed reports whether a secret reference is covered by allowed. A
// reference has to be a plausible secret name. One that could also be an ID
// prefix is matched against the literal entries only, because a glob like
// "db-*" would otherwise cover "ab12" while Podman resolves that to a secret
// of another name by its ID.
func secretAllowed(allowed []string, ref string) bool {
	if !validSecretText(ref, false) {
		return false
	}
	byID := couldBeSecretID(ref)
	for _, entry := range allowed {
		if byID {
			if entry == ref {
				return true
			}
			continue
		}
		if matchGlobSegment(entry, ref) {
			return true
		}
	}
	return false
}

// lowerLibpodSecrets reads the secrets the body mounts (secrets[].Source) and
// exposes as variables (secret_env values) the strict way allowed_secrets
// needs. Unlike lowerLibpodReferences it doesn't skip what it can't read: a
// field of the wrong shape, an entry that isn't an object and a Source that
// isn't a string are marked malformed, so the evaluator can refuse them while
// a list is set. A null entry and a missing Source stand for an empty source.
func lowerLibpodSecrets(req *libpodContainerCreateRequest, it *createIntent) {
	s := &it.Scalars
	if raw := bytes.TrimSpace(req.Secrets); len(raw) > 0 {
		var entries []json.RawMessage
		if json.Unmarshal(raw, &entries) != nil {
			s.SecretsMalformed = true
		} else {
			start := len(it.scratch)
			for _, entry := range entries {
				source, ok := secretEntrySource(entry)
				if !ok {
					s.SecretsMalformed = true
					break
				}
				it.scratch = append(it.scratch, source)
			}
			s.SecretSources = it.window(start)
		}
	}
	if raw := bytes.TrimSpace(req.EnvSecrets); len(raw) > 0 {
		var vars map[string]json.RawMessage
		if json.Unmarshal(raw, &vars) != nil {
			s.SecretEnvMalformed = true
		} else {
			start := len(it.scratch)
			for _, value := range vars {
				source, ok := secretString(value)
				if !ok {
					s.SecretEnvMalformed = true
					break
				}
				it.scratch = append(it.scratch, source)
			}
			// Map order isn't stable, and the deny reason names the first
			// offender.
			slices.Sort(it.scratch[start:])
			s.SecretEnvSources = it.window(start)
		}
	}
}

// secretEntrySource returns the Source of one secrets[] entry. A null entry
// and an object with no Source both read as empty. ok is false for an entry
// that isn't an object or a Source that isn't a string.
func secretEntrySource(entry json.RawMessage) (source string, ok bool) {
	if isJSONNull(entry) {
		return "", true
	}
	var object struct {
		Source json.RawMessage `json:"Source"`
	}
	if json.Unmarshal(entry, &object) != nil {
		return "", false
	}
	return secretString(object.Source)
}

// secretString reads a JSON string, with null and an absent value as empty.
func secretString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || isJSONNull(raw) {
		return "", true
	}
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// evalSecrets holds each secret a libpod create mounts (secrets[].Source) or
// exposes as a variable (secret_env) to allowed_secrets. With no list it
// stays silent, as before. With one, a field it can't read is refused rather
// than skipped.
func evalSecrets(it *createIntent, p *createPolicy) string {
	if len(p.allowedSecrets) == 0 {
		return ""
	}
	prefix := createTemplates(p).prefix
	s := &it.Scalars
	if s.SecretsMalformed {
		return prefix + " denied: secrets is malformed, so it can't be checked against allowed_secrets"
	}
	if s.SecretEnvMalformed {
		return prefix + " denied: secret_env is malformed, so it can't be checked against allowed_secrets"
	}
	for _, field := range [...]struct {
		name    string
		sources []string
	}{{"secrets", s.SecretSources}, {"secret_env", s.SecretEnvSources}} {
		for _, source := range field.sources {
			if secretAllowed(p.allowedSecrets, source) {
				continue
			}
			if source == "" {
				return fmt.Sprintf("%s denied: a %s entry names no secret, so it can't be checked against allowed_secrets", prefix, field.name)
			}
			return fmt.Sprintf("%s denied: secret %s in %s is not in allowed_secrets", prefix, strconv.Quote(source), field.name)
		}
	}
	return ""
}
