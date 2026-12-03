package config

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/headercredential"
)

// ParseHeaderCredentialExpiry parses a credential's expires value: an RFC 3339
// time with an explicit offset (Z or +hh:mm / -hh:mm). An empty value means the
// credential never expires and returns the zero time.
//
// Go's parser normalizes an out-of-range offset such as +00:60 or +24:00 instead
// of refusing it, which would silently shift the expiry, so the offset is checked
// here against RFC 3339's bounds (hours 00 to 23, minutes 00 to 59). The error
// never repeats the value: a credential pasted into the field would otherwise be
// copied into validation output, logs and issues.
func ParseHeaderCredentialExpiry(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil || !validRFC3339Offset(raw) {
		return time.Time{}, errors.New("must be an RFC 3339 time with an explicit offset such as \"2027-04-15T00:00:00Z\" (a bare date, a time without an offset or an offset outside -23:59 to +23:59 is not accepted)")
	}
	return t, nil
}

// validRFC3339Offset reports whether s, which time.Parse already accepted as
// RFC 3339, ends in Z or in a numeric offset within +-23:59.
func validRFC3339Offset(s string) bool {
	if strings.HasSuffix(s, "Z") {
		return true
	}
	if len(s) < len("+00:00") {
		return false
	}
	off := s[len(s)-len("+00:00"):]
	if (off[0] != '+' && off[0] != '-') || off[3] != ':' {
		return false
	}
	hh, mm := off[1:3], off[4:6]
	return isDigits(hh) && isDigits(mm) && hh <= "23" && mm <= "59"
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// validateClientsHeaderCredentialProfiles checks clients.header_credential_profiles
// and the per-listener header_credentials mode that goes with it.
//
// Errors name an entry by index and credential id and never repeat a digest or
// a rejected sha256 value: a mistake there is most likely a raw credential
// pasted into the wrong field, and validation output ends up in logs and issues.
// An expiry in the past is not an error here. A config that loaded yesterday has
// to load after a restart today, so expiry surfaces as a warning from serve,
// validate and reload instead.
func validateClientsHeaderCredentialProfiles(cfg *Config, profilesByName map[string]struct{}) []string {
	var errs []string
	entries := cfg.Clients.HeaderCredentialProfiles
	errs = append(errs, validateHeaderCredentialListeners(cfg)...)
	if len(entries) == 0 {
		return errs
	}
	if !hasEffectiveListener(cfg, ListenerConfig.AcceptsHeaderCredentials) {
		errs = append(errs, requiresError("clients.header_credential_profiles", "a unix socket listener or a TCP listener with TLS, because a header credential is never accepted over plaintext TCP (loopback included); configure one in listen/listeners[*] or clear clients.header_credential_profiles"))
	}

	total := 0
	seenID := map[string]string{}
	seenDigest := map[string]string{}
	for i, entry := range entries {
		prefix := fmt.Sprintf("clients.header_credential_profiles[%d]", i)
		if entry.Profile == "" {
			errs = append(errs, requiredFieldError(prefix+".profile"))
		} else if _, ok := profilesByName[entry.Profile]; !ok {
			errs = append(errs, configuredMatchError(prefix+".profile", "client profile", entry.Profile))
		}
		switch n := len(entry.Credentials); {
		case n == 0:
			errs = append(errs, containsAtLeastOneError(prefix+".credentials", "credential"))
		case n > MaxHeaderCredentialsPerEntry:
			errs = append(errs, fmt.Sprintf("%s.credentials must contain at most %d credentials, got %d", prefix, MaxHeaderCredentialsPerEntry, n))
		}
		total += len(entry.Credentials)
		for j, cred := range entry.Credentials {
			errs = append(errs, validateHeaderCredential(fmt.Sprintf("%s.credentials[%d]", prefix, j), cred, seenID, seenDigest)...)
		}
	}
	if total > MaxHeaderCredentialsTotal {
		errs = append(errs, fmt.Sprintf("clients.header_credential_profiles must hold at most %d credentials in total, got %d", MaxHeaderCredentialsTotal, total))
	}
	return errs
}

func validateHeaderCredential(prefix string, cred ClientHeaderCredentialConfig, seenID, seenDigest map[string]string) []string {
	var errs []string
	switch {
	case cred.ID == "":
		errs = append(errs, requiredFieldError(prefix+".id"))
	case !headercredential.ValidID(cred.ID):
		errs = append(errs, fmt.Sprintf("%s.id %q must be 1 to %d lowercase letters, digits or hyphens, starting and ending with a letter or digit", prefix, cred.ID, headercredential.MaxIDLen))
	default:
		if first, dup := seenID[cred.ID]; dup {
			errs = append(errs, fmt.Sprintf("%s.id must be unique across clients.header_credential_profiles, %q is already used by %s", prefix, cred.ID, first))
		} else {
			seenID[cred.ID] = prefix
		}
	}
	if cred.SHA256 == "" {
		errs = append(errs, requiredFieldError(prefix+".sha256"))
	} else if digest, err := headercredential.ParseDigest(cred.SHA256); err != nil {
		errs = append(errs, fmt.Sprintf("%s.sha256 must be the SHA-256 of the whole credential string as 64 lowercase hex characters (optionally prefixed sha256:); generate one with sockguard credential new, or check an existing credential with sockguard credential hash", prefix))
	} else {
		key := string(digest[:])
		if first, dup := seenDigest[key]; dup {
			errs = append(errs, fmt.Sprintf("%s.sha256 must be unique across clients.header_credential_profiles, it repeats the digest of %s", prefix, first))
		} else {
			seenDigest[key] = prefix
		}
	}
	if cred.expiresWrittenEmpty {
		errs = append(errs, prefix+".expires must not be empty; omit it for a credential that never expires")
	} else if _, err := ParseHeaderCredentialExpiry(cred.Expires); err != nil {
		errs = append(errs, fmt.Sprintf("%s.expires %v", prefix, err))
	}
	return errs
}

// validateHeaderCredentialListeners checks every listener's header_credentials
// value against what the listener can do and what the config holds. admin.listen
// is refused outright: header credentials select a Docker-API client profile and
// the dedicated admin listener has none.
func validateHeaderCredentialListeners(cfg *Config) []string {
	var errs []string
	hasEntries := len(cfg.Clients.HeaderCredentialProfiles) > 0
	check := func(prefix string, l ListenConfig) {
		switch l.HeaderCredentials {
		case "", HeaderCredentialsOptional:
			return
		case HeaderCredentialsRequired:
		default:
			errs = append(errs, enumValueError(prefix+".header_credentials", l.HeaderCredentials, HeaderCredentialsOptional, HeaderCredentialsRequired))
			return
		}
		if !hasEntries {
			errs = append(errs, requiresError(prefix+".header_credentials: required", "at least one clients.header_credential_profiles credential, otherwise no request could ever be admitted on this listener"))
		}
		if !l.AcceptsHeaderCredentials() {
			errs = append(errs, requiresError(prefix+".header_credentials: required", "a unix socket or a TCP listener with TLS, because a header credential is never accepted over plaintext TCP (loopback included)"))
		}
	}
	if len(cfg.Listeners) > 0 {
		for i, l := range cfg.Listeners {
			check(fmt.Sprintf("listeners[%d]", i), l.ListenConfig)
		}
	} else {
		check("listen", cfg.Listen)
	}
	if strings.TrimSpace(cfg.Admin.Listen.HeaderCredentials) != "" {
		errs = append(errs, "admin.listen.header_credentials is not supported: header credentials select a Docker-API client profile and the dedicated admin listener has none")
	}
	return errs
}

// headerCredentialProfileRefs maps a profile name to the
// clients.header_credential_profiles entries that select it.
func headerCredentialProfileRefs(cfg *Config) map[string][]string {
	refs := map[string][]string{}
	for i, entry := range cfg.Clients.HeaderCredentialProfiles {
		name := strings.TrimSpace(entry.Profile)
		refs[name] = append(refs[name], fmt.Sprintf("clients.header_credential_profiles[%d]", i))
	}
	return refs
}
