package cmd

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/codeswhat/sockguard/v3/app/internal/clientacl"
	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

// headerCredentialExpiryWarnWindow is how far ahead a credential's expiry is
// flagged at startup, on validate and on reload.
const headerCredentialExpiryWarnWindow = 7 * 24 * time.Hour

// clientHeaderCredentialOptions maps clients.header_credential_profiles and the
// per-listener header_credentials mode onto clientacl's options. A credential
// whose expires is set but does not parse is treated as already expired:
// validation already refused it, so this only matters to callers that skip
// validation, and failing closed is the safe answer there.
func clientHeaderCredentialOptions(cfg *config.Config) clientacl.HeaderCredentialOptions {
	opts := clientacl.HeaderCredentialOptions{}
	for _, entry := range cfg.Clients.HeaderCredentialProfiles {
		assignment := clientacl.HeaderCredentialProfileAssignment{Profile: entry.Profile}
		for _, cred := range entry.Credentials {
			expires, _ := config.ParseHeaderCredentialExpiry(cred.Expires)
			assignment.Credentials = append(assignment.Credentials, clientacl.HeaderCredentialAssignment{
				ID:        cred.ID,
				SHA256:    cred.SHA256,
				Expires:   expires,
				HasExpiry: cred.Expires != "",
			})
		}
		opts.Profiles = append(opts.Profiles, assignment)
	}
	for _, l := range cfg.EffectiveListeners() {
		if l.RequiresHeaderCredentials() {
			opts.RequiredListeners = append(opts.RequiredListeners, l.Name)
		}
	}
	return opts
}

// warnIfHeaderCredentialsExpiring flags credentials that have expired or expire
// within a week, by id. An entry whose credentials have all expired is called
// out separately: nothing can select its profile through a header any more. An
// expired credential is a warning, never an error, so a config that loaded
// yesterday still loads after a restart today.
func warnIfHeaderCredentialsExpiring(cfg *config.Config, logger *slog.Logger, now time.Time) {
	for i, entry := range cfg.Clients.HeaderCredentialProfiles {
		live := 0
		for _, cred := range entry.Credentials {
			expires, err := config.ParseHeaderCredentialExpiry(cred.Expires)
			if err != nil || cred.Expires == "" {
				live++
				continue
			}
			switch {
			case !now.Before(expires):
				logger.Warn("client header credential has expired and no longer authenticates",
					"credential_id", cred.ID, "profile", entry.Profile, "expired_at", expires.UTC().Format(time.RFC3339))
			case expires.Sub(now) <= headerCredentialExpiryWarnWindow:
				live++
				logger.Warn("client header credential expires soon",
					"credential_id", cred.ID, "profile", entry.Profile, "expires_at", expires.UTC().Format(time.RFC3339))
			default:
				live++
			}
		}
		if live == 0 && len(entry.Credentials) > 0 {
			logger.Warn("every header credential for a client profile has expired",
				"profile", entry.Profile, "entry", fmt.Sprintf("clients.header_credential_profiles[%d]", i))
		}
	}
}
