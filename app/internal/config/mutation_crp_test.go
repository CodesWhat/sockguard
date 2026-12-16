package config

// Survivors from the 2026-12-15 gremlins run (49697352122) in this package,
// re-applied by hand with go test -overlay. The per-entry credential cap was a
// real gap (tested below). The rest cannot change behavior; the load.go,
// rule_query_keys.go and validate.go:252 sites are recorded in
// mutation_pass3_test.go. New equivalents:
//
// validate.go CONDITIONALS_BOUNDARY (blocks > 2 in the mutation rule shape
// check): the blocks == 2 case sits first in the switch, so >= 2 never gets a
// chance to run before it.
//
// validate.go CONDITIONALS_BOUNDARY (len(own.ImplicitVolumeNames) > 0):
// validateImplicitVolumeNames returns nil for an empty list, so entering it
// with >= 0 adds no errors.

import (
	"strings"
	"testing"
)

// MaxHeaderCredentialsPerEntry is inclusive: an entry holding exactly the cap
// is not over it, and one more is.
func TestMutationCRPHeaderCredentialPerEntryBoundary(t *testing.T) {
	for _, tt := range []struct {
		name    string
		n       int
		wantErr bool
	}{
		{"exactly at the per-entry cap", MaxHeaderCredentialsPerEntry, false},
		{"one over the per-entry cap", MaxHeaderCredentialsPerEntry + 1, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{}
			cfg.Clients.HeaderCredentialProfiles = []ClientHeaderCredentialProfileConfig{{
				Profile:     "p",
				Credentials: make([]ClientHeaderCredentialConfig, tt.n),
			}}
			found := false
			for _, e := range validateClientsHeaderCredentialProfiles(cfg, map[string]struct{}{"p": {}}) {
				if strings.Contains(e, "credentials must contain at most") {
					found = true
				}
			}
			if found != tt.wantErr {
				t.Fatalf("per-entry error present = %v, want %v", found, tt.wantErr)
			}
		})
	}
}
